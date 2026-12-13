use crate::{
    dedup::Dedup,
    delivery::Delivery,
    hedge::{Hedge, Path},
    net::{self, Counters},
    policy::{Candidate, Metrics, ScheduleState, Scheduler},
    protocol::{
        Codec, Control, Decoded, Kind, RepairPath, Schedule, SessionId, CONTROL_BUDGET,
        MAX_BINDINGS_PER_SESSION, MAX_GROUPS, MAX_PAYLOAD,
    },
    relay_protocol::RelayClient,
    ClientConfig,
};
use anyhow::Result;
use rand::Rng;
use std::{
    collections::VecDeque,
    net::{SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

// Reserve binding slots while retired lanes await their acknowledgements.
pub(super) const MAX_LANES: usize = MAX_BINDINGS_PER_SESSION - MAX_GROUPS;

struct Request {
    seq: u64,
    kind: Kind,
    sent: Instant,
    size: usize,
}

/// Repeated large timeouts withdraw the claim. Smaller successes bound experiments.
struct PathMtu {
    verified: usize,
    upper: usize,
    failed: Option<usize>,
    large_next: bool,
    large_misses: u8,
    recover_at: Instant,
}
impl PathMtu {
    fn new() -> Self {
        Self {
            verified: 0,
            upper: MAX_PAYLOAD,
            failed: None,
            large_next: false,
            large_misses: 0,
            recover_at: Instant::now(),
        }
    }
    fn size(&mut self, maximum: usize, now: Instant) -> usize {
        if !self.large_next || self.verified == 0 {
            return CONTROL_BUDGET;
        }
        if self.upper <= self.verified && now >= self.recover_at {
            self.upper = maximum;
            self.recover_at = now + Duration::from_secs(10);
        }
        let upper = self.upper.min(maximum);
        if self.verified == maximum {
            return maximum;
        }
        if upper <= self.verified {
            return self.verified;
        }
        if upper == maximum {
            maximum
        } else {
            self.verified + (upper - self.verified).div_ceil(2)
        }
    }
    fn success(&mut self, size: usize, now: Instant) {
        let previous = self.verified;
        if size == CONTROL_BUDGET {
            if let Some(failed) = self.failed.take() {
                self.upper = failed - 1;
                self.recover_at = now + Duration::from_secs(10);
            }
            self.large_next = true;
        } else {
            self.large_next = false;
            self.large_misses = 0;
        }
        self.verified = self.verified.max(size);
        if size > previous && self.verified >= self.upper {
            self.recover_at = now + Duration::from_secs(10);
        }
    }
    fn timeout(&mut self, size: usize) {
        self.large_next = false;
        if size > self.verified {
            self.failure(size);
        } else {
            self.large_misses = self.large_misses.saturating_add(1);
            if self.large_misses >= 3 {
                self.failure(size);
            }
        }
    }
    fn failure(&mut self, size: usize) {
        self.failed = Some(self.failed.map_or(size, |old| old.min(size)));
        if size <= self.verified {
            self.verified = if size <= CONTROL_BUDGET {
                0
            } else {
                CONTROL_BUDGET
            };
        }
        self.large_next = false;
    }
}

struct Lane {
    id: u64,
    entry: usize,
    remote: SocketAddr,
    drain_until: Option<Instant>,
    retire_until: Option<Instant>,
    socket: UdpSocket,
    token: [u8; 16],
    seq: u64,
    pong: u64,
    request: Option<Request>,
    next: Instant,
    stage: Kind,
    observed: Option<SocketAddr>,
    metrics: Metrics,
    delivery: Delivery,
    // Sampled, missing; uplink first. Only authenticated Pongs advance these.
    counts: [[u64; 2]; 2],
    mtu: PathMtu,
    ready: bool,
    expires: Option<Instant>,
    relay: Option<RelayClient>,
}
impl Lane {
    fn new(entry: usize, remote: SocketAddr) -> Result<Self> {
        let socket = net::connected(remote)?;
        let id = rand::random();
        net::log(
            serde_json::json!({"event":"lane","lane":id,"entry":entry,"remote":remote.to_string(),"local":socket.local_addr()?.to_string()}),
        );
        Ok(Self {
            id,
            entry,
            remote,
            drain_until: None,
            retire_until: None,
            socket,
            token: [0; 16],
            seq: 0,
            pong: 0,
            request: None,
            next: Instant::now(),
            stage: Kind::Hello,
            observed: None,
            metrics: Metrics::default(),
            delivery: Delivery::default(),
            counts: [[0; 2]; 2],
            mtu: PathMtu::new(),
            ready: false,
            expires: None,
            relay: None,
        })
    }
    fn eligible(&self) -> bool {
        self.ready
            && self.mtu.verified >= CONTROL_BUDGET
            && self.drain_until.is_none_or(|at| Instant::now() < at)
            && self.expires.is_some_and(|at| Instant::now() < at)
            && self.metrics.eligible()
            && self
                .relay
                .as_ref()
                .is_none_or(|r| r.authorized(Instant::now()))
    }
    fn repair_group(&self, config: &ClientConfig) -> Option<u8> {
        (config.deduplicate && config.max_active_groups != Some(1) && config.groups.len() > 1)
            .then(|| config.entry_groups[self.entry])
    }

    fn repair_plan(&self, group: u8) -> RepairPath {
        let m = &self.metrics;
        let wait = if m.samples == 0 {
            300.0
        } else {
            m.rtt_ms + (4.0 * m.jitter_ms).max(0.25 * m.rtt_ms).max(30.0)
        };
        RepairPath {
            group,
            wait_ms: wait.clamp(60.0, 650.0) as u16,
            cost: m.score() as u16,
        }
    }

    fn repair_path(&self) -> Option<Path> {
        let group = self.delivery.receipts.path?.group;
        Some(Path {
            id: self.id,
            plan: self.repair_plan(group),
            ceiling: self.mtu.verified,
        })
    }

    fn send_data(&mut self, bytes: &[u8], now: Instant) -> bool {
        if let Err(error) = self.socket.send(bytes) {
            if error.raw_os_error() == Some(libc::EMSGSIZE) {
                self.mtu.failure(bytes.len());
                self.next = now;
            }
            return false;
        }
        true
    }

    fn sample(&mut self, bytes: &[u8], now: Instant) -> u64 {
        self.next = self.next.min(now + Duration::from_millis(400));
        self.delivery.sent(&self.token, bytes, now)
    }

    fn message(&mut self, kind: Kind, sid: SessionId, budget: usize) -> Control {
        self.seq += 1;
        let mut m = Control::new(kind, sid, self.id, self.seq);
        m.token = self.token;
        m.budget = budget;
        m.verified = self.mtu.verified as u16;
        m.pong = self.pong;
        m
    }
    fn transmit(&self, codec: &Codec, m: &Control, size: usize) -> std::io::Result<usize> {
        let bytes = codec.seal(m, false, size).map_err(std::io::Error::other)?;
        self.socket.send(&bytes)
    }
    fn send(&self, codec: &Codec, m: &Control, size: usize, stats: &mut Counters) -> bool {
        match self.transmit(codec, m, size) {
            Ok(_) => {
                stats.control_out += 1;
                true
            }
            Err(_) => {
                stats.errors += 1;
                false
            }
        }
    }
    fn tick(
        &mut self,
        sid: SessionId,
        config: &ClientConfig,
        codec: &Codec,
        active: bool,
        now: Instant,
        stats: &mut Counters,
    ) {
        let timeout = if self.metrics.samples == 0 {
            Duration::from_secs(3)
        } else {
            Duration::from_secs_f64((self.metrics.rtt_ms * 0.004).clamp(0.3, 3.0))
        };
        if self
            .request
            .as_ref()
            .is_some_and(|r| now.duration_since(r.sent) >= timeout)
        {
            let r = self.request.take().unwrap();
            if r.kind == Kind::Confirm {
                self.stage = Kind::Hello;
            }
            if r.kind == Kind::Probe && r.size > CONTROL_BUDGET {
                self.mtu.timeout(r.size);
                net::log(
                    serde_json::json!({"event":"mtu_probe_timeout","lane":self.id,"size":r.size,"verified":self.mtu.verified}),
                );
            } else if r.kind == Kind::Probe {
                self.metrics.timeout();
                if self.metrics.misses >= 3 {
                    if let Some(relay) = &mut self.relay {
                        relay.restart(now);
                        self.metrics.reset();
                        self.stage = Kind::Hello;
                    }
                    self.ready = false;
                }
            }
            // Retry promptly after a missed request, even while idle.
            self.next = now + Duration::from_millis(rand::thread_rng().gen_range(100..300));
        }
        if self.request.is_some() || now < self.next {
            return;
        }
        let kind = self.stage.clone();
        let size = if kind == Kind::Probe {
            self.mtu.size(config.budget, now)
        } else {
            CONTROL_BUDGET
        };
        let budget = if kind == Kind::Probe {
            size
        } else {
            config.budget
        };
        let mut m = self.message(kind.clone(), sid, budget);
        if kind == Kind::Probe && config.deduplicate {
            m.delivery = Some(self.delivery.report(now, None));
            m.repair = self
                .repair_group(config)
                .map(|group| self.repair_plan(group));
        }
        match self.transmit(codec, &m, size) {
            Ok(_) => {
                stats.control_out += 1;
                self.request = Some(Request {
                    seq: m.seq,
                    kind,
                    sent: now,
                    size,
                });
            }
            Err(error) => {
                stats.errors += 1;
                if kind == Kind::Probe {
                    if error.raw_os_error() == Some(libc::EMSGSIZE) {
                        self.mtu.failure(size);
                        net::log(
                            serde_json::json!({"event":"mtu_emsgsize","lane":self.id,"size":size,"verified":self.mtu.verified}),
                        );
                    } else {
                        self.metrics.timeout();
                        if self.metrics.misses >= 3 {
                            self.ready = false;
                        }
                    }
                }
            }
        }
        let interval = if active || self.metrics.samples < 3 {
            rand::thread_rng().gen_range(700..1300)
        } else {
            rand::thread_rng().gen_range(10000..20000)
        };
        self.next = now + Duration::from_millis(interval);
    }
    fn challenge(&mut self, token: [u8; 16], now: Instant) {
        self.token = token;
        self.metrics.reset();
        self.delivery = Delivery::default();
        self.counts = [[0; 2]; 2];
        self.mtu = PathMtu::new();
        self.pong = 0;
        self.ready = false;
        self.stage = Kind::Confirm;
        self.request = None;
        self.next = now;
    }
    fn response(&mut self, m: &Control, len: usize, config: &ClientConfig, now: Instant) {
        let Some(r) = &self.request else { return };
        if m.seq != r.seq {
            return;
        }
        if m.kind == Kind::Challenge && matches!(r.kind, Kind::Hello | Kind::Probe) {
            self.challenge(m.token, now);
        } else if m.kind == Kind::Ready && r.kind == Kind::Confirm && m.token == self.token {
            self.request = None;
            if m.budget != config.budget {
                net::log(
                    serde_json::json!({"event":"budget_mismatch","lane":self.id,"local":config.budget,"server":m.budget}),
                );
                self.ready = false;
                self.stage = Kind::Hello;
                self.next = now + Duration::from_secs(10);
                return;
            }
            if self.observed != m.observed {
                self.metrics.reset();
                net::log(
                    serde_json::json!({"event":"mapping","session":m.session,"lane":self.id,"old":self.observed,"new":m.observed}),
                );
                self.observed = m.observed;
            }
            self.stage = Kind::Probe;
            self.next = now;
        } else if m.kind == Kind::Pong
            && r.kind == Kind::Probe
            && m.token == self.token
            && len == r.size
            && m.budget == r.size
        {
            let raw_rtt_ms = now.duration_since(r.sent).as_secs_f64() * 1000.0;
            let size = r.size;
            if size == CONTROL_BUDGET {
                self.metrics.success(raw_rtt_ms);
            }
            let report = m.delivery.as_ref().filter(|_| config.deduplicate);
            self.delivery.receipts.path = m
                .repair
                .filter(|p| report.is_some() && Some(p.group) == self.repair_group(config));
            if let Some(report) = report {
                let (up, down) = self.delivery.feedback(report, now);
                self.metrics.feedback(up, down, now);
                for (count, batch) in self.counts.iter_mut().zip([up, down]) {
                    count[0] += u64::from(batch.sent);
                    count[1] += u64::from(batch.missed);
                }
            }
            self.mtu.success(size, now);
            self.pong = m.seq;
            self.expires = Some(now + Duration::from_secs(60));
            self.ready = true;
            self.request = None;
            net::log(
                serde_json::json!({"event":"probe","session":m.session,"lane":self.id,"size":size,"verified":self.mtu.verified,"rtt_ms":self.metrics.rtt_ms,"raw_rtt_ms":raw_rtt_ms,"loss":self.metrics.loss,"score":self.metrics.score(),"observed":m.observed,"delivery":self.counts,"data_loss":self.metrics.data_loss,"late_ms":self.metrics.late_ms}),
            );
        }
    }
}
struct SelectionRequest {
    lane: u64,
    seq: u64,
    sent: Instant,
}
struct Startup {
    dcid: Vec<u8>,
    size: u16,
    until: Instant,
}
struct Session {
    id: SessionId,
    app: Option<SocketAddr>,
    lanes: Vec<Lane>,
    queue: VecDeque<Vec<u8>>,
    // QUIC v1 Initials can exceed our 1232-byte health probe. During startup,
    // give a fitting lane time to qualify and its schedule time to reach both ends.
    initial: Option<Startup>,
    last_data: Instant,
    refresh_until: Instant,
    grow_at: Instant,
    grow_cursor: usize,
    explore_at: Instant,
    selected: Schedule,
    acknowledged: ScheduleState,
    scheduler: Scheduler,
    dedup: Dedup,
    hedge: Hedge,
    retired: Vec<Lane>,
    generation: u64,
    select_request: Option<SelectionRequest>,
}
impl Session {
    fn new(config: &ClientConfig, app: Option<SocketAddr>) -> Result<Self> {
        let now = Instant::now();
        let mut session = Self {
            id: rand::random(),
            app,
            lanes: vec![],
            queue: VecDeque::new(),
            initial: None,
            last_data: now,
            refresh_until: now,
            grow_at: now + Duration::from_secs(1),
            grow_cursor: 0,
            explore_at: now + Duration::from_secs(30),
            selected: vec![],
            acknowledged: ScheduleState::default(),
            scheduler: Scheduler::default(),
            dedup: Dedup::default(),
            hedge: Hedge::default(),
            retired: vec![],
            generation: 0,
            select_request: None,
        };
        for (entry, addr) in Self::targets(config) {
            session.add_lane(entry, addr, config);
        }
        Ok(session)
    }
    fn add_lane(&mut self, entry: usize, remote: SocketAddr, config: &ClientConfig) -> bool {
        if self.lanes.len() + self.retired.len() >= MAX_BINDINGS_PER_SESSION
            || self
                .lanes
                .iter()
                .filter(|l| l.drain_until.is_none())
                .count()
                >= MAX_LANES
            || self
                .lanes
                .iter()
                .filter(|l| l.entry == entry && l.drain_until.is_none())
                .count()
                >= config.max_lanes_per_entry
        {
            return false;
        }
        match Lane::new(entry, remote) {
            Ok(mut lane) => {
                #[cfg(not(test))]
                let key = config
                    .relay_key
                    .as_ref()
                    .expect("validated relay credentials");
                #[cfg(not(test))]
                {
                    lane.relay = Some(RelayClient::new(key, Instant::now()));
                }
                #[cfg(test)]
                {
                    lane.relay = config
                        .relay_key
                        .as_ref()
                        .map(|key| RelayClient::new(key, Instant::now()));
                }
                self.lanes.push(lane);
                true
            }
            Err(error) => {
                net::log(
                    serde_json::json!({"event":"lane_open_error","session":self.id,"entry":entry,"remote":remote.to_string(),"error":error.to_string()}),
                );
                false
            }
        }
    }
    fn enqueue(&mut self, bytes: &[u8], stats: &mut Counters) {
        let now = Instant::now();
        if let Some(dcid) = Self::initial_dcid(bytes) {
            // A retained UDP tuple can carry a new connection. Retransmits
            // and connection ID changes during startup must not extend it.
            if self
                .initial
                .as_ref()
                .is_none_or(|s| now >= s.until && s.dcid != dcid)
            {
                self.initial = Some(Startup {
                    dcid: dcid.to_vec(),
                    size: bytes.len() as u16,
                    until: now + Duration::from_secs(5),
                });
            }
        }
        if self.queue.len() == 64 {
            self.queue.pop_front();
            stats.queue_drops += 1;
        }
        self.queue.push_back(bytes.to_vec());
        self.last_data = now;
    }
    fn initial_dcid(bytes: &[u8]) -> Option<&[u8]> {
        if bytes.len() < 1200
            || bytes[0] & 0xf0 != 0xc0
            || bytes[1..5] != [0, 0, 0, 1]
            || bytes[5] > 20
        {
            return None;
        }
        Some(&bytes[6..6 + usize::from(bytes[5])])
    }
    /// Round-robin groups and then configured entries before adding extra DNS addresses.
    fn targets(config: &ClientConfig) -> Vec<(usize, SocketAddr)> {
        let mut groups: Vec<Vec<(usize, SocketAddr)>> = vec![vec![]; MAX_GROUPS];
        let retained: Vec<_> = config
            .entries
            .iter()
            .map(|addresses| {
                crate::resolver::bounded_addresses(addresses, config.max_lanes_per_entry)
            })
            .collect();
        for address in 0..config.max_lanes_per_entry {
            for (entry, addresses) in retained.iter().enumerate() {
                if let Some(remote) = addresses.get(address) {
                    groups[config
                        .entry_groups
                        .get(entry)
                        .copied()
                        .unwrap_or(entry as u8) as usize]
                        .push((entry, *remote));
                }
            }
        }
        let mut result = vec![];
        for offset in 0..MAX_LANES {
            for group in &groups {
                if let Some(target) = group.get(offset) {
                    if result.len() == MAX_LANES {
                        return result;
                    }
                    result.push(*target);
                }
            }
        }
        result
    }
    fn pool(&mut self, config: &ClientConfig, now: Instant) -> Result<()> {
        let targets = Self::targets(config);
        if now >= self.grow_at {
            let assigned = net::addresses(&[])?;
            for lane in &mut self.lanes {
                let source = lane.socket.local_addr()?.ip();
                if !assigned.iter().any(|address| address.ip == source) {
                    // A lost source cannot drain traffic. Keep its binding slot reserved.
                    lane.drain_until = Some(now);
                }
            }
        }
        for lane in &mut self.lanes {
            if !targets.contains(&(lane.entry, lane.remote)) {
                lane.drain_until
                    .get_or_insert(now + Duration::from_secs(60));
            }
        }
        // Reserve coverage first. Extra source ports yield to missing retained addresses.
        let covered: Vec<_> = targets
            .iter()
            .filter_map(|(entry, remote)| {
                self.lanes
                    .iter()
                    .filter(|lane| {
                        lane.entry == *entry && lane.remote == *remote && lane.drain_until.is_none()
                    })
                    .min_by_key(|lane| {
                        !self
                            .acknowledged
                            .routes
                            .iter()
                            .chain(&self.selected)
                            .any(|route| route.1 .0 == lane.id)
                    })
                    .map(|lane| lane.id)
            })
            .collect();
        let missing: Vec<_> = targets
            .iter()
            .filter(|(entry, remote)| {
                !self.lanes.iter().any(|lane| {
                    lane.entry == *entry && lane.remote == *remote && lane.drain_until.is_none()
                })
            })
            .collect();
        let mut counts = vec![0; config.entries.len()];
        for lane in &self.lanes {
            if lane.drain_until.is_none() {
                counts[lane.entry] += 1;
            }
        }
        let mut total: usize = counts.iter().sum();
        for (entry, _) in missing {
            if counts[*entry] >= config.max_lanes_per_entry || total >= MAX_LANES {
                let entry_full = counts[*entry] >= config.max_lanes_per_entry;
                if let Some(extra) = self.lanes.iter_mut().find(|lane| {
                    lane.drain_until.is_none()
                        && !covered.contains(&lane.id)
                        && (!entry_full || lane.entry == *entry)
                }) {
                    extra.drain_until = Some(now + Duration::from_secs(60));
                    counts[extra.entry] -= 1;
                    total -= 1;
                }
            }
            counts[*entry] += 1;
            total += 1;
        }
        let mut index = 0;
        while index < self.lanes.len() {
            let lane = &self.lanes[index];
            let replaced = lane.drain_until.is_some()
                && self.acknowledged.routes.iter().any(|r| {
                    config
                        .entry_groups
                        .get(lane.entry)
                        .copied()
                        .unwrap_or(lane.entry as u8)
                        == r.0
                        && r.1 .0 != lane.id
                        && self
                            .lanes
                            .iter()
                            .any(|l| l.id == r.1 .0 && l.drain_until.is_none() && l.eligible())
                        && !self.acknowledged.overlap_live(r.0, lane.id, now)
                });
            if lane.drain_until.is_some_and(|at| now >= at) || replaced {
                self.retired.push(self.lanes.remove(index));
            } else {
                index += 1;
            }
        }
        let active =
            self.app.is_some() && now.duration_since(self.last_data) < Duration::from_secs(60);
        if !active {
            for (entry, remote) in &targets {
                let keep = self
                    .lanes
                    .iter()
                    .filter(|l| l.entry == *entry && l.remote == *remote && l.drain_until.is_none())
                    .min_by_key(|l| !self.acknowledged.contains(l.id))
                    .map(|l| l.id);
                let mut index = 0;
                while index < self.lanes.len() {
                    let lane = &self.lanes[index];
                    if lane.entry == *entry
                        && lane.remote == *remote
                        && lane.drain_until.is_none()
                        && Some(lane.id) != keep
                    {
                        self.retired.push(self.lanes.remove(index));
                    } else {
                        index += 1;
                    }
                }
            }
        }
        if now < self.grow_at {
            return Ok(());
        }
        self.grow_at = now + Duration::from_secs(1);
        let target = if active {
            config.max_lanes_per_entry
        } else {
            1
        };
        // Rotate all targets so a missing route cannot starve a working group.
        for offset in 0..targets.len() {
            let index = (self.grow_cursor + offset) % targets.len();
            let (entry, remote) = targets[index];
            let missing = !self
                .lanes
                .iter()
                .any(|l| l.entry == entry && l.remote == remote && l.drain_until.is_none());
            let count = self
                .lanes
                .iter()
                .filter(|l| l.entry == entry && l.drain_until.is_none())
                .count();
            let missing_in_entry = targets.iter().any(|(other, address)| {
                *other == entry
                    && !self.lanes.iter().any(|lane| {
                        lane.entry == entry && lane.remote == *address && lane.drain_until.is_none()
                    })
            });
            if missing || (self.lanes.len() < MAX_LANES && count < target && !missing_in_entry) {
                self.grow_cursor = (index + 1) % targets.len();
                self.add_lane(entry, remote, config);
                return Ok(());
            }
        }
        if active
            && now >= self.explore_at
            && self.lanes.len() + self.retired.len() < MAX_BINDINGS_PER_SESSION
        {
            let retire = self
                .lanes
                .iter()
                .filter(|l| {
                    l.drain_until.is_none()
                        && !self.acknowledged.contains(l.id)
                        && !self
                            .selected
                            .iter()
                            .any(|r| r.1 .0 == l.id || r.2.is_some_and(|v| v.0 == l.id))
                })
                .max_by(|a, b| a.metrics.score().total_cmp(&b.metrics.score()))
                .map(|l| l.id);
            if let Some(id) = retire {
                let index = self.lanes.iter().position(|l| l.id == id).unwrap();
                let old = self.lanes.remove(index);
                if self.add_lane(old.entry, old.remote, config) {
                    self.retired.push(old);
                } else {
                    self.lanes.insert(index, old);
                }
            }
            self.explore_at = now + Duration::from_secs(30);
        }
        Ok(())
    }
    fn tick(
        &mut self,
        config: &ClientConfig,
        codec: &Codec,
        local: &UdpSocket,
        stats: &mut Counters,
    ) -> Result<()> {
        let now = Instant::now();
        self.pool(config, now)?;
        self.retired.retain_mut(|lane| {
            let until = *lane
                .retire_until
                .get_or_insert(now + Duration::from_secs(60));
            let mut buffer = [0; CONTROL_BUDGET];
            for _ in 0..64 {
                let Ok(length) = lane.socket.recv(&mut buffer) else {
                    break;
                };
                if let Decoded::Message(m) = codec.decode(&buffer[..length], true) {
                    if m.kind == Kind::Retired
                        && m.session == self.id
                        && m.lane == lane.id
                        && m.token == lane.token
                        && m.seq == lane.seq
                    {
                        return false;
                    }
                }
            }
            if now >= until {
                return false;
            }
            if lane
                .request
                .as_ref()
                .is_none_or(|r| now.duration_since(r.sent) >= Duration::from_secs(1))
            {
                let m = lane.message(Kind::Retire, self.id, config.budget);
                lane.send(codec, &m, CONTROL_BUDGET, stats);
                lane.request = Some(Request {
                    seq: m.seq,
                    kind: Kind::Retire,
                    sent: now,
                    size: CONTROL_BUDGET,
                });
            }
            true
        });
        let active =
            self.app.is_some() && now.duration_since(self.last_data) < Duration::from_secs(60);
        let mut buffer = [0u8; 65535];
        let mut refresh = false;
        for lane in &mut self.lanes {
            lane.metrics.age(now);
            let was_impaired = lane.metrics.impaired();
            for _ in 0..64 {
                let len = match lane.socket.recv(&mut buffer) {
                    Ok(n) => n,
                    Err(e) if net::receive_error(&e) => break,
                    Err(_) => {
                        stats.errors += 1;
                        break;
                    }
                };
                if let Some(relay) = &mut lane.relay {
                    if relay.receive(&buffer[..len], now) {
                        if let Some(until) = relay.drain_until() {
                            lane.drain_until =
                                Some(lane.drain_until.map_or(until, |old| old.min(until)));
                        }
                        continue;
                    }
                }
                match codec.decode(&buffer[..len], true) {
                    Decoded::Message(m) => {
                        stats.control_in += 1;
                        if m.session != self.id || m.lane != lane.id {
                            continue;
                        }
                        let expected_selection = self
                            .select_request
                            .as_ref()
                            .is_some_and(|r| r.lane == lane.id && r.seq == m.seq);
                        if m.kind == Kind::Challenge && expected_selection {
                            lane.challenge(m.token, now);
                            self.select_request = None;
                        } else if m.kind == Kind::Selected {
                            if expected_selection
                                && m.token == lane.token
                                && m.generation == self.generation
                                && m.schedule == self.selected
                                && m.rescue.is_none()
                                && self.acknowledged.apply(m.generation, &m.schedule, now)
                            {
                                self.select_request = None;
                                net::log(
                                    serde_json::json!({"event":"selected","session":self.id,"generation":m.generation,"groups":self.acknowledged.routes,"lanes":self.acknowledged.routes.iter().map(|r|r.1.0).collect::<Vec<_>>()}),
                                );
                            }
                        } else {
                            lane.response(&m, len, config, now);
                        }
                    }
                    Decoded::Receipt(ack) => {
                        if lane.eligible() && lane.delivery.receipts.accept(lane.token, &ack) {
                            stats.control_in += 1;
                            self.hedge.confirm(lane.id, &ack, stats);
                        }
                    }
                    Decoded::Invalid => {}
                    Decoded::Unauthenticated => {
                        if len > config.budget {
                            stats.oversize += 1;
                            continue;
                        }
                        if lane.eligible() {
                            if config.deduplicate {
                                lane.delivery.received(&lane.token, &buffer[..len], now);
                            }
                            if config.deduplicate && self.dedup.duplicate(&buffer[..len], now) {
                                stats.duplicates += 1;
                                continue;
                            }
                            if let Some(app) = self.app {
                                match local.send_to(&buffer[..len], app) {
                                    Ok(_) => {
                                        stats.data_in += 1;
                                        stats.bytes_in += len as u64;
                                        self.last_data = now;
                                    }
                                    Err(_) => stats.errors += 1,
                                }
                            }
                        }
                    }
                }
            }
            if let Some(relay) = &mut lane.relay {
                if let Some(packet) = relay.poll(now) {
                    if lane.socket.send(&packet).is_err() {
                        stats.errors += 1;
                    }
                }
                if !relay.authorized(now) {
                    continue;
                }
            }
            let selected = self.selected.iter().any(|r| r.1 .0 == lane.id);
            if lane.eligible() {
                lane.delivery
                    .receipts
                    .send_due(lane.token, now, codec, false, stats, |p| {
                        lane.socket.send(p)
                    })?;
            }
            refresh |=
                !was_impaired && lane.metrics.impaired() && self.acknowledged.contains(lane.id);
            lane.tick(
                self.id,
                config,
                codec,
                (active && (selected || now < self.refresh_until)) || lane.metrics.misses > 0,
                now,
                stats,
            );
        }
        if refresh && now >= self.refresh_until {
            self.refresh_until = now + Duration::from_secs(4);
            for lane in &mut self.lanes {
                if lane.ready && lane.request.is_none() {
                    lane.next = lane.next.min(now + Duration::from_millis(100));
                }
            }
        }
        self.update_schedule(config, codec, stats, now);
        self.flush_queue(now, stats, config.deduplicate);
        if self.hedge.due(now) {
            let paths: Vec<_> = self
                .lanes
                .iter()
                .filter(|l| l.eligible() && l.drain_until.is_none())
                .filter_map(Lane::repair_path)
                .collect();
            self.hedge.repair(now, &paths, stats, |id, data| {
                let lane = self.lanes.iter_mut().find(|l| l.id == id).unwrap();
                lane.send_data(data, now).then(|| lane.sample(data, now))
            });
        }
        Ok(())
    }

    fn startup_payload(&self, now: Instant) -> Option<u16> {
        self.initial
            .as_ref()
            .filter(|s| now < s.until)
            .map(|s| s.size)
    }

    fn update_schedule(
        &mut self,
        config: &ClientConfig,
        codec: &Codec,
        stats: &mut Counters,
        now: Instant,
    ) {
        let mut candidates: Vec<_> = self
            .lanes
            .iter()
            .filter(|l| {
                l.eligible()
                    && (l.drain_until.is_none()
                        || !self.lanes.iter().any(|new| {
                            new.drain_until.is_none()
                                && new.eligible()
                                && new.metrics.samples >= 3
                                && config.entry_groups.get(new.entry)
                                    == config.entry_groups.get(l.entry)
                        }))
            })
            .map(|l| Candidate {
                group: config
                    .entry_groups
                    .get(l.entry)
                    .copied()
                    .unwrap_or(l.entry as u8),
                lane: l.id,
                metrics: &l.metrics,
                ceiling: l.mtu.verified as u16,
            })
            .collect();
        // Both directions share this schedule. A small uplink does not imply
        // that the next downstream datagram will also be small.
        let required = config
            .prefer_full_mtu
            .then_some(config.budget as u16)
            .into_iter()
            .chain(self.startup_payload(now))
            .find(|size| candidates.iter().any(|c| c.ceiling >= *size));
        if let Some(size) = required {
            candidates.retain(|c| c.ceiling >= size);
        }
        let primary = self.scheduler.choose(
            &candidates,
            config.max_active_groups.unwrap_or(MAX_GROUPS),
            now,
        );
        let acknowledged = self.acknowledged.generation == self.generation;
        if acknowledged || !self.pending_usable(required) {
            let mut proposed = if acknowledged {
                self.acknowledged.proposal(primary, now, |id| {
                    self.lanes.iter().any(|l| l.id == id && l.eligible())
                })
            } else {
                primary
            };
            // Primaries already carry the current ceiling. Only an overlap
            // can inherit a stale limit from the acknowledged schedule.
            for member in proposed.iter_mut().filter_map(|r| r.2.as_mut()) {
                if let Some(lane) = self.lanes.iter().find(|l| l.id == member.0) {
                    member.1 = member.1.min(lane.mtu.verified as u16);
                }
            }
            if proposed != self.selected {
                for lane in &mut self.lanes {
                    if lane.metrics.samples >= 3
                        && proposed.iter().any(|r| r.1 .0 == lane.id)
                        && !self.selected.iter().any(|r| r.1 .0 == lane.id)
                    {
                        lane.next = now;
                    }
                }
                self.selected = proposed;
                self.generation += 1;
                self.select_request = None;
                net::log(
                    serde_json::json!({"event":"schedule","session":self.id,"generation":self.generation,
                    "groups":self.selected,
                    "group_names":self.selected.iter().filter_map(|r|config.groups.get(r.0 as usize).map(|g|&g.name)).collect::<Vec<_>>(),
                    "excluded":self.scheduler.exclusions.iter().filter_map(|(id,reason)|config.groups.get(*id as usize).map(|g|(&g.name,reason))).collect::<Vec<_>>()}),
                );
            }
        }
        if self.acknowledged.generation != self.generation && !self.selected.is_empty() {
            self.send_selection(config, codec, stats, now);
        }
    }

    fn pending_usable(&self, required: Option<u16>) -> bool {
        self.selected
            .iter()
            .any(|r| r.1 .1 >= required.unwrap_or(0))
            && self
                .selected
                .iter()
                .flat_map(|r| std::iter::once(r.1).chain(r.2))
                .all(|member| {
                    self.lanes.iter().any(|l| {
                        l.id == member.0 && l.eligible() && member.1 as usize <= l.mtu.verified
                    })
                })
    }

    fn send_selection(
        &mut self,
        config: &ClientConfig,
        codec: &Codec,
        stats: &mut Counters,
        now: Instant,
    ) {
        if let Some(r) = &self.select_request {
            // A warm pool can still await its first ACK when QUIC starts.
            let timeout = if now < self.refresh_until || self.startup_payload(now).is_some() {
                self.lanes
                    .iter()
                    .find(|l| l.id == r.lane)
                    .map_or(0.5, |l| (l.metrics.rtt_ms * 0.004).clamp(0.5, 3.0))
            } else {
                3.0
            };
            if now.duration_since(r.sent) < Duration::from_secs_f64(timeout) {
                return;
            }
        }
        let Some(lane) = self
            .lanes
            .iter_mut()
            .filter(|l| {
                self.selected
                    .iter()
                    .any(|r| r.1 .0 == l.id || r.2.is_some_and(|v| v.0 == l.id))
                    && l.eligible()
            })
            .min_by(|a, b| a.metrics.score().total_cmp(&b.metrics.score()))
        else {
            return;
        };
        let mut m = lane.message(Kind::Select, self.id, config.budget);
        m.generation = self.generation;
        m.schedule = self.selected.clone();
        if lane.send(codec, &m, CONTROL_BUDGET, stats) {
            self.select_request = Some(SelectionRequest {
                lane: lane.id,
                seq: m.seq,
                sent: now,
            });
        }
    }

    fn flush_queue(&mut self, now: Instant, stats: &mut Counters, monitor: bool) {
        for _ in 0..self.queue.len() {
            let data = self.queue.pop_front().unwrap();
            let initial = Self::initial_dcid(&data).is_some();
            let targets = self.acknowledged.targets(now, data.len(), |id| {
                self.lanes
                    .iter()
                    .any(|l| l.id == id && l.eligible() && data.len() <= l.mtu.verified)
            });
            if targets.is_empty() {
                let wait = if initial {
                    self.startup_payload(now).is_some()
                } else {
                    !self.acknowledged.has_live_lane(now, |id| {
                        self.lanes.iter().any(|l| l.id == id && l.eligible())
                    })
                };
                if wait {
                    self.queue.push_back(data);
                } else {
                    stats.oversize += 1;
                }
                continue;
            }
            let single = targets.len() == 1;
            for id in targets {
                let lane = self.lanes.iter_mut().find(|l| l.id == id).unwrap();
                if !lane.send_data(&data, now) {
                    stats.errors += 1;
                    continue;
                }
                stats.data_out += 1;
                stats.bytes_out += data.len() as u64;
                if monitor {
                    let hash = lane.sample(&data, now);
                    if let Some(path) = lane.repair_path().filter(|_| single) {
                        self.hedge.track(path, hash, &data, now, initial);
                    }
                }
            }
        }
    }
}
pub fn run(mut config: ClientConfig, codec: Codec) -> Result<()> {
    let names: Vec<_> = config
        .groups
        .iter()
        .flat_map(|g| g.entries.clone())
        .collect();
    let mut resolver = crate::resolver::Resolver::new(&names);
    let local = net::socket(config.listen)?;
    let mut sessions = vec![Session::new(&config, None)?];
    let mut stats = Counters::default();
    let mut report = Instant::now();
    let mut buffer = [0u8; 65535];
    net::log(serde_json::json!({"event":"start","role":"client","budget":config.budget}));
    while !crate::stopping() {
        if resolver.poll() {
            config.entries = resolver.answers.addresses.clone();
        }
        sessions.retain(|s| s.app.is_none() || s.last_data.elapsed() < Duration::from_secs(120));
        if sessions.len() < 16 && !sessions.iter().any(|s| s.app.is_none()) {
            sessions.push(Session::new(&config, None)?);
        }
        for _ in 0..64 {
            let (len, app) = match local.recv_from(&mut buffer) {
                Ok(v) => v,
                Err(e) if net::receive_error(&e) => break,
                Err(_) => {
                    stats.errors += 1;
                    break;
                }
            };
            if len > config.budget {
                stats.oversize += 1;
                continue;
            }
            let position = sessions
                .iter()
                .position(|s| s.app == Some(app))
                .or_else(|| sessions.iter().position(|s| s.app.is_none()));
            let index = match position {
                Some(i) => i,
                None if sessions.len() < 16 => {
                    sessions.push(Session::new(&config, Some(app))?);
                    sessions.len() - 1
                }
                None => {
                    stats.queue_drops += 1;
                    continue;
                }
            };
            // A warm lane immediately changes to the active probe cadence.
            if sessions[index].app.is_none() {
                net::log(
                    serde_json::json!({"event":"claim","session":sessions[index].id,"app":app.to_string()}),
                );
                for lane in &mut sessions[index].lanes {
                    lane.next = Instant::now();
                }
            }
            sessions[index].app = Some(app);
            sessions[index].enqueue(&buffer[..len], &mut stats);
        }
        for session in &mut sessions {
            session.tick(&config, &codec, &local, &mut stats)?;
        }
        if report.elapsed() >= Duration::from_secs(5) {
            net::health(serde_json::json!({"role":"client", "counters":stats,
                "sessions":sessions.iter().map(|s| serde_json::json!({
                    "selected_groups":s.acknowledged.routes.iter().map(|r| r.0).collect::<Vec<_>>(),
                    "delivery":s.lanes.iter().filter(|l|l.counts != [[0;2];2]).map(|l|serde_json::json!({
                        "group":config.entry_groups[l.entry],"lane":l.id,"up":l.counts[0],"down":l.counts[1],
                        "data_loss":l.metrics.data_loss,"late_ms":l.metrics.late_ms
                    })).collect::<Vec<_>>(),
                    "active_lanes":s.acknowledged.routes.iter().map(|r| 1 + usize::from(r.2.is_some_and(|l| s.acknowledged.overlap_live(r.0,l.0,Instant::now())))).sum::<usize>(),
                    "effective_mtu":s.acknowledged.routes.iter().map(|r| s.lanes.iter().find(|l| l.id==r.1.0 && l.eligible()).map_or(0,|l| (l.mtu.verified as u16).min(r.1.1))).min().unwrap_or(0)
                })).collect::<Vec<_>>() }));
            net::log(
                serde_json::json!({"event":"stats","role":"client","counters":stats,"sessions":sessions.len(),"lanes":sessions.iter().map(|s|s.lanes.len()).sum::<usize>()}),
            );
            report = Instant::now();
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[test]
    fn default_ceiling_covers_multiple_a_and_aaaa() {
        let (mut config, _, _) = fixture();
        config.max_lanes_per_entry = 2;
        config.entries = vec![vec![
            "192.0.2.1:443".parse().unwrap(),
            "192.0.2.2:443".parse().unwrap(),
            "[2001:db8::1]:443".parse().unwrap(),
        ]];
        let targets = Session::targets(&config);
        assert_eq!(targets.len(), 2);
        assert!(targets.iter().any(|(_, a)| a.is_ipv4()));
        assert!(
            targets.iter().any(|(_, a)| a.is_ipv6()),
            "second A excluded usable AAAA"
        );
    }
    #[test]
    fn added_aaaa_replaces_extra_source_port_at_entry_ceiling() {
        let (mut config, _, remote) = fixture();
        let mut session = Session::new(&config, Some(config.listen)).unwrap();
        session.add_lane(0, remote.local_addr().unwrap(), &config);
        assert_eq!(session.lanes.len(), 2);
        let old_primary = session.lanes[0].id;
        session.acknowledged.apply(
            1,
            &vec![crate::protocol::GroupRoute(
                0,
                crate::protocol::RouteLane(old_primary, 1400),
                None,
            )],
            Instant::now(),
        );
        let ipv6 = UdpSocket::bind("[::1]:0").unwrap();
        config.entries[0].push(ipv6.local_addr().unwrap());
        let now = session.grow_at;
        session.pool(&config, now).unwrap();
        let new = session
            .lanes
            .iter()
            .find(|l| l.remote == ipv6.local_addr().unwrap())
            .expect("extra source port blocked new AAAA");
        assert_eq!(new.metrics.samples, 0);
        assert!(!new.ready);
        assert!(session.lanes.iter().any(|l| l.id == old_primary));
        assert!(session.lanes.len() + session.retired.len() <= 32);
    }

    #[test]
    fn lost_sources_retire_with_fresh_identity_and_reserved_capacity() {
        let (mut config, _, remote) = fixture();
        config.entries = vec![vec![remote.local_addr().unwrap()]; 24];
        config.entry_groups = (0..24).map(|i| (i / 3) as u8).collect();
        config.max_lanes_per_entry = 1;
        let mut session = Session::new(&config, Some(config.listen)).unwrap();
        let session_id = session.id;
        let old_ids: Vec<_> = session.lanes.iter().map(|l| l.id).collect();
        for lane in &mut session.lanes {
            // Linux permits this loopback bind, but getifaddrs has no such address.
            lane.socket = net::socket("127.0.0.2:0".parse().unwrap()).unwrap();
            lane.socket.connect(lane.remote).unwrap();
            lane.token = [9; 16];
            lane.ready = true;
            lane.metrics.samples = 4;
            lane.mtu.verified = 1400;
        }
        let now = session.grow_at;
        session.pool(&config, now).unwrap();
        assert_eq!(session.retired.len(), 24);
        for second in 1..10 {
            session
                .pool(&config, now + Duration::from_secs(second))
                .unwrap();
        }
        assert_eq!(session.id, session_id);
        assert_eq!(session.lanes.len(), 8);
        assert_eq!(session.lanes.len() + session.retired.len(), 32);
        for lane in &session.lanes {
            assert!(!old_ids.contains(&lane.id));
            assert_eq!(lane.token, [0; 16]);
            assert_eq!(lane.metrics.samples, 0);
            assert_eq!(lane.mtu.verified, 0);
            assert_eq!(lane.stage, Kind::Hello);
            assert!(!lane.ready);
        }
    }

    #[test]
    fn full_pool_replacement_counts_lost_retirement_until_lease_expiry() {
        let (mut config, codec, remote) = fixture();
        config.entries = vec![vec![remote.local_addr().unwrap()]; 24];
        config.entry_groups = (0..24).map(|i| (i / 3) as u8).collect();
        let mut session = Session::new(&config, Some(config.listen)).unwrap();
        let replacement = UdpSocket::bind("127.0.0.1:0").unwrap();
        config.entries = vec![vec![replacement.local_addr().unwrap()]; 24];
        let now = session.grow_at;
        for second in 0..9 {
            session
                .pool(&config, now + Duration::from_secs(second))
                .unwrap();
        }
        assert_eq!(session.lanes.len(), 32);
        assert_eq!(
            session
                .lanes
                .iter()
                .filter(|l| l.drain_until.is_none())
                .count(),
            8
        );
        assert!(!session.add_lane(0, replacement.local_addr().unwrap(), &config));
        session
            .pool(&config, now + Duration::from_secs(61))
            .unwrap();
        assert_eq!(session.retired.len(), 24);
        let local = net::socket(config.listen).unwrap();
        session.grow_at = Instant::now() + Duration::from_secs(600);
        session
            .tick(&config, &codec, &local, &mut Counters::default())
            .unwrap();
        // No retirement reply arrives. Those binding slots remain reserved.
        assert_eq!(session.retired.len(), 24);
        assert!(!session.add_lane(0, replacement.local_addr().unwrap(), &config));
        for lane in &mut session.retired {
            lane.retire_until = Some(Instant::now());
        }
        session
            .tick(&config, &codec, &local, &mut Counters::default())
            .unwrap();
        assert!(session.retired.is_empty());
        assert!(session.add_lane(0, replacement.local_addr().unwrap(), &config));
    }
    #[test]
    fn many_dns_answers_cover_all_groups_and_both_families() {
        let (mut config, _, _) = fixture();
        config.max_lanes_per_entry = 24;
        config.entries = (0..8)
            .map(|i| {
                vec![
                    format!("192.0.2.{}:443", i + 1).parse().unwrap(),
                    format!("[2001:db8::{}]:443", i + 1).parse().unwrap(),
                ]
            })
            .collect();
        config.entry_groups = (0..8).collect();
        let targets = Session::targets(&config);
        assert_eq!(targets.len(), 16);
        for group in 0..8 {
            assert_eq!(targets.iter().filter(|(e, _)| *e == group).count(), 2);
        }
        assert_eq!(targets.iter().filter(|(_, a)| a.is_ipv4()).count(), 8);
    }

    #[test]
    fn removed_address_keeps_working_lane_until_absolute_drain() {
        let (mut config, _, remote) = fixture();
        let mut session = Session::new(&config, Some(config.listen)).unwrap();
        let old = session.lanes[0].id;
        let now = session.grow_at;
        session.lanes[0].metrics.samples = 9;
        session.lanes[0].ready = true;
        session.lanes[0].expires = Some(now + Duration::from_secs(100));
        let replacement = UdpSocket::bind("127.0.0.1:0").unwrap();
        config.entries[0] = vec![replacement.local_addr().unwrap()];
        session.pool(&config, now).unwrap();
        assert!(session.lanes.iter().any(|l| l.id == old));
        assert!(session.lanes.iter().any(|l| l.socket.peer_addr().unwrap()
            == replacement.local_addr().unwrap()
            && l.metrics.samples == 0
            && !l.ready));
        session
            .pool(&config, now + Duration::from_secs(61))
            .unwrap();
        assert!(!session.lanes.iter().any(|l| l.id == old));
        drop(remote);
    }

    #[test]
    fn lost_ack_with_invalid_overlap_recovers_through_healthy_primary() {
        use crate::protocol::{GroupRoute, RouteLane};
        for reauthenticated in [true, false] {
            let (config, codec, remote) = fixture();
            let local = net::socket(config.listen).unwrap();
            let mut session = Session::new(&config, Some(config.listen)).unwrap();
            let mut stats = Counters::default();
            let now = Instant::now();
            qualify(&mut session.lanes[0], &config, &codec, &remote, now);
            session.add_lane(0, config.entries[0][0], &config);
            qualify(&mut session.lanes[1], &config, &codec, &remote, now);
            for lane in &mut session.lanes {
                lane.next = now + Duration::from_secs(20);
                lane.metrics.samples = 3;
            }
            let old = session.lanes[0].id;
            let new = session.lanes[1].id;
            let original = vec![GroupRoute(0, RouteLane(old, 1400), None)];
            assert!(session.acknowledged.apply(1, &original, now));
            session.generation = 2;
            session.selected = vec![GroupRoute(
                0,
                RouteLane(new, 1400),
                Some(RouteLane(old, 1400)),
            )];
            let mut landing = ScheduleState::default();
            assert!(landing.apply(1, &original, now));
            let mut select = session.lanes[1].message(Kind::Select, session.id, config.budget);
            select.generation = 2;
            select.schedule = session.selected.clone();
            assert!(session.lanes[1].send(&codec, &select, CONTROL_BUDGET, &mut stats));
            session.select_request = Some(SelectionRequest {
                lane: new,
                seq: select.seq,
                sent: now,
            });
            let (mut lost_ack, _) = received(&remote, &codec);
            assert!(landing.apply(2, &lost_ack.schedule, now));
            lost_ack.kind = Kind::Selected;
            // The landing applied generation 2, but its ACK never reached the client.
            if reauthenticated {
                session.lanes[0].challenge([9; 16], now);
                session.lanes[0].request = Some(Request {
                    seq: 10,
                    kind: Kind::Confirm,
                    sent: now,
                    size: CONTROL_BUDGET,
                });
                answer(&mut session.lanes[0], Kind::Ready, &config, now);
                assert_eq!(session.lanes[0].stage, Kind::Probe);
                assert!(!session.lanes[0].ready);
                session.lanes[0].next = now + Duration::from_secs(20);
            } else {
                session.lanes[0].expires = Some(now - Duration::from_millis(1));
            }
            session.enqueue(b"healthy primary resumes", &mut stats);
            session.tick(&config, &codec, &local, &mut stats).unwrap();
            assert_eq!(
                session.generation, 3,
                "an invalid overlap froze the pending generation"
            );
            assert_eq!(session.queue.len(), 1, "data bypassed the new ACK");
            let (mut ack, peer) = received(&remote, &codec);
            assert_eq!(ack.kind, Kind::Select);
            assert_eq!(
                ack.schedule,
                vec![GroupRoute(0, RouteLane(new, 1400), None)]
            );
            assert!(landing.apply(ack.generation, &ack.schedule, now));
            ack.kind = Kind::Selected;
            remote
                .send_to(&codec.seal(&ack, true, CONTROL_BUDGET).unwrap(), peer)
                .unwrap();
            session.tick(&config, &codec, &local, &mut stats).unwrap();
            assert_eq!(session.acknowledged.generation, 3);
            let mut bytes = [0; 1452];
            let (length, source) = remote.recv_from(&mut bytes).unwrap();
            assert_eq!(source, session.lanes[1].socket.local_addr().unwrap());
            assert_eq!(&bytes[..length], b"healthy primary resumes");
            assert!(session.queue.is_empty());
            remote
                .send_to(&codec.seal(&lost_ack, true, CONTROL_BUDGET).unwrap(), peer)
                .unwrap();
            session.tick(&config, &codec, &local, &mut stats).unwrap();
            assert_eq!(
                session.acknowledged.generation, 3,
                "late ACK rolled back recovery"
            );
        }
    }

    #[test]
    fn matching_ack_starts_client_overlap_once_and_deduplicates_return_copies() {
        use crate::protocol::{GroupRoute, RouteLane};
        let (config, codec, remote) = fixture();
        let app = UdpSocket::bind("127.0.0.1:0").unwrap();
        app.set_nonblocking(true).unwrap();
        let local = net::socket(config.listen).unwrap();
        let mut session = Session::new(&config, Some(app.local_addr().unwrap())).unwrap();
        let mut stats = Counters::default();
        let now = Instant::now();
        qualify(&mut session.lanes[0], &config, &codec, &remote, now);
        session.add_lane(0, config.entries[0][0], &config);
        qualify(&mut session.lanes[1], &config, &codec, &remote, now);
        let old = session.lanes[0].id;
        let new = session.lanes[1].id;
        for lane in &mut session.lanes {
            lane.next = now + Duration::from_secs(20);
            lane.metrics.samples = 3;
        }
        session.lanes[0].metrics.rtt_ms = 100.0;
        session
            .acknowledged
            .apply(1, &vec![GroupRoute(0, RouteLane(old, 1400), None)], now);
        session.selected = vec![GroupRoute(
            0,
            RouteLane(new, 1400),
            Some(RouteLane(old, 1400)),
        )];
        session.generation = 2;
        session.select_request = Some(SelectionRequest {
            lane: new,
            seq: 50,
            sent: now - Duration::from_millis(1500),
        });
        let mut ack = Control::new(Kind::Selected, session.id, new, 50);
        ack.token = session.lanes[1].token;
        ack.generation = 2;
        ack.schedule = session.selected.clone();
        let wire = codec.seal(&ack, true, CONTROL_BUDGET).unwrap();
        remote
            .send_to(&wire, session.lanes[1].socket.local_addr().unwrap())
            .unwrap();
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        assert_eq!(session.acknowledged.generation, 2);
        session.enqueue(b"overlap uplink", &mut stats);
        for lane in &session.lanes {
            remote
                .send_to(b"overlap downlink", lane.socket.local_addr().unwrap())
                .unwrap();
        }
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        let mut buffer = [0; 1452];
        for _ in 0..2 {
            let n = remote.recv(&mut buffer).unwrap();
            assert_eq!(&buffer[..n], b"overlap uplink");
        }
        let n = app.recv(&mut buffer).unwrap();
        assert_eq!(&buffer[..n], b"overlap downlink");
        assert!(app.recv(&mut buffer).is_err());
        assert_eq!(serde_json::to_value(&stats).unwrap()["duplicates"], 1);
        std::thread::sleep(Duration::from_millis(1050));
        remote
            .send_to(&wire, session.lanes[1].socket.local_addr().unwrap())
            .unwrap();
        session.enqueue(b"after client expiry", &mut stats);
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        let mut payloads = Vec::new();
        while let Ok(n) = remote.recv(&mut buffer) {
            if codec.decode(&buffer[..n], false) == Decoded::Unauthenticated {
                payloads.push(buffer[..n].to_vec());
            }
        }
        assert_eq!(payloads, vec![b"after client expiry".to_vec()]);
        assert_eq!(session.acknowledged.generation, 2);
    }

    #[test]
    fn promoted_candidate_probes_immediately_instead_of_waiting_idle_interval() {
        use crate::protocol::{GroupRoute, RouteLane};
        let (config, codec, remote) = fixture();
        let mut session = Session::new(&config, Some(config.listen)).unwrap();
        let now = Instant::now();
        let local = net::socket(config.listen).unwrap();
        let mut stats = Counters::default();
        qualify(&mut session.lanes[0], &config, &codec, &remote, now);
        let old = session.lanes[0].id;
        session.add_lane(0, config.entries[0][0], &config);
        qualify(&mut session.lanes[1], &config, &codec, &remote, now);
        session.lanes[0].ready = false;
        session.lanes[1].metrics.samples = 3;
        session.lanes[1].next = now + Duration::from_secs(20);
        session.selected = vec![GroupRoute(0, RouteLane(old, 1400), None)];
        session.acknowledged.apply(1, &session.selected, now);
        session.generation = 1;
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        assert!(
            session.lanes[1].next <= Instant::now(),
            "promoted candidate kept idle probe deadline"
        );
    }

    #[test]
    fn steady_pool_reserves_eight_binding_slots() {
        let (mut config, _, remote) = fixture();
        config.entries = vec![vec![remote.local_addr().unwrap()]; 24];
        config.entry_groups = (0..24).map(|i| (i / 3) as u8).collect();
        config.max_lanes_per_entry = 24;
        let mut session = Session::new(&config, Some(config.listen)).unwrap();
        assert_eq!(session.lanes.len(), 24);
        let now = session.grow_at;
        session.pool(&config, now).unwrap();
        assert_eq!(session.lanes.len(), 24);
        session.pool(&config, session.explore_at).unwrap();
        assert_eq!(session.lanes.len(), 24);
        assert_eq!(session.retired.len(), 1);
    }

    #[test]
    fn authenticated_stale_ack_cannot_override_new_schedule_or_restart_overlap() {
        use crate::protocol::{GroupRoute, RouteLane};
        let (config, codec, remote) = fixture();
        let mut session = Session::new(&config, None).unwrap();
        let local = net::socket(config.listen).unwrap();
        let mut stats = Counters::default();
        let now = Instant::now();
        qualify(&mut session.lanes[0], &config, &codec, &remote, now);
        let id = session.lanes[0].id;
        assert!(session.acknowledged.apply(
            1,
            &vec![GroupRoute(0, RouteLane(id, 1400), None)],
            now
        ));
        session.selected = vec![GroupRoute(0, RouteLane(id, 1400), None)];
        session.generation = 3;
        session.select_request = Some(SelectionRequest {
            lane: id,
            seq: 50,
            sent: now,
        });
        let mut ack = Control::new(Kind::Selected, session.id, id, 50);
        ack.token = session.lanes[0].token;
        ack.generation = 2;
        ack.schedule = session.selected.clone();
        remote
            .send_to(
                &codec.seal(&ack, true, CONTROL_BUDGET).unwrap(),
                session.lanes[0].socket.local_addr().unwrap(),
            )
            .unwrap();
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        assert_eq!(session.acknowledged.generation, 1);
        ack.generation = 3;
        let wire = codec.seal(&ack, true, CONTROL_BUDGET).unwrap();
        remote
            .send_to(&wire, session.lanes[0].socket.local_addr().unwrap())
            .unwrap();
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        assert_eq!(session.acknowledged.generation, 3);
        remote
            .send_to(&wire, session.lanes[0].socket.local_addr().unwrap())
            .unwrap();
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        assert!(session.select_request.is_none());
        assert_eq!(session.acknowledged.generation, 3);
    }

    #[test]
    fn lane_authenticates_with_relay_before_landing_handshake() {
        let (mut config, codec, remote) = fixture();
        config.relay_key = Some([3; 32]);
        let mut session = Session::new(&config, None).unwrap();
        let local = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut relay = crate::relay_protocol::RelayServer::new(&[3; 32]);
        let mut stats = Counters::default();
        let mut packet = [0u8; 2048];
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        let (n, source) = remote.recv_from(&mut packet).unwrap();
        assert_eq!(n, 256);
        let (reply, bound) = relay.handle(&packet[..n], source, Instant::now()).unwrap();
        assert!(!bound);
        remote.send_to(&reply, source).unwrap();
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        let (n, source) = remote.recv_from(&mut packet).unwrap();
        let (reply, bound) = relay.handle(&packet[..n], source, Instant::now()).unwrap();
        assert!(bound);
        remote.send_to(&reply, source).unwrap();
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        let (n, _) = remote.recv_from(&mut packet).unwrap();
        assert!(matches!(
            codec.decode(&packet[..n], false),
            Decoded::Message(_)
        ));
    }

    fn fixture() -> (ClientConfig, Codec, UdpSocket) {
        let remote = UdpSocket::bind("127.0.0.1:0").unwrap();
        remote.set_nonblocking(true).unwrap();
        let config = ClientConfig {
            prefer_full_mtu: false,
            key_file: Default::default(),
            relay_key_file: Some("/test/relay-key".into()),
            relay_key: None,
            listen: "127.0.0.1:0".parse().unwrap(),
            entries: vec![vec![remote.local_addr().unwrap()]],
            budget: 1400,
            groups: vec![],
            entry_groups: vec![0],
            max_active_groups: None,
            deduplicate: true,
            max_lanes_per_entry: 2,
        };
        (config, Codec::new(&[1; 32]), remote)
    }

    fn received(remote: &UdpSocket, codec: &Codec) -> (Control, SocketAddr) {
        let mut bytes = [0; 1452];
        let (len, from) = remote.recv_from(&mut bytes).unwrap();
        (codec.open(&bytes[..len], false).unwrap(), from)
    }

    fn answer(lane: &mut Lane, kind: Kind, config: &ClientConfig, now: Instant) {
        let mut reply = Control::new(kind, [3; 16], lane.id, lane.request.as_ref().unwrap().seq);
        reply.token = lane.token;
        let size = lane.request.as_ref().unwrap().size;
        reply.budget = if reply.kind == Kind::Pong {
            size
        } else {
            config.budget
        };
        reply.observed = Some(lane.socket.local_addr().unwrap());
        lane.response(&reply, size, config, now);
    }

    fn qualify(
        lane: &mut Lane,
        config: &ClientConfig,
        codec: &Codec,
        remote: &UdpSocket,
        now: Instant,
    ) {
        let mut stats = Counters::default();
        lane.next = now;
        lane.tick([3; 16], config, codec, false, now, &mut stats);
        assert_eq!(received(remote, codec).0.kind, Kind::Hello);
        answer(lane, Kind::Challenge, config, now);
        lane.tick([3; 16], config, codec, false, now, &mut stats);
        assert_eq!(received(remote, codec).0.kind, Kind::Confirm);
        answer(lane, Kind::Ready, config, now);
        assert!(!lane.eligible());
        lane.tick([3; 16], config, codec, false, now, &mut stats);
        assert_eq!(received(remote, codec).0.kind, Kind::Probe);
        answer(lane, Kind::Pong, config, now + Duration::from_millis(5));
        assert!(lane.eligible());
        lane.next = now + Duration::from_millis(10);
        lane.tick(
            [3; 16],
            config,
            codec,
            true,
            now + Duration::from_millis(10),
            &mut stats,
        );
        assert_eq!(received(remote, codec).0.budget, config.budget);
        answer(lane, Kind::Pong, config, now + Duration::from_millis(15));
    }

    #[test]
    fn failed_upward_experiment_preserves_smaller_verified_ceiling() {
        let mut mtu = PathMtu::new();
        mtu.success(1438, Instant::now());
        mtu.failure(1445);
        assert_eq!(mtu.verified, 1438);
    }

    #[test]
    fn emsgsize_below_baseline_withdraws_all_qualification() {
        let mut mtu = PathMtu::new();
        mtu.success(1400, Instant::now());
        mtu.failure(1232);
        assert_eq!(mtu.verified, 0);
    }

    #[test]
    fn single_large_timeout_preserves_verified_ceiling_and_authentication() {
        let (config, codec, remote) = fixture();
        let now = Instant::now();
        let mut lane = Lane::new(0, config.entries[0][0]).unwrap();
        qualify(&mut lane, &config, &codec, &remote, now);
        let previous_pong = lane.pong;
        let mut stats = Counters::default();
        lane.mtu.large_next = true;
        lane.next = now + Duration::from_secs(1);
        lane.tick(
            [3; 16],
            &config,
            &codec,
            true,
            now + Duration::from_secs(1),
            &mut stats,
        );
        assert_eq!(received(&remote, &codec).0.budget, 1400);
        lane.tick(
            [3; 16],
            &config,
            &codec,
            true,
            now + Duration::from_secs(2),
            &mut stats,
        );
        assert_eq!(lane.metrics.misses, 0);
        assert!(lane.eligible());
        assert_eq!(lane.stage, Kind::Probe);
        assert_eq!(lane.mtu.verified, 1400);
        assert_eq!(lane.mtu.failed, None);
        assert_eq!(lane.pong, previous_pong, "lost Pong acquired a receipt");
        lane.next = now + Duration::from_secs(3);
        lane.tick(
            [3; 16],
            &config,
            &codec,
            true,
            now + Duration::from_secs(3),
            &mut stats,
        );
        let baseline = received(&remote, &codec).0;
        assert_eq!(baseline.budget, 1232);
        assert_eq!(baseline.pong, previous_pong);
        answer(
            &mut lane,
            Kind::Pong,
            &config,
            now + Duration::from_millis(3005),
        );
        assert_eq!(lane.mtu.upper, 1452);
        assert_eq!(lane.pong, baseline.seq);
        assert_eq!(lane.metrics.loss, 0.0);
        assert_eq!(lane.metrics.misses, 0);
        assert!(lane.eligible());
    }

    #[test]
    fn three_large_timeouts_with_small_success_withdraw_and_large_success_resets() {
        let now = Instant::now();
        let mut mtu = PathMtu::new();
        mtu.success(1400, now);
        for _ in 0..2 {
            mtu.timeout(1400);
            mtu.success(1232, now);
            assert_eq!(mtu.verified, 1400);
        }
        mtu.success(1400, now);
        assert_eq!(mtu.large_misses, 0);
        for _ in 0..2 {
            mtu.timeout(1400);
            mtu.success(1232, now);
            assert_eq!(mtu.verified, 1400);
        }
        mtu.timeout(1400);
        assert_eq!(mtu.verified, 1232);
        mtu.success(1232, now);
        assert_eq!(mtu.upper, 1399);
        assert_eq!(mtu.large_misses, 3);
    }

    #[test]
    fn mtu_monitors_a_verified_ceiling_below_configuration() {
        let now = Instant::now();
        let mut mtu = PathMtu::new();
        mtu.success(1232, now);
        mtu.upper = 1444;
        mtu.success(1444, now);
        mtu.success(1232, now);
        assert_eq!(mtu.size(1452, now), 1444);
    }

    #[test]
    fn mtu_monitors_a_fully_qualified_ceiling() {
        let now = Instant::now();
        let mut mtu = PathMtu::new();
        mtu.success(1232, now);
        assert_eq!(mtu.size(1400, now), 1400);
        mtu.success(1400, now);
        assert_eq!(mtu.size(1400, now), 1232);
        mtu.success(1232, now);
        assert_eq!(
            mtu.size(1400, now),
            1400,
            "full ceiling stopped live monitoring"
        );
    }

    #[test]
    fn verified_size_monitoring_cannot_postpone_upward_recovery() {
        let now = Instant::now();
        let mut mtu = PathMtu::new();
        mtu.upper = 1444;
        mtu.success(1444, now);
        for second in 1..=11 {
            mtu.success(1232, now + Duration::from_secs(second));
            mtu.success(1444, now + Duration::from_secs(second));
        }
        mtu.success(1232, now + Duration::from_secs(11));
        assert_eq!(mtu.size(1452, now + Duration::from_secs(11)), 1452);
    }

    #[test]
    fn mtu_recovers_after_repeated_successful_baselines() {
        let now = Instant::now();
        let mut mtu = PathMtu::new();
        mtu.success(1232, now);
        mtu.failure(1233);
        mtu.success(1232, now);
        for second in 1..=11 {
            mtu.success(1232, now + Duration::from_secs(second));
        }
        assert_eq!(mtu.size(1400, now + Duration::from_secs(11)), 1400);
    }

    #[test]
    fn qualification_starts_with_conservative_whole_udp_payload() {
        let (config, codec, remote) = fixture();
        let mut lane = Lane::new(0, config.entries[0][0]).unwrap();
        let now = Instant::now();
        let mut stats = Counters::default();
        lane.tick([3; 16], &config, &codec, true, now, &mut stats);
        received(&remote, &codec);
        answer(&mut lane, Kind::Challenge, &config, now);
        lane.tick([3; 16], &config, &codec, true, now, &mut stats);
        received(&remote, &codec);
        answer(&mut lane, Kind::Ready, &config, now);
        lane.tick([3; 16], &config, &codec, true, now, &mut stats);
        let (probe, _) = received(&remote, &codec);
        assert_eq!(probe.budget, 1232, "configured ceiling became first probe");
    }

    #[test]
    fn new_quic_connection_on_same_socket_gets_a_fresh_bounded_window() {
        let (config, _, _) = fixture();
        let mut session = Session::new(&config, Some(config.listen)).unwrap();
        let mut stats = Counters::default();
        let mut initial = vec![0; 1280];
        initial[..6].copy_from_slice(&[0xc0, 0, 0, 0, 1, 8]);
        session.enqueue(&initial, &mut stats);
        let now = Instant::now();
        session.initial.as_mut().unwrap().until = now;
        session.enqueue(&initial, &mut stats);
        assert_eq!(session.startup_payload(Instant::now()), None);
        initial[6] = 1;
        session.enqueue(&initial, &mut stats);
        assert_eq!(session.startup_payload(Instant::now()), Some(1280));
    }

    #[test]
    fn initial_waits_for_a_fitting_schedule_without_blocking_small_packets() {
        use crate::protocol::{GroupRoute, RouteLane};
        let (config, codec, remote) = fixture();
        let local = net::socket(config.listen).unwrap();
        let mut s = Session::new(&config, Some(config.listen)).unwrap();
        let mut stats = Counters::default();
        let now = Instant::now();
        qualify(&mut s.lanes[0], &config, &codec, &remote, now);
        let id = s.lanes[0].id;
        s.lanes[0].next = now + Duration::from_secs(60);
        s.acknowledged
            .apply(1, &vec![GroupRoute(0, RouteLane(id, 1232), None)], now);
        let mut initial = vec![0; 1280];
        initial[..5].copy_from_slice(&[0xc0, 0, 0, 0, 1]);
        s.enqueue(&initial, &mut stats);
        s.enqueue(b"small", &mut stats);
        s.tick(&config, &codec, &local, &mut stats).unwrap();
        assert_eq!(stats.data_out, 1);
        assert_eq!(s.queue.front(), Some(&initial));
        s.acknowledged
            .apply(2, &vec![GroupRoute(0, RouteLane(id, 1400), None)], now);
        s.tick(&config, &codec, &local, &mut stats).unwrap();
        assert_eq!(stats.data_out, 2);
        assert!(s.queue.is_empty());
    }

    #[test]
    fn warm_pool_prefers_a_path_that_carries_the_payload_budget() {
        let (mut config, codec, remote) = fixture();
        config.prefer_full_mtu = true;
        config.entries.push(vec![remote.local_addr().unwrap()]);
        config.entry_groups.push(1);
        let local = net::socket(config.listen).unwrap();
        let mut s = Session::new(&config, None).unwrap();
        let now = Instant::now();
        for l in &mut s.lanes {
            qualify(l, &config, &codec, &remote, now);
            l.next = now + Duration::from_secs(60);
        }
        s.lanes[0].mtu.verified = 1232;
        s.lanes[0].metrics.rtt_ms = 50.0;
        s.lanes[1].metrics.rtt_ms = 150.0;
        let mut stats = Counters::default();
        s.tick(&config, &codec, &local, &mut stats).unwrap();
        assert_eq!(
            s.selected[0].1 .0, s.lanes[1].id,
            "warm pool selected an undersized path"
        );
        s.lanes[1].ready = false;
        s.tick(&config, &codec, &local, &mut stats).unwrap();
        assert_eq!(
            s.selected[0].1 .0, s.lanes[0].id,
            "keep limited paths as fallback"
        );
    }

    #[test]
    fn initial_supersedes_a_pending_schedule_that_cannot_carry_it() {
        use crate::protocol::{GroupRoute, RouteLane};
        let (mut config, codec, remote) = fixture();
        config.entries.push(vec![remote.local_addr().unwrap()]);
        config.entry_groups.push(1);
        let local = net::socket(config.listen).unwrap();
        let mut s = Session::new(&config, Some(config.listen)).unwrap();
        let now = Instant::now();
        for l in &mut s.lanes {
            qualify(l, &config, &codec, &remote, now);
            l.next = now + Duration::from_secs(60);
        }
        s.lanes[0].mtu.verified = 1232;
        s.lanes[0].metrics.rtt_ms = 50.0;
        s.lanes[1].metrics.rtt_ms = 150.0;
        s.generation = 1;
        s.selected = vec![GroupRoute(0, RouteLane(s.lanes[0].id, 1232), None)];
        let mut initial = vec![0; 1280];
        initial[..5].copy_from_slice(&[0xc0, 0, 0, 0, 1]);
        let mut stats = Counters::default();
        s.enqueue(&initial, &mut stats);
        s.tick(&config, &codec, &local, &mut stats).unwrap();
        assert_eq!(s.selected[0].1 .0, s.lanes[1].id);
        assert_eq!(s.generation, 2);
        assert_eq!(stats.data_out, 0, "still requires selection ACK");
        s.initial.as_mut().unwrap().until = now;
        s.tick(&config, &codec, &local, &mut stats).unwrap();
        assert_eq!(stats.oversize, 1);
        assert!(s.queue.is_empty());
    }

    #[test]
    fn oversized_queue_head_does_not_block_a_fitting_datagram() {
        use crate::protocol::{GroupRoute, RouteLane};
        let (config, codec, remote) = fixture();
        let local = net::socket(config.listen).unwrap();
        let mut session = Session::new(&config, Some(config.listen)).unwrap();
        let mut stats = Counters::default();
        let now = Instant::now();
        qualify(&mut session.lanes[0], &config, &codec, &remote, now);
        session.lanes[0].next = now + Duration::from_secs(60);
        session.acknowledged.apply(
            1,
            &vec![GroupRoute(0, RouteLane(session.lanes[0].id, 1232), None)],
            now,
        );
        session.enqueue(&[7; 1300], &mut stats);
        session.enqueue(b"fitting datagram", &mut stats);
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        let mut bytes = [0; 1452];
        let payloads: Vec<_> =
            std::iter::from_fn(|| remote.recv(&mut bytes).ok().map(|n| bytes[..n].to_vec()))
                .filter(|p| codec.decode(p, false) == Decoded::Unauthenticated)
                .collect();
        assert_eq!(payloads, vec![b"fitting datagram".to_vec()]);
        assert_eq!(stats.oversize, 1);
        assert!(session.queue.is_empty());
    }

    #[test]
    fn lost_ready_restarts_handshake_after_confirm_timeout() {
        let (config, codec, remote) = fixture();
        let mut lane = Lane::new(0, config.entries[0][0]).unwrap();
        let now = Instant::now();
        let mut stats = Counters::default();
        lane.next = now;
        lane.tick([3; 16], &config, &codec, false, now, &mut stats);
        assert_eq!(received(&remote, &codec).0.kind, Kind::Hello);
        answer(&mut lane, Kind::Challenge, &config, now);
        lane.tick([3; 16], &config, &codec, false, now, &mut stats);
        assert_eq!(received(&remote, &codec).0.kind, Kind::Confirm);
        // The server consumed the challenge, but its Ready packet was lost.
        lane.tick(
            [3; 16],
            &config,
            &codec,
            false,
            now + Duration::from_secs(4),
            &mut stats,
        );
        lane.tick(
            [3; 16],
            &config,
            &codec,
            false,
            now + Duration::from_secs(5),
            &mut stats,
        );
        assert_eq!(received(&remote, &codec).0.kind, Kind::Hello);
        assert!(!lane.eligible());
    }

    #[test]
    fn three_probe_timeouts_requalify_without_handshake() {
        let (config, codec, remote) = fixture();
        let mut lane = Lane::new(0, config.entries[0][0]).unwrap();
        let mut now = Instant::now();
        qualify(&mut lane, &config, &codec, &remote, now);
        let mut stats = Counters::default();
        for misses in 1..=3 {
            now += Duration::from_secs(2);
            lane.next = now;
            lane.tick([3; 16], &config, &codec, true, now, &mut stats);
            assert_eq!(received(&remote, &codec).0.kind, Kind::Probe);
            lane.tick(
                [3; 16],
                &config,
                &codec,
                true,
                now + Duration::from_secs(1),
                &mut stats,
            );
            assert_eq!(lane.metrics.misses, misses);
            assert_eq!(lane.eligible(), misses < 3);
        }
        assert_eq!(lane.stage, Kind::Probe);
        now += Duration::from_secs(2);
        lane.next = now;
        lane.tick([3; 16], &config, &codec, true, now, &mut stats);
        assert_eq!(received(&remote, &codec).0.kind, Kind::Probe);
        answer(
            &mut lane,
            Kind::Pong,
            &config,
            now + Duration::from_millis(5),
        );
        assert!(lane.eligible());
        assert_eq!(lane.metrics.misses, 0);
        assert_eq!(lane.metrics.samples, 2);
    }

    #[test]
    fn unmeasured_probe_send_failure_does_not_restart_handshake() {
        let (config, codec, remote) = fixture();
        let mut lane = Lane::new(0, config.entries[0][0]).unwrap();
        let now = Instant::now();
        let mut stats = Counters::default();
        lane.tick([3; 16], &config, &codec, true, now, &mut stats);
        received(&remote, &codec);
        answer(&mut lane, Kind::Challenge, &config, now);
        lane.tick([3; 16], &config, &codec, true, now, &mut stats);
        received(&remote, &codec);
        answer(&mut lane, Kind::Ready, &config, now);
        assert_eq!(lane.metrics.samples, 0);
        assert_eq!(
            unsafe { libc::shutdown(lane.socket.as_raw_fd(), libc::SHUT_WR) },
            0
        );
        for misses in 1..=6 {
            let at = now + Duration::from_secs(misses);
            lane.next = at;
            lane.tick([3; 16], &config, &codec, true, at, &mut stats);
            assert_eq!(lane.metrics.misses, misses as u32);
            assert!(!lane.eligible());
            assert_eq!(
                lane.stage,
                Kind::Probe,
                "failed qualification restarted Hello"
            );
        }
        assert_eq!(stats.control_out, 2);
        assert_eq!(stats.errors, 6);
    }

    #[test]
    fn failed_probe_sends_make_a_lane_ineligible() {
        let (config, codec, remote) = fixture();
        let mut lane = Lane::new(0, config.entries[0][0]).unwrap();
        let now = Instant::now();
        qualify(&mut lane, &config, &codec, &remote, now);
        // UDP shutdown forces real send errors without closing or reusing the descriptor.
        assert_eq!(
            unsafe { libc::shutdown(lane.socket.as_raw_fd(), libc::SHUT_WR) },
            0
        );
        let mut stats = Counters::default();
        for i in 1..=3 {
            let at = now + Duration::from_secs(i);
            lane.next = at;
            lane.tick([3; 16], &config, &codec, true, at, &mut stats);
        }
        assert_eq!(stats.errors, 3);
        assert_eq!(lane.metrics.misses, 3);
        assert!(!lane.eligible());
    }

    #[test]
    fn mismatched_ready_or_short_pong_never_qualifies_a_lane() {
        let (config, codec, remote) = fixture();
        let mut lane = Lane::new(0, config.entries[0][0]).unwrap();
        let now = Instant::now();
        let mut stats = Counters::default();
        lane.next = now;
        lane.tick([3; 16], &config, &codec, false, now, &mut stats);
        received(&remote, &codec);
        answer(&mut lane, Kind::Challenge, &config, now);
        lane.tick([3; 16], &config, &codec, false, now, &mut stats);
        let (mut ready, _) = received(&remote, &codec);
        ready.kind = Kind::Ready;
        ready.budget = 1280;
        lane.response(&ready, 512, &config, now);
        assert!(!lane.eligible());
        assert_eq!(lane.stage, Kind::Hello);
        qualify(
            &mut lane,
            &config,
            &codec,
            &remote,
            now + Duration::from_secs(11),
        );
        lane.ready = false;
        lane.next = now + Duration::from_secs(12);
        lane.tick(
            [3; 16],
            &config,
            &codec,
            false,
            now + Duration::from_secs(12),
            &mut stats,
        );
        let (mut pong, _) = received(&remote, &codec);
        pong.kind = Kind::Pong;
        lane.response(&pong, 1280, &config, now + Duration::from_secs(12));
        assert!(!lane.eligible());
        assert!(lane.request.is_some());
        pong.budget = 1280;
        lane.response(&pong, 1400, &config, now + Duration::from_secs(12));
        assert!(!lane.eligible());
    }

    #[test]
    fn warm_session_waits_for_matching_selection_ack_before_active_data() {
        let (config, codec, remote) = fixture();
        let mut session = Session::new(&config, None).unwrap();
        let local = net::socket(config.listen).unwrap();
        let mut stats = Counters::default();
        let now = Instant::now();
        qualify(&mut session.lanes[0], &config, &codec, &remote, now);
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        let (mut selected, lane_addr) = received(&remote, &codec);
        assert_eq!(selected.kind, Kind::Select);
        let lane_id = session.lanes[0].id;
        assert_eq!(selected.schedule[0].1 .0, lane_id);
        assert!(session.acknowledged.routes.is_empty());
        session.app = Some("127.0.0.1:12345".parse().unwrap());
        session.enqueue(b"first application datagram", &mut stats);
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        assert_eq!(session.queue.len(), 1);
        selected.kind = Kind::Selected;
        selected.generation += 1;
        remote
            .send_to(&codec.seal(&selected, true, 1400).unwrap(), lane_addr)
            .unwrap();
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        assert!(session.acknowledged.routes.is_empty());
        assert_eq!(session.queue.len(), 1);
        selected.generation -= 1;
        remote
            .send_to(&codec.seal(&selected, true, 1400).unwrap(), lane_addr)
            .unwrap();
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        assert_eq!(session.acknowledged.routes[0].1 .0, lane_id);
        assert!(session.queue.is_empty());
        let mut bytes = [0; 100];
        let (length, _) = remote.recv_from(&mut bytes).unwrap();
        assert_eq!(&bytes[..length], b"first application datagram");
        assert_eq!(stats.data_out, 1);
    }

    #[test]
    fn select_challenge_reconfirms_lane_without_waiting_for_probe() {
        for probe_pending in [false, true] {
            let (config, codec, remote) = fixture();
            let local = net::socket(config.listen).unwrap();
            let mut session = Session::new(&config, None).unwrap();
            let mut stats = Counters::default();
            qualify(
                &mut session.lanes[0],
                &config,
                &codec,
                &remote,
                Instant::now(),
            );
            session.tick(&config, &codec, &local, &mut stats).unwrap();
            let (mut challenge, lane_addr) = received(&remote, &codec);
            assert_eq!(challenge.kind, Kind::Select);
            if probe_pending {
                let now = Instant::now();
                session.lanes[0].next = now;
                session.lanes[0].tick(session.id, &config, &codec, false, now, &mut stats);
                assert_eq!(received(&remote, &codec).0.kind, Kind::Probe);
            }
            challenge.kind = Kind::Challenge;
            challenge.token = [9; 16];
            let packet = codec.seal(&challenge, true, config.budget).unwrap();
            remote.send_to(&packet, lane_addr).unwrap();
            session.enqueue(b"resume after confirmation", &mut stats);
            session.tick(&config, &codec, &local, &mut stats).unwrap();
            assert!(
                !session.lanes[0].eligible(),
                "Select Challenge left lane usable"
            );
            assert_eq!(session.lanes[0].metrics.samples, 0);
            assert_eq!(session.queue.len(), 1);
            let (mut ready, _) = received(&remote, &codec);
            assert_eq!(ready.kind, Kind::Confirm);
            assert_eq!(ready.token, challenge.token);
            // The consumed Select cannot trigger confirmation again through a replay.
            remote.send_to(&packet, lane_addr).unwrap();
            session.tick(&config, &codec, &local, &mut stats).unwrap();
            assert_eq!(session.lanes[0].request.as_ref().unwrap().seq, ready.seq);
            ready.kind = Kind::Ready;
            ready.observed = Some(lane_addr);
            remote
                .send_to(&codec.seal(&ready, true, config.budget).unwrap(), lane_addr)
                .unwrap();
            session.tick(&config, &codec, &local, &mut stats).unwrap();
            let (mut pong, _) = received(&remote, &codec);
            assert_eq!(pong.kind, Kind::Probe);
            pong.kind = Kind::Pong;
            remote
                .send_to(&codec.seal(&pong, true, pong.budget).unwrap(), lane_addr)
                .unwrap();
            session.tick(&config, &codec, &local, &mut stats).unwrap();
            let (mut selected, _) = received(&remote, &codec);
            assert_eq!(selected.kind, Kind::Select);
            selected.kind = Kind::Selected;
            remote
                .send_to(
                    &codec.seal(&selected, true, config.budget).unwrap(),
                    lane_addr,
                )
                .unwrap();
            session.tick(&config, &codec, &local, &mut stats).unwrap();
            assert!(session.queue.is_empty());
            let mut bytes = [0; 128];
            let (len, _) = remote.recv_from(&mut bytes).unwrap();
            assert_eq!(&bytes[..len], b"resume after confirmation");
        }
    }

    #[test]
    fn initial_accelerates_unconfirmed_warm_selection_without_bypassing_ack() {
        let (config, codec, remote) = fixture();
        let mut s = Session::new(&config, None).unwrap();
        let local = net::socket(config.listen).unwrap();
        let mut stats = Counters::default();
        let now = Instant::now();
        qualify(&mut s.lanes[0], &config, &codec, &remote, now);
        s.lanes[0].metrics.rtt_ms = 200.0;
        s.lanes[0].next = now + Duration::from_secs(20);
        s.tick(&config, &codec, &local, &mut stats).unwrap();
        let (lost, _) = received(&remote, &codec);
        assert_eq!(lost.kind, Kind::Select);
        s.select_request.as_mut().unwrap().sent = now - Duration::from_millis(900);
        s.app = Some(config.listen);
        let mut initial = vec![0; 1280];
        initial[..5].copy_from_slice(&[0xc0, 0, 0, 0, 1]);
        s.enqueue(&initial, &mut stats);
        s.tick(&config, &codec, &local, &mut stats).unwrap();
        let (mut retry, peer) = received(&remote, &codec);
        assert_eq!(retry.kind, Kind::Select);
        assert_eq!(retry.generation, lost.generation);
        assert_eq!(retry.schedule, lost.schedule);
        assert_eq!(stats.data_out, 0);
        retry.kind = Kind::Selected;
        remote
            .send_to(&codec.seal(&retry, true, CONTROL_BUDGET).unwrap(), peer)
            .unwrap();
        s.tick(&config, &codec, &local, &mut stats).unwrap();
        assert_eq!(stats.data_out, 1);
        assert!(s.queue.is_empty());
    }

    #[test]
    fn delayed_selection_ack_remains_valid_after_350ms() {
        let (config, codec, remote) = fixture();
        let mut session = Session::new(&config, None).unwrap();
        let local = net::socket(config.listen).unwrap();
        let mut stats = Counters::default();
        qualify(
            &mut session.lanes[0],
            &config,
            &codec,
            &remote,
            Instant::now(),
        );
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        let (mut selected, lane_addr) = received(&remote, &codec);
        session.select_request.as_mut().unwrap().sent = Instant::now() - Duration::from_millis(350);
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        selected.kind = Kind::Selected;
        remote
            .send_to(&codec.seal(&selected, true, 1400).unwrap(), lane_addr)
            .unwrap();
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        assert_eq!(session.acknowledged.routes, selected.schedule);
        assert_eq!(session.acknowledged.generation, selected.generation);
    }

    #[test]
    fn queue_drops_oldest_datagrams_at_64() {
        let (config, _, _remote) = fixture();
        let mut session = Session::new(&config, None).unwrap();
        let mut stats = Counters::default();
        for value in 0..70u8 {
            session.enqueue(&[value], &mut stats);
        }
        assert_eq!(session.queue.len(), 64);
        assert_eq!(stats.queue_drops, 6);
        assert_eq!(session.queue.front().unwrap(), &[6]);
        assert_eq!(session.queue.back().unwrap(), &[69]);
    }

    #[test]
    fn runtime_socket_failure_keeps_healthy_entries_and_retries_fairly() {
        let (mut config, _, _remote) = fixture();
        let healthy = config.entries[0].clone();
        // An IPv6 link-local destination requires an interface scope.
        let unavailable = "[fe80::1]:443".parse().unwrap();
        assert!(net::connected(unavailable).is_err());
        config.entries = vec![vec![unavailable], healthy.clone()];
        let mut session = Session::new(&config, Some(config.listen)).unwrap();
        assert_eq!(session.lanes.len(), 1);
        assert_eq!(session.lanes[0].entry, 1);
        let now = session.grow_at;
        session.pool(&config, now).unwrap();
        assert_eq!(session.lanes.len(), 1);
        session.pool(&config, now + Duration::from_secs(1)).unwrap();
        assert_eq!(session.lanes.iter().filter(|l| l.entry == 1).count(), 2);
        config.entries[0] = healthy;
        session.pool(&config, now + Duration::from_secs(2)).unwrap();
        assert_eq!(session.lanes.iter().filter(|l| l.entry == 0).count(), 1);
    }

    #[test]
    fn runtime_socket_failure_allows_empty_idle_session_and_bounded_recovery() {
        let (mut config, _, _remote) = fixture();
        let healthy = config.entries[0].clone();
        config.entries[0] = vec!["[fe80::1]:443".parse().unwrap()];
        let mut session = Session::new(&config, None).unwrap();
        assert!(session.lanes.is_empty());
        let now = session.grow_at;
        session.pool(&config, now).unwrap();
        config.entries[0] = healthy;
        session.pool(&config, now).unwrap();
        assert!(session.lanes.is_empty());
        session.pool(&config, now + Duration::from_secs(1)).unwrap();
        assert_eq!(session.lanes.len(), 1);
        session.pool(&config, now + Duration::from_secs(2)).unwrap();
        assert_eq!(session.lanes.len(), 1);
    }

    #[test]
    fn runtime_socket_failure_preserves_exploration_candidate() {
        let (mut config, _, _remote) = fixture();
        config.max_lanes_per_entry = 1;
        let healthy = config.entries[0].clone();
        let mut session = Session::new(&config, Some(config.listen)).unwrap();
        let old_id = session.lanes[0].id;
        let now = session.explore_at;
        config.entries[0] = vec!["[fe80::1]:443".parse().unwrap()];
        session.pool(&config, now).unwrap();
        assert_eq!(session.lanes.len(), 1);
        assert_eq!(session.lanes[0].id, old_id);
        config.entries[0] = healthy;
        session.last_data = now + Duration::from_secs(30);
        session
            .pool(&config, now + Duration::from_secs(30))
            .unwrap();
        assert_eq!(session.lanes.len(), 2);
        assert!(session
            .lanes
            .iter()
            .any(|l| l.id == old_id && l.drain_until.is_some()));
        assert!(session
            .lanes
            .iter()
            .any(|l| l.id != old_id && l.metrics.samples == 0));
    }
}
