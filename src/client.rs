use crate::{
    dedup::Dedup,
    delivery::Delivery,
    hedge::{Hedge, Path, Paths},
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
    collections::{HashMap, VecDeque},
    net::{SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

// Reserve binding slots while retired lanes await their acknowledgements.
pub(super) const MAX_LANES: usize = MAX_BINDINGS_PER_SESSION - MAX_GROUPS;

struct Request {
    seq: u64,
    sent: Instant,
    size: usize,
}

/// Alternate size probes with baseline probes to distinguish a lower MTU
/// from loss that affects both sizes.
struct PathMtu {
    verified: usize,
    upper: usize,
    failed: Option<usize>,
    large_next: bool,
    excess_misses: u8,
    recover_at: Instant,
}
impl PathMtu {
    fn new() -> Self {
        Self {
            verified: 0,
            upper: MAX_PAYLOAD,
            failed: None,
            large_next: false,
            excess_misses: 0,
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
            self.excess_misses = 0;
        }
        self.verified = self.verified.max(size);
        if size > previous && self.verified >= self.upper {
            self.recover_at = now + Duration::from_secs(10);
        }
    }
    fn timeout(&mut self, size: usize) {
        self.large_next = false;
        if size == CONTROL_BUDGET {
            self.excess_misses = self.excess_misses.saturating_sub(1);
        } else if size > self.verified {
            self.failure(size);
        } else if size == self.verified {
            // Each attempt requires a fresh baseline success. Five clean
            // pairs tolerate a short burst without ignoring a size black hole.
            self.excess_misses += 1;
            if self.excess_misses >= 5 {
                self.failure(size);
            }
        }
    }
    fn failure(&mut self, size: usize) {
        self.failed = Some(self.failed.map_or(size, |old| old.min(size)));
        if size <= self.verified {
            self.excess_misses = 0;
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
    socket: UdpSocket,
    token: [u8; 16],
    seq: u64,
    pong: u64,
    request: Option<Request>,
    next: Instant,
    observed: Option<String>,
    metrics: Metrics,
    delivery: Delivery,
    // Sampled, missing; uplink first. Only authenticated Pongs advance these.
    counts: [[u64; 2]; 2],
    mtu: PathMtu,
    expires: Option<Instant>,
    relay: RelayClient,
}
impl Paths for Vec<Lane> {
    fn ceiling(&self, id: u64) -> Option<usize> {
        self.iter()
            .find(|l| l.id == id && l.eligible())
            .map(|l| l.mtu.verified)
    }
    fn backups(&self) -> Vec<Path> {
        self.iter()
            .filter(|l| l.eligible() && l.relay.drain_until.is_none())
            .filter_map(Lane::repair_path)
            .collect()
    }
    fn transmit(
        &mut self,
        id: u64,
        data: &[u8],
        now: Instant,
        monitor: bool,
    ) -> std::io::Result<Option<(Path, u64)>> {
        let lane = self.iter_mut().find(|l| l.id == id).unwrap();
        lane.socket.send(data).inspect_err(|error| {
            if error.raw_os_error() == Some(libc::EMSGSIZE) {
                lane.mtu.failure(data.len());
                lane.next = now;
            }
        })?;
        if !monitor {
            return Ok(None);
        }
        lane.next = lane.next.min(now + Duration::from_millis(400));
        let hash = lane.delivery.sent(&lane.token, data, now);
        Ok(lane.repair_path().map(|path| (path, hash)))
    }
}
impl Lane {
    fn new(entry: usize, remote: SocketAddr, key: &[u8; 32]) -> Result<Self> {
        let socket = net::connected(remote)?;
        let id = rand::random();
        net::log(
            serde_json::json!({"event":"lane","lane":id,"entry":entry,"remote":remote.to_string(),"local":socket.local_addr()?.to_string()}),
        );
        Ok(Self {
            id,
            entry,
            remote,
            socket,
            token: [0; 16],
            seq: 0,
            pong: 0,
            request: None,
            next: Instant::now(),
            observed: None,
            metrics: Metrics::default(),
            delivery: Delivery::default(),
            counts: [[0; 2]; 2],
            mtu: PathMtu::new(),
            expires: None,
            relay: RelayClient::new(key, Instant::now()),
        })
    }
    fn can_receive(&self, now: Instant) -> bool {
        self.mtu.verified >= CONTROL_BUDGET
            && self.expires.is_some_and(|at| now < at)
            && self.relay.authorized(now)
    }
    fn eligible(&self) -> bool {
        self.metrics.eligible() && self.can_receive(Instant::now())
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

    fn message(&mut self, kind: Kind, sid: SessionId, budget: usize) -> Control {
        self.seq += 1;
        let mut m = Control::new(kind, sid, self.id, self.seq);
        m.token = self.token;
        m.budget = budget;
        m.verified = self.mtu.verified as u16;
        m.pong = self.pong;
        m
    }
    fn send(&mut self, codec: &Codec, m: &Control, size: usize, stats: &mut Counters) -> bool {
        let result = codec
            .seal(m, false, size)
            .map_err(std::io::Error::other)
            .and_then(|bytes| self.socket.send(&bytes));
        let Err(error) = stats.control(result) else {
            return true;
        };
        if m.kind != Kind::Probe {
            return false;
        }
        if error.raw_os_error() == Some(libc::EMSGSIZE) {
            self.mtu.failure(size);
            net::log(
                serde_json::json!({"event":"mtu_emsgsize","lane":self.id,"size":size,"verified":self.mtu.verified}),
            );
        } else {
            self.metrics.timeout();
            if self.metrics.misses >= 3 {
                self.expires = None;
            }
        }
        false
    }
    fn expire_request(&mut self, now: Instant) {
        let Some(r) = &self.request else { return };
        let timeout = if self.metrics.samples == 0 {
            Duration::from_secs(3)
        } else {
            Duration::from_secs_f64((self.metrics.rtt_ms * 0.004).clamp(0.3, 3.0))
        };
        if now.duration_since(r.sent) < timeout {
            return;
        }
        self.mtu.timeout(r.size);
        if r.size > CONTROL_BUDGET {
            net::log(
                serde_json::json!({"event":"mtu_probe_timeout","lane":self.id,"size":r.size,"verified":self.mtu.verified}),
            );
        } else if self.pong != 0 {
            self.metrics.timeout();
            if self.metrics.misses >= 3 && self.metrics.samples > 0 {
                // A lost round trip does not invalidate the return binding.
                // Requalify sends from the baseline without extending either lease.
                self.relay.refresh(now);
                self.metrics.samples = 0;
                self.mtu.excess_misses = 0;
                self.mtu.verified = self.mtu.verified.min(CONTROL_BUDGET);
            }
        }
        self.request = None;
        self.next = now + Duration::from_millis(rand::thread_rng().gen_range(100..300));
    }
    fn tick(
        &mut self,
        membership: &Membership,
        config: &ClientConfig,
        codec: &Codec,
        active: bool,
        now: Instant,
        stats: &mut Counters,
    ) {
        self.expire_request(now);
        // A new relay mapping cannot carry a recovery probe until Ready.
        if self.request.is_some()
            || now < self.next
            || (self.metrics.misses >= 3 && self.relay.refreshing())
        {
            return;
        }
        let size = self.mtu.size(config.budget, now);
        let mut m = self.message(Kind::Probe, membership.id, size);
        m.retire.extend(membership.retired.keys());
        if config.deduplicate {
            let mut report = self.delivery.report(now, None);
            report.repair = self
                .repair_group(config)
                .map(|group| self.repair_plan(group));
            m.delivery = Some(report);
        }
        if self.send(codec, &m, size, stats) {
            self.request = Some(Request {
                seq: m.seq,
                sent: now,
                size,
            });
        }
        let interval = if active || self.metrics.samples < 3 {
            rand::thread_rng().gen_range(700..1300)
        } else {
            rand::thread_rng().gen_range(10000..20000)
        };
        self.next = now + Duration::from_millis(interval);
    }
    fn reset(&mut self, token: [u8; 16], now: Instant) {
        self.token = token;
        self.metrics.reset();
        self.delivery = Delivery::default();
        self.counts = [[0; 2]; 2];
        self.mtu = PathMtu::new();
        self.pong = 0;
        self.expires = None;
        self.request = None;
        self.next = now;
    }
    fn challenge(&mut self, m: &Control, config: &ClientConfig, now: Instant) {
        if m.budget == config.budget {
            self.reset(m.token, now);
        } else {
            net::log(
                serde_json::json!({"event":"budget_mismatch","lane":self.id,"local":config.budget,"server":m.budget}),
            );
            self.reset([0; 16], now + Duration::from_secs(10));
        }
    }
    fn response(
        &mut self,
        m: &Control,
        len: usize,
        config: &ClientConfig,
        now: Instant,
        membership: &mut Membership,
    ) -> Option<crate::protocol::Batch> {
        let r = self.request.as_ref()?;
        if m.seq != r.seq {
            return None;
        }
        if m.kind == Kind::Challenge {
            self.challenge(m, config, now);
        } else if m.kind == Kind::Pong
            && m.token == self.token
            && self.token != [0; 16]
            && len == r.size
            && m.budget == r.size
        {
            if m.observed.is_some() && self.observed != m.observed {
                net::log(
                    serde_json::json!({"event":"mapping","session":m.session,"lane":self.id,"old":self.observed,"new":m.observed}),
                );
                self.observed.clone_from(&m.observed);
            }
            let raw_rtt_ms = now.duration_since(r.sent).as_secs_f64() * 1000.0;
            let size = r.size;
            if size == CONTROL_BUDGET {
                self.metrics.success(raw_rtt_ms);
            }
            let mut outcome = crate::protocol::Batch::default();
            let report = m.delivery.as_ref().filter(|_| config.deduplicate);
            self.delivery.receipts.path = report
                .and_then(|r| r.repair)
                .filter(|p| Some(p.group) == self.repair_group(config));
            if let Some(report) = report {
                let (up, down) = self.delivery.feedback(report, now);
                outcome = up;
                if down.missed >= 2 {
                    self.next = self.next.min(now + Duration::from_millis(100));
                }
                self.metrics.feedback(up, down, now);
                for (count, batch) in self.counts.iter_mut().zip([up, down]) {
                    count[0] += u64::from(batch.sent);
                    count[1] += u64::from(batch.missed);
                }
            }
            for id in &m.retire {
                membership.retired.remove(id);
            }
            self.mtu.success(size, now);
            self.pong = m.seq;
            self.expires = Some(now + Duration::from_secs(60));
            self.request = None;
            net::log(
                serde_json::json!({"event":"probe","session":m.session,"lane":self.id,"size":size,"verified":self.mtu.verified,"rtt_ms":self.metrics.rtt_ms,"raw_rtt_ms":raw_rtt_ms,"loss":self.metrics.loss,"score":self.metrics.score(),"observed":self.observed,"delivery":self.counts,"data_loss":self.metrics.data_loss,"late_ms":self.metrics.late_ms}),
            );
            return Some(outcome);
        }
        None
    }
}
struct SelectionRequest {
    lane: u64,
    seq: u64,
    sent: Instant,
    had_route: bool,
}

struct Proposal {
    generation: u64,
    routes: Schedule,
    request: Option<SelectionRequest>,
}

/// Only the acknowledged schedule forwards data. A lost ACK leaves one
/// immutable proposal to retry, even if a different lane now scores better.
#[derive(Default)]
struct Selection {
    active: ScheduleState,
    pending: Option<Proposal>,
}

impl Selection {
    fn desired(&self) -> &Schedule {
        self.pending
            .as_ref()
            .map_or(&self.active.routes, |p| &p.routes)
    }

    fn primary(&self, id: u64) -> bool {
        self.desired().iter().any(|r| r.1 == id)
    }

    fn response(
        &mut self,
        lane: &mut Lane,
        m: &Control,
        config: &ClientConfig,
        now: Instant,
    ) -> bool {
        let Some(p) = &mut self.pending else {
            return false;
        };
        if !p
            .request
            .as_ref()
            .is_some_and(|r| r.lane == m.lane && r.seq == m.seq)
        {
            return false;
        }
        if m.kind == Kind::Challenge {
            lane.challenge(m, config, now);
            p.request = None;
        } else if m.kind == Kind::Selected && m.token == lane.token {
            self.acknowledge(m, now);
        }
        true
    }

    // A fresh Pong on any binding can confirm the same immutable proposal.
    fn acknowledge(&mut self, m: &Control, now: Instant) -> bool {
        let Some(p) = &self.pending else { return false };
        if p.request.is_none()
            || m.generation != p.generation
            || m.schedule != p.routes
            || !self.active.apply(m.generation, &m.schedule, now)
        {
            return false;
        }
        self.pending = None;
        net::log(
            serde_json::json!({"event":"selected","session":m.session,"generation":m.generation,
            "groups":m.schedule,"lanes":m.schedule.iter().map(|r|r.1).collect::<Vec<_>>()}),
        );
        true
    }

    fn propose(
        &mut self,
        routes: Schedule,
        lanes: &mut Vec<Lane>,
        required: Option<u16>,
        now: Instant,
    ) -> Option<&Proposal> {
        if routes == *self.desired() {
            return None;
        }
        let generation = if let Some(p) = &self.pending {
            // The landing may already have applied a proposal whose ACK was lost.
            if !p.routes.is_empty()
                && p.routes.iter().all(|r| {
                    lanes
                        .ceiling(r.1)
                        .is_some_and(|n| n >= usize::from(required.unwrap_or(0)))
                })
            {
                return None;
            }
            p.generation
        } else {
            self.active.generation
        };
        for lane in lanes.iter_mut() {
            if lane.metrics.samples >= 3
                && routes.iter().any(|r| r.1 == lane.id)
                && !self.primary(lane.id)
            {
                lane.next = now;
            }
        }
        Some(self.pending.insert(Proposal {
            generation: generation + 1,
            routes,
            request: None,
        }))
    }
}

impl Proposal {
    fn sender<'a>(&self, lanes: &'a mut [Lane], now: Instant, fast: bool) -> Option<&'a mut Lane> {
        if let Some(r) = &self.request {
            let timeout = if fast {
                lanes
                    .iter()
                    .find(|l| l.id == r.lane)
                    .map_or(0.5, |l| (l.metrics.rtt_ms * 0.004).clamp(0.5, 3.0))
            } else {
                3.0
            };
            if now.duration_since(r.sent) < Duration::from_secs_f64(timeout) {
                return None;
            }
        }
        lanes
            .iter_mut()
            .filter(|l| self.routes.iter().any(|r| r.1 == l.id) && l.eligible())
            .min_by(|a, b| a.metrics.score().total_cmp(&b.metrics.score()))
    }
}

struct Startup {
    dcid: Vec<u8>,
    size: u16,
    until: Instant,
}
// Keep the port reserved until a live lane acknowledges removal or the
// lease expires. A retired lane needs no metrics, timers or receive loop.
#[derive(Default)]
struct Membership {
    id: SessionId,
    retired: HashMap<u64, (UdpSocket, Instant)>,
}
impl Membership {
    fn retire(&mut self, lane: Lane, now: Instant) {
        self.retired
            .insert(lane.id, (lane.socket, now + Duration::from_secs(60)));
    }
}
struct Session {
    membership: Membership,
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
    selection: Selection,
    scheduler: Scheduler,
    dedup: Dedup,
    hedge: Hedge,
}

impl ClientConfig {
    /// The resolver already alternates address families. Visit every entry
    /// before its next address, then share the lane cap across groups.
    fn resolve(&mut self, addresses: &[Vec<SocketAddr>]) {
        let mut groups = [const { Vec::new() }; MAX_GROUPS];
        for index in 0..self.max_lanes_per_entry {
            for (entry, answers) in addresses.iter().enumerate() {
                if let Some(&remote) = answers.get(index) {
                    groups[self.entry_groups[entry] as usize].push((entry, remote));
                }
            }
        }
        self.targets = (0..MAX_LANES)
            .flat_map(|i| groups.iter().filter_map(move |g| g.get(i).copied()))
            .take(MAX_LANES)
            .collect();
    }
}

impl Session {
    fn new(config: &ClientConfig, app: Option<SocketAddr>) -> Self {
        let now = Instant::now();
        let id = rand::random();
        let mut session = Self {
            membership: Membership {
                id,
                retired: HashMap::new(),
            },
            app,
            lanes: vec![],
            queue: VecDeque::new(),
            initial: None,
            last_data: now,
            refresh_until: now,
            grow_at: now + Duration::from_secs(1),
            grow_cursor: 0,
            selection: Selection::default(),
            scheduler: Scheduler::default(),
            dedup: Dedup::default(),
            hedge: Hedge::new(config.deduplicate, id),
        };
        for &(entry, addr) in &config.targets {
            session.add_lane(entry, addr, config);
        }
        session
    }
    fn add_lane(&mut self, entry: usize, remote: SocketAddr, config: &ClientConfig) -> bool {
        // resolve and pool already cap steady targets and extras. Retirements
        // and draining sockets also consume binding slots until they close.
        if self.lanes.len() + self.membership.retired.len() >= MAX_BINDINGS_PER_SESSION {
            return false;
        }
        match Lane::new(entry, remote, &config.relay_key) {
            Ok(lane) => {
                self.lanes.push(lane);
                true
            }
            Err(error) => {
                net::log(
                    serde_json::json!({"event":"lane_open_error","session":self.membership.id,"entry":entry,"remote":remote.to_string(),"error":error.to_string()}),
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
    fn active(&self, now: Instant) -> bool {
        self.app.is_some() && now.duration_since(self.last_data) < Duration::from_secs(60)
    }

    fn pool(&mut self, config: &ClientConfig, now: Instant) -> Result<()> {
        self.membership.retired.retain(|_, (_, until)| now < *until);
        let active = self.active(now);
        let targets = &config.targets;
        let assigned = (now >= self.grow_at)
            .then(|| net::addresses(&[]))
            .transpose()?;
        for lane in &mut self.lanes {
            if let Some(addresses) = &assigned {
                let source = lane.socket.local_addr()?.ip();
                if !addresses.iter().any(|address| address.ip == source) {
                    lane.relay.drain_until = Some(now);
                }
            }
            if !targets.contains(&(lane.entry, lane.remote)) {
                lane.relay
                    .drain_until
                    .get_or_insert(now + Duration::from_secs(60));
            }
        }

        // Reserve one slot per DNS target, even before the socket opens.
        // Only extra source ports compete for the remaining slots.
        let mut reserved = [None; MAX_LANES];
        let mut counts = [0; MAX_LANES];
        let mut missing = [false; MAX_LANES];
        for (index, &(entry, remote)) in targets.iter().enumerate() {
            counts[entry] += 1;
            reserved[index] = self
                .lanes
                .iter()
                .filter(|l| l.entry == entry && l.remote == remote && l.relay.drain_until.is_none())
                // Never discard the working primary to keep an unconfirmed one.
                .min_by_key(|l| {
                    let primary = self.selection.active.routes.iter().any(|r| r.1 == l.id);
                    (!primary, !self.selection.primary(l.id))
                })
                .map(|l| l.id);
            missing[entry] |= reserved[index].is_none();
        }
        let mut total = targets.len();
        for lane in self.lanes.iter_mut().rev() {
            if lane.relay.drain_until.is_some() || reserved.contains(&Some(lane.id)) {
                continue;
            }
            if !active {
                lane.relay.drain_until = Some(now);
            } else if total == MAX_LANES || counts[lane.entry] == config.max_lanes_per_entry {
                lane.relay.drain_until = Some(now + Duration::from_secs(60));
            } else {
                total += 1;
                counts[lane.entry] += 1;
            }
        }
        self.retire_drained(config, now);
        if now < self.grow_at {
            return Ok(());
        }
        self.grow_at = now + Duration::from_secs(1);
        // Rotate attempts so an unreachable address cannot starve another entry.
        for offset in 0..targets.len() {
            let index = (self.grow_cursor + offset) % targets.len();
            let (entry, remote) = targets[index];
            let extra = active
                && total < MAX_LANES
                && counts[entry] < config.max_lanes_per_entry
                && !missing[entry];
            if extra || reserved[index].is_none() {
                self.grow_cursor = (index + 1) % targets.len();
                self.add_lane(entry, remote, config);
                return Ok(());
            }
        }
        Ok(())
    }

    fn retire_drained(&mut self, config: &ClientConfig, now: Instant) {
        let active = &self.selection.active;
        let mut replaced = [false; MAX_GROUPS];
        for route in &active.routes {
            replaced[route.0 as usize] = self
                .lanes
                .iter()
                .any(|l| l.id == route.1 && l.relay.drain_until.is_none() && l.eligible());
        }
        for lane in self.lanes.extract_if(.., |lane| {
            let Some(until) = lane.relay.drain_until else {
                return false;
            };
            let group = config.entry_groups[lane.entry];
            now >= until
                || (replaced[group as usize] && active.overlap(group, now) != Some(lane.id))
        }) {
            self.membership.retire(lane, now);
        }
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
        self.poll_lanes(config, codec, local, stats, now)?;
        self.update_schedule(config, codec, stats, now);
        for _ in 0..self.queue.len() {
            let data = self.queue.pop_front().unwrap();
            let initial = Self::initial_dcid(&data).is_some();
            let active = &mut self.selection.active;
            if self
                .hedge
                .forward(&mut self.lanes, active, &data, now, initial)
            {
                continue;
            }
            let wait = if initial {
                self.startup_payload(now).is_some()
            } else {
                !active.lanes(now).any(|id| self.lanes.ceiling(id).is_some())
            };
            if wait {
                self.queue.push_back(data);
            } else {
                stats.oversize += 1;
            }
        }
        self.hedge.flush(
            &mut self.lanes,
            &mut self.selection.active,
            codec,
            false,
            now,
            stats,
        )?;
        Ok(())
    }

    fn poll_lanes(
        &mut self,
        config: &ClientConfig,
        codec: &Codec,
        local: &UdpSocket,
        stats: &mut Counters,
        now: Instant,
    ) -> Result<()> {
        let active = self.active(now);
        let mut refresh = false;
        for lane in &mut self.lanes {
            lane.metrics.age(now);
        }
        for packet in net::incoming(self.lanes.iter().map(|l| &l.socket), stats)? {
            let lane = &mut self.lanes[packet.index];
            let data = &packet.data;
            let len = data.len();
            if lane.relay.receive(data, now) {
                continue;
            }
            match codec.decode(data, true) {
                Decoded::Message(m) => {
                    stats.control_in += 1;
                    if m.session != self.membership.id || m.lane != lane.id {
                        continue;
                    }
                    if !self.selection.response(lane, &m, config, now) {
                        let was_impaired = lane.metrics.impaired();
                        let previous = lane.mtu.verified;
                        let Some(up) = lane.response(&m, len, config, now, &mut self.membership)
                        else {
                            continue;
                        };
                        if self.selection.acknowledge(&m, now) {
                            stats.pong_selections += 1;
                        }
                        self.selection.active.feedback(lane.id, up, now);
                        refresh |= !was_impaired
                            && lane.metrics.impaired()
                            && self.selection.active.lanes(now).any(|id| id == lane.id);
                        // Confirm a larger Pong before the first large reply.
                        if previous > 0
                            && lane.mtu.verified > previous
                            && self.selection.primary(lane.id)
                        {
                            lane.next = now;
                        }
                    }
                }
                Decoded::Invalid => {}
                Decoded::Unauthenticated if len > config.budget => stats.oversize += 1,
                _ if !lane.can_receive(now) => {}
                Decoded::Timing(m) => self.selection.active.observe(
                    m,
                    self.membership.id,
                    lane.id,
                    packet.arrival_us(),
                    now,
                    stats,
                ),
                Decoded::Index(m) => {
                    let order = &mut self.hedge.order;
                    if let Some(p) = self
                        .selection
                        .pending
                        .as_ref()
                        .filter(|p| p.request.is_some() && p.generation == m.generation)
                    {
                        order.index_for(m, self.membership.id, p.generation, &p.routes);
                    } else {
                        order.index(m, self.membership.id, &self.selection.active);
                    }
                }
                Decoded::Receipt(ack) => {
                    lane.delivery
                        .receipt(lane.token, lane.id, &ack, &mut self.hedge, stats);
                }
                Decoded::Unauthenticated => {
                    let delivery = &mut lane.delivery;
                    if config.deduplicate
                        && delivery.duplicate(
                            &lane.token,
                            data,
                            now,
                            &mut self.dedup,
                            self.hedge
                                .order
                                .needs_receipt(&self.membership.id, data, now),
                            stats,
                        )
                    {
                        continue;
                    }
                    let Some(app) = self.app else { continue };
                    let schedule = &mut self.selection.active;
                    schedule.sample(lane.id, packet.arrival_us(), len, now);
                    if config.deduplicate && self.hedge.order.active(schedule) {
                        self.last_data = now;
                        self.hedge.order.receive(
                            schedule,
                            self.membership.id,
                            lane.id,
                            packet.data,
                            now,
                        );
                        continue;
                    }
                    match local.send_to(data, app) {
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
        if let Some(app) = self.app {
            self.hedge
                .order
                .drain(&self.selection.active, now, stats, |data| {
                    local.send_to(data, app)
                });
        }
        for lane in &mut self.lanes {
            if let Some(packet) = lane.relay.poll(now) {
                stats.errors += u64::from(lane.socket.send(&packet).is_err());
            }
            if !lane.relay.authorized(now) {
                continue;
            }
            let selected = self.selection.primary(lane.id);
            if lane.eligible() {
                lane.delivery
                    .receipts
                    .send_due(lane.token, now, codec, false, stats, |p| {
                        lane.socket.send(p)
                    })?;
            }
            lane.tick(
                &self.membership,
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
                if lane.expires.is_some() && lane.request.is_none() {
                    lane.next = lane.next.min(now + Duration::from_millis(100));
                }
            }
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
        let mut candidates = Vec::with_capacity(self.lanes.len());
        let mut qualified = [false; MAX_GROUPS];
        for lane in self.lanes.iter().filter(|l| l.eligible()) {
            let group = config.entry_groups[lane.entry];
            let draining = lane.relay.drain_until.is_some();
            qualified[group as usize] |= !draining && lane.metrics.samples >= 3;
            candidates.push(Candidate {
                group,
                lane: lane.id,
                metrics: &lane.metrics,
                ceiling: lane.mtu.verified as u16,
                draining,
            });
        }
        candidates.retain(|c| !c.draining || !qualified[c.group as usize]);
        // Both directions share this schedule. A small uplink does not imply
        // that the next downstream datagram will also be small.
        let startup = self.startup_payload(now);
        let required = config
            .prefer_full_mtu
            .then_some(config.budget as u16)
            .into_iter()
            .chain(startup)
            .find(|size| candidates.iter().any(|c| c.ceiling >= *size));
        if let Some(size) = required {
            candidates.retain(|c| c.ceiling >= size);
        }
        self.scheduler.timed = config.deduplicate
            && candidates.iter().all(|c| {
                self.lanes
                    .iter()
                    .any(|l| l.id == c.lane && l.delivery.receipts.path.is_some())
            });
        let primary = self.scheduler.choose(
            &candidates,
            config.max_active_groups.unwrap_or(MAX_GROUPS),
            now,
        );
        let fast = now < self.refresh_until || startup.is_some();
        if let Some(p) = self
            .selection
            .propose(primary, &mut self.lanes, required, now)
        {
            net::log(
                serde_json::json!({"event":"schedule","session":self.membership.id,"generation":p.generation,
                "groups":p.routes,
                "group_names":p.routes.iter().filter_map(|r|config.groups.get(r.0 as usize).map(|g|&g.name)).collect::<Vec<_>>(),
                "excluded":self.scheduler.exclusions.iter().filter_map(|(id,reason)|config.groups.get(*id as usize).map(|g|(&g.name,reason))).collect::<Vec<_>>()}),
            );
        }
        let Some(p) = &mut self.selection.pending else {
            return;
        };
        // Retry immediately once if the last acknowledged path failed in flight.
        let has_route = self
            .selection
            .active
            .lanes(now)
            .any(|id| self.lanes.ceiling(id).is_some());
        if !has_route && p.request.as_ref().is_some_and(|r| r.had_route) {
            p.request = None;
        }
        let Some(lane) = p.sender(&mut self.lanes, now, fast) else {
            return;
        };
        let mut m = lane.message(Kind::Select, self.membership.id, config.budget);
        m.generation = p.generation;
        m.schedule = p.routes.clone();
        if lane.send(codec, &m, CONTROL_BUDGET, stats) {
            p.request = Some(SelectionRequest {
                lane: lane.id,
                seq: m.seq,
                sent: now,
                had_route: has_route,
            });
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
    config.resolve(&resolver.addresses);
    let local = net::socket(config.listen)?;
    let mut sessions = vec![Session::new(&config, None)];
    let mut stats = Counters::default();
    let mut report = Instant::now();
    let mut buffer = [0u8; 65535];
    net::log(serde_json::json!({"event":"start","role":"client","budget":config.budget}));
    while !crate::stopping() {
        if resolver.poll() {
            config.resolve(&resolver.addresses);
        }
        sessions.retain(|s| s.app.is_none() || s.last_data.elapsed() < Duration::from_secs(120));
        if sessions.len() < 16 && !sessions.iter().any(|s| s.app.is_none()) {
            sessions.push(Session::new(&config, None));
        }
        for _ in 0..64 {
            let Some((len, app)) = stats.received(local.recv_from(&mut buffer)) else {
                break;
            };
            if len > config.budget {
                stats.oversize += 1;
                continue;
            }
            let session = if let Some(s) = sessions.iter_mut().find(|s| s.app == Some(app)) {
                s
            } else if let Some(warm) = sessions.iter_mut().find(|s| s.app.is_none()) {
                net::log(
                    serde_json::json!({"event":"claim","session":warm.membership.id,"app":app}),
                );
                warm.app = Some(app);
                for lane in &mut warm.lanes {
                    lane.next = Instant::now();
                }
                warm
            } else if sessions.len() < 16 {
                sessions.push(Session::new(&config, Some(app)));
                sessions.last_mut().unwrap()
            } else {
                stats.queue_drops += 1;
                continue;
            };
            session.enqueue(&buffer[..len], &mut stats);
        }
        for session in &mut sessions {
            session.tick(&config, &codec, &local, &mut stats)?;
        }
        if report.elapsed() >= Duration::from_secs(5) {
            net::health(serde_json::json!({"role":"client", "counters":stats,
                "sessions":sessions.iter().map(|s| serde_json::json!({
                    "generation":s.selection.active.generation,
                    "selected_groups":s.selection.active.routes.iter().map(|r| r.0).collect::<Vec<_>>(),
                    "outbound":s.selection.active.health(Instant::now()),
                    "delivery":s.lanes.iter().filter(|l|l.counts != [[0;2];2]).map(|l|serde_json::json!({
                        "group":config.entry_groups[l.entry],"lane":l.id,"up":l.counts[0],"down":l.counts[1],
                        "data_loss":l.metrics.data_loss,"late_ms":l.metrics.late_ms
                    })).collect::<Vec<_>>(),
                    "active_lanes":s.selection.active.lanes(Instant::now()).count(),
                    "effective_mtu":s.selection.active.routes.iter().map(|r| s.lanes.ceiling(r.1).unwrap_or(0)).min().unwrap_or(0)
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
        config.resolve(&[crate::resolver::bounded_addresses(vec![
            "192.0.2.1:443".parse().unwrap(),
            "192.0.2.2:443".parse().unwrap(),
            "[2001:db8::1]:443".parse().unwrap(),
        ])]);
        let targets = &config.targets;
        assert_eq!(targets.len(), 2);
        assert!(targets.iter().any(|(_, a)| a.is_ipv4()));
        assert!(
            targets.iter().any(|(_, a)| a.is_ipv6()),
            "second A excluded usable AAAA"
        );
    }
    #[test]
    fn idle_pool_keeps_the_acknowledged_lane_while_a_switch_is_pending() {
        let (config, _, remote) = fixture();
        let mut s = Session::new(&config, None);
        let old = s.lanes[0].id;
        assert!(s.add_lane(0, remote.local_addr().unwrap(), &config));
        let new = s.lanes[1].id;
        let now = Instant::now();
        let route = |id| vec![(0, id)];
        assert!(s.selection.active.apply(1, &route(old), now));
        s.selection
            .propose(route(new), &mut s.lanes, None, now)
            .unwrap();
        s.pool(&config, now).unwrap();
        assert_eq!(s.lanes.len(), 1);
        assert_eq!(s.lanes[0].id, old);
        assert!(s.membership.retired.contains_key(&new));
    }

    #[test]
    fn added_aaaa_replaces_extra_source_port_at_entry_ceiling() {
        let (mut config, _, remote) = fixture();
        let mut session = Session::new(&config, Some(config.listen));
        session.add_lane(0, remote.local_addr().unwrap(), &config);
        assert_eq!(session.lanes.len(), 2);
        let old_primary = session.lanes[0].id;
        session
            .selection
            .active
            .apply(1, &vec![(0, old_primary)], Instant::now());
        let ipv6 = UdpSocket::bind("[::1]:0").unwrap();
        config.resolve(&[vec![
            remote.local_addr().unwrap(),
            ipv6.local_addr().unwrap(),
        ]]);
        let now = session.grow_at;
        session.pool(&config, now).unwrap();
        let new = session
            .lanes
            .iter()
            .find(|l| l.remote == ipv6.local_addr().unwrap())
            .expect("extra source port blocked new AAAA");
        assert_eq!(new.metrics.samples, 0);
        assert!(new.expires.is_none());
        assert!(session.lanes.iter().any(|l| l.id == old_primary));
        assert!(session.lanes.len() + session.membership.retired.len() <= 32);
    }

    #[test]
    fn lost_sources_retire_with_fresh_identity_and_reserved_capacity() {
        let (mut config, _, remote) = fixture();
        config.entry_groups = (0..24).map(|i| (i / 3) as u8).collect();
        config.resolve(&vec![vec![remote.local_addr().unwrap()]; 24]);
        config.max_lanes_per_entry = 1;
        let mut session = Session::new(&config, Some(config.listen));
        let session_id = session.membership.id;
        let old_ids: Vec<_> = session.lanes.iter().map(|l| l.id).collect();
        for lane in &mut session.lanes {
            // Linux permits this loopback bind, but getifaddrs has no such address.
            lane.socket = net::socket("127.0.0.2:0".parse().unwrap()).unwrap();
            lane.socket.connect(lane.remote).unwrap();
            lane.token = [9; 16];
            lane.expires = Some(Instant::now() + Duration::from_secs(60));
            lane.metrics.samples = 4;
            lane.mtu.verified = 1400;
        }
        let now = session.grow_at;
        session.pool(&config, now).unwrap();
        assert_eq!(session.membership.retired.len(), 24);
        for second in 1..10 {
            session
                .pool(&config, now + Duration::from_secs(second))
                .unwrap();
        }
        assert_eq!(session.membership.id, session_id);
        assert_eq!(session.lanes.len(), 8);
        assert_eq!(session.lanes.len() + session.membership.retired.len(), 32);
        for lane in &session.lanes {
            assert!(!old_ids.contains(&lane.id));
            assert_eq!(lane.token, [0; 16]);
            assert_eq!(lane.metrics.samples, 0);
            assert_eq!(lane.mtu.verified, 0);
            assert!(lane.expires.is_none());
        }
    }

    #[test]
    fn only_a_matching_pong_releases_retired_ports() {
        let (config, codec, remote) = fixture();
        let mut s = Session::new(&config, None);
        let now = Instant::now();
        let mut stats = Counters::default();
        let local = net::socket(config.listen).unwrap();
        qualify(&mut s.lanes[0], &config, &codec, &remote, now);
        let mut ports = vec![];
        for _ in 0..2 {
            let old = Lane::new(0, config.targets[0].1, &config.relay_key).unwrap();
            ports.push(old.socket.local_addr().unwrap());
            s.membership.retire(old, now);
        }
        s.lanes[0].next = now;
        s.poll_lanes(&config, &codec, &local, &mut stats, now)
            .unwrap();
        let (mut pong, addr) = received(&remote, &codec);
        assert_eq!(pong.kind, Kind::Probe);
        assert_eq!(pong.retire.len(), 2);
        assert!(pong
            .retire
            .iter()
            .all(|id| s.membership.retired.contains_key(id)));
        pong.kind = Kind::Pong;
        let seq = pong.seq;
        for n in [seq - 1, seq] {
            pong.seq = n;
            remote
                .send_to(&codec.seal(&pong, true, pong.budget).unwrap(), addr)
                .unwrap();
            s.poll_lanes(&config, &codec, &local, &mut stats, now)
                .unwrap();
            for &port in &ports {
                assert_eq!(UdpSocket::bind(port).is_ok(), n == seq);
            }
        }
    }

    #[test]
    fn full_pool_replacement_counts_lost_retirement_until_lease_expiry() {
        let (mut config, codec, remote) = fixture();
        config.entry_groups = (0..24).map(|i| (i / 3) as u8).collect();
        config.resolve(&vec![vec![remote.local_addr().unwrap()]; 24]);
        let mut session = Session::new(&config, Some(config.listen));
        let replacement = UdpSocket::bind("127.0.0.1:0").unwrap();
        config.resolve(&vec![vec![replacement.local_addr().unwrap()]; 24]);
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
                .filter(|l| l.relay.drain_until.is_none())
                .count(),
            8
        );
        assert!(!session.add_lane(0, replacement.local_addr().unwrap(), &config));
        session
            .pool(&config, now + Duration::from_secs(61))
            .unwrap();
        assert_eq!(session.membership.retired.len(), 24);
        let local = net::socket(config.listen).unwrap();
        session.grow_at = Instant::now() + Duration::from_secs(600);
        session
            .tick(&config, &codec, &local, &mut Counters::default())
            .unwrap();
        // No retirement reply arrives. Those binding slots remain reserved.
        assert_eq!(session.membership.retired.len(), 24);
        assert!(!session.add_lane(0, replacement.local_addr().unwrap(), &config));
        for (_, until) in session.membership.retired.values_mut() {
            *until = Instant::now();
        }
        session
            .tick(&config, &codec, &local, &mut Counters::default())
            .unwrap();
        assert!(session.membership.retired.is_empty());
        assert!(session.add_lane(0, replacement.local_addr().unwrap(), &config));
    }
    #[test]
    fn many_dns_answers_cover_all_groups_and_both_families() {
        let (mut config, _, _) = fixture();
        config.max_lanes_per_entry = 24;
        let answers: Vec<_> = (0..8)
            .map(|i| {
                vec![
                    format!("192.0.2.{}:443", i + 1).parse().unwrap(),
                    format!("[2001:db8::{}]:443", i + 1).parse().unwrap(),
                ]
            })
            .collect();
        config.entry_groups = (0..8).collect();
        config.resolve(&answers);
        let targets = &config.targets;
        assert_eq!(targets.len(), 16);
        for group in 0..8 {
            assert_eq!(targets.iter().filter(|(e, _)| *e == group).count(), 2);
        }
        assert_eq!(targets.iter().filter(|(_, a)| a.is_ipv4()).count(), 8);
    }

    #[test]
    fn removed_address_keeps_working_lane_until_absolute_drain() {
        let (mut config, _, remote) = fixture();
        let mut session = Session::new(&config, Some(config.listen));
        let old = session.lanes[0].id;
        let now = session.grow_at;
        session.lanes[0].metrics.samples = 9;
        session.lanes[0].expires = Some(now + Duration::from_secs(100));
        let replacement = UdpSocket::bind("127.0.0.1:0").unwrap();
        config.resolve(&[vec![replacement.local_addr().unwrap()]]);
        session.pool(&config, now).unwrap();
        assert!(session.lanes.iter().any(|l| l.id == old));
        assert!(session.lanes.iter().any(|l| l.socket.peer_addr().unwrap()
            == replacement.local_addr().unwrap()
            && l.metrics.samples == 0
            && l.expires.is_none()));
        session
            .pool(&config, now + Duration::from_secs(61))
            .unwrap();
        assert!(!session.lanes.iter().any(|l| l.id == old));
        drop(remote);
    }

    // Start with one acknowledged lane and capture the real Select for its replacement.
    fn pending_switch(
        session: &mut Session,
        config: &ClientConfig,
        codec: &Codec,
        remote: &UdpSocket,
        now: Instant,
    ) -> Control {
        assert!(session.add_lane(0, config.targets[0].1, config));
        for lane in &mut session.lanes {
            qualify(lane, config, codec, remote, now);
            lane.metrics.samples = 3;
        }
        session.lanes[0].metrics.rtt_ms = 100.0;
        let old = session.lanes[0].id;
        let new = session.lanes[1].id;
        assert!(session.selection.active.apply(1, &vec![(0, old)], now));
        session.update_schedule(config, codec, &mut Counters::default(), now);
        for lane in &mut session.lanes {
            lane.next = now + Duration::from_secs(20);
        }
        let (select, _) = received(remote, codec);
        assert_eq!(select.kind, Kind::Select);
        assert_eq!(select.lane, new);
        assert_eq!(select.generation, 2);
        assert_eq!(select.schedule, vec![(0, new)]);
        select
    }

    #[test]
    fn downlink_table_before_selected_does_not_authorize_uplink() {
        let (config, codec, remote) = fixture();
        let local = net::socket(config.listen).unwrap();
        let app = net::socket(config.listen).unwrap();
        let mut session = Session::new(&config, Some(app.local_addr().unwrap()));
        let mut stats = Counters::default();
        let now = Instant::now();
        let mut select = pending_switch(&mut session, &config, &codec, &remote, now);
        let peer = session.lanes[1].socket.local_addr().unwrap();
        let mut table = crate::protocol::Index::new(session.membership.id, 2, 1);
        for n in 1..=4 {
            table.push(0, &[n]);
        }
        remote
            .send_to(&codec.index(&table, true).unwrap(), peer)
            .unwrap();
        for n in [2, 1, 3] {
            remote.send_to(&[n], peer).unwrap();
        }
        session
            .poll_lanes(&config, &codec, &local, &mut stats, now)
            .unwrap();
        assert_eq!(session.selection.active.generation, 1);
        assert!(session.selection.pending.is_some());
        select.kind = Kind::Selected;
        remote
            .send_to(&codec.seal(&select, true, CONTROL_BUDGET).unwrap(), peer)
            .unwrap();
        remote.send_to(&[4], peer).unwrap();
        session
            .poll_lanes(&config, &codec, &local, &mut stats, now)
            .unwrap();
        assert_eq!(session.selection.active.generation, 2);
        for n in 1..=4 {
            let mut data = [0; 2];
            assert_eq!(app.recv(&mut data).unwrap(), 1);
            assert_eq!(data[0], n);
        }
        assert_eq!(stats.order_timeouts, 0);
    }

    #[test]
    fn only_a_fresh_pong_with_the_applied_schedule_recovers_a_lost_ack() {
        let (config, codec, remote) = fixture();
        let local = net::socket(config.listen).unwrap();
        let mut session = Session::new(&config, None);
        let mut stats = Counters::default();
        let now = Instant::now();
        let select = pending_switch(&mut session, &config, &codec, &remote, now);
        // The old lane can still reach the landing after the new lane loses Selected.
        for attempt in 0..3 {
            session.lanes[0].next = now;
            session
                .poll_lanes(&config, &codec, &local, &mut stats, now)
                .unwrap();
            let (mut pong, peer) = received(&remote, &codec);
            assert_eq!(pong.kind, Kind::Probe);
            pong.kind = Kind::Pong;
            pong.generation = select.generation;
            pong.schedule = select.schedule.clone();
            let send = |reply: &Control, size| {
                remote
                    .send_to(&codec.seal(reply, true, size).unwrap(), peer)
                    .unwrap();
            };
            if attempt == 0 {
                pong.generation -= 1;
            } else if attempt == 1 {
                pong.schedule = session.selection.active.routes.clone();
            } else {
                let mut stale = pong.clone();
                stale.seq -= 1;
                send(&stale, pong.budget);
                stale.seq = pong.seq;
                stale.token[0] ^= 1;
                send(&stale, pong.budget);
                send(&pong, pong.budget - 1);
                session
                    .poll_lanes(&config, &codec, &local, &mut stats, now)
                    .unwrap();
                assert!(session.lanes[0].request.is_some());
                assert_eq!(session.selection.active.generation, 1);
            }
            send(&pong, pong.budget);
            session
                .poll_lanes(&config, &codec, &local, &mut stats, now)
                .unwrap();
            assert_eq!(session.lanes[0].pong, pong.seq);
            assert_eq!(
                session.selection.active.generation,
                if attempt == 2 { 2 } else { 1 }
            );
        }
        assert_eq!(session.selection.active.routes, select.schedule);
        assert!(session.selection.pending.is_none());
        assert_eq!(stats.pong_selections, 1);
    }

    #[test]
    fn lost_ack_with_invalid_overlap_recovers_through_healthy_primary() {
        for reauthenticated in [true, false] {
            let (config, codec, remote) = fixture();
            let local = net::socket(config.listen).unwrap();
            let mut session = Session::new(&config, Some(config.listen));
            let mut stats = Counters::default();
            let now = Instant::now();
            let mut lost_ack = pending_switch(&mut session, &config, &codec, &remote, now);
            let new = session.lanes[1].id;
            let mut landing = ScheduleState::default();
            assert!(landing.apply(1, &session.selection.active.routes, now));
            assert!(landing.apply(2, &lost_ack.schedule, now));
            lost_ack.kind = Kind::Selected;
            // The landing applied generation 2, but its ACK never reached the client.
            if reauthenticated {
                session.lanes[0].reset([9; 16], now);
                assert!(session.lanes[0].expires.is_none());
                session.lanes[0].next = now + Duration::from_secs(20);
            } else {
                session.lanes[0].expires = Some(now - Duration::from_millis(1));
            }
            session.enqueue(b"healthy primary resumes", &mut stats);
            session.tick(&config, &codec, &local, &mut stats).unwrap();
            assert_eq!(
                session.selection.pending.as_ref().unwrap().generation,
                2,
                "losing the old lane must not invalidate the new primary"
            );
            assert_eq!(session.queue.len(), 1, "data bypassed the new ACK");
            let (mut ack, peer) = received(&remote, &codec);
            assert_eq!(ack.kind, Kind::Select);
            assert_eq!(ack.schedule, vec![(0, new)]);
            assert!(landing.apply(ack.generation, &ack.schedule, now));
            session.tick(&config, &codec, &local, &mut stats).unwrap();
            assert!(remote.recv(&mut [0; 1452]).is_err(), "retry loop");
            ack.kind = Kind::Selected;
            remote
                .send_to(&codec.seal(&ack, true, CONTROL_BUDGET).unwrap(), peer)
                .unwrap();
            session.tick(&config, &codec, &local, &mut stats).unwrap();
            assert_eq!(session.selection.active.generation, 2);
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
                session.selection.active.generation, 2,
                "late ACK rolled back recovery"
            );
        }
    }

    #[test]
    fn matching_ack_starts_client_overlap_once_and_deduplicates_return_copies() {
        let (config, codec, remote) = fixture();
        let app = UdpSocket::bind("127.0.0.1:0").unwrap();
        app.set_nonblocking(true).unwrap();
        let local = net::socket(config.listen).unwrap();
        let mut session = Session::new(&config, Some(app.local_addr().unwrap()));
        let mut stats = Counters::default();
        let now = Instant::now();
        let mut ack = pending_switch(&mut session, &config, &codec, &remote, now);
        delay_selection(&mut session, 1500);
        ack.kind = Kind::Selected;
        let wire = codec.seal(&ack, true, CONTROL_BUDGET).unwrap();
        remote
            .send_to(&wire, session.lanes[1].socket.local_addr().unwrap())
            .unwrap();
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        assert_eq!(session.selection.active.generation, 2);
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
        assert_eq!(session.selection.active.generation, 2);
    }

    #[test]
    fn promoted_candidate_probes_immediately_instead_of_waiting_idle_interval() {
        let (config, codec, remote) = fixture();
        let mut session = Session::new(&config, Some(config.listen));
        let now = Instant::now();
        let local = net::socket(config.listen).unwrap();
        let mut stats = Counters::default();
        qualify(&mut session.lanes[0], &config, &codec, &remote, now);
        let old = session.lanes[0].id;
        session.add_lane(0, config.targets[0].1, &config);
        qualify(&mut session.lanes[1], &config, &codec, &remote, now);
        session.lanes[0].expires = None;
        session.lanes[1].metrics.samples = 3;
        session.lanes[1].next = now + Duration::from_secs(20);
        session.selection.active.apply(1, &vec![(0, old)], now);
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        assert!(
            session.lanes[1].next <= Instant::now(),
            "promoted candidate kept idle probe deadline"
        );
    }

    #[test]
    fn steady_pool_keeps_its_ports_and_eight_spare_slots() {
        let (mut config, _, remote) = fixture();
        config.entry_groups = (0..24).map(|i| (i / 3) as u8).collect();
        config.resolve(&vec![vec![remote.local_addr().unwrap()]; 24]);
        config.max_lanes_per_entry = 24;
        let mut session = Session::new(&config, Some(config.listen));
        assert_eq!(session.lanes.len(), 24);
        let now = session.grow_at;
        session.pool(&config, now).unwrap();
        assert_eq!(session.lanes.len(), 24);
        let ids = |s: &Session| s.lanes.iter().map(|l| l.id).collect::<Vec<_>>();
        let first = ids(&session);
        for second in [30, 60, 90, 120] {
            session.last_data = now + Duration::from_secs(second);
            session.pool(&config, session.last_data).unwrap();
            assert_eq!(ids(&session), first);
            assert!(session.membership.retired.is_empty());
        }
    }

    #[test]
    fn authenticated_stale_ack_cannot_override_new_schedule_or_restart_overlap() {
        let (config, codec, remote) = fixture();
        let mut session = Session::new(&config, None);
        let local = net::socket(config.listen).unwrap();
        let mut stats = Counters::default();
        let now = Instant::now();
        qualify(&mut session.lanes[0], &config, &codec, &remote, now);
        let id = session.lanes[0].id;
        assert!(session.selection.active.apply(1, &vec![(0, id)], now));
        session.selection.pending = Some(Proposal {
            generation: 3,
            routes: vec![(0, id)],
            request: Some(SelectionRequest {
                lane: id,
                seq: 50,
                sent: now,
                had_route: true,
            }),
        });
        let mut ack = Control::new(Kind::Selected, session.membership.id, id, 50);
        ack.token = session.lanes[0].token;
        ack.generation = 2;
        ack.schedule = session.selection.desired().clone();
        remote
            .send_to(
                &codec.seal(&ack, true, CONTROL_BUDGET).unwrap(),
                session.lanes[0].socket.local_addr().unwrap(),
            )
            .unwrap();
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        assert_eq!(session.selection.active.generation, 1);
        ack.generation = 3;
        let wire = codec.seal(&ack, true, CONTROL_BUDGET).unwrap();
        remote
            .send_to(&wire, session.lanes[0].socket.local_addr().unwrap())
            .unwrap();
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        assert_eq!(session.selection.active.generation, 3);
        remote
            .send_to(&wire, session.lanes[0].socket.local_addr().unwrap())
            .unwrap();
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        assert!(session.selection.pending.is_none());
        assert_eq!(session.selection.active.generation, 3);
    }

    #[test]
    fn lane_authenticates_with_relay_before_landing_handshake() {
        let (config, codec, remote) = fixture();
        let mut session = Session::new(&config, None);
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
            relay_key_file: "/test/relay-key".into(),
            relay_key: [3; 32],
            listen: "127.0.0.1:0".parse().unwrap(),
            targets: vec![(0, remote.local_addr().unwrap())],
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

    impl Lane {
        fn advance(
            &mut self,
            config: &ClientConfig,
            codec: &Codec,
            active: bool,
            now: Instant,
            stats: &mut Counters,
        ) {
            self.tick(&Membership::default(), config, codec, active, now, stats);
        }
    }

    fn answer(lane: &mut Lane, kind: Kind, config: &ClientConfig, now: Instant) {
        let mut reply = Control::new(kind, [3; 16], lane.id, lane.request.as_ref().unwrap().seq);
        reply.token = if kind == Kind::Challenge {
            [8; 16]
        } else {
            lane.token
        };
        let size = lane.request.as_ref().unwrap().size;
        reply.budget = if reply.kind == Kind::Pong {
            size
        } else {
            config.budget
        };
        reply.observed = Some(lane.socket.local_addr().unwrap().to_string());
        lane.response(&reply, size, config, now, &mut Membership::default());
    }

    fn qualify(
        lane: &mut Lane,
        config: &ClientConfig,
        codec: &Codec,
        remote: &UdpSocket,
        now: Instant,
    ) {
        let mut relay = crate::relay_protocol::RelayServer::new(&config.relay_key);
        lane.relay.refresh(now);
        for _ in 0..2 {
            let packet = lane.relay.poll(now).unwrap();
            let (reply, _) = relay
                .handle(&packet, lane.socket.local_addr().unwrap(), now)
                .unwrap();
            assert!(lane.relay.receive(&reply, now));
        }
        let mut stats = Counters::default();
        lane.next = now;
        lane.advance(config, codec, false, now, &mut stats);
        assert_eq!(received(remote, codec).0.kind, Kind::Probe);
        answer(lane, Kind::Challenge, config, now);
        assert!(!lane.eligible());
        lane.advance(config, codec, false, now, &mut stats);
        let probe = received(remote, codec).0;
        assert_eq!(probe.kind, Kind::Probe);
        assert_eq!(probe.token, [8; 16]);
        assert_eq!(probe.budget, CONTROL_BUDGET);
        answer(lane, Kind::Pong, config, now + Duration::from_millis(5));
        assert!(lane.eligible());
        lane.next = now + Duration::from_millis(10);
        lane.advance(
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
        let mut lane = Lane::new(0, config.targets[0].1, &config.relay_key).unwrap();
        qualify(&mut lane, &config, &codec, &remote, now);
        let previous_pong = lane.pong;
        let mut stats = Counters::default();
        lane.mtu.large_next = true;
        lane.next = now + Duration::from_secs(1);
        lane.advance(
            &config,
            &codec,
            true,
            now + Duration::from_secs(1),
            &mut stats,
        );
        assert_eq!(received(&remote, &codec).0.budget, 1400);
        lane.advance(
            &config,
            &codec,
            true,
            now + Duration::from_secs(2),
            &mut stats,
        );
        assert_eq!(lane.metrics.misses, 0);
        assert!(lane.eligible());
        assert_eq!(lane.mtu.verified, 1400);
        assert_eq!(lane.mtu.failed, None);
        assert_eq!(lane.pong, previous_pong, "lost Pong acquired a receipt");
        lane.next = now + Duration::from_secs(3);
        lane.advance(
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
    fn large_timeouts_bound_experiments_without_withdrawing_a_verified_ceiling() {
        let now = Instant::now();
        let mut mtu = PathMtu::new();
        mtu.success(1316, now);
        mtu.timeout(1358);
        assert_eq!(mtu.verified, 1316);
        assert_eq!(mtu.failed, Some(1358));
        assert_eq!(mtu.size(1400, now), 1232);
        mtu.success(1232, now);
        assert_eq!(mtu.upper, 1357);
        assert_eq!(mtu.size(1400, now), 1337);
        assert_eq!(mtu.failed, None);
    }

    #[test]
    fn loss_at_both_sizes_does_not_withdraw_the_verified_ceiling() {
        let now = Instant::now();
        let mut mtu = PathMtu::new();
        mtu.success(1400, now);
        for _ in 0..3 {
            mtu.timeout(1400);
            assert_eq!(mtu.verified, 1400);
            mtu.success(1232, now);
            assert_eq!(mtu.size(1400, now), 1400);
        }
        for _ in 0..8 {
            mtu.timeout(1400);
            mtu.timeout(1232);
            mtu.success(1232, now);
            assert_eq!(mtu.verified, 1400);
        }
    }

    #[test]
    fn a_large_pong_clears_evidence_of_a_size_black_hole() {
        let now = Instant::now();
        let mut mtu = PathMtu::new();
        for _ in 0..2 {
            mtu.success(1400, now);
            for _ in 0..4 {
                mtu.success(1232, now);
                mtu.timeout(1400);
                assert_eq!(mtu.verified, 1400);
            }
        }
        mtu.success(1232, now);
        mtu.timeout(1400);
        assert_eq!(mtu.verified, 1232);
        mtu.success(1232, now);
        assert_eq!(mtu.upper, 1399);
        assert_eq!(mtu.size(1400, now), 1316);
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
        let mut lane = Lane::new(0, config.targets[0].1, &config.relay_key).unwrap();
        let now = Instant::now();
        let mut stats = Counters::default();
        lane.advance(&config, &codec, true, now, &mut stats);
        received(&remote, &codec);
        answer(&mut lane, Kind::Challenge, &config, now);
        lane.advance(&config, &codec, true, now, &mut stats);
        let (probe, _) = received(&remote, &codec);
        assert_eq!(probe.budget, 1232, "configured ceiling became first probe");
    }

    #[test]
    fn new_quic_connection_on_same_socket_gets_a_fresh_bounded_window() {
        let (config, _, _) = fixture();
        let mut session = Session::new(&config, Some(config.listen));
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
        let (config, codec, remote) = fixture();
        let local = net::socket(config.listen).unwrap();
        let mut s = Session::new(&config, Some(config.listen));
        let mut stats = Counters::default();
        let now = Instant::now();
        qualify(&mut s.lanes[0], &config, &codec, &remote, now);
        let id = s.lanes[0].id;
        s.lanes[0].next = now + Duration::from_secs(60);
        s.lanes[0].mtu.verified = CONTROL_BUDGET;
        s.selection.active.apply(1, &vec![(0, id)], now);
        let mut initial = vec![0; 1280];
        initial[..5].copy_from_slice(&[0xc0, 0, 0, 0, 1]);
        s.enqueue(&initial, &mut stats);
        s.enqueue(b"small", &mut stats);
        s.tick(&config, &codec, &local, &mut stats).unwrap();
        assert_eq!(stats.data_out, 1);
        assert_eq!(s.queue.front(), Some(&initial));
        s.lanes[0].mtu.verified = 1400;
        s.tick(&config, &codec, &local, &mut stats).unwrap();
        assert!(s.selection.pending.is_none());
        assert_eq!(stats.data_out, 2);
        assert!(s.queue.is_empty());
    }

    #[test]
    fn warm_pool_prefers_a_path_that_carries_the_payload_budget() {
        let (mut config, codec, remote) = fixture();
        config.prefer_full_mtu = true;
        config.targets.push((1, remote.local_addr().unwrap()));
        config.entry_groups.push(1);
        let local = net::socket(config.listen).unwrap();
        let mut s = Session::new(&config, None);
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
            s.selection.desired()[0].1,
            s.lanes[1].id,
            "warm pool selected an undersized path"
        );
        s.lanes[1].expires = None;
        s.tick(&config, &codec, &local, &mut stats).unwrap();
        assert_eq!(
            s.selection.desired()[0].1,
            s.lanes[0].id,
            "keep limited paths as fallback"
        );
    }

    #[test]
    fn initial_supersedes_a_pending_schedule_that_cannot_carry_it() {
        let (mut config, codec, remote) = fixture();
        config.targets.push((1, remote.local_addr().unwrap()));
        config.entry_groups.push(1);
        let local = net::socket(config.listen).unwrap();
        let mut s = Session::new(&config, Some(config.listen));
        let now = Instant::now();
        for l in &mut s.lanes {
            qualify(l, &config, &codec, &remote, now);
            l.next = now + Duration::from_secs(60);
        }
        s.lanes[0].mtu.verified = 1232;
        s.lanes[0].metrics.rtt_ms = 50.0;
        s.lanes[1].metrics.rtt_ms = 150.0;

        s.selection.pending = Some(Proposal {
            generation: 1,
            routes: vec![(0, s.lanes[0].id)],
            request: None,
        });
        let mut initial = vec![0; 1280];
        initial[..5].copy_from_slice(&[0xc0, 0, 0, 0, 1]);
        let mut stats = Counters::default();
        s.enqueue(&initial, &mut stats);
        s.tick(&config, &codec, &local, &mut stats).unwrap();
        assert_eq!(s.selection.desired()[0].1, s.lanes[1].id);
        assert_eq!(s.selection.pending.as_ref().unwrap().generation, 2);
        assert_eq!(stats.data_out, 0, "still requires selection ACK");
        s.initial.as_mut().unwrap().until = now;
        s.tick(&config, &codec, &local, &mut stats).unwrap();
        assert_eq!(stats.oversize, 1);
        assert!(s.queue.is_empty());
    }

    #[test]
    fn oversized_queue_head_does_not_block_a_fitting_datagram() {
        let (config, codec, remote) = fixture();
        let local = net::socket(config.listen).unwrap();
        let mut session = Session::new(&config, Some(config.listen));
        let mut stats = Counters::default();
        let now = Instant::now();
        qualify(&mut session.lanes[0], &config, &codec, &remote, now);
        session.lanes[0].next = now + Duration::from_secs(60);
        session.lanes[0].mtu.verified = CONTROL_BUDGET;
        session
            .selection
            .active
            .apply(1, &vec![(0, session.lanes[0].id)], now);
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
    fn lost_first_pong_retries_the_same_token_without_qualifying() {
        let (config, codec, remote) = fixture();
        let mut lane = Lane::new(0, config.targets[0].1, &config.relay_key).unwrap();
        let now = Instant::now();
        let mut stats = Counters::default();
        lane.next = now;
        lane.advance(&config, &codec, false, now, &mut stats);
        assert_eq!(received(&remote, &codec).0.token, [0; 16]);
        answer(&mut lane, Kind::Challenge, &config, now);
        lane.advance(&config, &codec, false, now, &mut stats);
        let proof = received(&remote, &codec).0;
        assert_eq!(proof.token, [8; 16]);
        lane.advance(
            &config,
            &codec,
            false,
            now + Duration::from_secs(4),
            &mut stats,
        );
        lane.advance(
            &config,
            &codec,
            false,
            now + Duration::from_secs(5),
            &mut stats,
        );
        let retry = received(&remote, &codec).0;
        assert_eq!(retry.token, proof.token);
        assert!(retry.seq > proof.seq);
        assert!(!lane.eligible());
    }

    #[test]
    fn probe_timeouts_stop_sending_but_keep_the_live_return_path() {
        let (config, codec, remote) = fixture();
        let app = net::socket(config.listen).unwrap();
        let local = net::socket(config.listen).unwrap();
        let mut session = Session::new(&config, Some(app.local_addr().unwrap()));
        let lane = &mut session.lanes[0];
        let mut now = Instant::now();
        qualify(lane, &config, &codec, &remote, now);
        let peer = lane.socket.local_addr().unwrap();
        let expires = lane.expires;
        let mut stats = Counters::default();
        for misses in 1..=3 {
            now += Duration::from_secs(2);
            lane.next = now;
            lane.advance(&config, &codec, true, now, &mut stats);
            assert_eq!(received(&remote, &codec).0.kind, Kind::Probe);
            lane.advance(
                &config,
                &codec,
                true,
                now + Duration::from_secs(1),
                &mut stats,
            );
            assert_eq!(lane.eligible(), misses < 3);
        }
        let timeout = now + Duration::from_secs(1);
        let hello = lane.relay.poll(timeout).unwrap();
        for _ in 0..2 {
            remote.send_to(b"fast copy", peer).unwrap();
        }
        session
            .poll_lanes(&config, &codec, &local, &mut stats, timeout)
            .unwrap();
        let mut buf = [0; 32];
        let len = app.recv(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"fast copy");
        assert_eq!(stats.duplicates, 1);
        let lane = &mut session.lanes[0];
        assert_eq!(lane.expires, expires);
        assert!(!lane.eligible());
        assert!(!lane.relay.authorized(timeout + Duration::from_secs(55)));

        let retry = timeout + Duration::from_millis(500);
        lane.advance(&config, &codec, true, retry, &mut stats);
        assert!(remote.recv(&mut buf).is_err(), "probe before Ready");
        let mut relay = crate::relay_protocol::RelayServer::new(&config.relay_key);
        let challenge = relay.handle(&hello, peer, retry).unwrap().0;
        lane.relay.receive(&challenge, retry);
        let confirm = lane.relay.poll(retry).unwrap();
        let ready = relay.handle(&confirm, peer, retry).unwrap().0;
        lane.relay.receive(&ready, retry);
        assert!(!lane.eligible());
        lane.advance(&config, &codec, true, retry, &mut stats);
        let probe = received(&remote, &codec).0;
        assert_eq!(probe.token, [8; 16]);
        assert_eq!(probe.budget, CONTROL_BUDGET);
        answer(lane, Kind::Pong, &config, retry + Duration::from_millis(50));
        assert!(lane.eligible());
        assert_eq!(lane.metrics.samples, 1);
        assert_eq!(lane.mtu.verified, CONTROL_BUDGET);
    }

    #[test]
    fn return_path_requires_both_leases_and_current_baseline() {
        let (config, codec, remote) = fixture();
        let mut lane = Lane::new(0, config.targets[0].1, &config.relay_key).unwrap();
        let now = Instant::now();
        qualify(&mut lane, &config, &codec, &remote, now);
        let deadline = now + Duration::from_secs(55);
        lane.relay.refresh(now + Duration::from_secs(10));
        assert!(!lane.can_receive(deadline));
        assert!(lane.can_receive(now));
        lane.expires = Some(now);
        assert!(!lane.can_receive(now));
        lane.expires = Some(deadline);
        lane.mtu.failure(CONTROL_BUDGET);
        assert!(!lane.can_receive(now));
        lane.mtu.success(CONTROL_BUDGET, now);
        assert!(lane.can_receive(now));
        lane.reset([9; 16], now);
        assert!(!lane.can_receive(now));
    }

    #[test]
    fn unmeasured_probe_send_failure_does_not_restart_handshake() {
        let (config, codec, remote) = fixture();
        let mut lane = Lane::new(0, config.targets[0].1, &config.relay_key).unwrap();
        let now = Instant::now();
        let mut stats = Counters::default();
        lane.advance(&config, &codec, true, now, &mut stats);
        received(&remote, &codec);
        answer(&mut lane, Kind::Challenge, &config, now);
        assert_eq!(lane.metrics.samples, 0);
        assert_eq!(
            unsafe { libc::shutdown(lane.socket.as_raw_fd(), libc::SHUT_WR) },
            0
        );
        for misses in 1..=6 {
            let at = now + Duration::from_secs(misses);
            lane.next = at;
            lane.advance(&config, &codec, true, at, &mut stats);
            assert_eq!(lane.metrics.misses, misses as u32);
            assert!(!lane.eligible());
            assert_eq!(lane.token, [8; 16]);
        }
        assert_eq!(stats.control_out, 1);
        assert_eq!(stats.errors, 6);
    }

    #[test]
    fn failed_probe_sends_make_a_lane_ineligible() {
        let (config, codec, remote) = fixture();
        let mut lane = Lane::new(0, config.targets[0].1, &config.relay_key).unwrap();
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
            lane.advance(&config, &codec, true, at, &mut stats);
        }
        assert_eq!(stats.errors, 3);
        assert_eq!(lane.metrics.misses, 3);
        assert!(!lane.eligible());
    }

    #[test]
    fn mismatched_budget_or_short_pong_never_qualifies_a_lane() {
        let (config, codec, remote) = fixture();
        let mut lane = Lane::new(0, config.targets[0].1, &config.relay_key).unwrap();
        let now = Instant::now();
        let mut stats = Counters::default();
        lane.next = now;
        lane.advance(&config, &codec, false, now, &mut stats);
        let (mut challenge, _) = received(&remote, &codec);
        challenge.kind = Kind::Challenge;
        challenge.token = [8; 16];
        challenge.budget = 1280;
        lane.response(
            &challenge,
            CONTROL_BUDGET,
            &config,
            now,
            &mut Membership::default(),
        );
        assert!(!lane.eligible());
        assert_eq!(lane.token, [0; 16]);
        assert_eq!(lane.next, now + Duration::from_secs(10));
        qualify(
            &mut lane,
            &config,
            &codec,
            &remote,
            now + Duration::from_secs(11),
        );
        lane.expires = None;
        lane.next = now + Duration::from_secs(12);
        lane.advance(
            &config,
            &codec,
            false,
            now + Duration::from_secs(12),
            &mut stats,
        );
        let (mut pong, _) = received(&remote, &codec);
        pong.kind = Kind::Pong;
        lane.response(
            &pong,
            1280,
            &config,
            now + Duration::from_secs(12),
            &mut Membership::default(),
        );
        assert!(!lane.eligible());
        assert!(lane.request.is_some());
        pong.budget = 1280;
        lane.response(
            &pong,
            1400,
            &config,
            now + Duration::from_secs(12),
            &mut Membership::default(),
        );
        assert!(!lane.eligible());
    }

    #[test]
    fn warm_session_waits_for_matching_selection_ack_before_active_data() {
        let (config, codec, remote) = fixture();
        let mut session = Session::new(&config, None);
        let local = net::socket(config.listen).unwrap();
        let mut stats = Counters::default();
        let now = Instant::now();
        qualify(&mut session.lanes[0], &config, &codec, &remote, now);
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        let (mut selected, lane_addr) = received(&remote, &codec);
        assert_eq!(selected.kind, Kind::Select);
        let lane_id = session.lanes[0].id;
        assert_eq!(selected.schedule[0].1, lane_id);
        assert!(session.selection.active.routes.is_empty());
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
        assert!(session.selection.active.routes.is_empty());
        assert_eq!(session.queue.len(), 1);
        selected.generation -= 1;
        remote
            .send_to(&codec.seal(&selected, true, 1400).unwrap(), lane_addr)
            .unwrap();
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        assert_eq!(session.selection.active.routes[0].1, lane_id);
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
            let mut session = Session::new(&config, None);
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
                session.lanes[0].tick(&session.membership, &config, &codec, false, now, &mut stats);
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
            let (mut pong, _) = received(&remote, &codec);
            assert_eq!(pong.kind, Kind::Probe);
            assert_eq!(pong.token, challenge.token);
            // The consumed Select cannot trigger confirmation again through a replay.
            remote.send_to(&packet, lane_addr).unwrap();
            session.tick(&config, &codec, &local, &mut stats).unwrap();
            assert_eq!(session.lanes[0].request.as_ref().unwrap().seq, pong.seq);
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

    fn delay_selection(session: &mut Session, ms: u64) {
        let proposal = session.selection.pending.as_mut().unwrap();
        proposal.request.as_mut().unwrap().sent -= Duration::from_millis(ms);
    }

    #[test]
    fn initial_accelerates_unconfirmed_warm_selection_without_bypassing_ack() {
        let (config, codec, remote) = fixture();
        let mut s = Session::new(&config, None);
        let local = net::socket(config.listen).unwrap();
        let mut stats = Counters::default();
        let now = Instant::now();
        qualify(&mut s.lanes[0], &config, &codec, &remote, now);
        s.lanes[0].metrics.rtt_ms = 200.0;
        s.lanes[0].next = now + Duration::from_secs(20);
        s.tick(&config, &codec, &local, &mut stats).unwrap();
        let (lost, _) = received(&remote, &codec);
        assert_eq!(lost.kind, Kind::Select);
        delay_selection(&mut s, 900);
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
        let mut session = Session::new(&config, None);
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
        delay_selection(&mut session, 350);
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        selected.kind = Kind::Selected;
        remote
            .send_to(&codec.seal(&selected, true, 1400).unwrap(), lane_addr)
            .unwrap();
        session.tick(&config, &codec, &local, &mut stats).unwrap();
        assert_eq!(session.selection.active.routes, selected.schedule);
        assert_eq!(session.selection.active.generation, selected.generation);
    }

    #[test]
    fn queue_drops_oldest_datagrams_at_64() {
        let (config, _, _remote) = fixture();
        let mut session = Session::new(&config, None);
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
        let healthy = config.targets[0].1;
        // An IPv6 link-local destination requires an interface scope.
        let unavailable = "[fe80::1]:443".parse().unwrap();
        assert!(net::connected(unavailable).is_err());
        config.targets = vec![(0, unavailable), (1, healthy)];
        config.entry_groups = vec![0, 1];
        let mut session = Session::new(&config, Some(config.listen));
        assert_eq!(session.lanes.len(), 1);
        assert_eq!(session.lanes[0].entry, 1);
        let now = session.grow_at;
        session.pool(&config, now).unwrap();
        assert_eq!(session.lanes.len(), 1);
        session.pool(&config, now + Duration::from_secs(1)).unwrap();
        assert_eq!(session.lanes.iter().filter(|l| l.entry == 1).count(), 2);
        config.targets[0].1 = healthy;
        session.pool(&config, now + Duration::from_secs(2)).unwrap();
        assert_eq!(session.lanes.iter().filter(|l| l.entry == 0).count(), 1);
    }

    #[test]
    fn runtime_socket_failure_allows_empty_idle_session_and_bounded_recovery() {
        let (mut config, _, _remote) = fixture();
        let healthy = config.targets[0].1;
        config.targets[0].1 = "[fe80::1]:443".parse().unwrap();
        let mut session = Session::new(&config, None);
        assert!(session.lanes.is_empty());
        let now = session.grow_at;
        session.pool(&config, now).unwrap();
        config.targets[0].1 = healthy;
        session.pool(&config, now).unwrap();
        assert!(session.lanes.is_empty());
        session.pool(&config, now + Duration::from_secs(1)).unwrap();
        assert_eq!(session.lanes.len(), 1);
        session.pool(&config, now + Duration::from_secs(2)).unwrap();
        assert_eq!(session.lanes.len(), 1);
    }

    #[test]
    fn runtime_socket_failure_preserves_draining_lane() {
        let (mut config, _, _remote) = fixture();
        config.max_lanes_per_entry = 1;
        let healthy = config.targets[0].1;
        let mut session = Session::new(&config, Some(config.listen));
        let old_id = session.lanes[0].id;
        let now = session.grow_at;
        config.targets[0].1 = "[fe80::1]:443".parse().unwrap();
        session.pool(&config, now).unwrap();
        assert_eq!(session.lanes.len(), 1);
        assert_eq!(session.lanes[0].id, old_id);
        config.targets[0].1 = healthy;
        session.last_data = now + Duration::from_secs(30);
        session
            .pool(&config, now + Duration::from_secs(30))
            .unwrap();
        assert_eq!(session.lanes.len(), 2);
        assert!(session
            .lanes
            .iter()
            .any(|l| l.id == old_id && l.relay.drain_until.is_some()));
        assert!(session
            .lanes
            .iter()
            .any(|l| l.id != old_id && l.metrics.samples == 0));
    }
}
