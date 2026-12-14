use crate::{
    dedup::Dedup,
    delivery::Delivery,
    hedge::{Hedge, Path, Paths},
    net::{self, Counters},
    policy::ScheduleState,
    protocol::{
        Codec, Control, Decoded, Kind, SessionId, CONTROL_BUDGET, MAX_BINDINGS_PER_SESSION,
    },
    ServerConfig,
};
use anyhow::Result;
use std::{
    collections::{hash_map::Entry, HashMap},
    net::{IpAddr, SocketAddr, UdpSocket},
    rc::Rc,
    time::{Duration, Instant},
};

type LaneKey = (SessionId, u64);
type Tuple = (usize, SocketAddr, net::Local);
const LEASE: Duration = Duration::from_secs(60);
struct Binding {
    tuple: Tuple,
    socket: Rc<UdpSocket>,
    token: [u8; 16],
    seq: u64,
    expires: Instant,
    ceiling: u16,
    probed: Option<(u64, u16)>,
    delivery: Delivery,
}
// Expired bindings leave the session before either direction forwards data.
impl Paths for HashMap<u64, Binding> {
    fn ceiling(&self, id: u64) -> Option<usize> {
        self.get(&id)
            .filter(|b| b.ceiling > 0)
            .map(|b| b.ceiling.into())
    }
    fn backups(&self) -> Vec<Path> {
        self.iter()
            .filter_map(|(&id, b)| b.repair_path(id))
            .collect()
    }
    fn transmit(
        &mut self,
        id: u64,
        data: &[u8],
        now: Instant,
        monitor: bool,
    ) -> std::io::Result<Option<(Path, u64)>> {
        let b = self.get_mut(&id).unwrap();
        net::send(&b.socket, data, b.tuple.1, b.tuple.2).inspect_err(|error| {
            if error.raw_os_error() == Some(libc::EMSGSIZE) {
                b.packet_too_large(data.len());
            }
        })?;
        if !monitor {
            return Ok(None);
        }
        let hash = b.delivery.sent(&b.token, data, now);
        Ok(b.repair_path(id).map(|path| (path, hash)))
    }
}
impl Binding {
    fn repair_path(&self, id: u64) -> Option<Path> {
        let plan = self.delivery.receipts.path?;
        (self.ceiling >= CONTROL_BUDGET as u16).then_some(Path {
            id,
            plan,
            ceiling: self.ceiling.into(),
        })
    }

    fn packet_too_large(&mut self, size: usize) {
        if size <= usize::from(self.ceiling) {
            self.ceiling = if size <= CONTROL_BUDGET {
                0
            } else {
                CONTROL_BUDGET as u16
            };
        }
        self.probed = None;
    }
}
struct Pending {
    token: [u8; 16],
    seq: u64,
    expires: Instant,
}
struct Session {
    upstream: UdpSocket,
    bindings: HashMap<u64, Binding>,
    retain_until: Instant,
    schedule: ScheduleState,
    dedup: Dedup,
    hedge: Hedge,
}
struct Server {
    config: ServerConfig,
    codec: Codec,
    sockets: Vec<Rc<UdpSocket>>,
    tuples: HashMap<Tuple, LaneKey>,
    pending: HashMap<(Tuple, LaneKey), Pending>,
    sessions: HashMap<SessionId, Session>,
    rate_epoch: Instant,
    rate_total: usize,
    rate_ips: HashMap<IpAddr, usize>,
    stats: Counters,
}
impl Session {
    fn renew(&mut self, m: &Control, now: Instant) -> bool {
        let binding = &self.bindings[&m.lane];
        // A Select can confirm its own lane's Pong. Validate the entire
        // schedule before consuming that evidence or renewing the lease.
        let proof = binding.probed.filter(|(seq, _)| *seq == m.pong);
        let ceiling = m
            .verified
            .min(binding.ceiling.max(proof.map_or(0, |(_, size)| size)));
        if m.kind == Kind::Select {
            let eligible = |&(_, id): &(u8, u64)| {
                if id == m.lane {
                    usize::from(ceiling) >= CONTROL_BUDGET
                } else {
                    self.bindings.get(&id).is_some_and(|b| {
                        b.expires > now && usize::from(b.ceiling) >= CONTROL_BUDGET
                    })
                }
            };
            if !m.schedule.iter().all(eligible)
                || !self.schedule.apply(m.generation, &m.schedule, now)
            {
                return false;
            }
        }
        let binding = self.bindings.get_mut(&m.lane).unwrap();
        binding.seq = m.seq;
        if proof.is_some() {
            binding.probed = None;
        }
        binding.ceiling = ceiling;
        binding.expires = now + LEASE;
        // All leases have the same duration. The last renewal is the latest
        // expiry, even if this binding retires before the next tick.
        self.retain_until = binding.expires;
        true
    }
}
impl Server {
    fn response(&mut self, tuple: Tuple, msg: &Control, size: usize) {
        let sent = self
            .codec
            .seal(msg, true, size)
            .map_err(std::io::Error::other)
            .and_then(|bytes| net::send(&self.sockets[tuple.0], &bytes, tuple.1, tuple.2));
        let result = self.stats.control(sent);
        if let Some(binding) = self
            .sessions
            .get_mut(&msg.session)
            .and_then(|s| s.bindings.get_mut(&msg.lane))
            .filter(|b| b.tuple == tuple && b.token == msg.token)
        {
            match result {
                Ok(_) if msg.kind == Kind::Pong => binding.probed = Some((msg.seq, size as u16)),
                Err(e) if e.raw_os_error() == Some(libc::EMSGSIZE) => {
                    binding.packet_too_large(size)
                }
                _ => {}
            }
        }
    }
    fn admit(&mut self, ip: IpAddr, now: Instant) -> bool {
        if now.duration_since(self.rate_epoch) >= Duration::from_secs(1) {
            self.rate_epoch = now;
            self.rate_total = 0;
            self.rate_ips.clear();
        }
        if self.rate_total >= 2000 {
            return false;
        }
        let count = self.rate_ips.entry(ip).or_default();
        if *count >= 20 {
            return false;
        }
        *count += 1;
        self.rate_total += 1;
        true
    }
    // A new tuple proves reachability by returning its challenge in a
    // baseline probe. Only the next control can acknowledge that probe.
    fn authorize(&mut self, tuple: Tuple, m: &Control, now: Instant) -> Result<bool> {
        let key = (m.session, m.lane);
        if let Some(b) = self
            .sessions
            .get(&m.session)
            .and_then(|s| s.bindings.get(&m.lane))
        {
            if b.tuple == tuple && b.token == m.token && b.expires > now {
                return Ok(true);
            }
            if m.seq <= b.seq {
                return Ok(false);
            }
        }
        if self.tuples.get(&tuple).is_some_and(|k| *k != key)
            || self.pending.len() >= 1024 && !self.pending.contains_key(&(tuple, key))
        {
            return Ok(false);
        }
        let p = self.pending.entry((tuple, key)).or_insert_with(|| Pending {
            token: rand::random(),
            seq: m.seq,
            expires: now + Duration::from_secs(10),
        });
        if p.token != m.token {
            let mut reply = Control::new(Kind::Challenge, m.session, m.lane, m.seq);
            reply.token = p.token;
            reply.budget = self.config.budget;
            self.response(tuple, &reply, CONTROL_BUDGET);
            return Ok(false);
        }
        if m.kind != Kind::Probe || m.budget != CONTROL_BUDGET || p.expires <= now || m.seq <= p.seq
        {
            return Ok(false);
        }
        let seq = p.seq;
        let full = self.sessions.len() >= 1024 || self.tuples.len() >= 1024;
        let session = match self.sessions.entry(m.session) {
            Entry::Occupied(slot) => slot.into_mut(),
            Entry::Vacant(_) if full => return Ok(false),
            Entry::Vacant(slot) => {
                let upstream = match net::connected(self.config.upstream) {
                    Ok(socket) => socket,
                    Err(error) => {
                        self.stats.errors += 1;
                        net::log(
                            serde_json::json!({"event":"upstream_open_error","session":m.session,"upstream":self.config.upstream.to_string(),"error":error.to_string()}),
                        );
                        return Ok(false);
                    }
                };
                net::log(
                    serde_json::json!({"event":"session", "session":m.session,"upstream":upstream.local_addr()?.to_string()}),
                );
                slot.insert(Session {
                    upstream,
                    bindings: HashMap::new(),
                    retain_until: now + LEASE,
                    schedule: ScheduleState::default(),
                    dedup: Dedup::default(),
                    hedge: Hedge::new(self.config.deduplicate, m.session),
                })
            }
        };
        if !session.bindings.contains_key(&m.lane)
            && (self.tuples.len() >= 1024 || session.bindings.len() >= MAX_BINDINGS_PER_SESSION)
        {
            return Ok(false);
        }
        self.pending
            .retain(|(_, pending_key), _| *pending_key != key);
        if let Some(old) = session.bindings.insert(
            m.lane,
            Binding {
                socket: self.sockets[tuple.0].clone(),
                tuple,
                token: m.token,
                seq,
                expires: now + LEASE,
                ceiling: 0,
                probed: None,
                delivery: Delivery::default(),
            },
        ) {
            self.tuples.remove(&old.tuple);
        }
        self.tuples.insert(tuple, key);
        net::log(serde_json::json!({"event":"bound","lane":m.lane,"observed":tuple.1.to_string()}));
        Ok(true)
    }

    fn control(&mut self, tuple: Tuple, m: Control, size: usize, now: Instant) -> Result<()> {
        self.stats.control_in += 1;
        match m.kind {
            Kind::Probe
                if (CONTROL_BUDGET..=self.config.budget).contains(&size)
                    && m.budget == size
                    && m.retire.len() <= MAX_BINDINGS_PER_SESSION
                    && !m.retire.contains(&m.lane) => {}
            Kind::Select => {}
            _ => return Ok(()),
        }
        if !self.authorize(tuple, &m, now)? {
            return Ok(());
        }
        let session = self.sessions.get_mut(&m.session).unwrap();
        if m.seq <= session.bindings[&m.lane].seq {
            // Exact schedule retries can repeat the ACK, but never renew authorization.
            if m.kind != Kind::Select || !session.schedule.matches(m.generation, &m.schedule) {
                return Ok(());
            }
        } else if !session.renew(&m, now) {
            return Ok(());
        }
        if m.kind == Kind::Select {
            let mut reply = m;
            reply.kind = Kind::Selected;
            self.response(tuple, &reply, CONTROL_BUDGET);
            return Ok(());
        }
        // Lane IDs are never reused within a session. A lost Pong can
        // repeat the removal, even when the old socket is unreachable.
        if !m.retire.is_empty() {
            for id in &m.retire {
                if let Some(old) = session.bindings.remove(id) {
                    self.tuples.remove(&old.tuple);
                }
            }
            self.pending
                .retain(|(_, (sid, id)), _| *sid != m.session || !m.retire.contains(id));
        }
        let binding = session.bindings.get_mut(&m.lane).unwrap();
        let mut reply = Control::new(Kind::Pong, m.session, m.lane, m.seq);
        reply.generation = session.schedule.generation;
        reply.schedule.clone_from(&session.schedule.routes);
        reply.token = m.token;
        reply.retire = m.retire;
        reply.observed = (m.pong == 0).then(|| tuple.1.to_string());
        reply.budget = size;
        if let Some(request) = m.delivery.as_ref().filter(|_| self.config.deduplicate) {
            session.schedule.feedback(m.lane, request.outcome(), now);
            reply.delivery = Some(binding.delivery.report(now, Some(request)));
        }
        binding.delivery.receipts.path = reply.delivery.as_ref().and_then(|r| r.repair);
        self.response(tuple, &reply, size);
        Ok(())
    }

    fn receive(&mut self, tuple: Tuple, data: &[u8], now: Instant, arrival: i64) -> Result<()> {
        let key = self.tuples.get(&tuple).copied();
        if key.is_none() && !self.admit(tuple.1.ip(), now) {
            return Ok(());
        }
        let stats = &mut self.stats;
        let ack = match self.codec.decode(data, false) {
            Decoded::Message(m) => return self.control(tuple, m, data.len(), now),
            Decoded::Invalid => return Ok(()),
            Decoded::Timing(m) => {
                if let Some((sid, lane)) = key {
                    self.sessions
                        .get_mut(&sid)
                        .unwrap()
                        .schedule
                        .observe(m, sid, lane, arrival, now, stats);
                }
                return Ok(());
            }
            Decoded::Index(m) => {
                if let Some((sid, _)) = key {
                    let s = self.sessions.get_mut(&sid).unwrap();
                    s.hedge.order.index(m, sid, &s.schedule);
                }
                return Ok(());
            }
            Decoded::Receipt(ack) => Some(ack),
            Decoded::Unauthenticated => None,
        };
        if data.len() > self.config.budget {
            stats.oversize += 1;
            return Ok(());
        }
        let Some((sid, lane)) = key else {
            stats.unbound += u64::from(ack.is_none());
            return Ok(());
        };
        let session = self.sessions.get_mut(&sid).unwrap();
        let b = session.bindings.get_mut(&lane).unwrap();
        if let Some(ack) = ack {
            b.delivery
                .receipt(b.token, lane, &ack, &mut session.hedge, stats);
        } else if !self.config.deduplicate
            || !b.delivery.duplicate(
                &b.token,
                data,
                now,
                &mut session.dedup,
                session.hedge.order.needs_receipt(&sid, data, now),
                stats,
            )
        {
            session.schedule.sample(lane, arrival, data.len(), now);
            if self.config.deduplicate && session.hedge.order.active(&session.schedule) {
                session
                    .hedge
                    .order
                    .receive(&session.schedule, sid, lane, data.into(), now);
                return Ok(());
            }
            stats.data_in += 1;
            stats.bytes_in += data.len() as u64;
            stats.errors += u64::from(session.upstream.send(data).is_err());
        }
        Ok(())
    }
    fn tick(&mut self) -> Result<()> {
        let now = Instant::now();
        let assigned = net::addresses(&[])?;
        self.pending
            .retain(|(tuple, _), p| p.expires > now && tuple.2.present(&assigned));
        self.sessions.retain(|_, s| {
            s.bindings.retain(|_, b| {
                if b.expires > now && b.tuple.2.present(&assigned) {
                    return true;
                }
                self.tuples.remove(&b.tuple);
                false
            });
            s.retain_until > now
        });
        for p in net::incoming(self.sockets.iter().map(Rc::as_ref), &mut self.stats)? {
            self.receive((p.index, p.peer, p.local), &p.data, now, p.arrival_us())?;
        }
        let mut buffer = [0u8; 65535];
        for session in self.sessions.values_mut() {
            session
                .hedge
                .order
                .drain(&session.schedule, now, &mut self.stats, |data| {
                    session.upstream.send(data)
                });
            for b in session.bindings.values_mut() {
                b.delivery.receipts.send_due(
                    b.token,
                    now,
                    &self.codec,
                    true,
                    &mut self.stats,
                    |p| net::send(&b.socket, p, b.tuple.1, b.tuple.2),
                )?;
            }
            for _ in 0..64 {
                let Some(len) = self.stats.received(session.upstream.recv(&mut buffer)) else {
                    break;
                };
                if len > self.config.budget
                    || !session.hedge.forward(
                        &mut session.bindings,
                        &mut session.schedule,
                        &buffer[..len],
                        now,
                        false,
                    )
                {
                    self.stats.oversize += 1;
                }
            }
            session.hedge.flush(
                &mut session.bindings,
                &mut session.schedule,
                &self.codec,
                true,
                now,
                &mut self.stats,
            )?;
        }
        Ok(())
    }
}
pub fn run(config: ServerConfig, codec: Codec) -> Result<()> {
    let sockets = config
        .listen
        .iter()
        .map(|a| net::socket(*a).map(Rc::new))
        .collect::<Result<Vec<_>>>()?;
    let mut s = Server {
        config,
        codec,
        sockets,
        tuples: HashMap::new(),
        pending: HashMap::new(),
        sessions: HashMap::new(),
        rate_epoch: Instant::now(),
        rate_total: 0,
        rate_ips: HashMap::new(),
        stats: Counters::default(),
    };
    net::log(serde_json::json!({"event":"start","role":"server","budget":s.config.budget}));
    let mut report = Instant::now();
    while !crate::stopping() {
        s.tick()?;
        if report.elapsed() >= Duration::from_secs(5) {
            net::health(serde_json::json!({"role":"server", "counters":s.stats,
                "active_lanes":s.tuples.len(),
                "sessions":s.sessions.values().map(|session| serde_json::json!({
                    "generation":session.schedule.generation,
                    "selected_groups":session.schedule.routes.iter().map(|r| r.0).collect::<Vec<_>>(),
                    "outbound":session.schedule.health(Instant::now()),
                    "effective_mtu":session.schedule.routes.iter().map(|r| session.bindings.ceiling(r.1).unwrap_or(0)).min().unwrap_or(0)
                })).collect::<Vec<_>>() }));
            net::log(
                serde_json::json!({"event":"stats","role":"server","counters":s.stats,"sessions":s.sessions.len(),"lanes":s.tuples.len()}),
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

    const SID: SessionId = [3; 16];
    const LANE: u64 = 7;

    fn peer() -> UdpSocket {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        socket
    }

    fn server() -> (Server, UdpSocket) {
        let upstream = peer();
        let listener = net::socket("127.0.0.1:0".parse().unwrap()).unwrap();
        let config = ServerConfig {
            key_file: Default::default(),
            deduplicate: true,
            listen: vec![listener.local_addr().unwrap()],
            upstream: upstream.local_addr().unwrap(),
            budget: 1400,
        };
        (
            Server {
                config,
                codec: Codec::new(&[1; 32]),
                sockets: vec![Rc::new(listener)],
                tuples: HashMap::new(),
                pending: HashMap::new(),
                sessions: HashMap::new(),
                rate_epoch: Instant::now(),
                rate_total: 0,
                rate_ips: HashMap::new(),
                stats: Counters::default(),
            },
            upstream,
        )
    }

    fn tuple(socket: &UdpSocket) -> Tuple {
        (
            0,
            socket.local_addr().unwrap(),
            net::Local {
                ip: if socket.local_addr().unwrap().is_ipv6() {
                    "::1"
                } else {
                    "127.0.0.1"
                }
                .parse()
                .unwrap(),
                interface: 1,
            },
        )
    }

    fn response(server: &Server, socket: &UdpSocket) -> Control {
        let mut bytes = [0; 1452];
        let (len, _) = socket.recv_from(&mut bytes).unwrap();
        server.codec.open(&bytes[..len], true).unwrap()
    }

    fn no_packet(socket: &UdpSocket) {
        let mut bytes = [0; 1452];
        assert_eq!(
            socket.recv_from(&mut bytes).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    impl Server {
        fn binding(&mut self, id: u64) -> &mut Binding {
            self.sessions
                .get_mut(&SID)
                .unwrap()
                .bindings
                .get_mut(&id)
                .unwrap()
        }

        fn inject(&mut self, peer: &UdpSocket, msg: Control, size: usize, at: Instant) {
            self.control(tuple(peer), msg, size, at).unwrap();
        }

        fn exchange(
            &mut self,
            peer: &UdpSocket,
            msg: Control,
            size: usize,
            at: Instant,
        ) -> Control {
            self.inject(peer, msg, size, at);
            response(self, peer)
        }
    }

    fn probe_lane(
        server: &mut Server,
        socket: &UdpSocket,
        sid: SessionId,
        lane: u64,
        size: usize,
        now: Instant,
    ) -> Control {
        let challenge = server.exchange(
            socket,
            Control::new(Kind::Probe, sid, lane, 0),
            CONTROL_BUDGET,
            now,
        );
        assert_eq!(challenge.kind, Kind::Challenge);
        assert_eq!(challenge.budget, server.config.budget);
        let mut confirm = Control::new(Kind::Probe, sid, lane, 1);
        confirm.token = challenge.token;
        let pong = server.exchange(socket, confirm.clone(), CONTROL_BUDGET, now);
        assert_eq!(pong.kind, Kind::Pong);
        assert_eq!(pong.budget, CONTROL_BUDGET);
        assert_eq!(
            pong.observed,
            Some(socket.local_addr().unwrap().to_string())
        );
        if size > CONTROL_BUDGET {
            let mut probe = confirm.clone();
            probe.seq = 2;
            probe.budget = size;
            probe.pong = pong.seq;
            probe.verified = CONTROL_BUDGET as u16;
            let reply = server.exchange(socket, probe, size, now);
            assert_eq!(reply.kind, Kind::Pong);
            assert_eq!(reply.budget, size);
            assert_eq!(reply.observed, None);
            confirm.pong = reply.seq;
        } else {
            confirm.pong = pong.seq;
        }
        confirm.verified = size as u16;
        confirm
    }

    fn bind(server: &mut Server, socket: &UdpSocket, lane: u64, now: Instant) -> Control {
        let confirm = probe_lane(server, socket, SID, lane, 1400, now);
        server.binding(lane).ceiling = 1400;
        confirm
    }

    fn selection(confirm: &Control, seq: u64, generation: u64, lanes: Vec<u64>) -> Control {
        let mut message = confirm.clone();
        message.kind = Kind::Select;
        message.seq = seq;
        message.generation = generation;
        message.schedule = lanes
            .into_iter()
            .enumerate()
            .map(|(g, id)| (g as u8, id))
            .collect();
        message
    }

    fn ipv6_mtu(socket: &UdpSocket, mtu: i32) {
        use std::os::fd::AsRawFd;
        assert_eq!(
            unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::IPPROTO_IPV6,
                    libc::IPV6_MTU,
                    (&mtu as *const i32).cast(),
                    std::mem::size_of_val(&mtu) as _,
                )
            },
            0
        );
    }

    fn ipv6_fixture() -> (Server, UdpSocket, UdpSocket) {
        let (mut server, upstream) = server();
        server.sockets[0] = Rc::new(net::socket("[::1]:0".parse().unwrap()).unwrap());
        let client = UdpSocket::bind("[::1]:0").unwrap();
        client.set_nonblocking(true).unwrap();
        (server, upstream, client)
    }

    #[test]
    fn upward_emsgsize_preserves_smaller_qualification() {
        let (mut server, _, client) = ipv6_fixture();
        let now = Instant::now();
        let mut probe = bind(&mut server, &client, LANE, now);
        server.config.budget = 1452;
        ipv6_mtu(&server.sockets[0], 1448); // A healthy 1400-byte UDP route.
        probe.kind = Kind::Probe;
        probe.seq = 3;
        probe.budget = 1452;
        server.inject(&client, probe, 1452, now);
        assert_eq!(
            server.stats.errors, 1,
            "the oversized Pong must hit EMSGSIZE"
        );
        assert_eq!(server.sessions[&SID].bindings[&LANE].ceiling, 1400);
        net::send(
            &server.sockets[0],
            &[71; 1300],
            tuple(&client).1,
            tuple(&client).2,
        )
        .unwrap();
        let mut bytes = [0; 1452];
        let n = client.recv(&mut bytes).unwrap();
        assert_eq!(&bytes[..n], &[71; 1300]);
    }

    #[test]
    fn lost_pong_cannot_restore_withdrawn_qualification() {
        let (mut server, upstream, client) = ipv6_fixture();
        let now = Instant::now();
        let confirm = bind(&mut server, &client, LANE, now);
        server.exchange(
            &client,
            selection(&confirm, 3, 1, vec![LANE]),
            CONTROL_BUDGET,
            now,
        );
        ipv6_mtu(&server.sockets[0], 1280);
        let upstream_peer = server.sessions[&SID].upstream.local_addr().unwrap();
        upstream.send_to(&[1; 1400], upstream_peer).unwrap();
        server.tick().unwrap();
        assert_eq!(server.sessions[&SID].bindings[&LANE].ceiling, 1232);
        no_packet(&client);
        ipv6_mtu(&server.sockets[0], 1448);
        let mut probe = confirm.clone();
        probe.kind = Kind::Probe;
        probe.seq = 4;
        probe.budget = 1400;
        server.inject(&client, probe.clone(), 1400, now);
        // The network discards this Pong. The client retains its earlier 1400-byte claim.
        assert_eq!(response(&server, &client).kind, Kind::Pong);
        probe.seq = 5;
        probe.budget = CONTROL_BUDGET;
        server.inject(&client, probe.clone(), CONTROL_BUDGET, now);
        assert_eq!(
            server.sessions[&SID].bindings[&LANE].ceiling, 1232,
            "a send-successful but unreceived Pong restored the old claim"
        );
        let baseline = response(&server, &client);
        probe.seq = 6;
        probe.pong = baseline.seq;
        server.exchange(&client, probe.clone(), CONTROL_BUDGET, now);
        assert_eq!(
            server.sessions[&SID].bindings[&LANE].ceiling, 1232,
            "a received baseline Pong confirmed an old larger claim"
        );
        upstream.send_to(&[2; 1300], upstream_peer).unwrap();
        server.tick().unwrap();
        no_packet(&client);
        probe.seq = 7;
        probe.budget = 1400;
        let fresh = server.exchange(&client, probe.clone(), 1400, now);
        probe.seq = 8;
        probe.budget = CONTROL_BUDGET;
        probe.pong = fresh.seq;
        server.exchange(&client, probe.clone(), CONTROL_BUDGET, now);
        assert_eq!(server.sessions[&SID].bindings[&LANE].ceiling, 1400);
        probe.seq = 9;
        probe.pong = 0; // Current qualification does not require another receipt or handshake.
        server.exchange(&client, probe, CONTROL_BUDGET, now);
        assert_eq!(server.sessions[&SID].bindings[&LANE].ceiling, 1400);
        upstream.send_to(&[3; 1300], upstream_peer).unwrap();
        server.tick().unwrap();
        let mut bytes = [0; 1452];
        let n = client.recv(&mut bytes).unwrap();
        assert_eq!(&bytes[..n], &[3; 1300]);
    }

    #[test]
    fn only_a_fresh_baseline_probe_can_complete_a_challenge() {
        let (mut server, _) = server();
        let socket = peer();
        let now = Instant::now();
        let mut probe = Control::new(Kind::Probe, SID, LANE, 1);
        let challenge = server.exchange(&socket, probe.clone(), CONTROL_BUDGET, now);
        probe.token = challenge.token;
        server.inject(&socket, probe.clone(), CONTROL_BUDGET, now);
        no_packet(&socket);
        probe.seq += 1;
        probe.budget = 1400;
        server.inject(&socket, probe.clone(), 1400, now);
        server.inject(
            &socket,
            selection(&probe, 2, 1, vec![LANE]),
            CONTROL_BUDGET,
            now,
        );
        no_packet(&socket);
        assert!(server.sessions.is_empty());
        probe.budget = CONTROL_BUDGET;
        let lost = server.exchange(&socket, probe.clone(), CONTROL_BUDGET, now);
        assert_eq!(lost.kind, Kind::Pong);
        assert!(server.pending.is_empty());
        let upstream = server.sessions[&SID].upstream.local_addr().unwrap();
        probe.seq += 1;
        let retry = server.exchange(&socket, probe, CONTROL_BUDGET, now);
        assert_eq!(retry.kind, Kind::Pong);
        assert_eq!(retry.observed, lost.observed);
        assert_eq!(
            server.sessions[&SID].upstream.local_addr().unwrap(),
            upstream
        );
        assert_eq!(server.binding(LANE).ceiling, 0);
    }

    #[test]
    fn expired_challenge_cannot_move_or_renew_a_binding() {
        let (mut server, _) = server();
        let (old, new) = (peer(), peer());
        let now = Instant::now();
        bind(&mut server, &old, LANE, now);
        let mut probe = Control::new(Kind::Probe, SID, LANE, 3);
        probe.token = server
            .exchange(&new, probe.clone(), CONTROL_BUDGET, now)
            .token;
        probe.seq += 1;
        server.inject(&new, probe, CONTROL_BUDGET, now + Duration::from_secs(10));
        no_packet(&new);
        assert_eq!(server.binding(LANE).tuple, tuple(&old));
        assert_eq!(server.binding(LANE).expires, now + LEASE);
    }

    #[test]
    fn pong_reports_the_applied_schedule_on_another_binding() {
        let (mut server, _) = server();
        let (first, other) = (peer(), peer());
        let now = Instant::now();
        let confirm = bind(&mut server, &first, LANE, now);
        let mut probe = bind(&mut server, &other, LANE + 1, now);
        let select = selection(&confirm, 3, 7, vec![LANE]);
        let ack = server.exchange(&first, select, CONTROL_BUDGET, now);
        assert_eq!(ack.kind, Kind::Selected);
        probe.seq = 3;
        probe.generation = 9;
        probe.schedule = vec![(0, LANE + 1)];
        let pong = server.exchange(&other, probe, CONTROL_BUDGET, now);
        assert_eq!(pong.kind, Kind::Pong);
        assert_eq!(pong.generation, ack.generation);
        assert_eq!(pong.schedule, ack.schedule);
    }

    #[test]
    fn first_schedule_confirms_baseline_pong_before_downlink() {
        let (mut server, upstream) = server();
        let socket = peer();
        let now = Instant::now();
        let mut control = probe_lane(&mut server, &socket, SID, LANE, CONTROL_BUDGET, now);
        assert_eq!(server.sessions[&SID].bindings[&LANE].ceiling, 0);
        control.kind = Kind::Select;
        control.seq = 3;
        control.generation = 1;
        control.schedule = vec![(0, LANE)];
        assert_eq!(
            server.exchange(&socket, control, CONTROL_BUDGET, now).kind,
            Kind::Selected
        );
        assert_eq!(
            server.sessions[&SID].bindings[&LANE].ceiling,
            CONTROL_BUDGET as u16
        );
        upstream
            .send_to(
                &[71; CONTROL_BUDGET],
                server.sessions[&SID].upstream.local_addr().unwrap(),
            )
            .unwrap();
        server.tick().unwrap();
        let mut bytes = [0; 1452];
        let length = socket.recv(&mut bytes).unwrap();
        assert_eq!(&bytes[..length], &[71; CONTROL_BUDGET]);
    }

    #[test]
    fn failed_pong_send_does_not_create_round_trip_evidence() {
        use std::os::fd::AsRawFd;
        let (mut server, _) = server();
        let socket = peer();
        let now = Instant::now();
        let mut probe = bind(&mut server, &socket, LANE, now);
        let b = server.binding(LANE);
        b.ceiling = 0;
        b.probed = None;
        server.sockets[0]
            .connect(socket.local_addr().unwrap())
            .unwrap();
        assert_eq!(
            unsafe { libc::shutdown(server.sockets[0].as_raw_fd(), libc::SHUT_WR) },
            0
        );
        probe.kind = Kind::Probe;
        probe.seq = 3;
        probe.budget = 1232;
        server.inject(&socket, probe, 1232, now);
        assert_eq!(server.sessions[&SID].bindings[&LANE].probed, None);
        assert_eq!(server.sessions[&SID].bindings[&LANE].ceiling, 0);
    }

    #[test]
    fn baseline_probe_is_independent_of_configured_ceiling() {
        let (mut server, _) = server();
        let socket = peer();
        let now = Instant::now();
        let mut probe = bind(&mut server, &socket, LANE, now);
        probe.kind = Kind::Probe;
        probe.seq = 3;
        probe.budget = CONTROL_BUDGET;
        let pong = server.exchange(&socket, probe, CONTROL_BUDGET, now);
        assert_eq!(pong.kind, Kind::Pong);
        assert_eq!(pong.budget, CONTROL_BUDGET);
    }

    #[test]
    fn retained_sessions_keep_the_original_capacity_bound() {
        let (mut server, upstream) = server();
        let now = Instant::now();
        for id in 0..1024u64 {
            let mut sid = [0; 16];
            sid[..8].copy_from_slice(&id.to_ne_bytes());
            server.sessions.insert(
                sid,
                Session {
                    upstream: upstream.try_clone().unwrap(),
                    bindings: HashMap::new(),
                    retain_until: now + Duration::from_secs(60),
                    schedule: ScheduleState::default(),
                    dedup: Dedup::default(),
                    hedge: Hedge::default(),
                },
            );
        }
        let client = peer();
        let challenge = server.exchange(
            &client,
            Control::new(Kind::Probe, SID, LANE, 0),
            CONTROL_BUDGET,
            now,
        );
        let mut confirm = Control::new(Kind::Probe, SID, LANE, 1);
        confirm.token = challenge.token;
        server.inject(&client, confirm, CONTROL_BUDGET, now);
        assert_eq!(
            server.sessions.len(),
            1024,
            "orphaned sessions bypassed capacity"
        );
        assert!(server.sessions.values().all(|s| s.bindings.is_empty()));
    }

    #[test]
    fn rebound_binding_requires_fresh_qualification_before_downlink() {
        let (mut server, upstream) = server();
        let old = peer();
        let new = peer();
        let now = Instant::now();
        let confirm = bind(&mut server, &old, LANE, now);
        server.exchange(
            &old,
            selection(&confirm, 3, 1, vec![LANE]),
            CONTROL_BUDGET,
            now,
        );
        let target = server.sockets[0].local_addr().unwrap();
        let hello = Control::new(Kind::Probe, SID, LANE, 4);
        new.send_to(
            &server.codec.seal(&hello, false, CONTROL_BUDGET).unwrap(),
            target,
        )
        .unwrap();
        server.tick().unwrap();
        let challenge = response(&server, &new);
        let mut rebind = Control::new(Kind::Probe, SID, LANE, 5);
        rebind.token = challenge.token;
        // A fresh token cannot carry MTU evidence over from the old tuple.
        rebind.pong = confirm.pong;
        rebind.verified = confirm.verified;
        new.send_to(
            &server.codec.seal(&rebind, false, CONTROL_BUDGET).unwrap(),
            target,
        )
        .unwrap();
        server.tick().unwrap();
        assert_eq!(response(&server, &new).kind, Kind::Pong);
        assert_eq!(server.sessions[&SID].bindings[&LANE].ceiling, 0);
        assert_eq!(server.sessions[&SID].schedule.generation, 1);
        let upstream_peer = server.sessions[&SID].upstream.local_addr().unwrap();
        for payload in [b"unqualified downlink".as_slice(), b""] {
            upstream.send_to(payload, upstream_peer).unwrap();
            server.tick().unwrap();
            no_packet(&new);
            no_packet(&old);
        }
        rebind.seq = 6;
        rebind.budget = 1400;
        new.send_to(&server.codec.seal(&rebind, false, 1400).unwrap(), target)
            .unwrap();
        server.tick().unwrap();
        assert_eq!(response(&server, &new).kind, Kind::Pong);
        // Receipt alone is one-way evidence. The next authenticated control confirms the Pong.
        assert_eq!(server.sessions[&SID].bindings[&LANE].ceiling, 0);
        rebind.seq += 1;
        rebind.verified = 1400;
        rebind.pong = 6;
        new.send_to(&server.codec.seal(&rebind, false, 1400).unwrap(), target)
            .unwrap();
        server.tick().unwrap();
        response(&server, &new);
        upstream
            .send_to(b"freshly qualified downlink", upstream_peer)
            .unwrap();
        server.tick().unwrap();
        let mut bytes = [0; 1452];
        let length = new.recv(&mut bytes).unwrap();
        assert_eq!(&bytes[..length], b"freshly qualified downlink");
        no_packet(&old);
        // Withdrawing a qualification takes effect without changing the schedule.
        server.binding(LANE).ceiling = 1280;
        upstream.send_to(&[1; 1281], upstream_peer).unwrap();
        server.tick().unwrap();
        no_packet(&new);
    }

    #[test]
    fn complete_schedule_ack_overlap_and_independent_expiry() {
        let (mut server, upstream) = server();
        let old = peer();
        let new = peer();
        let other = peer();
        let now = Instant::now();
        let confirm = bind(&mut server, &old, 7, now);
        bind(&mut server, &new, 8, now);
        bind(&mut server, &other, 9, now);
        let first = selection(&confirm, 3, 1, vec![7, 9]);
        server.exchange(&old, first, CONTROL_BUDGET, now);
        let second = selection(&confirm, 4, 2, vec![8, 9]);
        let wire = server.codec.seal(&second, false, CONTROL_BUDGET).unwrap();
        old.send_to(&wire, server.sockets[0].local_addr().unwrap())
            .unwrap();
        server.tick().unwrap();
        assert_eq!(response(&server, &old).schedule, second.schedule);
        let upstream_peer = server.sessions[&SID].upstream.local_addr().unwrap();
        upstream.send_to(b"first group", upstream_peer).unwrap();
        upstream.send_to(b"second group", upstream_peer).unwrap();
        server.tick().unwrap();
        fn business(server: &Server, socket: &UdpSocket) -> Vec<u8> {
            let mut buffer = [0; 1452];
            loop {
                let n = socket.recv(&mut buffer).unwrap();
                match server.codec.decode(&buffer[..n], true) {
                    Decoded::Timing(_) | Decoded::Index(_) => continue,
                    Decoded::Unauthenticated => return buffer[..n].to_vec(),
                    other => panic!("unexpected control: {other:?}"),
                }
            }
        }
        assert_eq!(business(&server, &new), b"first group");
        assert_eq!(business(&server, &old), b"first group");
        assert_eq!(business(&server, &other), b"second group");
        let expires = server.sessions[&SID].bindings[&7].expires;
        std::thread::sleep(Duration::from_millis(1050));
        // A captured exact retry repeats the ACK but cannot renew binding or overlap.
        old.send_to(&wire, server.sockets[0].local_addr().unwrap())
            .unwrap();
        server.tick().unwrap();
        assert_eq!(response(&server, &old).schedule, second.schedule);
        assert_eq!(server.sessions[&SID].bindings[&7].expires, expires);
        upstream.send_to(b"after expiry", upstream_peer).unwrap();
        server.tick().unwrap();
        assert_eq!(business(&server, &new), b"after expiry");
        no_packet(&old);
        let mut changed = second.clone();
        changed.seq += 1;
        changed.schedule[0].1 = 7;
        server
            .control(tuple(&old), changed, CONTROL_BUDGET, Instant::now())
            .unwrap();
        no_packet(&old);
        assert_eq!(server.sessions[&SID].schedule.routes, second.schedule);
    }

    #[test]
    fn binding_reserve_retirement_and_lost_retirement_expire() {
        let (mut server, _) = server();
        let now = Instant::now();
        let sockets: Vec<_> = (0..33).map(|_| peer()).collect();
        let confirms: Vec<_> = (0..32)
            .map(|id| bind(&mut server, &sockets[id], id as u64, now))
            .collect();
        assert_eq!(server.sessions[&SID].bindings.len(), 32);
        let challenge = server.exchange(
            &sockets[32],
            Control::new(Kind::Probe, SID, 32, 0),
            CONTROL_BUDGET,
            now,
        );
        let mut extra = Control::new(Kind::Probe, SID, 32, 1);
        extra.token = challenge.token;
        server.inject(&sockets[32], extra.clone(), CONTROL_BUDGET, now);
        no_packet(&sockets[32]);
        let mut retire = confirms[2].clone();
        retire.kind = Kind::Probe;
        retire.budget = CONTROL_BUDGET;
        retire.retire = vec![0];
        retire.seq = 3;
        server.inject(&sockets[2], retire.clone(), CONTROL_BUDGET, now);
        let _lost = response(&server, &sockets[2]);
        retire.seq += 1;
        let ack = server.exchange(&sockets[2], retire, CONTROL_BUDGET, now);
        assert_eq!(ack.kind, Kind::Pong);
        assert_eq!(ack.retire, [0]);
        assert_eq!(
            server
                .exchange(&sockets[32], extra, CONTROL_BUDGET, now)
                .kind,
            Kind::Pong
        );
        assert_eq!(server.sessions[&SID].bindings.len(), 32);
        assert!(!server.tuples.contains_key(&tuple(&sockets[0])));
        // No retirement reaches the server for lane 1. Its ordinary lease is absolute.
        assert_eq!(
            server.sessions[&SID].bindings[&1].expires,
            now + Duration::from_secs(60)
        );
        server.binding(1).expires = Instant::now() - Duration::from_millis(1);
        server.tick().unwrap();
        assert!(!server.sessions[&SID].bindings.contains_key(&1));
        assert!(!server.tuples.contains_key(&tuple(&sockets[1])));
    }

    #[test]
    fn retirement_is_session_scoped_and_cancels_pending_rebinds() {
        let (mut server, _) = server();
        let now = Instant::now();
        let (live, old, replacement, other) = (peer(), peer(), peer(), peer());
        let mut probe = bind(&mut server, &live, 1, now);
        bind(&mut server, &old, 2, now);
        probe_lane(&mut server, &other, [8; 16], 2, 1400, now);
        let challenge = server.exchange(
            &replacement,
            Control::new(Kind::Probe, SID, 2, 3),
            CONTROL_BUDGET,
            now,
        );
        probe.kind = Kind::Probe;
        probe.budget = CONTROL_BUDGET;
        probe.seq = 3;
        probe.retire = vec![1, 2];
        server.inject(&live, probe.clone(), CONTROL_BUDGET, now);
        no_packet(&live);
        assert_eq!(server.sessions[&SID].bindings.len(), 2);
        probe.retire = vec![2];
        assert_eq!(
            server.exchange(&live, probe, CONTROL_BUDGET, now).retire,
            [2]
        );
        let mut confirm = Control::new(Kind::Probe, SID, 2, 4);
        confirm.token = challenge.token;
        server.inject(&replacement, confirm, CONTROL_BUDGET, now);
        assert_eq!(response(&server, &replacement).kind, Kind::Challenge);
        assert!(!server.sessions[&SID].bindings.contains_key(&2));
        assert_eq!(server.tuples[&tuple(&other)], ([8; 16], 2));
    }

    #[test]
    fn unprobed_and_expired_lanes_cannot_enter_schedule() {
        let (mut server, _) = server();
        let now = Instant::now();
        let socket = peer();
        let confirm = bind(&mut server, &socket, LANE, now);
        let b = server.binding(LANE);
        b.ceiling = 0;
        b.probed = None;
        server.inject(
            &socket,
            selection(&confirm, 3, 1, vec![LANE]),
            CONTROL_BUDGET,
            now,
        );
        no_packet(&socket);
        assert!(server.sessions[&SID].schedule.routes.is_empty());
    }

    #[test]
    fn identical_lane_ids_and_payloads_are_isolated_by_session() {
        let (mut server, upstream) = server();
        let now = Instant::now();
        let peers = [peer(), peer()];
        for (i, client) in peers.iter().enumerate() {
            let proof = probe_lane(&mut server, client, [i as u8; 16], LANE, 1400, now);
            let select = selection(&proof, 3, 1, vec![LANE]);
            assert_eq!(
                server.exchange(client, select, CONTROL_BUDGET, now).kind,
                Kind::Selected
            );
            client
                .send_to(b"same", server.sockets[0].local_addr().unwrap())
                .unwrap();
        }
        server.tick().unwrap();
        let mut buf = [0; 8];
        for _ in &peers {
            let (len, addr) = upstream.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..len], b"same");
            let (&sid, _) = server
                .sessions
                .iter()
                .find(|(_, s)| s.upstream.local_addr().unwrap() == addr)
                .unwrap();
            upstream.send_to(&sid[..1], addr).unwrap();
        }
        server.tick().unwrap();
        for (i, client) in peers.iter().enumerate() {
            let len = client.recv(&mut buf).unwrap();
            assert_eq!(&buf[..len], &[i as u8]);
            no_packet(client);
        }
    }

    #[test]
    fn duplicate_payload_reaches_upstream_once() {
        let (mut server, upstream) = server();
        let socket = peer();
        bind(&mut server, &socket, LANE, Instant::now());
        let target = server.sockets[0].local_addr().unwrap();
        socket
            .send_to(b"same encrypted QUIC datagram", target)
            .unwrap();
        socket
            .send_to(b"same encrypted QUIC datagram", target)
            .unwrap();
        server.tick().unwrap();
        let mut bytes = [0; 100];
        assert!(upstream.recv_from(&mut bytes).is_ok());
        no_packet(&upstream);
        assert_eq!(
            serde_json::to_value(&server.stats).unwrap()["duplicates"],
            1
        );
    }

    #[test]
    fn one_source_cannot_exhaust_other_handshake_budgets() {
        let (mut server, _) = server();
        let now = Instant::now();
        let noisy = "192.0.2.1".parse().unwrap();
        let other = "192.0.2.2".parse().unwrap();
        let accepted = (0..10_000).filter(|_| server.admit(noisy, now)).count();
        assert_eq!(accepted, 20);
        for _ in 0..20 {
            assert!(
                server.admit(other, now),
                "one IP exhausted another IP's budget"
            );
        }
        assert!(!server.admit(other, now));
        assert_eq!(server.rate_total, 40);
        assert!(server.admit(noisy, now + Duration::from_secs(1)));
        assert_eq!(server.rate_total, 1);
    }

    #[test]
    fn malformed_probe_does_not_consume_the_next_valid_probe() {
        let (mut server, _) = server();
        let socket = peer();
        let now = Instant::now();
        let mut probe = bind(&mut server, &socket, LANE, now);
        probe.kind = Kind::Probe;
        probe.seq = 3;
        probe.budget = 1400;
        let later = now + Duration::from_secs(20);
        server.inject(&socket, probe.clone(), CONTROL_BUDGET, later);
        no_packet(&socket);
        let b = &server.sessions[&SID].bindings[&LANE];
        assert_eq!(b.seq, 2);
        assert_eq!(b.expires, now + Duration::from_secs(60));
        assert_eq!(
            server.exchange(&socket, probe, 1400, later).kind,
            Kind::Pong
        );
        assert_eq!(
            server.sessions[&SID].retain_until,
            later + Duration::from_secs(60)
        );
    }

    #[test]
    fn confirm_probe_and_selection_replays_do_not_renew_lease() {
        let (mut server, _) = server();
        let socket = peer();
        let now = Instant::now();
        let confirm = bind(&mut server, &socket, LANE, now);
        let mut probe = confirm.clone();
        probe.kind = Kind::Probe;
        probe.seq = 3;
        probe.budget = 1400;
        let select = selection(&confirm, 4, 1, vec![LANE]);
        for (message, size) in [
            (confirm, CONTROL_BUDGET),
            (probe, 1400),
            (select, CONTROL_BUDGET),
        ] {
            if message.seq > 1 {
                server.exchange(&socket, message.clone(), size, now);
            }
            let expires = server.sessions[&SID].bindings[&LANE].expires;
            let seq = server.sessions[&SID].bindings[&LANE].seq;
            let selection_retry = message.kind == Kind::Select;
            server.inject(&socket, message, size, now + Duration::from_secs(5));
            assert_eq!(server.sessions[&SID].bindings[&LANE].expires, expires);
            assert_eq!(server.sessions[&SID].bindings[&LANE].seq, seq);
            if selection_retry {
                assert_eq!(response(&server, &socket).kind, Kind::Selected);
            } else {
                no_packet(&socket);
            }
        }
        assert_eq!(server.sessions[&SID].schedule.routes[0].1, LANE);
    }

    #[test]
    fn switching_groups_does_not_send_unsolicited_copies() {
        let (mut server, upstream) = server();
        server.config.deduplicate = true;
        let old = peer();
        let new = peer();
        let now = Instant::now();
        let first = bind(&mut server, &old, 7, now);
        let second = bind(&mut server, &new, 8, now);
        let mut next = selection(&second, 3, 2, vec![8]);
        next.schedule[0].0 = 1;
        for (socket, m) in [
            (&old, selection(&first, 3, 1, vec![7])),
            (&new, next.clone()),
            (&new, next),
        ] {
            let reply = server.exchange(socket, m, CONTROL_BUDGET, now);
            assert_eq!(reply.kind, Kind::Selected);
        }
        upstream
            .send_to(
                b"data",
                server.sessions[&SID].upstream.local_addr().unwrap(),
            )
            .unwrap();
        server.tick().unwrap();
        assert_eq!(new.recv(&mut [0; 20]).unwrap(), 4);
        no_packet(&old);
    }

    #[test]
    fn selection_generation_and_lane_validation_are_atomic() {
        let (mut server, _) = server();
        let first = peer();
        let second = peer();
        let now = Instant::now();
        let confirm = bind(&mut server, &first, LANE, now);
        bind(&mut server, &second, LANE + 1, now);
        let valid = selection(&confirm, 3, 5, vec![LANE]);
        assert_eq!(
            server.exchange(&first, valid, 1400, now).kind,
            Kind::Selected
        );
        for (seq, generation, lanes) in [
            (4, 4, vec![LANE + 1]),
            (5, 5, vec![LANE + 1]),
            (6, 6, vec![999]),
        ] {
            server.inject(
                &first,
                selection(&confirm, seq, generation, lanes),
                1400,
                now + Duration::from_secs(10),
            );
            assert_eq!(server.sessions[&SID].schedule.generation, 5);
            assert_eq!(server.sessions[&SID].schedule.routes[0].1, LANE);
            assert_eq!(server.sessions[&SID].bindings[&LANE].seq, 3);
            assert_eq!(server.sessions[&SID].bindings[&LANE].expires, now + LEASE);
            no_packet(&first);
        }
        assert_eq!(
            server
                .exchange(&first, selection(&confirm, 7, 5, vec![LANE]), 1400, now)
                .kind,
            Kind::Selected
        );
    }

    #[test]
    fn rebinding_requires_confirmation_and_preserves_upstream() {
        let (mut server, upstream) = server();
        let old = peer();
        let new = peer();
        let now = Instant::now();
        let confirm = bind(&mut server, &old, LANE, now);
        let upstream_addr = server.sessions[&SID].upstream.local_addr().unwrap();
        let mut probe = confirm.clone();
        probe.kind = Kind::Probe;
        probe.seq = 3;
        probe.budget = 1400;
        let challenge = server.exchange(&new, probe, 1400, now);
        assert_eq!(challenge.kind, Kind::Challenge);
        assert_eq!(server.sessions[&SID].bindings[&LANE].tuple, tuple(&old));
        assert!(!server.tuples.contains_key(&tuple(&new)));
        let mut rebind = Control::new(Kind::Probe, SID, LANE, 4);
        rebind.token = challenge.token;
        let mut wrong = rebind.clone();
        wrong.token = confirm.token;
        server.inject(&new, wrong, CONTROL_BUDGET, now);
        assert_eq!(server.sessions[&SID].bindings[&LANE].tuple, tuple(&old));
        assert_eq!(response(&server, &new).token, challenge.token);
        assert_eq!(
            server.exchange(&new, rebind, CONTROL_BUDGET, now).kind,
            Kind::Pong
        );
        assert!(!server.tuples.contains_key(&tuple(&old)));
        assert_eq!(server.tuples[&tuple(&new)], (SID, LANE));
        assert_eq!(
            server.sessions[&SID].upstream.local_addr().unwrap(),
            upstream_addr
        );
        let target = server.sockets[0].local_addr().unwrap();
        old.send_to(b"retired", target).unwrap();
        new.send_to(b"unchanged payload", target).unwrap();
        server.tick().unwrap();
        let mut bytes = [0; 100];
        let (length, source) = upstream.recv_from(&mut bytes).unwrap();
        assert_eq!(&bytes[..length], b"unchanged payload");
        assert_eq!(source, upstream_addr);
        no_packet(&upstream);
        assert_eq!(server.stats.unbound, 1);
    }

    #[test]
    fn old_pending_confirmation_cannot_restore_retired_tuple() {
        let (mut server, _) = server();
        let old = peer();
        let new = peer();
        let now = Instant::now();
        bind(&mut server, &old, LANE, now);
        let old_challenge = server.exchange(
            &old,
            Control::new(Kind::Probe, SID, LANE, 3),
            CONTROL_BUDGET,
            now,
        );
        let new_challenge = server.exchange(
            &new,
            Control::new(Kind::Probe, SID, LANE, 5),
            CONTROL_BUDGET,
            now,
        );
        let mut confirm = Control::new(Kind::Probe, SID, LANE, 6);
        confirm.token = new_challenge.token;
        server.exchange(&new, confirm, CONTROL_BUDGET, now);
        let mut delayed = Control::new(Kind::Probe, SID, LANE, 4);
        delayed.token = old_challenge.token;
        server.inject(&old, delayed, CONTROL_BUDGET, now + Duration::from_secs(1));
        assert_eq!(server.sessions[&SID].bindings[&LANE].tuple, tuple(&new));
        assert!(!server.tuples.contains_key(&tuple(&old)));
        no_packet(&old);
    }

    #[test]
    fn unbound_data_wrong_key_and_control_replay_never_forward() {
        let (mut server, upstream) = server();
        let socket = peer();
        let target = server.sockets[0].local_addr().unwrap();
        let hello = Control::new(Kind::Probe, SID, LANE, 1);
        socket.send_to(b"unbound data", target).unwrap();
        socket
            .send_to(
                &Codec::new(&[2; 32]).seal(&hello, false, 512).unwrap(),
                target,
            )
            .unwrap();
        server.tick().unwrap();
        assert!(server.sessions.is_empty());
        assert!(server.pending.is_empty());
        no_packet(&upstream);
        no_packet(&socket);
        assert_eq!(server.stats.unbound, 2);
        let confirm = bind(&mut server, &socket, LANE, Instant::now());
        socket
            .send_to(
                &server.codec.seal(&confirm, false, CONTROL_BUDGET).unwrap(),
                target,
            )
            .unwrap();
        server.tick().unwrap();
        no_packet(&upstream);
        assert_eq!(server.stats.data_in, 0);
    }

    #[test]
    fn runtime_socket_failure_rejects_confirm_then_recovers() {
        let (mut server, upstream) = server();
        let socket = peer();
        let now = Instant::now();
        let challenge = server.exchange(
            &socket,
            Control::new(Kind::Probe, SID, LANE, 1),
            CONTROL_BUDGET,
            now,
        );
        let mut confirm = Control::new(Kind::Probe, SID, LANE, 2);
        confirm.token = challenge.token;
        server.config.upstream = "[fe80::1]:443".parse().unwrap();
        server.inject(&socket, confirm.clone(), CONTROL_BUDGET, now);
        assert_eq!(server.stats.errors, 1);
        assert!(server.sessions.is_empty());
        assert!(server.tuples.is_empty());
        assert!(server.pending.contains_key(&(tuple(&socket), (SID, LANE))));
        no_packet(&socket);
        server.config.upstream = upstream.local_addr().unwrap();
        confirm.seq += 1;
        assert_eq!(
            server
                .exchange(
                    &socket,
                    confirm,
                    CONTROL_BUDGET,
                    now + Duration::from_secs(1)
                )
                .kind,
            Kind::Pong
        );
        assert_eq!(server.sessions.len(), 1);
        assert_eq!(server.sessions[&SID].bindings.len(), 1);
    }

    #[test]
    fn wildcard_listeners_keep_local_destinations_separate() {
        let (mut server, _) = server();
        server.sockets[0] = Rc::new(net::socket("0.0.0.0:0".parse().unwrap()).unwrap());
        let client = peer();
        let first = tuple(&client);
        let second = (
            first.0,
            first.1,
            net::Local {
                ip: "127.0.0.2".parse().unwrap(),
                ..first.2
            },
        );
        let hello = Control::new(Kind::Probe, SID, LANE, 0);
        let now = Instant::now();
        server
            .control(first, hello.clone(), CONTROL_BUDGET, now)
            .unwrap();
        let a = response(&server, &client);
        server.control(second, hello, CONTROL_BUDGET, now).unwrap();
        let b = response(&server, &client);
        assert_ne!(a.token, b.token);
        let mut confirm = Control::new(Kind::Probe, SID, LANE, 1);
        confirm.token = a.token;
        server
            .control(second, confirm.clone(), CONTROL_BUDGET, now)
            .unwrap();
        assert!(server.sessions.values().all(|s| s.bindings.is_empty()));
        confirm.token = b.token;
        server
            .control(second, confirm, CONTROL_BUDGET, now)
            .unwrap();
        assert_eq!(server.sessions[&SID].bindings[&LANE].tuple, second);
    }
}
