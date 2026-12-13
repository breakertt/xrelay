use crate::{
    dedup::Dedup,
    delivery::Delivery,
    hedge::{Hedge, Path},
    net::{self, Counters},
    policy::ScheduleState,
    protocol::{
        Codec, Control, Decoded, Kind, SessionId, CONTROL_BUDGET, MAX_BINDINGS_PER_SESSION,
        MAX_GROUPS,
    },
    ServerConfig,
};
use anyhow::Result;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

type LaneKey = (SessionId, u64);
type Tuple = (usize, SocketAddr, net::Local);
const LEASE: Duration = Duration::from_secs(60);
struct Binding {
    tuple: Tuple,
    token: [u8; 16],
    seq: u64,
    expires: Instant,
    ceiling: u16,
    probed: Option<(u64, u16)>,
    delivery: Delivery,
}
impl Binding {
    fn repair_path(&self, id: u64, now: Instant) -> Option<Path> {
        let plan = self.delivery.receipts.path?;
        (self.expires > now && self.ceiling >= CONTROL_BUDGET as u16).then_some(Path {
            id,
            plan,
            ceiling: self.ceiling.into(),
        })
    }

    fn send(&mut self, sockets: &[UdpSocket], data: &[u8]) -> bool {
        match net::send(&sockets[self.tuple.0], data, self.tuple.1, self.tuple.2) {
            Ok(_) => true,
            Err(error) => {
                if error.raw_os_error() == Some(libc::EMSGSIZE) {
                    self.packet_too_large(data.len());
                }
                false
            }
        }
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
    retain_until: Instant,
    schedule: ScheduleState,
    dedup: Dedup,
    hedge: Hedge,
}
struct Server {
    config: ServerConfig,
    codec: Codec,
    sockets: Vec<UdpSocket>,
    bindings: HashMap<LaneKey, Binding>,
    tuples: HashMap<Tuple, LaneKey>,
    pending: HashMap<(Tuple, LaneKey), Pending>,
    sessions: HashMap<SessionId, Session>,
    rate_epoch: Instant,
    rate_total: usize,
    rate_ips: HashMap<IpAddr, usize>,
    stats: Counters,
}
impl Server {
    fn response(&mut self, tuple: Tuple, msg: &Control, size: usize) -> bool {
        let result = self
            .codec
            .seal(msg, true, size)
            .map_err(std::io::Error::other)
            .and_then(|bytes| net::send(&self.sockets[tuple.0], &bytes, tuple.1, tuple.2));
        match result {
            Ok(_) => {
                self.stats.control_out += 1;
                true
            }
            Err(error) => {
                self.stats.errors += 1;
                if error.raw_os_error() == Some(libc::EMSGSIZE) {
                    if let Some(b) = self.bindings.get_mut(&(msg.session, msg.lane)) {
                        b.packet_too_large(size);
                    }
                }
                false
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
    fn challenge(&mut self, tuple: Tuple, m: &Control, now: Instant) {
        let key = (m.session, m.lane);
        if self.pending.len() >= 1024 {
            return;
        }
        let p = self.pending.entry((tuple, key)).or_insert_with(|| Pending {
            token: rand::random(),
            seq: m.seq,
            expires: now + Duration::from_secs(10),
        });
        // Repeated Hello packets share the challenge until expiry.
        let mut reply = Control::new(Kind::Challenge, m.session, m.lane, m.seq);
        reply.token = p.token;
        self.response(tuple, &reply, CONTROL_BUDGET);
    }
    fn control(&mut self, tuple: Tuple, m: Control, size: usize, now: Instant) -> Result<()> {
        self.stats.control_in += 1;
        let key = (m.session, m.lane);
        if m.kind == Kind::Hello {
            self.challenge(tuple, &m, now);
            return Ok(());
        }
        if m.kind == Kind::Confirm {
            let valid = self
                .pending
                .get(&(tuple, key))
                .is_some_and(|p| p.token == m.token && p.expires > now && m.seq > p.seq);
            if !valid || self.bindings.get(&key).is_some_and(|b| m.seq <= b.seq) {
                return Ok(());
            }
            if self.bindings.len() >= 1024 && !self.bindings.contains_key(&key) {
                return Ok(());
            }
            if !self.bindings.contains_key(&key)
                && self
                    .bindings
                    .keys()
                    .filter(|(s, _)| *s == m.session)
                    .count()
                    >= MAX_BINDINGS_PER_SESSION
            {
                return Ok(());
            }
            if self.tuples.get(&tuple).is_some_and(|k| *k != key) {
                return Ok(());
            }
            if !self.sessions.contains_key(&m.session) {
                if self.sessions.len() >= 1024 {
                    return Ok(());
                }
                let upstream = match net::connected(self.config.upstream) {
                    Ok(socket) => socket,
                    Err(error) => {
                        self.stats.errors += 1;
                        net::log(
                            serde_json::json!({"event":"upstream_open_error","session":m.session,"upstream":self.config.upstream.to_string(),"error":error.to_string()}),
                        );
                        return Ok(());
                    }
                };
                net::log(
                    serde_json::json!({"event":"session", "session":m.session,"upstream":upstream.local_addr()?.to_string()}),
                );
                self.sessions.insert(
                    m.session,
                    Session {
                        upstream,
                        retain_until: now + LEASE,
                        schedule: ScheduleState::default(),
                        dedup: Dedup::default(),
                        hedge: Hedge::default(),
                    },
                );
            }
            self.pending
                .retain(|(_, pending_key), _| *pending_key != key);
            if let Some(old) = self.bindings.remove(&key) {
                self.tuples.remove(&old.tuple);
            }
            self.sessions.get_mut(&m.session).unwrap().retain_until = now + LEASE;
            self.bindings.insert(
                key,
                Binding {
                    tuple,
                    token: m.token,
                    seq: m.seq,
                    expires: now + LEASE,
                    ceiling: 0,
                    probed: None,
                    delivery: Delivery::default(),
                },
            );
            self.tuples.insert(tuple, key);
            let mut reply = Control::new(Kind::Ready, m.session, m.lane, m.seq);
            reply.token = m.token;
            reply.observed = Some(tuple.1);
            reply.budget = self.config.budget;
            self.response(tuple, &reply, CONTROL_BUDGET);
            net::log(
                serde_json::json!({"event":"bound","lane":m.lane,"observed":tuple.1.to_string()}),
            );
            return Ok(());
        }
        if !matches!(m.kind, Kind::Probe | Kind::Select | Kind::Retire) {
            return Ok(());
        }
        if m.kind == Kind::Probe
            && (!(CONTROL_BUDGET..=self.config.budget).contains(&size) || m.budget != size)
        {
            return Ok(());
        }
        let Some(binding) = self
            .bindings
            .get(&key)
            .filter(|b| b.tuple == tuple && b.token == m.token && b.expires > now)
        else {
            self.challenge(tuple, &m, now);
            return Ok(());
        };
        if m.seq <= binding.seq {
            // Exact schedule retries can repeat the ACK, but never renew authorization.
            let session = &self.sessions[&m.session];
            if m.kind == Kind::Select && session.schedule.matches(m.generation, &m.schedule) {
                let mut reply = m;
                reply.kind = Kind::Selected;
                self.response(tuple, &reply, CONTROL_BUDGET);
            }
            return Ok(());
        }
        if m.kind == Kind::Retire {
            self.bindings.remove(&key);
            self.tuples.remove(&tuple);
            let mut reply = m;
            reply.kind = Kind::Retired;
            self.response(tuple, &reply, CONTROL_BUDGET);
            return Ok(());
        }
        // A Select can confirm its own lane's Pong. Validate the entire
        // schedule before consuming that evidence or renewing the lease.
        let proof = binding.probed.filter(|(seq, _)| *seq == m.pong);
        let ceiling = m
            .verified
            .min(binding.ceiling.max(proof.map_or(0, |(_, size)| size)));
        let session = self.sessions.get_mut(&m.session).unwrap();
        if m.kind == Kind::Select {
            let eligible = |lane: crate::protocol::RouteLane| {
                let limit = if lane.0 == m.lane {
                    ceiling
                } else {
                    self.bindings
                        .get(&(m.session, lane.0))
                        .filter(|b| b.expires > now)
                        .map_or(0, |b| b.ceiling)
                };
                lane.1 <= limit && usize::from(lane.1) <= self.config.budget
            };
            if !m
                .schedule
                .iter()
                .all(|r| eligible(r.1) && r.2.is_none_or(eligible))
                || !session.schedule.apply(m.generation, &m.schedule, now)
            {
                return Ok(());
            }
        }
        let binding = self.bindings.get_mut(&key).unwrap();
        binding.seq = m.seq;
        if proof.is_some() {
            binding.probed = None;
        }
        binding.ceiling = ceiling;
        binding.expires = now + LEASE;
        // All leases have the same duration. The last renewal is the latest
        // expiry, even if this binding retires before the next tick.
        session.retain_until = binding.expires;
        if m.kind == Kind::Probe {
            let mut reply = Control::new(Kind::Pong, m.session, m.lane, m.seq);
            reply.token = m.token;
            reply.observed = Some(tuple.1);
            reply.budget = size;
            if self.config.deduplicate {
                if let Some(request) = &m.delivery {
                    reply.delivery = Some(binding.delivery.report(now, Some(request)));
                    reply.repair = m.repair.filter(|p| usize::from(p.group) < MAX_GROUPS);
                }
            }
            binding.delivery.receipts.path = reply.repair;
            if self.response(tuple, &reply, size) {
                self.bindings.get_mut(&key).unwrap().probed = Some((m.seq, size as u16));
            }
        } else {
            let mut reply = m;
            reply.kind = Kind::Selected;
            self.response(tuple, &reply, CONTROL_BUDGET);
        }
        Ok(())
    }
    fn tick(&mut self) -> Result<()> {
        let now = Instant::now();
        let assigned = net::addresses(&[])?;
        self.pending
            .retain(|(tuple, _), p| p.expires > now && tuple.2.present(&assigned));
        self.bindings
            .retain(|_, b| b.expires > now && b.tuple.2.present(&assigned));
        self.tuples.retain(|_, k| self.bindings.contains_key(k));
        self.sessions
            .retain(|_, session| session.retain_until > now);
        let mut buffer = [0u8; 65535];
        for index in 0..self.sockets.len() {
            for _ in 0..64 {
                let (len, peer, local) = match net::receive(&self.sockets[index], &mut buffer) {
                    Ok(v) => v,
                    Err(e) if net::receive_error(&e) => break,
                    Err(_) => {
                        self.stats.errors += 1;
                        break;
                    }
                };
                let tuple = (index, peer, local);
                if !self.tuples.contains_key(&tuple) && !self.admit(peer.ip(), now) {
                    continue;
                }
                match self.codec.decode(&buffer[..len], false) {
                    Decoded::Message(m) => {
                        self.control(tuple, m, len, now)?;
                    }
                    Decoded::Receipt(ack) => {
                        if let Some(key @ (sid, id)) = self.tuples.get(&tuple) {
                            let b = self.bindings.get_mut(key).unwrap();
                            if b.delivery.receipts.accept(b.token, &ack) {
                                self.stats.control_in += 1;
                                self.sessions.get_mut(sid).unwrap().hedge.confirm(
                                    *id,
                                    &ack,
                                    &mut self.stats,
                                );
                            }
                        }
                    }
                    Decoded::Invalid => {}
                    Decoded::Unauthenticated => {
                        if len > self.config.budget {
                            self.stats.oversize += 1;
                            continue;
                        }
                        if let Some(key @ (sid, _)) = self.tuples.get(&tuple) {
                            let session = self.sessions.get_mut(sid).unwrap();
                            if self.config.deduplicate {
                                let b = self.bindings.get_mut(key).unwrap();
                                b.delivery.received(&b.token, &buffer[..len], now);
                            }
                            if self.config.deduplicate
                                && session.dedup.duplicate(&buffer[..len], now)
                            {
                                self.stats.duplicates += 1;
                                continue;
                            }
                            self.stats.data_in += 1;
                            self.stats.bytes_in += len as u64;
                            if session.upstream.send(&buffer[..len]).is_err() {
                                self.stats.errors += 1;
                            }
                        } else {
                            self.stats.unbound += 1;
                        }
                    }
                }
            }
        }
        for b in self.bindings.values_mut() {
            b.delivery.receipts.send_due(
                b.token,
                now,
                &self.codec,
                true,
                &mut self.stats,
                |p| net::send(&self.sockets[b.tuple.0], p, b.tuple.1, b.tuple.2),
            )?;
        }
        for (sid, session) in &mut self.sessions {
            if session.hedge.due(now) {
                let paths: Vec<_> = self
                    .bindings
                    .iter()
                    .filter(|((s, _), _)| s == sid)
                    .filter_map(|((_, id), b)| b.repair_path(*id, now))
                    .collect();
                session
                    .hedge
                    .repair(now, &paths, &mut self.stats, |id, data| {
                        let b = self.bindings.get_mut(&(*sid, id)).unwrap();
                        b.send(&self.sockets, data)
                            .then(|| b.delivery.sent(&b.token, data, now))
                    });
            }
            for _ in 0..64 {
                let len = match session.upstream.recv(&mut buffer) {
                    Ok(n) => n,
                    Err(e) if net::receive_error(&e) => break,
                    Err(_) => {
                        self.stats.errors += 1;
                        break;
                    }
                };
                if len > self.config.budget {
                    self.stats.oversize += 1;
                    continue;
                }
                let chosen = session.schedule.targets(now, len, |id| {
                    self.bindings.get(&(*sid, id)).is_some_and(|b| {
                        b.expires > now && b.ceiling > 0 && len <= b.ceiling as usize
                    })
                });
                if chosen.is_empty() {
                    self.stats.oversize += 1;
                }
                let single = chosen.len() == 1;
                for id in chosen {
                    let b = self.bindings.get_mut(&(*sid, id)).unwrap();
                    if !b.send(&self.sockets, &buffer[..len]) {
                        self.stats.errors += 1;
                        continue;
                    }
                    self.stats.data_out += 1;
                    self.stats.bytes_out += len as u64;
                    if self.config.deduplicate {
                        let hash = b.delivery.sent(&b.token, &buffer[..len], now);
                        if let Some(path) = b.repair_path(id, now).filter(|_| single) {
                            session.hedge.track(path, hash, &buffer[..len], now, false);
                        }
                    }
                }
            }
        }
        Ok(())
    }
}
pub fn run(config: ServerConfig, codec: Codec) -> Result<()> {
    let sockets = config
        .listen
        .iter()
        .map(|a| net::socket(*a))
        .collect::<Result<Vec<_>>>()?;
    let mut s = Server {
        config,
        codec,
        sockets,
        bindings: HashMap::new(),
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
                "active_lanes":s.bindings.len(),
                "sessions":s.sessions.iter().map(|(sid, session)| serde_json::json!({
                    "selected_groups":session.schedule.routes.iter().map(|r| r.0).collect::<Vec<_>>(),
                    "effective_mtu":session.schedule.routes.iter().map(|r| s.bindings.get(&(*sid,r.1.0)).filter(|b| b.expires > Instant::now()).map_or(0,|b| b.ceiling.min(r.1.1))).min().unwrap_or(0)
                })).collect::<Vec<_>>() }));
            net::log(
                serde_json::json!({"event":"stats","role":"server","counters":s.stats,"sessions":s.sessions.len(),"lanes":s.bindings.len()}),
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
                sockets: vec![listener],
                bindings: HashMap::new(),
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

    fn bind(server: &mut Server, socket: &UdpSocket, lane: u64, now: Instant) -> Control {
        server
            .control(
                tuple(socket),
                Control::new(Kind::Hello, SID, lane, 0),
                512,
                now,
            )
            .unwrap();
        let challenge = response(server, socket);
        assert_eq!(challenge.kind, Kind::Challenge);
        let mut confirm = Control::new(Kind::Confirm, SID, lane, 1);
        confirm.token = challenge.token;
        server
            .control(tuple(socket), confirm.clone(), 512, now)
            .unwrap();
        let ready = response(server, socket);
        assert_eq!(ready.kind, Kind::Ready);
        assert_eq!(ready.budget, server.config.budget);
        let mut probe = confirm.clone();
        probe.kind = Kind::Probe;
        probe.seq = 2;
        probe.budget = 1400;
        server.control(tuple(socket), probe, 1400, now).unwrap();
        assert_eq!(response(server, socket).kind, Kind::Pong);
        confirm.verified = 1400;
        confirm.pong = 2;
        server.bindings.get_mut(&(SID, lane)).unwrap().ceiling = 1400;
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
            .map(|(g, id)| {
                crate::protocol::GroupRoute(g as u8, crate::protocol::RouteLane(id, 1400), None)
            })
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
        server.sockets[0] = net::socket("[::1]:0".parse().unwrap()).unwrap();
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
        server.control(tuple(&client), probe, 1452, now).unwrap();
        assert_eq!(
            server.stats.errors, 1,
            "the oversized Pong must hit EMSGSIZE"
        );
        assert_eq!(server.bindings[&(SID, LANE)].ceiling, 1400);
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
        server
            .control(
                tuple(&client),
                selection(&confirm, 3, 1, vec![LANE]),
                CONTROL_BUDGET,
                now,
            )
            .unwrap();
        response(&server, &client);
        ipv6_mtu(&server.sockets[0], 1280);
        let upstream_peer = server.sessions[&SID].upstream.local_addr().unwrap();
        upstream.send_to(&[1; 1400], upstream_peer).unwrap();
        server.tick().unwrap();
        assert_eq!(server.bindings[&(SID, LANE)].ceiling, 1232);
        no_packet(&client);
        ipv6_mtu(&server.sockets[0], 1448);
        let mut probe = confirm.clone();
        probe.kind = Kind::Probe;
        probe.seq = 4;
        probe.budget = 1400;
        server
            .control(tuple(&client), probe.clone(), 1400, now)
            .unwrap();
        // The network discards this Pong. The client retains its earlier 1400-byte claim.
        assert_eq!(response(&server, &client).kind, Kind::Pong);
        probe.seq = 5;
        probe.budget = CONTROL_BUDGET;
        server
            .control(tuple(&client), probe.clone(), CONTROL_BUDGET, now)
            .unwrap();
        assert_eq!(
            server.bindings[&(SID, LANE)].ceiling,
            1232,
            "a send-successful but unreceived Pong restored the old claim"
        );
        let baseline = response(&server, &client);
        probe.seq = 6;
        probe.pong = baseline.seq;
        server
            .control(tuple(&client), probe.clone(), CONTROL_BUDGET, now)
            .unwrap();
        response(&server, &client);
        assert_eq!(
            server.bindings[&(SID, LANE)].ceiling,
            1232,
            "a received baseline Pong confirmed an old larger claim"
        );
        upstream.send_to(&[2; 1300], upstream_peer).unwrap();
        server.tick().unwrap();
        no_packet(&client); // The older 1400-byte schedule still obeys the current binding.
        probe.seq = 7;
        probe.budget = 1400;
        server
            .control(tuple(&client), probe.clone(), 1400, now)
            .unwrap();
        let fresh = response(&server, &client);
        probe.seq = 8;
        probe.budget = CONTROL_BUDGET;
        probe.pong = fresh.seq;
        server
            .control(tuple(&client), probe.clone(), CONTROL_BUDGET, now)
            .unwrap();
        response(&server, &client);
        assert_eq!(server.bindings[&(SID, LANE)].ceiling, 1400);
        probe.seq = 9;
        probe.pong = 0; // Current qualification does not require another receipt or handshake.
        server
            .control(tuple(&client), probe, CONTROL_BUDGET, now)
            .unwrap();
        response(&server, &client);
        assert_eq!(server.bindings[&(SID, LANE)].ceiling, 1400);
        upstream.send_to(&[3; 1300], upstream_peer).unwrap();
        server.tick().unwrap();
        let mut bytes = [0; 1452];
        let n = client.recv(&mut bytes).unwrap();
        assert_eq!(&bytes[..n], &[3; 1300]);
    }

    #[test]
    fn first_schedule_confirms_baseline_pong_before_downlink() {
        use crate::protocol::{GroupRoute, RouteLane};
        let (mut server, upstream) = server();
        let socket = peer();
        let now = Instant::now();
        server
            .control(
                tuple(&socket),
                Control::new(Kind::Hello, SID, LANE, 0),
                CONTROL_BUDGET,
                now,
            )
            .unwrap();
        let challenge = response(&server, &socket);
        let mut control = Control::new(Kind::Confirm, SID, LANE, 1);
        control.token = challenge.token;
        server
            .control(tuple(&socket), control.clone(), CONTROL_BUDGET, now)
            .unwrap();
        response(&server, &socket);
        control.kind = Kind::Probe;
        control.seq = 2;
        control.budget = CONTROL_BUDGET;
        server
            .control(tuple(&socket), control.clone(), CONTROL_BUDGET, now)
            .unwrap();
        let pong = response(&server, &socket);
        assert_eq!(pong.budget, CONTROL_BUDGET);
        assert_eq!(server.bindings[&(SID, LANE)].ceiling, 0);
        control.kind = Kind::Select;
        control.seq = 3;
        control.generation = 1;
        control.verified = CONTROL_BUDGET as u16;
        control.pong = 2;
        control.schedule = vec![GroupRoute(0, RouteLane(LANE, CONTROL_BUDGET as u16), None)];
        server
            .control(tuple(&socket), control, CONTROL_BUDGET, now)
            .unwrap();
        assert_eq!(response(&server, &socket).kind, Kind::Selected);
        assert_eq!(server.bindings[&(SID, LANE)].ceiling, CONTROL_BUDGET as u16);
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
        let b = server.bindings.get_mut(&(SID, LANE)).unwrap();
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
        server.control(tuple(&socket), probe, 1232, now).unwrap();
        assert_eq!(server.bindings[&(SID, LANE)].probed, None);
        assert_eq!(server.bindings[&(SID, LANE)].ceiling, 0);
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
        server
            .control(tuple(&socket), probe, CONTROL_BUDGET, now)
            .unwrap();
        let pong = response(&server, &socket);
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
                    retain_until: now + Duration::from_secs(60),
                    schedule: ScheduleState::default(),
                    dedup: Dedup::default(),
                    hedge: Hedge::default(),
                },
            );
        }
        let client = peer();
        server
            .control(
                tuple(&client),
                Control::new(Kind::Hello, SID, LANE, 0),
                CONTROL_BUDGET,
                now,
            )
            .unwrap();
        let challenge = response(&server, &client);
        let mut confirm = Control::new(Kind::Confirm, SID, LANE, 1);
        confirm.token = challenge.token;
        server
            .control(tuple(&client), confirm, CONTROL_BUDGET, now)
            .unwrap();
        assert_eq!(
            server.sessions.len(),
            1024,
            "orphaned sessions bypassed capacity"
        );
        assert!(server.bindings.is_empty());
    }

    #[test]
    fn rebound_binding_requires_fresh_qualification_before_downlink() {
        let (mut server, upstream) = server();
        let old = peer();
        let new = peer();
        let now = Instant::now();
        let confirm = bind(&mut server, &old, LANE, now);
        server
            .control(
                tuple(&old),
                selection(&confirm, 3, 1, vec![LANE]),
                CONTROL_BUDGET,
                now,
            )
            .unwrap();
        response(&server, &old);
        let target = server.sockets[0].local_addr().unwrap();
        let hello = Control::new(Kind::Hello, SID, LANE, 4);
        new.send_to(
            &server.codec.seal(&hello, false, CONTROL_BUDGET).unwrap(),
            target,
        )
        .unwrap();
        server.tick().unwrap();
        let challenge = response(&server, &new);
        let mut rebind = Control::new(Kind::Confirm, SID, LANE, 5);
        rebind.token = challenge.token;
        new.send_to(
            &server.codec.seal(&rebind, false, CONTROL_BUDGET).unwrap(),
            target,
        )
        .unwrap();
        server.tick().unwrap();
        assert_eq!(response(&server, &new).kind, Kind::Ready);
        assert_eq!(server.bindings[&(SID, LANE)].ceiling, 0);
        assert_eq!(server.sessions[&SID].schedule.generation, 1);
        let upstream_peer = server.sessions[&SID].upstream.local_addr().unwrap();
        for payload in [b"unqualified downlink".as_slice(), b""] {
            upstream.send_to(payload, upstream_peer).unwrap();
            server.tick().unwrap();
            no_packet(&new);
            no_packet(&old);
        }
        rebind.kind = Kind::Probe;
        rebind.seq = 6;
        rebind.budget = 1400;
        new.send_to(&server.codec.seal(&rebind, false, 1400).unwrap(), target)
            .unwrap();
        server.tick().unwrap();
        assert_eq!(response(&server, &new).kind, Kind::Pong);
        // Receipt alone is one-way evidence. The next authenticated control confirms the Pong.
        assert_eq!(server.bindings[&(SID, LANE)].ceiling, 0);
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
        // The current binding's ceiling also bounds an older schedule's larger ceiling.
        server.bindings.get_mut(&(SID, LANE)).unwrap().ceiling = 1280;
        upstream.send_to(&[1; 1281], upstream_peer).unwrap();
        server.tick().unwrap();
        no_packet(&new);
    }

    #[test]
    fn complete_schedule_ack_overlap_and_independent_expiry() {
        use crate::protocol::{GroupRoute, RouteLane};
        let (mut server, upstream) = server();
        let old = peer();
        let new = peer();
        let other = peer();
        let now = Instant::now();
        let confirm = bind(&mut server, &old, 7, now);
        bind(&mut server, &new, 8, now);
        bind(&mut server, &other, 9, now);
        let first = selection(&confirm, 3, 1, vec![7, 9]);
        server
            .control(tuple(&old), first, CONTROL_BUDGET, now)
            .unwrap();
        response(&server, &old);
        let mut second = selection(&confirm, 4, 2, vec![8, 9]);
        second.schedule = vec![
            GroupRoute(0, RouteLane(8, 1400), Some(RouteLane(7, 1400))),
            GroupRoute(1, RouteLane(9, 1400), None),
        ];
        let wire = server.codec.seal(&second, false, CONTROL_BUDGET).unwrap();
        old.send_to(&wire, server.sockets[0].local_addr().unwrap())
            .unwrap();
        server.tick().unwrap();
        assert_eq!(response(&server, &old).schedule, second.schedule);
        let upstream_peer = server.sessions[&SID].upstream.local_addr().unwrap();
        upstream.send_to(b"first group", upstream_peer).unwrap();
        upstream.send_to(b"second group", upstream_peer).unwrap();
        server.tick().unwrap();
        let mut buffer = [0; 100];
        assert_eq!(new.recv(&mut buffer).unwrap(), 11);
        assert_eq!(&buffer[..11], b"first group");
        assert_eq!(old.recv(&mut buffer).unwrap(), 11);
        assert_eq!(&buffer[..11], b"first group");
        assert_eq!(other.recv(&mut buffer).unwrap(), 12);
        assert_eq!(&buffer[..12], b"second group");
        let expires = server.bindings[&(SID, 7)].expires;
        std::thread::sleep(Duration::from_millis(1050));
        // A captured exact retry repeats the ACK but cannot renew binding or overlap.
        old.send_to(&wire, server.sockets[0].local_addr().unwrap())
            .unwrap();
        server.tick().unwrap();
        assert_eq!(response(&server, &old).schedule, second.schedule);
        assert_eq!(server.bindings[&(SID, 7)].expires, expires);
        upstream.send_to(b"after expiry", upstream_peer).unwrap();
        server.tick().unwrap();
        assert_eq!(new.recv(&mut buffer).unwrap(), 12);
        no_packet(&old);
        let mut changed = second.clone();
        changed.seq += 1;
        changed.schedule[0].1 .1 = 1300;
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
        assert_eq!(server.bindings.len(), 32);
        server
            .control(
                tuple(&sockets[32]),
                Control::new(Kind::Hello, SID, 32, 0),
                CONTROL_BUDGET,
                now,
            )
            .unwrap();
        let challenge = response(&server, &sockets[32]);
        let mut extra = Control::new(Kind::Confirm, SID, 32, 1);
        extra.token = challenge.token;
        server
            .control(tuple(&sockets[32]), extra.clone(), CONTROL_BUDGET, now)
            .unwrap();
        no_packet(&sockets[32]);
        let mut retire = confirms[0].clone();
        retire.kind = Kind::Retire;
        retire.seq = 3;
        server
            .control(tuple(&sockets[0]), retire.clone(), CONTROL_BUDGET, now)
            .unwrap();
        assert_eq!(response(&server, &sockets[0]).kind, Kind::Retired);
        server
            .control(tuple(&sockets[32]), extra, CONTROL_BUDGET, now)
            .unwrap();
        assert_eq!(response(&server, &sockets[32]).kind, Kind::Ready);
        assert_eq!(server.bindings.len(), 32);
        assert!(!server.tuples.contains_key(&tuple(&sockets[0])));
        // No retirement reaches the server for lane 1. Its ordinary lease is absolute.
        assert_eq!(
            server.bindings[&(SID, 1)].expires,
            now + Duration::from_secs(60)
        );
        server.bindings.get_mut(&(SID, 1)).unwrap().expires =
            Instant::now() - Duration::from_millis(1);
        server.tick().unwrap();
        assert!(!server.bindings.contains_key(&(SID, 1)));
        assert!(!server.tuples.contains_key(&tuple(&sockets[1])));
    }

    #[test]
    fn unprobed_and_expired_lanes_cannot_enter_schedule() {
        let (mut server, _) = server();
        let now = Instant::now();
        let socket = peer();
        let confirm = bind(&mut server, &socket, LANE, now);
        server.bindings.get_mut(&(SID, LANE)).unwrap().ceiling = 0;
        server.bindings.get_mut(&(SID, LANE)).unwrap().probed = None;
        server
            .control(
                tuple(&socket),
                selection(&confirm, 3, 1, vec![LANE]),
                CONTROL_BUDGET,
                now,
            )
            .unwrap();
        no_packet(&socket);
        assert!(server.sessions[&SID].schedule.routes.is_empty());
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
        server
            .control(tuple(&socket), probe.clone(), CONTROL_BUDGET, later)
            .unwrap();
        no_packet(&socket);
        let b = &server.bindings[&(SID, LANE)];
        assert_eq!(b.seq, 2);
        assert_eq!(b.expires, now + Duration::from_secs(60));
        server.control(tuple(&socket), probe, 1400, later).unwrap();
        assert_eq!(response(&server, &socket).kind, Kind::Pong);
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
        for (message, size) in [(confirm, 512), (probe, 1400), (select, 1400)] {
            if message.kind != Kind::Confirm {
                server
                    .control(tuple(&socket), message.clone(), size, now)
                    .unwrap();
                response(&server, &socket);
            }
            let expires = server.bindings[&(SID, LANE)].expires;
            let seq = server.bindings[&(SID, LANE)].seq;
            let selection_retry = message.kind == Kind::Select;
            server
                .control(tuple(&socket), message, size, now + Duration::from_secs(5))
                .unwrap();
            assert_eq!(server.bindings[&(SID, LANE)].expires, expires);
            assert_eq!(server.bindings[&(SID, LANE)].seq, seq);
            if selection_retry {
                assert_eq!(response(&server, &socket).kind, Kind::Selected);
            } else {
                no_packet(&socket);
            }
        }
        assert_eq!(server.sessions[&SID].schedule.routes[0].1 .0, LANE);
    }

    #[test]
    fn legacy_selection_echoes_hint_without_sending_unsolicited_copies() {
        let (mut server, upstream) = server();
        server.config.deduplicate = true;
        let old = peer();
        let new = peer();
        let now = Instant::now();
        let first = bind(&mut server, &old, 7, now);
        let second = bind(&mut server, &new, 8, now);
        let mut next = selection(&second, 3, 2, vec![8]);
        next.schedule[0].0 = 1;
        next.rescue = Some(7);
        for (socket, m) in [
            (&old, selection(&first, 3, 1, vec![7])),
            (&new, next.clone()),
            (&new, next),
        ] {
            server
                .control(tuple(socket), m.clone(), CONTROL_BUDGET, now)
                .unwrap();
            let reply = response(&server, socket);
            assert_eq!(reply.kind, Kind::Selected);
            assert_eq!(reply.rescue, m.rescue);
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
        server.control(tuple(&first), valid, 1400, now).unwrap();
        assert_eq!(response(&server, &first).kind, Kind::Selected);
        for (seq, generation, lanes) in [
            (4, 4, vec![LANE + 1]),
            (5, 5, vec![LANE + 1]),
            (6, 6, vec![999]),
        ] {
            server
                .control(
                    tuple(&first),
                    selection(&confirm, seq, generation, lanes),
                    1400,
                    now + Duration::from_secs(10),
                )
                .unwrap();
            assert_eq!(server.sessions[&SID].schedule.generation, 5);
            assert_eq!(server.sessions[&SID].schedule.routes[0].1 .0, LANE);
            assert_eq!(server.bindings[&(SID, LANE)].seq, 3);
            assert_eq!(server.bindings[&(SID, LANE)].expires, now + LEASE);
            no_packet(&first);
        }
        server
            .control(
                tuple(&first),
                selection(&confirm, 7, 5, vec![LANE]),
                1400,
                now,
            )
            .unwrap();
        assert_eq!(response(&server, &first).kind, Kind::Selected);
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
        server.control(tuple(&new), probe, 1400, now).unwrap();
        let challenge = response(&server, &new);
        assert_eq!(challenge.kind, Kind::Challenge);
        assert_eq!(server.bindings[&(SID, LANE)].tuple, tuple(&old));
        assert!(!server.tuples.contains_key(&tuple(&new)));
        let mut rebind = Control::new(Kind::Confirm, SID, LANE, 4);
        rebind.token = challenge.token;
        let mut wrong = rebind.clone();
        wrong.token = confirm.token;
        server.control(tuple(&new), wrong, 512, now).unwrap();
        assert_eq!(server.bindings[&(SID, LANE)].tuple, tuple(&old));
        no_packet(&new);
        server.control(tuple(&new), rebind, 512, now).unwrap();
        assert_eq!(response(&server, &new).kind, Kind::Ready);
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
        server
            .control(
                tuple(&old),
                Control::new(Kind::Hello, SID, LANE, 3),
                512,
                now,
            )
            .unwrap();
        let old_challenge = response(&server, &old);
        server
            .control(
                tuple(&new),
                Control::new(Kind::Hello, SID, LANE, 5),
                512,
                now,
            )
            .unwrap();
        let new_challenge = response(&server, &new);
        let mut confirm = Control::new(Kind::Confirm, SID, LANE, 6);
        confirm.token = new_challenge.token;
        server.control(tuple(&new), confirm, 512, now).unwrap();
        response(&server, &new);
        let mut delayed = Control::new(Kind::Confirm, SID, LANE, 4);
        delayed.token = old_challenge.token;
        server
            .control(tuple(&old), delayed, 512, now + Duration::from_secs(1))
            .unwrap();
        assert_eq!(server.bindings[&(SID, LANE)].tuple, tuple(&new));
        assert!(!server.tuples.contains_key(&tuple(&old)));
        no_packet(&old);
    }

    #[test]
    fn unbound_data_wrong_key_and_control_replay_never_forward() {
        let (mut server, upstream) = server();
        let socket = peer();
        let target = server.sockets[0].local_addr().unwrap();
        let hello = Control::new(Kind::Hello, SID, LANE, 1);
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
            .send_to(&server.codec.seal(&confirm, false, 512).unwrap(), target)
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
        server
            .control(
                tuple(&socket),
                Control::new(Kind::Hello, SID, LANE, 1),
                512,
                now,
            )
            .unwrap();
        let challenge = response(&server, &socket);
        let mut confirm = Control::new(Kind::Confirm, SID, LANE, 2);
        confirm.token = challenge.token;
        server.config.upstream = "[fe80::1]:443".parse().unwrap();
        server
            .control(tuple(&socket), confirm.clone(), 512, now)
            .unwrap();
        assert_eq!(server.stats.errors, 1);
        assert!(server.sessions.is_empty());
        assert!(server.bindings.is_empty());
        assert!(server.tuples.is_empty());
        assert!(server.pending.contains_key(&(tuple(&socket), (SID, LANE))));
        no_packet(&socket);
        server.config.upstream = upstream.local_addr().unwrap();
        confirm.seq += 1;
        server
            .control(tuple(&socket), confirm, 512, now + Duration::from_secs(1))
            .unwrap();
        assert_eq!(response(&server, &socket).kind, Kind::Ready);
        assert_eq!(server.sessions.len(), 1);
        assert_eq!(server.bindings.len(), 1);
    }

    #[test]
    fn wildcard_listeners_keep_local_destinations_separate() {
        let (mut server, _) = server();
        server.sockets[0] = net::socket("0.0.0.0:0".parse().unwrap()).unwrap();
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
        let hello = Control::new(Kind::Hello, SID, LANE, 0);
        let now = Instant::now();
        server
            .control(first, hello.clone(), CONTROL_BUDGET, now)
            .unwrap();
        let a = response(&server, &client);
        server.control(second, hello, CONTROL_BUDGET, now).unwrap();
        let b = response(&server, &client);
        assert_ne!(a.token, b.token);
        let mut confirm = Control::new(Kind::Confirm, SID, LANE, 1);
        confirm.token = a.token;
        server
            .control(second, confirm.clone(), CONTROL_BUDGET, now)
            .unwrap();
        assert!(server.bindings.is_empty());
        confirm.token = b.token;
        server
            .control(second, confirm, CONTROL_BUDGET, now)
            .unwrap();
        assert_eq!(server.bindings[&(SID, LANE)].tuple, second);
    }
}
