//! A repair never changes the primary route or waits for a new Select.
use crate::{
    net::Counters,
    policy::ScheduleState,
    protocol::{Codec, Index, Receipt, RepairPath, SessionId, ACK_TAGS},
};
use std::time::{Duration, Instant};

const SECOND: Duration = Duration::from_secs(1);
const BATCH: Duration = Duration::from_millis(8);

#[derive(Default)]
struct Budget {
    since: Option<Instant>,
    used: usize,
}

impl Budget {
    fn take(&mut self, now: Instant, limit: usize) -> bool {
        if self.since.is_none_or(|t| now.duration_since(t) >= SECOND) {
            self.since = Some(now);
            self.used = 0;
        }
        if self.used >= limit {
            return false;
        }
        self.used += 1;
        true
    }
}

/// Per binding. Neither sending nor receiving a receipt changes the probe
/// sequence, authorization lifetime, verified MTU or liveness.
#[derive(Default)]
pub struct Receipts {
    pub path: Option<RepairPath>,
    due: Option<Instant>,
    tags: Vec<u64>,
    sent: u64,
    seen: u64,
    bitmap: u64,
    budget: Budget,
}

impl Receipts {
    pub fn observe(&mut self, hash: u64, now: Instant) {
        if self.path.is_some() && self.tags.len() < ACK_TAGS && self.budget.take(now, 32) {
            self.tags.push(hash);
            self.due.get_or_insert(now + BATCH);
        }
    }

    fn flush(&mut self, token: [u8; 16], now: Instant) -> Option<Receipt> {
        if self.due.is_none_or(|due| now < due) {
            return None;
        }
        self.due = None;
        self.sent += 1;
        Some(Receipt {
            token,
            seq: self.sent,
            tags: std::mem::take(&mut self.tags),
        })
    }

    pub fn send_due(
        &mut self,
        token: [u8; 16],
        now: Instant,
        codec: &Codec,
        server: bool,
        stats: &mut Counters,
        send: impl FnOnce(&[u8]) -> std::io::Result<usize>,
    ) -> anyhow::Result<()> {
        if let Some(ack) = self.flush(token, now) {
            if let Ok(n) = stats.control(send(&codec.receipt(&ack, server)?)) {
                stats.receipt_bytes += n as u64;
            }
        }
        Ok(())
    }

    pub fn accept(&mut self, token: [u8; 16], ack: &Receipt) -> bool {
        if self.path.is_none() || ack.token != token || ack.seq == 0 {
            return false;
        }
        // Receipts cover disjoint batches. Accept each of the last 64 once,
        // even when a newer batch overtakes a previous one.
        if ack.seq > self.seen {
            self.bitmap = self
                .bitmap
                .checked_shl((ack.seq - self.seen).min(64) as u32)
                .unwrap_or(0);
            self.seen = ack.seq;
        }
        let offset = self.seen - ack.seq;
        if offset >= 64 || self.bitmap & (1 << offset) != 0 {
            return false;
        }
        self.bitmap |= 1 << offset;
        true
    }
}

struct Pending {
    data: Vec<u8>,
    table: Vec<u8>,
    immediate: bool,
    due: Instant,
    expires: Instant,
    groups: u8,
    // A receipt must match a transmission on the binding that returned it.
    original: (u64, u64),
    backup: Option<(u64, u64)>,
}

/// One queue per direction per session. Protect short bursts, not bulk
/// transfers. Each original can use at most two extra groups.
#[derive(Default)]
pub struct Hedge {
    sid: SessionId,
    pub order: crate::order::Order,
    staged: Vec<Send>,
    generation: u64,
    sequence: u64,
    last: Option<Instant>,
    burst: usize,
    prefix: Option<Index>,
    monitor: bool,
    pending: Vec<Pending>,
    budget: Budget,
}

struct Send {
    lane: u64,
    copy: Option<u64>,
    data: Box<[u8]>,
    initial: bool,
}

#[derive(Clone, Copy)]
pub struct Path {
    pub id: u64,
    pub plan: RepairPath,
    pub ceiling: usize,
}

/// The client owns connected sockets; the server replies on a shared listener.
/// A successful transmission yields a tag only on a repair-capable path.
pub trait Paths {
    fn ceiling(&self, id: u64) -> Option<usize>;
    fn backups(&self) -> Vec<Path>;
    fn transmit(
        &mut self,
        id: u64,
        data: &[u8],
        now: Instant,
        monitor: bool,
    ) -> std::io::Result<Option<(Path, u64)>>;
}

impl Hedge {
    pub fn new(monitor: bool, sid: SessionId) -> Self {
        Self {
            sid,
            monitor,
            ..Self::default()
        }
    }

    /// False means no scheduled path fits. Only the client can queue for startup.
    pub fn forward(
        &mut self,
        lanes: &mut impl Paths,
        schedule: &mut ScheduleState,
        data: &[u8],
        now: Instant,
        initial: bool,
    ) -> bool {
        let Some((first, overlap)) = schedule.targets(now, data.len(), |id| lanes.ceiling(id))
        else {
            return false;
        };
        self.staged.push(Send {
            lane: first,
            copy: overlap,
            data: data.into(),
            initial,
        });
        true
    }

    pub fn flush(
        &mut self,
        lanes: &mut impl Paths,
        schedule: &mut ScheduleState,
        codec: &Codec,
        server: bool,
        now: Instant,
        stats: &mut Counters,
    ) -> anyhow::Result<()> {
        if self.generation != schedule.generation {
            self.generation = schedule.generation;
            self.sequence = 0;
            self.prefix = None;
        }
        let mut table = Vec::new();
        let mut race = false;
        let mut replicated = false;
        let mut other = None;
        if self.monitor {
            schedule.handoff(lanes, codec, self.sid, server, now, stats)?;
            if let Some(head) = self.staged.first() {
                if self
                    .last
                    .replace(now)
                    .is_none_or(|at| now.duration_since(at) >= Duration::from_millis(30))
                {
                    self.burst = 0;
                    self.prefix = None;
                }
                self.burst = self.burst.saturating_add(self.staged.len());
                let backups = if self.burst <= 4 || schedule.routes.len() < 2 {
                    lanes.backups()
                } else {
                    Vec::new()
                };
                race = self.burst <= 4
                    && backups
                        .iter()
                        .any(|p| p.id == head.lane && p.plan.wait_ms >= 100);
                let prefix = self.prefix.take();
                if schedule.routes.len() > 1 || !backups.is_empty() {
                    if race {
                        let largest = self.staged.iter().map(|p| p.data.len()).max().unwrap();
                        let groups = backups
                            .iter()
                            .filter(|p| p.ceiling >= largest)
                            .fold(0u8, |mask, p| mask | (1 << p.plan.group));
                        replicated = groups.count_ones() >= 3;
                    }
                    // A fast path can lose both the first datagram and its
                    // table. Repeat the positions, not the payloads.
                    let mut index = prefix.filter(|_| replicated).unwrap_or_else(|| {
                        Index::new(self.sid, schedule.generation, self.sequence + 1)
                    });
                    if race && self.burst == 1 {
                        index.flags |= Index::LEADER;
                    }
                    if replicated {
                        index.flags |= Index::NO_RECEIPT;
                    } else {
                        other = self
                            .staged
                            .iter()
                            .map(|p| p.lane)
                            .find(|&id| id != head.lane);
                    }
                    for p in &self.staged {
                        let path = schedule
                            .position(p.lane)
                            .or_else(|| {
                                schedule
                                    .routes
                                    .iter()
                                    .position(|r| schedule.overlap(r.0, now) == Some(p.lane))
                            })
                            .unwrap();
                        index.push(path, &p.data);
                    }
                    self.sequence += self.staged.len() as u64;
                    table = codec.index(&index, server)?;
                    if replicated && self.burst < 4 {
                        self.prefix = Some(index);
                    }
                }
            }
        }
        let mut batch = std::mem::take(&mut self.staged);
        let base = self.sequence.saturating_sub(batch.len() as u64);
        for (i, p) in batch.drain(..).enumerate() {
            let data = &p.data[..];
            let overlap = p.copy;
            let first = p.lane;
            // A replicated packet can be the only survivor of the batch.
            // Give each original the same table coverage as its repairs.
            if replicated || (i == 0 && !table.is_empty()) {
                for lane in std::iter::once(first).chain(other) {
                    let _ = stats.control(
                        lanes
                            .transmit(lane, &table, now, false)
                            .map(|_| table.len()),
                    );
                    schedule.charge(lane, now, table.len());
                }
            }
            for id in std::iter::once(first).chain(overlap) {
                let result = lanes.transmit(id, data, now, self.monitor);
                stats.sent(result.is_ok(), data.len());
                if let (None, Ok(Some((path, hash)))) = (overlap, result) {
                    self.track(path, hash, data, &table, now, p.initial || race);
                }
            }
            if self.monitor && !race && schedule.routes.len() > 1 && overlap.is_none() {
                schedule.remember(base + 1 + i as u64, first, p.data);
            }
        }
        self.staged = batch;
        if self.monitor {
            self.repair(lanes, schedule, now, stats);
            schedule.probe(lanes, codec, self.sid, server, now, stats)?;
        }
        Ok(())
    }

    fn repair(
        &mut self,
        lanes: &mut impl Paths,
        schedule: &mut ScheduleState,
        now: Instant,
        stats: &mut Counters,
    ) {
        if self.due(now) {
            let mut paths = lanes.backups();
            paths.sort_by_key(|p| (schedule.repair_cost(p.id, now, p.plan.cost), p.id));
            let recovery = schedule.recovery_lane(now);
            self.retry(now, &paths, recovery, stats, |id, p, stats| {
                // The copy can beat the original table. Reuse its authenticated
                // generation, sequence and path, even across a schedule change.
                if !p.table.is_empty() {
                    let _ = stats.control(
                        lanes
                            .transmit(id, &p.table, now, false)
                            .map(|_| p.table.len()),
                    );
                }
                let (_, tag) = lanes.transmit(id, &p.data, now, true).ok()??;
                schedule.charge(id, now, p.data.len() + p.table.len() + 42);
                Some(tag)
            });
        }
    }

    fn track(
        &mut self,
        path: Path,
        hash: u64,
        bytes: &[u8],
        table: &[u8],
        now: Instant,
        initial: bool,
    ) {
        if self.pending.len() >= 32 || !self.budget.take(now, if initial { 32 } else { 16 }) {
            return;
        }
        self.pending.push(Pending {
            data: bytes.to_vec(),
            table: table.to_vec(),
            immediate: initial,
            due: if initial { now } else { now + path.plan.wait() },
            expires: now + Duration::from_millis(1400),
            groups: 1 << path.plan.group,
            original: (path.id, hash),
            backup: None,
        });
    }

    pub fn confirm(&mut self, lane: u64, ack: &Receipt, stats: &mut Counters) {
        let before = self.pending.len();
        let matches = |(id, h)| id == lane && ack.tags.contains(&h);
        self.pending
            .retain(|p| !matches(p.original) && !p.backup.is_some_and(matches));
        stats.confirmed += (before - self.pending.len()) as u64;
    }

    fn due(&self, now: Instant) -> bool {
        self.pending
            .iter()
            .any(|p| now >= p.due || now >= p.expires)
    }

    fn retry(
        &mut self,
        now: Instant,
        paths: &[Path],
        recovery: Option<u64>,
        stats: &mut Counters,
        mut send: impl FnMut(u64, &Pending, &mut Counters) -> Option<u64>,
    ) {
        self.pending.retain_mut(|p| {
            if now >= p.expires {
                return false;
            }
            if now < p.due {
                return true;
            }
            let race = p.immediate;
            p.immediate = false;
            let test = recovery
                .filter(|_| race)
                .and_then(|id| paths.iter().find(|p| p.id == id));
            for path in test.into_iter().chain(paths) {
                if p.groups & (1 << path.plan.group) != 0 || p.data.len() > path.ceiling {
                    continue;
                }
                p.groups |= 1 << path.plan.group;
                let hash = send(path.id, p, stats);
                stats.sent(hash.is_some(), p.data.len());
                if let Some(hash) = hash {
                    stats.early_copies += u64::from(race);
                    stats.repairs += 1;
                    stats.repair_bytes += p.data.len() as u64;
                    p.backup = Some((path.id, hash));
                }
                p.due = now + path.plan.wait();
                if p.groups.count_ones() >= 3 {
                    return false;
                }
                if !race {
                    return true;
                }
            }
            p.due > now
        });
    }
}

impl RepairPath {
    fn wait(self) -> Duration {
        Duration::from_millis(self.wait_ms.clamp(60, 650).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{delivery::tag, protocol::Decoded};

    fn path(id: u8, group: u8) -> Path {
        Path {
            id: id.into(),
            plan: RepairPath {
                group,
                wait_ms: 200,
                cost: id.into(),
            },
            ceiling: 1400,
        }
    }

    #[test]
    fn reordered_receipts_cancel_both_packets_but_replays_do_not() {
        let now = Instant::now();
        let p = path(1, 0);
        let mut rx = Receipts {
            path: Some(p.plan),
            ..Default::default()
        };
        let mut h = Hedge::default();
        let mut stats = Counters::default();
        for i in [1, 2] {
            h.track(p, tag(&[1; 16], &[i]), &[i], &[], now, false);
        }
        for (seq, fresh) in [
            (2, true),
            (1, true),
            (2, false),
            (1, false),
            (66, true),
            (2, false),
            (0, false),
        ] {
            let ack = Receipt {
                token: [1; 16],
                seq,
                tags: vec![tag(&[1; 16], &[seq as u8])],
            };
            let accepted = rx.accept([1; 16], &ack);
            assert_eq!(accepted, fresh);
            if accepted {
                h.confirm(p.id, &ack, &mut stats);
            }
        }
        assert_eq!(stats.confirmed, 2);
        assert!(!h.due(now + SECOND));
    }

    #[test]
    fn authenticated_batch_cancels_only_matching_transmissions() {
        let now = Instant::now();
        let first = path(1, 0);
        let mut h = Hedge::default();
        let mut stats = Counters::default();
        let mut rx = Receipts {
            path: Some(first.plan),
            ..Default::default()
        };
        for i in 0..3 {
            let hash = tag(&[1; 16], &[i]);
            h.track(first, hash, &[i], &[], now, false);
            if i != 1 {
                rx.observe(hash, now);
            }
        }
        assert!(rx.flush([1; 16], now).is_none());
        let ack = rx.flush([1; 16], now + BATCH).unwrap();
        let codec = Codec::new(&[2; 32]);
        let wire = codec.receipt(&ack, true).unwrap();
        assert!(wire.len() <= 87);
        assert_eq!(codec.decode(&wire, false), Decoded::Unauthenticated);
        let Decoded::Receipt(r) = codec.decode(&wire, true) else {
            panic!()
        };
        assert!(!rx.accept([0; 16], &r));
        assert!(rx.accept([1; 16], &r));
        assert!(!rx.accept([1; 16], &r));
        h.confirm(2, &r, &mut stats);
        assert_eq!(stats.confirmed, 0);
        h.confirm(1, &r, &mut stats);
        assert_eq!(stats.confirmed, 2);
        assert!(!h.due(now + Duration::from_millis(199)));
        h.retry(
            now + Duration::from_millis(200),
            &[path(2, 1)],
            None,
            &mut stats,
            |id, p, _| {
                assert_eq!((id, p.data.as_slice()), (2, &[1u8][..]));
                Some(tag(&[2; 16], &p.data))
            },
        );
        assert_eq!(stats.repairs, 1);
        h.confirm(
            2,
            &Receipt {
                seq: 1,
                token: [2; 16],
                tags: vec![tag(&[2; 16], &[1])],
            },
            &mut stats,
        );
        assert!(!h.due(now + SECOND));
    }

    struct Capture(Vec<Path>, Vec<(u64, Vec<u8>)>);
    impl Paths for Capture {
        fn ceiling(&self, id: u64) -> Option<usize> {
            self.0.iter().find(|p| p.id == id).map(|p| p.ceiling)
        }
        fn backups(&self) -> Vec<Path> {
            self.0.clone()
        }
        fn transmit(
            &mut self,
            id: u64,
            data: &[u8],
            _: Instant,
            monitor: bool,
        ) -> std::io::Result<Option<(Path, u64)>> {
            self.1.push((id, data.to_vec()));
            Ok(monitor.then(|| (self.0[id as usize - 1], tag(&[1; 16], data))))
        }
    }

    #[test]
    fn either_direction_resumes_timing_without_waiting_for_the_idle_deadline() {
        let start = Instant::now();
        let codec = Codec::new(&[2; 32]);
        for receive in [false, true] {
            let mut schedule = ScheduleState::default();
            assert!(schedule.apply(1, &vec![(0, 1), (1, 2)], start));
            let mut paths = Capture(vec![path(1, 0), path(2, 1)], vec![]);
            let mut stats = Counters::default();
            let mut round = |s: &mut ScheduleState, ms| {
                paths.1.clear();
                s.probe(
                    &mut paths,
                    &codec,
                    [3; 16],
                    false,
                    start + Duration::from_millis(ms),
                    &mut stats,
                )
                .unwrap();
                paths.1.len()
            };
            for ms in [0, 120, 240, 360, 480] {
                assert_eq!(round(&mut schedule, ms), 2);
            }
            assert_eq!(round(&mut schedule, 1379), 0);
            assert_eq!(round(&mut schedule, 1380), 2);
            let now = start + Duration::from_millis(1400);
            if receive {
                schedule.sample(1, 1_400_000, 1200, now);
            } else {
                schedule.charge(1, now, 1200);
            }
            assert_eq!(round(&mut schedule, 1499), 0);
            assert_eq!(round(&mut schedule, 1500), 2);
            assert_eq!(round(&mut schedule, 1620), 2);
            assert_eq!(round(&mut schedule, 2401), 0);
            assert_eq!(round(&mut schedule, 2520), 2);
        }
    }

    #[test]
    fn first_complete_rate_estimate_triggers_one_extra_probe_round() {
        let start = Instant::now();
        let codec = Codec::new(&[2; 32]);
        let mut schedule = ScheduleState::default();
        assert!(schedule.apply(1, &vec![(0, 1), (1, 2)], start));
        let mut paths = Capture(vec![path(1, 0), path(2, 1)], vec![]);
        let mut stats = Counters::default();
        for ms in 0..=30 {
            let now = start + Duration::from_millis(ms);
            if ms > 0 {
                let lane = if ms < 10 { 1 } else { 2 };
                schedule.sample(lane, 1_000_000 + ms as i64 * 1000, 1200, now);
            }
            schedule
                .probe(&mut paths, &codec, [3; 16], false, now, &mut stats)
                .unwrap();
            assert_eq!(paths.1.len(), if ms < 16 { 2 } else { 4 });
        }
    }

    #[test]
    fn only_three_distinct_fitting_groups_can_skip_receipts() {
        let now = Instant::now();
        let codec = Codec::new(&[2; 32]);
        for (group, ceiling, skip) in [(1, 1400, false), (2, 1232, false), (2, 1400, true)] {
            let mut third = path(3, group);
            third.ceiling = ceiling;
            let mut paths = Capture(vec![path(1, 0), path(2, 1), third], vec![]);
            let mut schedule = ScheduleState::default();
            assert!(schedule.apply(1, &vec![(0, 1)], now));
            let mut h = Hedge::new(true, [3; 16]);
            assert!(h.forward(&mut paths, &mut schedule, &[1; 1280], now, false));
            let mut stats = Counters::default();
            h.flush(&mut paths, &mut schedule, &codec, false, now, &mut stats)
                .unwrap();
            let Decoded::Index(m) = codec.decode(&paths.1[0].1, false) else {
                panic!()
            };
            assert_eq!(m.flags & Index::NO_RECEIPT != 0, skip);
            assert_eq!(stats.early_copies, if skip { 2 } else { 1 });
        }
    }

    #[test]
    fn a_later_race_recovers_the_first_table_before_its_copy_arrives() {
        let now = Instant::now();
        let sid = [4; 16];
        let codec = Codec::new(&[2; 32]);
        let mut schedule = ScheduleState::default();
        assert!(schedule.apply(1, &vec![(0, 1)], now));
        let mut tx = Hedge::new(true, sid);
        let mut paths = Capture(vec![path(1, 0), path(2, 1), path(3, 2)], vec![]);
        let mut stats = Counters::default();
        for (ms, n) in [(0, 1), (2, 2), (40, 3)] {
            let at = now + Duration::from_millis(ms);
            paths.1.clear();
            assert!(tx.forward(&mut paths, &mut schedule, &[n], at, false));
            if n == 3 {
                assert!(tx.forward(&mut paths, &mut schedule, &[4], at, false));
            }
            tx.flush(&mut paths, &mut schedule, &codec, false, at, &mut stats)
                .unwrap();
            if n == 1 {
                continue;
            }
            let Decoded::Index(m) = codec.decode(&paths.1[0].1, false) else {
                panic!()
            };
            if n == 3 {
                // A fresh burst starts a new table. Either original can
                // survive the loss of the other and its preceding table.
                assert_eq!((m.base, m.tags.len()), (3, 2));
                assert_eq!(paths.1[0], paths.1[2]);
                assert_eq!(paths.1[1].1, [3]);
                assert_eq!(paths.1[3].1, [4]);
                continue;
            }
            let mut rx = crate::order::Order::default();
            rx.index(m, sid, &schedule);
            rx.receive(&schedule, sid, 1, Box::new([2]), at);
            let mut out = vec![];
            let mut send = |d: &[u8]| {
                out.extend_from_slice(d);
                Ok(d.len())
            };
            let early = at + Duration::from_millis(12);
            rx.drain(&schedule, early, &mut stats, &mut send);
            let later = at + Duration::from_millis(35);
            rx.receive(&schedule, sid, 2, Box::new([1]), later);
            rx.drain(&schedule, later, &mut stats, &mut send);
            assert_eq!(out, [1, 2]);
            assert_eq!(stats.order_timeouts, 0);
        }
    }

    #[test]
    fn faster_repair_does_not_wait_for_the_primary_table() {
        let now = Instant::now();
        let mut schedule = ScheduleState::default();
        assert!(schedule.apply(1, &vec![(0, 1)], now));
        let sid = [4; 16];
        let codec = Codec::new(&[2; 32]);
        let mut tx = Hedge::new(true, sid);
        let mut rx = Hedge::new(true, sid);
        let mut paths = Capture(vec![path(1, 0), path(2, 1)], vec![]);
        let mut stats = Counters::default();
        assert!(tx.forward(&mut paths, &mut schedule, b"first", now, true));
        assert!(tx.forward(&mut paths, &mut schedule, b"second", now, false));
        tx.flush(&mut paths, &mut schedule, &codec, false, now, &mut stats)
            .unwrap();
        // Only the repair path and the second original arrive.
        let mut delivered = vec![];
        for (id, data) in paths
            .1
            .into_iter()
            .filter(|(id, d)| *id == 2 || d == b"second")
        {
            match codec.decode(&data, false) {
                Decoded::Index(m) => rx.order.index(m, sid, &schedule),
                Decoded::Unauthenticated => rx.order.receive(&schedule, sid, id, data.into(), now),
                _ => panic!(),
            }
            rx.order.drain(&schedule, now, &mut stats, |p| {
                delivered.push(p.to_vec());
                Ok(p.len())
            });
        }
        assert_eq!(delivered, [b"first".to_vec(), b"second".to_vec()]);
        assert_eq!(stats.order_timeouts, 0);
    }

    #[test]
    fn initial_uses_distinct_fitting_groups_and_expires_before_dedup() {
        let now = Instant::now();
        let mut h = Hedge::default();
        let mut stats = Counters::default();
        let mut sent = vec![];
        let mut small = path(3, 1);
        small.ceiling = 1232;
        let paths = [path(2, 0), small, path(4, 2), path(5, 3), path(6, 4)];
        h.track(path(1, 0), 0, &[0; 1280], &[], now, true);
        for ms in [0, 100, 200, 400] {
            h.retry(
                now + Duration::from_millis(ms),
                &paths,
                Some(6),
                &mut stats,
                |id, _, _| {
                    sent.push((ms, id));
                    Some(0)
                },
            );
        }
        assert_eq!(sent, [(0, 6), (0, 4)]);
        for i in 0..64 {
            h.track(path(1, 0), i.into(), &[i], &[], now, false);
        }
        assert_eq!(h.pending.len(), 15);
        h.retry(
            now + SECOND * 2,
            &paths,
            None,
            &mut stats,
            |_, _, _| panic!(),
        );
        assert!(h.pending.is_empty());
    }
}
