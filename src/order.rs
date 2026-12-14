//! Authenticated side tables describe order. A fingerprint only assigns a
//! position: neither a collision nor a lost table may discard a datagram.
use crate::{
    delivery::tag,
    net::Counters,
    policy::ScheduleState,
    protocol::{Index, Schedule, SessionId, MAX_GROUPS},
};
use std::{
    collections::{BTreeMap, VecDeque},
    time::{Duration, Instant},
};

const LIMIT: usize = 512;
const SHORT: Duration = Duration::from_millis(8);
const LONG: Duration = Duration::from_millis(88);
type Tag = [u8; 4];

fn key(sid: &SessionId, data: &[u8]) -> Tag {
    (tag(sid, data) as u32).to_le_bytes()
}

impl Index {
    pub const LEADER: u8 = 1;
    pub const NO_RECEIPT: u8 = 2;

    pub fn new(session: SessionId, generation: u64, base: u64) -> Self {
        Self {
            session,
            generation,
            base,
            tags: vec![],
            routes: [0; 3],
            flags: 0,
        }
    }

    pub fn push(&mut self, path: usize, data: &[u8]) {
        for (bit, plane) in self.routes.iter_mut().enumerate() {
            *plane |= ((path as u64 >> bit) & 1) << self.tags.len();
        }
        self.tags.push(key(&self.session, data));
    }

    fn path(&self, i: usize) -> usize {
        self.routes.iter().enumerate().fold(0, |n, (bit, plane)| {
            n | (((plane >> i) & 1) as usize) << bit
        })
    }
}

struct Packet {
    at: Instant,
    lane: u64,
    data: Box<[u8]>,
    race: bool,
}

#[derive(Clone, Copy, Default)]
struct Expected {
    seq: u64,
    path: u8,
    race: bool,
    prefix: u8,
    delivered: bool,
}

type Recent = VecDeque<(Instant, Tag)>;

fn remember(history: &mut Recent, now: Instant, hash: Tag) {
    if history.len() == 32 {
        history.pop_front();
    }
    history.push_back((now, hash));
}

fn expire(history: &mut Recent, now: Instant) {
    while history
        .front()
        .is_some_and(|(t, _)| now.duration_since(*t) >= Duration::from_secs(1))
    {
        history.pop_front();
    }
}

#[derive(Default)]
pub struct Order {
    generation: u64,
    routes: Schedule,
    retired: Vec<Packet>,
    // Retain a short history for copies that arrive after first delivery.
    quiet: Recent,
    delivered: Recent,
    next: u64,
    tags: VecDeque<(Tag, u64)>,
    expected: Vec<Expected>,
    progress: [u64; MAX_GROUPS],
    pending: VecDeque<(Tag, Packet)>,
    ready: BTreeMap<u64, Packet>,
}

impl Order {
    pub fn active(&self, schedule: &ScheduleState) -> bool {
        schedule.routes.len() > 1
            || (self.generation != 0 && self.generation >= schedule.generation)
    }

    fn start(&mut self, generation: u64, routes: &Schedule) {
        // Sequence numbers restart. Drain the old ordered packets first.
        // Unmatched data can already belong to the incoming table.
        self.retired
            .extend(std::mem::take(&mut self.ready).into_values());
        self.generation = generation;
        self.routes.clone_from(routes);
        self.next = 1;
        self.tags.clear();
        self.quiet.clear();
        self.delivered.clear();
        self.progress.fill(0);
        self.expected = vec![Expected::default(); 2 * LIMIT];
    }

    fn expected(&self, seq: u64) -> Option<Expected> {
        let slot = self.expected[seq as usize % (2 * LIMIT)];
        (slot.seq == seq).then_some(slot)
    }

    fn matched(&mut self, seq: u64, mut p: Packet) {
        if let Some(slot) = self.expected(seq) {
            p.race = slot.race;
            let path = usize::from(slot.path);
            if self.routes[path].1 == p.lane {
                self.progress[path] = self.progress[path].max(seq);
            }
        }
        self.ready.insert(seq, p);
    }

    pub fn index(&mut self, m: Index, sid: SessionId, schedule: &ScheduleState) {
        self.index_for(m, sid, schedule.generation, &schedule.routes);
    }

    pub fn index_for(&mut self, m: Index, sid: SessionId, generation: u64, routes: &Schedule) {
        // The sender can still use the previous schedule while Selected is
        // in flight. Only an authenticated table can advance receive order.
        if m.session != sid || m.generation < self.generation {
            return;
        }
        let paths = if m.generation == self.generation {
            self.routes.len()
        } else if m.generation == generation {
            routes.len()
        } else {
            return;
        };
        if (0..m.tags.len()).any(|i| m.path(i) >= paths) {
            return;
        }
        if m.generation != self.generation {
            self.start(m.generation, routes);
        }
        for (i, &hash) in m.tags.iter().enumerate() {
            let seq = m.base + i as u64;
            // Use the same window for replay filtering and path evidence.
            let slot = &mut self.expected[seq as usize % (2 * LIMIT)];
            if slot.seq >= seq {
                continue;
            }
            *slot = Expected {
                seq,
                path: m.path(i) as u8,
                race: i == 0 && m.flags & Index::LEADER != 0,
                prefix: if m.flags & Index::NO_RECEIPT != 0 {
                    i as u8
                } else {
                    0
                },
                delivered: false,
            };
            if m.flags & Index::NO_RECEIPT != 0 {
                remember(&mut self.quiet, Instant::now(), hash);
            }
            if let Some(j) = self.pending.iter().position(|&(h, _)| h == hash) {
                let (_, p) = self.pending.remove(j).unwrap();
                self.matched(seq, p);
                continue;
            }
            // Late tables can arrive in reverse order. Record each successful
            // delivery without advancing past an earlier unresolved gap.
            if seq >= self.next {
                if let Some(j) = self.delivered.iter().position(|&(_, h)| h == hash) {
                    self.delivered.remove(j);
                    slot.delivered = true;
                    continue;
                }
            }
            if self.tags.len() == LIMIT {
                self.tags.pop_front();
            }
            self.tags.push_back((hash, seq));
        }
    }

    pub fn needs_receipt(&mut self, sid: &SessionId, data: &[u8], now: Instant) -> bool {
        expire(&mut self.quiet, now);
        if self.quiet.is_empty() {
            return true;
        }
        let hash = key(sid, data);
        !self.quiet.iter().rev().any(|&(_, h)| h == hash)
    }

    pub fn receive(
        &mut self,
        schedule: &ScheduleState,
        sid: SessionId,
        lane: u64,
        data: Box<[u8]>,
        now: Instant,
    ) {
        let hash = key(&sid, &data);
        let p = Packet {
            at: now,
            lane,
            data,
            race: false,
        };
        if self.generation == 0 {
            self.start(schedule.generation, &schedule.routes);
        }
        if let Some(i) = self.tags.iter().position(|&(h, _)| h == hash) {
            let (_, seq) = self.tags.remove(i).unwrap();
            self.matched(seq, p);
            return;
        }
        self.pending.push_back((hash, p));
    }

    pub fn drain(
        &mut self,
        schedule: &ScheduleState,
        now: Instant,
        stats: &mut Counters,
        mut send: impl FnMut(&[u8]) -> std::io::Result<usize>,
    ) {
        // A single path without repairs can stop sending tables altogether.
        let flush = !self.active(schedule);
        expire(&mut self.delivered, now);
        let mut deliver = |packet: Packet| match send(&packet.data) {
            Ok(n) => {
                stats.data_in += 1;
                stats.bytes_in += n as u64;
                true
            }
            Err(_) => {
                stats.errors += 1;
                false
            }
        };
        for packet in self.retired.drain(..) {
            deliver(packet);
        }
        let table_wait = if self.pending.len() + self.ready.len() > 2 {
            LONG
        } else {
            SHORT
        };
        while self.pending.front().is_some_and(|(_, p)| {
            flush || self.pending.len() > LIMIT || now.duration_since(p.at) >= table_wait
        }) {
            stats.order_timeouts += 1;
            let (hash, packet) = self.pending.pop_front().unwrap();
            let at = packet.at;
            if deliver(packet) {
                remember(&mut self.delivered, at, hash);
            }
        }
        let expired = |p: &Packet, d| now.duration_since(p.at) >= d;
        let until = |d| {
            self.ready
                .iter()
                .rev()
                .find(|(_, p)| expired(p, d))
                .map_or(0, |(&k, _)| k)
        };
        let long = until(LONG);
        let short = until(SHORT);
        while let Some((&seq, packet)) = self.ready.first_key_value() {
            while self.next < seq && self.expected(self.next).is_some_and(|s| s.delivered) {
                self.next += 1;
            }
            if seq > self.next && !flush {
                // A later original on the missing path is evidence of loss,
                // but allow time for reordering within that path too.
                // Never jump a bulk gap just because a small datagram arrived.
                let race = packet.race
                    && self.pending.is_empty()
                    && seq - self.next <= 4
                    && (self.next..seq).all(|n| self.expected(n).is_some_and(|s| s.race));
                if !race {
                    if self.ready.len() <= LIMIT
                        && seq > long
                        && (seq > short || !self.can_skip(seq))
                    {
                        break;
                    }
                    stats.order_timeouts += 1;
                }
            }
            self.next = self.next.max(seq + 1);
            deliver(self.ready.pop_first().unwrap().1);
        }
    }

    fn can_skip(&self, seq: u64) -> bool {
        if seq - self.next > LIMIT as u64 {
            return false;
        }
        // A lost table on a sparse exchange must not stall the next round
        // for a full bulk window. Never use packet size as a priority signal.
        let sparse = self.ready.len() <= 2 && self.pending.is_empty() && seq - self.next <= 2;
        // Progress on one path says nothing about the other racing copies
        // of earlier packets in this burst.
        let prefix = self.expected(seq).map_or(0, |s| u64::from(s.prefix));
        (self.next..seq).all(|n| {
            if let Some(slot) = self.expected(n) {
                slot.delivered || (seq - n > prefix && self.progress[usize::from(slot.path)] > n)
            } else {
                sparse
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Codec, Decoded};
    const SID: SessionId = [8; 16];

    fn schedule() -> ScheduleState {
        let mut s = ScheduleState::default();
        assert!(s.apply(1, &vec![(5, 12), (3, 10)], Instant::now()));
        s
    }

    fn drain(o: &mut Order, s: &ScheduleState, now: Instant) -> Vec<u8> {
        let mut out = vec![];
        o.drain(s, now, &mut Counters::default(), |data| {
            out.extend(data);
            Ok(data.len())
        });
        out
    }

    #[test]
    fn all_paths_fit_one_authenticated_table() {
        let codec = Codec::new(&[3; 32]);
        let mut index = Index::new(SID, u64::MAX, u64::MAX - 64);
        for i in 0..64 {
            index.push(i % 8, &[i as u8]);
        }
        let wire = codec.index(&index, true).unwrap();
        assert!(wire.len() < 512);
        assert_eq!(codec.decode(&wire, false), Decoded::Unauthenticated);
        let Decoded::Index(m) = codec.decode(&wire, true) else {
            panic!()
        };
        for i in 0..64 {
            assert_eq!(m.path(i), i % 8);
        }
    }

    #[test]
    fn late_table_with_512_packet_lead_and_replay() {
        let s = schedule();
        let mut o = Order::default();
        let now = Instant::now();
        o.receive(&s, SID, 10, Box::new([2]), now);
        for base in [513, 1, 1] {
            let mut m = Index::new(SID, 1, base);
            m.push(0, &[if base == 1 { 1 } else { 3 }]);
            m.push(1, &[if base == 1 { 2 } else { 4 }]);
            o.index(m, SID, &s);
        }
        o.receive(&s, SID, 12, Box::new([1]), now);
        assert_eq!(drain(&mut o, &s, now), [1, 2]);
        assert_eq!(o.tags.len(), 2);
    }

    #[test]
    fn repair_on_another_lane_does_not_prove_a_gap() {
        let s = schedule();
        let mut o = Order::default();
        let now = Instant::now();
        let mut m = Index::new(SID, 1, 1);
        for n in 1..=3 {
            m.push(0, &[n]);
        }
        o.index(m, SID, &s);
        o.receive(&s, SID, 10, Box::new([2]), now);
        assert!(drain(&mut o, &s, now + SHORT).is_empty());
        o.receive(&s, SID, 12, Box::new([3]), now + SHORT);
        assert_eq!(drain(&mut o, &s, now + SHORT), [2, 3]);
    }

    #[test]
    fn single_primary_orders_a_faster_standby_copy() {
        let mut s = ScheduleState::default();
        let now = Instant::now();
        assert!(s.apply(1, &vec![(5, 12)], now));
        let mut o = Order::default();
        assert!(!o.active(&s));
        let mut m = Index::new(SID, 1, 1);
        m.push(0, &[1]);
        m.push(0, &[2]);
        o.index(m, SID, &s);
        assert!(o.active(&s));
        o.receive(&s, SID, 10, Box::new([2]), now);
        assert!(drain(&mut o, &s, now + SHORT).is_empty());
        o.receive(&s, SID, 12, Box::new([1]), now + SHORT * 2);
        assert_eq!(drain(&mut o, &s, now + SHORT * 2), [1, 2]);
    }

    #[test]
    fn fully_replicated_data_skips_receipts_even_after_first_delivery() {
        let s = schedule();
        let mut o = Order::default();
        let mut m = Index::new(SID, 1, 1);
        m.flags = Index::NO_RECEIPT | Index::LEADER;
        m.push(0, b"x");
        o.index(m, SID, &s);
        let now = Instant::now();
        assert!(!o.needs_receipt(&SID, b"x", now));
        o.receive(&s, SID, 12, Box::new(*b"x"), now);
        assert_eq!(drain(&mut o, &s, now), b"x");
        assert!(!o.needs_receipt(&SID, b"x", now + LONG));
        assert!(o.needs_receipt(&SID, b"y", now));
        assert!(o.needs_receipt(&SID, b"x", now + Duration::from_secs(1)));
    }

    #[test]
    fn replicated_gap_expires_even_when_every_copy_is_lost() {
        let s = schedule();
        let now = Instant::now();
        let mut o = Order::default();
        let mut table = Index::new(SID, 1, 1);
        table.flags = Index::NO_RECEIPT | Index::LEADER;
        table.push(0, &[1]);
        table.push(0, &[2]);
        o.index(table, SID, &s);
        o.receive(&s, SID, 12, Box::new([2]), now);
        assert!(drain(&mut o, &s, now + SHORT).is_empty());
        assert_eq!(drain(&mut o, &s, now + LONG), [2]);
        assert!(drain(&mut o, &s, now + LONG * 2).is_empty());
    }

    #[test]
    fn standalone_races_skip_only_known_standalone_gaps() {
        let s = schedule();
        let now = Instant::now();
        for sparse in [true, false] {
            let mut o = Order::default();
            for seq in 1..=2 {
                let mut m = Index::new(SID, 1, seq);
                if seq == 2 || sparse {
                    m.flags = Index::LEADER;
                }
                m.push(0, &[seq as u8]);
                o.index(m, SID, &s);
            }
            o.receive(&s, SID, 10, Box::new([2]), now);
            let first = drain(&mut o, &s, now);
            o.receive(&s, SID, 12, Box::new([1]), now + SHORT);
            let next = drain(&mut o, &s, now + SHORT);
            if sparse {
                assert_eq!((first, next), (vec![2], vec![1]));
            } else {
                assert_eq!((first, next), (vec![], vec![1, 2]));
            }
        }
    }

    #[test]
    fn late_table_closes_only_the_gap_already_delivered() {
        let s = schedule();
        let now = Instant::now();
        let mut o = Order::default();
        o.receive(&s, SID, 10, Box::new([1]), now);
        assert_eq!(drain(&mut o, &s, now + SHORT), [1]);

        let mut late = Index::new(SID, 1, 1);
        late.push(0, &[1]);
        late.push(0, &[2]);
        late.push(0, &[3]);
        o.index(late, SID, &s);
        let later = now + Duration::from_millis(36);
        o.receive(&s, SID, 10, Box::new([3]), later);
        assert!(drain(&mut o, &s, later).is_empty());
        o.receive(&s, SID, 10, Box::new([2]), later);
        assert_eq!(drain(&mut o, &s, later), [2, 3]);
        assert!(drain(&mut o, &s, later + LONG).is_empty());
    }

    #[test]
    fn reversed_late_tables_do_not_block_the_next_burst() {
        let s = schedule();
        let now = Instant::now();
        let mut o = Order::default();
        for n in 1..=2 {
            o.receive(&s, SID, 10, Box::new([n]), now);
        }
        assert_eq!(drain(&mut o, &s, now + SHORT), [1, 2]);
        for n in [2, 3, 1] {
            let mut m = Index::new(SID, 1, n);
            m.push(0, &[n as u8]);
            o.index(m, SID, &s);
            if n == 3 {
                o.receive(&s, SID, 10, Box::new([3]), now + LONG);
                assert!(drain(&mut o, &s, now + LONG).is_empty());
            }
        }
        assert_eq!(drain(&mut o, &s, now + LONG), [3]);
    }

    #[test]
    fn late_batch_can_match_both_queued_and_forwarded_data() {
        let s = schedule();
        let now = Instant::now();
        let mut o = Order::default();
        o.receive(&s, SID, 12, Box::new([2]), now);
        assert_eq!(drain(&mut o, &s, now + SHORT), [2]);

        let later = now + LONG;
        o.receive(&s, SID, 10, Box::new([1]), later);
        let mut batch = Index::new(SID, 1, 1);
        batch.push(0, &[1]);
        batch.push(0, &[2]);
        o.index(batch, SID, &s);
        assert_eq!(drain(&mut o, &s, later), [1]);

        let mut next = Index::new(SID, 1, 3);
        next.push(0, &[3]);
        o.index(next, SID, &s);
        o.receive(&s, SID, 10, Box::new([3]), later);
        assert_eq!(drain(&mut o, &s, later), [3]);
    }

    #[test]
    fn failed_delivery_does_not_close_a_gap() {
        let s = schedule();
        let now = Instant::now();
        let mut o = Order::default();
        o.receive(&s, SID, 10, Box::new([1]), now);
        o.drain(&s, now + SHORT, &mut Counters::default(), |_| {
            Err(std::io::ErrorKind::WouldBlock.into())
        });
        let mut late = Index::new(SID, 1, 1);
        late.push(0, &[1]);
        late.push(0, &[2]);
        o.index(late, SID, &s);
        o.receive(&s, SID, 10, Box::new([2]), now + LONG);
        assert!(drain(&mut o, &s, now + LONG).is_empty());
        assert_eq!(drain(&mut o, &s, now + LONG * 2), [2]);
    }

    #[test]
    fn absent_table_only_shortens_a_sparse_gap() {
        for count in [1, 3] {
            let s = schedule();
            let mut o = Order::default();
            let now = Instant::now();
            let mut m = Index::new(SID, 1, 2);
            for n in 1..=count {
                m.push(0, &[n]);
            }
            o.index(m, SID, &s);
            for n in 1..=count {
                o.receive(&s, SID, 12, Box::new([n]), now);
            }
            let early = drain(&mut o, &s, now + SHORT);
            if count == 1 {
                assert_eq!(early, [1]);
            } else {
                assert!(early.is_empty());
                assert_eq!(drain(&mut o, &s, now + LONG), [1, 2, 3]);
            }
        }
    }

    #[test]
    fn receive_order_follows_tables_across_a_schedule_change() {
        let mut s = schedule();
        let now = Instant::now();
        let mut o = Order::default();
        let mut first = Index::new(SID, 1, 1);
        first.push(0, &[1]);
        o.index(first, SID, &s);
        o.receive(&s, SID, 12, Box::new([1]), now);
        assert_eq!(drain(&mut o, &s, now), [1]);

        // The landing switches first. The client still uses the old path map.
        assert!(s.apply(4, &vec![(3, 10), (5, 12)], now));
        let mut old = Index::new(SID, 1, 2);
        for n in 2..=5 {
            old.push(0, &[n]);
        }
        o.index(old, SID, &s);
        o.receive(&s, SID, 10, Box::new([3]), now);
        assert!(drain(&mut o, &s, now + SHORT).is_empty());
        o.receive(&s, SID, 12, Box::new([2]), now + SHORT);
        assert_eq!(drain(&mut o, &s, now + SHORT), [2, 3]);

        // Data for the new table can precede it while an old gap is open.
        o.receive(&s, SID, 12, Box::new([5]), now + SHORT);
        o.receive(&s, SID, 10, Box::new([6]), now + SHORT);
        let mut new = Index::new(SID, 4, 1);
        new.push(0, &[6]);
        new.push(1, &[7]);
        o.index(new, SID, &s);
        let mut replay = Index::new(SID, 1, 6);
        replay.push(0, &[7]);
        o.index(replay, SID, &s);
        o.receive(&s, SID, 12, Box::new([7]), now + SHORT);
        assert_eq!(drain(&mut o, &s, now + SHORT), [5, 6, 7]);
        assert_eq!(o.progress[..2], [1, 2]);
        assert!(drain(&mut o, &s, now + LONG).is_empty());
    }

    #[test]
    fn jitter_table_loss_and_generation_change_preserve_bytes() {
        let mut s = schedule();
        let mut o = Order::default();
        let now = Instant::now();
        let mut m = Index::new(SID, 1, 1);
        for n in 1..=4 {
            m.push(0, &[n]);
        }
        o.index(m, SID, &s);
        o.receive(&s, SID, 12, Box::new([2]), now);
        assert!(drain(&mut o, &s, now + Duration::from_millis(6)).is_empty());
        o.receive(&s, SID, 12, Box::new([1]), now + Duration::from_millis(7));
        assert_eq!(drain(&mut o, &s, now + SHORT), [1, 2]);
        o.receive(&s, SID, 10, Box::new([9]), now + SHORT);
        assert_eq!(drain(&mut o, &s, now + SHORT * 2), [9]);
        o.receive(&s, SID, 10, Box::new([4]), now + SHORT * 2);
        assert!(s.apply(2, &vec![(3, 10)], now + SHORT * 2));
        assert_eq!(drain(&mut o, &s, now + SHORT * 2), [4]);
    }
}
