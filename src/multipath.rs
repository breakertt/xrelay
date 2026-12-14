//! Estimate each direction against one clock offset per schedule. Independent
//! samples keep working even if one of the paths stops returning probes.
use crate::{
    hedge::Paths,
    net::Counters,
    policy::ScheduleState,
    protocol::{Batch, Codec, Index, SessionId, Timing},
};
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

#[derive(Default)]
struct Path {
    received: u64,
    samples: [i16; 3],
    count: usize,
    report: u64,
    delta: i16,
    last: i64,
    rates: [u8; 31],
    n: usize,
    rate: u8,
    applied: u64,
    updated: Option<Instant>,
    delay: i16,
    mbps: u8,
    finish: Option<Instant>,
    penalty: Option<(Instant, i16)>,
    originals: u64,
}

impl Path {
    fn fresh(&self, now: Instant) -> bool {
        self.updated
            .is_some_and(|t| now.duration_since(t) < Duration::from_secs(3))
    }

    fn penalty(&self, now: Instant) -> i16 {
        self.penalty
            .filter(|(at, _)| now.duration_since(*at) < Duration::from_secs(10))
            .map_or(0, |(_, cost)| cost)
    }

    fn cost(&self, now: Instant) -> i16 {
        self.delay + self.penalty(now)
    }

    fn end(&self, now: Instant, len: usize) -> Instant {
        let rate = if self.mbps == 0 { 20 } else { self.mbps };
        self.finish.unwrap_or(now).max(now)
            + Duration::from_nanos((len as u64 + 42) * 8000 / u64::from(rate))
    }

    fn eta(&self, now: Instant, len: usize) -> i64 {
        self.end(now, len).duration_since(now).as_micros() as i64 + i64::from(self.cost(now)) * 1000
    }

    fn observe(&mut self, seq: u64, us: i64) {
        if seq <= self.report || us.unsigned_abs() >= 500_000 {
            return;
        }
        self.report = seq;
        self.samples[self.count % 3] = (us as f64 / 1000.).round() as i16;
        self.count += 1;
        let mut sorted = self.samples;
        sorted.sort_unstable();
        self.delta = if self.count < 3 {
            self.samples[self.count - 1]
        } else {
            sorted[1]
        };
    }

    // Use only consecutive full-sized packets. An application pause gives
    // no information about serialization time.
    fn sample(&mut self, us: i64, len: usize) {
        if len < 1100 {
            self.last = 0;
            return;
        }
        let gap = us.saturating_sub(std::mem::replace(&mut self.last, us));
        if !(32..=10_000).contains(&gap) {
            return;
        }
        self.rates[self.n % 31] = (((len as i64 + 42) * 8 + gap / 2) / gap).clamp(1, 255) as u8;
        self.n += 1;
        if self.n >= 6 {
            let mut values = self.rates;
            let n = self.n.min(values.len());
            values[..n].sort_unstable();
            self.rate = values[n * 3 / 5];
        }
    }
}

#[derive(Default)]
pub struct Estimator {
    start: Option<Instant>,
    origin: Option<(i64, Instant)>,
    last_probe: Option<Instant>,
    last_data: Option<Instant>,
    seq: u64,
    paths: Vec<Path>,
    fastest: Option<usize>,
    flight: VecDeque<Flight>,
    credit: usize,
}

struct Flight {
    seq: u64,
    path: usize,
    departure: Instant,
    data: Box<[u8]>,
}

impl Estimator {
    pub fn new(count: usize, now: Instant) -> Self {
        Self {
            start: Some(now),
            paths: (0..count).map(|_| Path::default()).collect(),
            ..Self::default()
        }
    }

    fn best(&self, now: Instant) -> Option<usize> {
        (0..self.paths.len())
            .filter(|&i| self.paths[i].fresh(now))
            .min_by_key(|&i| self.paths[i].cost(now))
    }
}

impl ScheduleState {
    pub fn feedback(&mut self, lane: u64, batch: Batch, now: Instant) {
        let Some(i) = self.position(lane) else { return };
        let p = &mut self.timing.paths[i];
        if batch.missed >= 2 {
            let loss = 1000 * i32::from(batch.missed) / i32::from(batch.sent.max(4));
            p.penalty = Some((now, loss.min(1000) as i16));
        } else if batch.sent >= 4 || (batch.sent >= 2 && batch.missed == 0) {
            // Small differences relative to a probe usually reflect the queue
            // already in ETA. Do not charge that queue twice.
            let late = batch.late_ms.saturating_sub(30).min(500);
            p.penalty = Some((now, late as i16));
        }
    }

    // Let a speculative copy test the fastest direction after a delivery
    // failure. A successful sample can then clear the penalty before expiry.
    pub fn recovery_lane(&self, now: Instant) -> Option<u64> {
        let (route, path) = self
            .routes
            .iter()
            .zip(&self.timing.paths)
            .filter(|(_, p)| p.fresh(now))
            .min_by_key(|(_, p)| p.delay)?;
        (path.penalty(now) > 0).then_some(route.1)
    }

    pub fn health(&self, now: Instant) -> Vec<serde_json::Value> {
        self.routes
            .iter()
            .zip(&self.timing.paths)
            .map(|(&(group, _), p)| {
                serde_json::json!({
                    "group":group, "originals":p.originals,
                    "delay_ms":p.fresh(now).then_some(p.delay), "penalty_ms":p.penalty(now)
                })
            })
            .collect()
    }

    pub fn repair_cost(&self, lane: u64, now: Instant, fallback: u16) -> i32 {
        let Some(i) = self.position(lane) else {
            return 2000 + i32::from(fallback);
        };
        let p = &self.timing.paths[i];
        if p.fresh(now) {
            i32::from(p.cost(now))
        } else {
            1000 + i32::from(fallback) + i32::from(p.penalty(now))
        }
    }

    pub fn remember(&mut self, seq: u64, lane: u64, data: Box<[u8]>) {
        let Some(path) = self.position(lane) else {
            return;
        };
        let t = &mut self.timing;
        if t.fastest.is_none() {
            return;
        }
        let Some(departure) = t.paths[path].finish else {
            return;
        };
        t.credit = (t.credit + data.len()).min(20 * 96 * 1024);
        if t.flight.len() == 256 {
            t.flight.pop_front();
        }
        t.flight.push_back(Flight {
            seq,
            path,
            departure,
            data,
        });
    }

    // Only bridge a reversal when the new copy can beat the original.
    // Keep its original sequence and path so it cannot advance that path's progress.
    pub fn handoff(
        &mut self,
        lanes: &mut impl Paths,
        codec: &Codec,
        sid: SessionId,
        server: bool,
        now: Instant,
        stats: &mut Counters,
    ) -> anyhow::Result<()> {
        let t = &mut self.timing;
        let Some(best) = t.best(now) else {
            t.fastest = None;
            t.flight.clear();
            return Ok(());
        };
        let Some(old) = t.fastest.replace(best) else {
            return Ok(());
        };
        if best == old || t.paths[old].delay - t.paths[best].delay < 4 {
            return Ok(());
        }
        let lane = self.routes[best].1;
        let Some(mtu) = lanes.ceiling(lane) else {
            return Ok(());
        };
        let mut sent = 0;
        for f in t.flight.drain(..) {
            if f.path == best || f.data.len() > mtu || t.credit < 20 * f.data.len() {
                continue;
            }
            let gain = t.paths[f.path].delay - t.paths[best].delay;
            if gain <= 4 {
                continue;
            }
            let deadline = f.departure + Duration::from_millis((gain - 4) as u64);
            let path = &mut t.paths[best];
            if path.end(now, f.data.len()) >= deadline {
                continue;
            }
            let mut index = Index::new(sid, self.generation, f.seq);
            index.push(f.path, &f.data);
            let table = codec.index(&index, server)?;
            let end = path.end(now, table.len() + 42 + f.data.len());
            if end >= deadline {
                continue;
            }
            if stats
                .control(
                    lanes
                        .transmit(lane, &table, now, false)
                        .map(|_| table.len()),
                )
                .is_err()
            {
                continue;
            }
            path.finish = Some(end);
            let ok = lanes.transmit(lane, &f.data, now, false).is_ok();
            stats.sent(ok, f.data.len());
            stats.handoff_copies += u64::from(ok);
            t.credit -= 20 * f.data.len();
            sent += 1;
            if sent == 96 {
                break;
            }
        }
        Ok(())
    }

    pub fn position(&self, lane: u64) -> Option<usize> {
        self.routes.iter().position(|r| r.1 == lane)
    }

    pub fn sample(&mut self, lane: u64, us: i64, len: usize, now: Instant) {
        if let Some(i) = self.position(lane) {
            self.timing.last_data = Some(now);
            let path = &mut self.timing.paths[i];
            let unknown = path.rate == 0;
            path.sample(us, len);
            // Send one complete set of initial rates as soon as it is
            // available. Keep the periodic probes for silent paths.
            if unknown && path.rate > 0 && self.timing.paths.iter().all(|p| p.rate > 0) {
                self.timing.last_probe = None;
            }
        }
    }

    pub fn charge(&mut self, lane: u64, now: Instant, len: usize) {
        if let Some(i) = self.position(lane) {
            self.timing.last_data = Some(now);
            let path = &mut self.timing.paths[i];
            // A stale rate estimate must not create a permanent virtual queue.
            path.finish = Some(path.end(now, len).min(now + Duration::from_millis(250)));
        }
    }

    pub fn pick(
        &mut self,
        live: &[(u64, Option<u64>)],
        cursor: usize,
        len: usize,
        now: Instant,
    ) -> (u64, Option<u64>) {
        let mut selected = live[cursor % live.len()];
        // The rotating start breaks equal-cost ties. A stale or impaired
        // direction can still carry probes and serve as a last resort.
        let mut best = None;
        for offset in 0..live.len() {
            let route = live[(cursor % live.len() + offset) % live.len()];
            let rank = self.position(route.0).map_or((false, true, 0), |i| {
                let p = &self.timing.paths[i];
                let fresh = p.fresh(now);
                (
                    p.penalty(now) >= 100,
                    !fresh,
                    if fresh { p.eta(now, len) } else { 0 },
                )
            });
            if best.is_none_or(|b| rank < b) {
                selected = route;
                best = Some(rank);
            }
        }
        if let Some(i) = self.position(selected.0) {
            self.timing.paths[i].originals += 1;
        }
        self.charge(selected.0, now, len);
        selected
    }

    pub fn probe(
        &mut self,
        lanes: &mut impl Paths,
        codec: &Codec,
        sid: SessionId,
        server: bool,
        now: Instant,
        stats: &mut Counters,
    ) -> anyhow::Result<()> {
        let t = &mut self.timing;
        if self.routes.len() < 2 {
            return Ok(());
        }
        // A receiver also sends feedback. Recheck the interval on traffic
        // instead of committing both directions to an idle deadline.
        let busy = t
            .last_data
            .is_some_and(|at| now.duration_since(at) < Duration::from_secs(1));
        let interval = Duration::from_millis(if busy || t.seq <= 4 { 120 } else { 900 });
        if t.last_probe
            .is_some_and(|at| now.duration_since(at) < interval)
        {
            return Ok(());
        }
        t.last_probe = Some(now);
        t.seq += 1;
        let start = t.start.unwrap();
        for (i, &(_, lane)) in self.routes.iter().enumerate() {
            if lanes.ceiling(lane).is_none() {
                continue;
            }
            let at = Instant::now().max(t.paths[i].finish.unwrap_or(now));
            let packet = codec.timing(
                &Timing {
                    session: sid,
                    generation: self.generation,
                    lane,
                    seq: t.seq,
                    sent_us: at.duration_since(start).as_micros() as i64,
                    feedback: t
                        .paths
                        .iter()
                        .map(|p| (p.report, p.delta, p.rate))
                        .collect(),
                },
                server,
            )?;
            let _ = stats.control(
                lanes
                    .transmit(lane, &packet, now, false)
                    .map(|_| packet.len()),
            );
        }
        Ok(())
    }

    pub fn observe(
        &mut self,
        m: Timing,
        sid: SessionId,
        lane: u64,
        arrival: i64,
        now: Instant,
        stats: &mut Counters,
    ) {
        let Some(i) = self.position(lane) else { return };
        if m.session != sid
            || m.generation != self.generation
            || m.lane != lane
            || m.feedback.len() != self.routes.len()
            || m.sent_us < 0
        {
            return;
        }
        let t = &mut self.timing;
        if t.paths[i].received >= m.seq {
            return;
        }
        t.paths[i].received = m.seq;
        let transit = arrival.saturating_sub(m.sent_us);
        // All lanes share the sender's clock origin. A clock step that
        // invalidates every sample starts a new baseline after expiry.
        if t.origin
            .is_none_or(|(_, at)| now.duration_since(at) >= Duration::from_secs(3))
        {
            t.origin = Some((transit, now));
            for p in &mut t.paths {
                p.count = 0;
                p.report = 0;
            }
        }
        let (origin, last) = t.origin.as_mut().unwrap();
        let delta = transit.saturating_sub(*origin);
        if delta.unsigned_abs() < 500_000 {
            *last = now;
            t.paths[i].observe(m.seq, delta);
        }
        stats.control_in += 1;
        for (p, (report, delta, rate)) in t.paths.iter_mut().zip(m.feedback) {
            if report > t.seq || delta.unsigned_abs() >= 500 {
                continue;
            }
            if report > p.applied {
                p.applied = report;
                p.updated = Some(now);
                p.delay = if delta.unsigned_abs() <= 2 { 0 } else { delta };
                stats.timing_samples += 1;
            } else if report != p.applied || p.mbps != 0 || !p.fresh(now) {
                continue;
            }
            // The first rate can follow the delay for the same probe.
            // It cannot refresh the timestamp or replace an existing rate.
            if rate > 0 {
                p.mbps = rate;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const SID: SessionId = [1; 16];

    fn state(now: Instant) -> ScheduleState {
        let mut s = ScheduleState::default();
        assert!(s.apply(1, &vec![(7, 3), (2, 4), (0, 9)], now));
        s.timing.seq = 1;
        s
    }

    fn message(lane: u64) -> Timing {
        Timing {
            session: SID,
            generation: 1,
            lane,
            seq: 1,
            sent_us: 1000,
            feedback: vec![(1, 0, 30), (1, -30, 10), (1, 12, 20)],
        }
    }

    #[test]
    fn independent_samples_cancel_clock_offset_and_reject_replay() {
        let now = Instant::now();
        for offset in [0, 3_600_000_000i64] {
            let mut s = state(now);
            let mut stats = Counters::default();
            for (lane, arrival) in [(4, 10_000), (3, 60_000), (9, 40_000), (4, 90_000)] {
                s.observe(message(lane), SID, lane, arrival + offset, now, &mut stats);
            }
            assert_eq!(
                s.timing.paths.iter().map(|p| p.delta).collect::<Vec<_>>(),
                [50, 0, 30]
            );
            assert_eq!(stats.timing_samples, 3);
            assert_eq!(s.targets(now, 1200, |_| Some(1400)), Some((4, None)));
            assert!(s.apply(2, &vec![(2, 4), (7, 3)], now));
            s.observe(message(4), SID, 4, 1000, now, &mut stats);
            assert!(s.timing.best(now).is_none());
        }
    }

    #[test]
    fn initial_rates_do_not_renew_or_replace_a_delay_sample() {
        let now = Instant::now();
        let mut s = state(now);
        let mut stats = Counters::default();
        let mut first = message(3);
        first.feedback.fill((1, 10, 0));
        s.observe(first, SID, 3, 1000, now, &mut stats);

        let later = now + Duration::from_millis(20);
        s.observe(message(4), SID, 4, 1000, later, &mut stats);
        let mut repeated = message(9);
        repeated.feedback.fill((1, 30, 100));
        s.observe(repeated, SID, 9, 1000, later, &mut stats);
        assert_eq!(stats.timing_samples, 3);
        for (path, rate) in s.timing.paths.iter().zip([30, 10, 20]) {
            assert_eq!((path.delay, path.mbps), (10, rate));
            assert!(!path.fresh(now + Duration::from_secs(3)));
        }
    }

    #[test]
    fn one_direction_can_fail_without_losing_the_other_or_waiting_for_every_lane() {
        let now = Instant::now();
        let mut up = state(now);
        let mut down = state(now);
        for s in [&mut up, &mut down] {
            // No timing samples on the first lane. The other two can still
            // rank each other, even if their feedback returns via lane 9.
            let mut m = message(9);
            m.feedback[0] = (0, 0, 0);
            s.observe(m, SID, 9, 1000, now, &mut Counters::default());
        }
        down.feedback(
            4,
            Batch {
                sent: 10,
                missed: 5,
                late_ms: 0,
            },
            now,
        );
        for _ in 0..8 {
            assert_eq!(up.targets(now, 100, |_| Some(1400)), Some((4, None)));
            assert_eq!(down.targets(now, 100, |_| Some(1400)), Some((9, None)));
        }
        assert_eq!(down.recovery_lane(now), Some(4));
        assert_eq!(up.recovery_lane(now), None);
        // Do not drop a large datagram if only the impaired path fits.
        assert_eq!(
            down.targets(now, 1400, |id| (id == 4).then_some(1400)),
            Some((4, None))
        );
        down.feedback(
            4,
            Batch {
                sent: 2,
                missed: 0,
                late_ms: 0,
            },
            now,
        );
        assert_eq!(down.targets(now, 100, |_| Some(1400)), Some((4, None)));
        assert_eq!(down.recovery_lane(now), None);
    }

    #[test]
    fn reversal_only_resends_fitting_packets_that_can_arrive_sooner() {
        use crate::{hedge::Path as Backup, protocol::Decoded};
        #[derive(Default)]
        struct Capture(Vec<Vec<u8>>);
        impl Paths for Capture {
            fn backups(&self) -> Vec<Backup> {
                vec![]
            }
            fn ceiling(&self, _: u64) -> Option<usize> {
                Some(1232)
            }
            fn transmit(
                &mut self,
                id: u64,
                data: &[u8],
                _: Instant,
                monitor: bool,
            ) -> std::io::Result<Option<(Backup, u64)>> {
                assert_eq!(id, 3);
                assert!(!monitor);
                self.0.push(data.to_vec());
                Ok(None)
            }
        }
        let now = Instant::now();
        let mut s = state(now);
        let mut stats = Counters::default();
        let mut paths = Capture::default();
        let codec = Codec::new(&[3; 32]);
        s.observe(message(3), SID, 3, 1000, now, &mut stats);
        s.handoff(&mut paths, &codec, SID, false, now, &mut stats)
            .unwrap();
        s.charge(4, now, 1200);
        s.remember(1, 4, Box::new([1; 1200]));
        let later = now + Duration::from_millis(60);
        s.charge(4, later, 1200);
        s.remember(2, 4, Box::new([2; 1400]));
        s.remember(3, 4, Box::new([3; 1200]));
        s.timing.credit = 24_000;
        s.timing.paths[1].delay = 25;
        for _ in 0..2 {
            s.handoff(&mut paths, &codec, SID, false, later, &mut stats)
                .unwrap();
        }
        assert_eq!(stats.handoff_copies, 1);
        assert_eq!(paths.0.len(), 2);
        let Decoded::Index(m) = codec.decode(&paths.0[0], false) else {
            panic!()
        };
        assert_eq!((m.base, m.routes), (3, [1, 0, 0]));
        assert_eq!(paths.0[1], vec![3; 1200]);
    }

    #[test]
    fn backlog_spreads_bulk_and_stale_feedback_restores_rotation() {
        let now = Instant::now();
        let mut s = state(now);
        s.observe(message(3), SID, 3, 1_000, now, &mut Counters::default());
        let mut used = std::collections::HashSet::new();
        for _ in 0..300 {
            let (lane, _) = s
                .targets(now, 1300, |i| Some(if i == 9 { 1232 } else { 1400 }))
                .unwrap();
            used.insert(lane);
        }
        assert_eq!(used, std::collections::HashSet::from([3, 4]));
        for id in [3, 4, 9] {
            assert_eq!(
                s.targets(now + Duration::from_secs(4), 1200, |_| Some(1400)),
                Some((id, None))
            );
        }
    }
}
