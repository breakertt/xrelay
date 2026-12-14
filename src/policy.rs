use crate::protocol::{Batch, Schedule, MAX_GROUPS};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Default)]
pub struct Metrics {
    pub rtt_ms: f64,
    pub jitter_ms: f64,
    pub loss: f64,
    pub misses: u32,
    pub samples: u64,
    pub data_loss: f64,
    pub late_ms: f64,
    last_data: Option<Instant>,
    history_ms: f64,
}

impl Metrics {
    pub fn feedback(&mut self, up: Batch, down: Batch, now: Instant) {
        let mut loss: f64 = 0.0;
        let mut late = 0;
        for b in [up, down] {
            // Require two misses even on a sparse flow. A single reordered
            // packet must not evict the only working path.
            if b.missed >= 2 {
                loss = loss.max(f64::from(b.missed) / f64::from(b.sent.max(4)));
            }
            if b.sent - b.missed >= 3 {
                late = late.max(b.late_ms);
            }
        }
        if loss > 0.0 || late >= 30 || up.sent + down.sent >= 4 {
            self.history_ms = self.history_ms * 0.75 + 50.0 * loss;
            self.data_loss = loss.max(self.data_loss * 0.5);
            self.late_ms = f64::from(late).min(500.0);
            self.last_data = Some(now);
        }
    }

    pub fn age(&mut self, now: Instant) {
        let Some(last) = self.last_data else { return };
        let age = now.duration_since(last);
        if age >= Duration::from_secs(10) {
            self.data_loss = 0.0;
            self.late_ms = 0.0;
        }
        if age >= Duration::from_secs(90) {
            self.history_ms = 0.0;
            self.last_data = None;
        }
    }

    fn effective_loss(&self) -> f64 {
        self.loss.max(self.data_loss)
    }

    pub fn impaired(&self) -> bool {
        self.data_loss >= 0.25 || self.late_ms >= 150.0
    }

    pub fn success(&mut self, ms: f64) {
        if self.samples == 0 {
            self.rtt_ms = ms;
        } else {
            self.jitter_ms += 0.2 * ((ms - self.rtt_ms).abs() - self.jitter_ms);
            self.rtt_ms += 0.2 * (ms - self.rtt_ms);
        }
        self.loss *= 0.8;
        self.misses = 0;
        self.samples = self.samples.saturating_add(1);
    }

    pub fn timeout(&mut self) {
        self.loss += 0.2 * (1.0 - self.loss);
        self.misses = self.misses.saturating_add(1);
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }

    pub fn score(&self) -> f64 {
        if self.samples == 0 {
            f64::INFINITY
        } else {
            self.rtt_ms
                + 2.0 * self.jitter_ms
                + 1000.0 * self.effective_loss()
                + self.late_ms
                + self.history_ms
        }
    }

    pub fn eligible(&self) -> bool {
        self.samples > 0 && self.misses < 3
    }
}

/// Both lane replacement and single-group replacement need a sustained gain.
/// Track the actual challenger lane, not just the group it belongs to.
#[derive(Default)]
struct Hold {
    since: Option<Instant>,
    challenger: Option<(u64, Instant)>,
}
impl Hold {
    fn start(now: Instant) -> Self {
        Self {
            since: Some(now),
            challenger: None,
        }
    }

    fn keep(&mut self, current: &Metrics, next: &Candidate<'_>, now: Instant) -> bool {
        if current.data_loss >= 0.75 || current.misses >= 2 {
            return false;
        }
        if next.metrics.score() > current.score() * 0.85 {
            self.challenger = None;
            return true;
        }
        let since = match self.challenger {
            Some((lane, since)) if lane == next.lane => since,
            _ => {
                self.challenger = Some((next.lane, now));
                now
            }
        };
        now.duration_since(since) < Duration::from_secs(2)
            || (!current.impaired()
                && self
                    .since
                    .is_none_or(|t| now.duration_since(t) < Duration::from_secs(10)))
    }
}

#[derive(Default)]
struct Group {
    primary: Option<u64>,
    hold: Hold,
    admitted: bool,
    changing_since: Option<Instant>,
}

impl Group {
    fn select<'a>(
        &mut self,
        id: u8,
        candidates: &'a [Candidate<'a>],
        now: Instant,
    ) -> Option<&'a Candidate<'a>> {
        let mut available = candidates
            .iter()
            .filter(|c| c.group == id && c.metrics.eligible());
        let Some(best) = available.clone().min_by(|a, b| {
            a.metrics
                .score()
                .total_cmp(&b.metrics.score())
                .then(a.lane.cmp(&b.lane))
        }) else {
            *self = Self::default();
            return None;
        };
        if let Some(old) = available.find(|c| Some(c.lane) == self.primary) {
            if old.lane == best.lane || best.metrics.samples < 3 {
                self.hold.challenger = None;
                return Some(old);
            }
            if self.hold.keep(old.metrics, best, now) {
                return Some(old);
            }
        }
        // A replacement must qualify on its own measurements.
        *self = Self {
            primary: Some(best.lane),
            hold: Hold::start(now),
            ..Self::default()
        };
        Some(best)
    }

    // Only one transition can be pending. Measurements in the gap between
    // admission and withdrawal keep the current state and cancel the timer.
    fn exclusion(
        &mut self,
        m: &Metrics,
        best: &Metrics,
        now: Instant,
        timed: bool,
    ) -> Option<&'static str> {
        if m.samples < 3 {
            self.admitted = false;
            self.changing_since = None;
            return Some("qualification");
        }
        let (loss, skew, factor) = if self.admitted {
            (0.10, 30.0, 1.35)
        } else {
            (0.05, 20.0, 1.20)
        };
        // A longer RTT can hide a faster return path. Only relax admission
        // when the endpoints can measure direction and restore packet order.
        let (skew, factor) = if timed && best.rtt_ms >= 150.0 {
            if self.admitted {
                (160., 1.95)
            } else {
                (125., 1.7)
            }
        } else {
            (skew, factor)
        };
        let reason = if m.effective_loss() > loss {
            Some("loss")
        } else if (m.rtt_ms - best.rtt_ms).abs() > skew {
            Some("rtt_skew")
        } else if m.score() > best.score() * factor + 5.0 {
            Some("score")
        } else {
            None
        };
        let qualified = reason.is_none();
        if qualified == self.admitted {
            self.changing_since = None;
        } else if m.data_loss >= 0.75
            || now.duration_since(*self.changing_since.get_or_insert(now)) >= Duration::from_secs(2)
        {
            self.admitted = qualified;
            self.changing_since = None;
        }
        (!self.admitted).then_some(reason.unwrap_or("admission_hold"))
    }
}
#[derive(Default)]
pub struct Scheduler {
    pub timed: bool,
    groups: [Group; MAX_GROUPS],
    order: Vec<u8>,
    solo: Hold,
    pub exclusions: Vec<(u8, &'static str)>,
}

pub struct Candidate<'a> {
    pub group: u8,
    pub lane: u64,
    pub metrics: &'a Metrics,
    pub ceiling: u16,
    pub draining: bool,
}

impl Scheduler {
    pub fn choose(
        &mut self,
        candidates: &[Candidate<'_>],
        maximum: usize,
        now: Instant,
    ) -> Schedule {
        self.exclusions.clear();
        let primaries: [_; MAX_GROUPS] = std::array::from_fn(|id| {
            let primary = self.groups[id].select(id as u8, candidates, now);
            if primary.is_none() {
                self.exclusions.push((id as u8, "unusable"));
            }
            primary
        });
        let by_score = |a: &&Candidate<'_>, b: &&Candidate<'_>| {
            a.metrics.score().total_cmp(&b.metrics.score())
        };
        let Some(best) = primaries.into_iter().flatten().min_by(by_score) else {
            self.order.clear();
            return vec![];
        };
        let mut accepted = Vec::new();
        for c in primaries.into_iter().flatten() {
            match self.groups[c.group as usize].exclusion(
                c.metrics,
                best.metrics,
                now,
                self.timed && maximum > 1,
            ) {
                Some(reason) => self.exclusions.push((c.group, reason)),
                None => accepted.push(c),
            }
        }
        if accepted.is_empty() {
            accepted.push(best);
        }
        // Apply the same hold to single-group failover as to lane replacement.
        let previous = match self.order.as_slice() {
            [id] => Some(*id),
            _ => None,
        };
        let current = previous.and_then(|id| primaries[id as usize]);
        if let Some(old) = current.filter(|old| !accepted.iter().any(|c| c.group == old.group)) {
            let challenger = accepted.iter().copied().min_by(by_score).unwrap();
            if self.solo.keep(old.metrics, challenger, now) {
                accepted.clear();
                accepted.push(old);
            }
        } else {
            self.solo.challenger = None;
        }
        // Keep the relative order of an unchanged set, independent of score samples.
        accepted.sort_by_key(|c| {
            self.order
                .iter()
                .position(|id| *id == c.group)
                .unwrap_or(MAX_GROUPS)
        });
        accepted.truncate(maximum);
        self.order.clear();
        self.order.extend(accepted.iter().map(|c| c.group));
        if self.order.len() != 1 || previous != self.order.first().copied() {
            self.solo = Hold::start(now);
        }
        self.exclusions.retain(|(id, _)| !self.order.contains(id));
        accepted.into_iter().map(|c| (c.group, c.lane)).collect()
    }
}

/// Immutable generations plus local deadlines are shared by both receive endpoints.
/// An exact retry acknowledges the original contents without restarting any timer.
#[derive(Default)]
pub struct ScheduleState {
    pub timing: crate::multipath::Estimator,
    pub generation: u64,
    pub routes: Schedule,
    overlaps: [Option<(u64, Instant)>; MAX_GROUPS],
    cursor: usize,
}
impl ScheduleState {
    pub fn matches(&self, generation: u64, routes: &Schedule) -> bool {
        generation == self.generation && !routes.is_empty() && *routes == self.routes
    }

    pub fn apply(&mut self, generation: u64, routes: &Schedule, now: Instant) -> bool {
        if generation <= self.generation {
            return self.matches(generation, routes);
        }
        if routes.is_empty() || routes.len() > MAX_GROUPS {
            return false;
        }
        let mut overlaps = [None; MAX_GROUPS];
        for (i, &(group, lane)) in routes.iter().enumerate() {
            if usize::from(group) >= MAX_GROUPS
                || routes[..i].iter().any(|&(g, l)| g == group || l == lane)
            {
                return false;
            }
            let Some(&(_, old)) = self.routes.iter().find(|r| r.0 == group) else {
                continue;
            };
            // Other groups can change during a handoff. Keep the original deadline.
            let previous = if old == lane {
                self.overlaps[group as usize]
            } else {
                Some((old, now + Duration::from_secs(1)))
            };
            overlaps[group as usize] =
                previous.filter(|(id, _)| !routes.iter().any(|r| r.1 == *id));
        }
        self.routes = routes.clone();
        self.generation = generation;
        self.timing = crate::multipath::Estimator::new(routes.len(), now);
        self.overlaps = overlaps;
        true
    }
    pub fn overlap(&self, group: u8, now: Instant) -> Option<u64> {
        let (id, until) = self.overlaps[group as usize]?;
        (now < until).then_some(id)
    }

    pub fn lanes(&self, now: Instant) -> impl Iterator<Item = u64> + '_ {
        self.routes
            .iter()
            .flat_map(move |&(group, lane)| std::iter::once(lane).chain(self.overlap(group, now)))
    }
    /// Return one lane and an optional overlap in the same group.
    pub fn targets(
        &mut self,
        now: Instant,
        length: usize,
        ceiling: impl Fn(u64) -> Option<usize>,
    ) -> Option<(u64, Option<u64>)> {
        let mut live = [(0, None); MAX_GROUPS];
        let mut count = 0;
        for &(group, lane) in &self.routes {
            let mut lanes = std::iter::once(lane)
                .chain(self.overlap(group, now))
                .filter(|&id| ceiling(id).is_some_and(|limit| length <= limit));
            if let Some(first) = lanes.next() {
                live[count] = (first, lanes.next());
                count += 1;
            }
        }
        if count == 0 {
            return None;
        }
        let selected = self.pick(&live[..count], self.cursor, length, now);
        if count > 1 {
            self.cursor = self.cursor.wrapping_add(1);
        }
        Some(selected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn metrics(rtt: f64) -> Metrics {
        Metrics {
            rtt_ms: rtt,
            samples: 3,
            ..Metrics::default()
        }
    }
    fn route(group: u8, id: u64) -> (u8, u64) {
        (group, id)
    }
    fn sample<'a>(group: u8, lane: u64, metrics: &'a Metrics) -> Candidate<'a> {
        Candidate {
            group,
            lane,
            metrics,
            ceiling: 1400,
            draining: false,
        }
    }

    #[test]
    fn delivery_expires_without_withdrawing_the_only_lane() {
        let mut p = Scheduler::default();
        let now = Instant::now();
        let mut a = metrics(100.0);
        let b = metrics(200.0);
        a.feedback(
            Batch {
                sent: 4,
                missed: 1,
                late_ms: 0,
            },
            Batch::default(),
            now,
        );
        assert_eq!(a.score(), 100.0);
        a.feedback(
            Batch::default(),
            Batch {
                sent: 8,
                missed: 4,
                late_ms: 0,
            },
            now,
        );
        assert_eq!(p.choose(&[sample(0, 1, &a)], 2, now), vec![route(0, 1)]);
        let pair = [sample(0, 1, &a), sample(1, 2, &b)];
        assert_eq!(p.choose(&pair, 2, now), vec![route(0, 1)]);
        assert_eq!(
            p.choose(&pair, 2, now + Duration::from_secs(2)),
            vec![route(1, 2)]
        );
        a.age(now + Duration::from_secs(10));
        assert_eq!(a.score(), 125.0);
        a.age(now + Duration::from_secs(90));
        assert_eq!(a.score(), 100.0);
    }

    #[test]
    fn single_group_crossovers_do_not_churn_and_missing_paths_leave_now() {
        let now = Instant::now();
        let mut p = Scheduler::default();
        let mut a = metrics(110.0);
        let mut b = metrics(100.0);
        a.loss = 0.08;
        b.loss = 0.08;
        p.choose(&[sample(0, 1, &a)], 2, now);
        for i in 1..=12 {
            assert_eq!(
                p.choose(
                    &[sample(0, 1, &a), sample(1, 2, &b)],
                    2,
                    now + Duration::from_secs(i)
                ),
                vec![route(0, 1)]
            );
        }
        a.rtt_ms = 200.0;
        for i in 13..=15 {
            let expected = if i == 15 { route(1, 2) } else { route(0, 1) };
            assert_eq!(
                p.choose(
                    &[sample(0, 1, &a), sample(1, 2, &b)],
                    2,
                    now + Duration::from_secs(i)
                ),
                vec![expected]
            );
        }
        assert_eq!(
            p.choose(&[sample(0, 1, &a)], 2, now + Duration::from_secs(16)),
            vec![route(0, 1)]
        );
    }

    #[test]
    fn replacement_cannot_inherit_three_sample_group_admission() {
        let mut p = Scheduler::default();
        let now = Instant::now();
        let good = metrics(10.0);
        let mut fresh = metrics(10.0);
        fresh.samples = 1;
        let original = [sample(0, 1, &good), sample(1, 2, &good)];
        p.choose(&original, 8, now);
        assert_eq!(
            p.choose(&original, 8, now + Duration::from_secs(2)).len(),
            2
        );
        let replaced = [sample(0, 3, &fresh), sample(1, 2, &good)];
        assert_eq!(
            p.choose(&replaced, 8, now + Duration::from_secs(3)),
            vec![route(1, 2)]
        );
    }

    #[test]
    fn ewma_and_three_misses() {
        let mut m = Metrics::default();
        assert!(!m.eligible());
        m.success(100.0);
        m.success(150.0);
        assert_eq!(m.rtt_ms, 110.0);
        assert_eq!(m.jitter_ms, 10.0);
        m.timeout();
        assert!((m.score() - 330.0).abs() < 1e-9);
        m.timeout();
        m.timeout();
        assert!(!m.eligible());
        m.success(110.0);
        assert!(m.eligible());
        m.reset();
        assert!(!m.eligible());
    }
    #[test]
    fn groups_not_ports_or_families_count_toward_n() {
        let mut p = Scheduler::default();
        let m = metrics(10.0);
        let now = Instant::now();
        let c = [
            sample(0, 1, &m),
            sample(0, 2, &m),
            sample(0, 3, &m),
            sample(1, 4, &m),
        ];
        assert_eq!(p.choose(&c, 8, now), vec![route(0, 1)]);
        assert!(!p.exclusions.iter().any(|(id, _)| *id == 0));
        assert_eq!(
            p.choose(&c, 8, now + Duration::from_secs(2)),
            vec![route(0, 1), route(1, 4)]
        );
        assert_eq!(p.choose(&c, 1, now + Duration::from_secs(3)).len(), 1);
    }
    #[test]
    fn only_timed_multipath_admits_a_long_rtt_complement() {
        let a = metrics(205.);
        let b = metrics(320.);
        let c = metrics(400.);
        let candidates = [sample(0, 1, &a), sample(1, 2, &b), sample(2, 3, &c)];
        let now = Instant::now();
        for timed in [false, true] {
            let mut p = Scheduler {
                timed,
                ..Default::default()
            };
            p.choose(&candidates, 3, now);
            let actual = p.choose(&candidates, 3, now + Duration::from_secs(2));
            assert_eq!(actual.len(), if timed { 2 } else { 1 });
        }
    }

    #[test]
    fn unlike_rtt_loss_and_insufficient_samples_exclude_groups() {
        let mut p = Scheduler::default();
        let now = Instant::now();
        let a = metrics(20.0);
        let b = metrics(55.0);
        let mut c = metrics(20.0);
        c.loss = 0.06;
        let mut d = metrics(20.0);
        d.samples = 2;
        let lanes = [
            sample(0, 1, &a),
            sample(1, 2, &b),
            sample(2, 3, &c),
            sample(3, 4, &d),
        ];
        p.choose(&lanes, 8, now);
        assert_eq!(
            p.choose(&lanes, 8, now + Duration::from_secs(20)),
            vec![route(0, 1)]
        );
    }
    #[test]
    fn primary_hold_gain_sustain_and_failure() {
        let mut p = Scheduler::default();
        let now = Instant::now();
        let a = metrics(100.0);
        let b = metrics(80.0);
        p.choose(&[sample(0, 1, &a)], 8, now);
        let c = [sample(0, 1, &a), sample(0, 2, &b)];
        assert_eq!(
            p.choose(&c, 8, now + Duration::from_secs(9)),
            vec![route(0, 1)]
        );
        assert_eq!(
            p.choose(&c, 8, now + Duration::from_secs(10)),
            vec![route(0, 1)]
        );
        assert_eq!(
            p.choose(&c, 8, now + Duration::from_secs(11)),
            vec![route(0, 2)]
        );
        assert_eq!(
            p.choose(&[sample(0, 1, &a)], 8, now + Duration::from_secs(12)),
            vec![route(0, 1)]
        );
    }
    #[test]
    fn admission_and_removal_need_sustained_thresholds() {
        let mut p = Scheduler::default();
        let now = Instant::now();
        let a = metrics(10.0);
        let b = metrics(100.0);
        let good = [sample(0, 1, &a), sample(1, 2, &a)];
        p.choose(&good, 8, now);
        assert_eq!(p.choose(&good, 8, now + Duration::from_secs(2)).len(), 2);
        let bad = [sample(0, 1, &a), sample(1, 2, &b)];
        assert_eq!(p.choose(&bad, 8, now + Duration::from_secs(3)).len(), 2);
        assert_eq!(p.choose(&bad, 8, now + Duration::from_secs(4)).len(), 2);
        assert_eq!(p.choose(&bad, 8, now + Duration::from_secs(5)).len(), 1);
        p.choose(&good, 8, now + Duration::from_secs(6));
        assert_eq!(p.choose(&good, 8, now + Duration::from_secs(8)).len(), 2);
        assert_eq!(
            p.choose(&good[..1], 8, now + Duration::from_millis(8001))
                .len(),
            1
        );
    }
    #[test]
    fn schedule_rr_overlap_expiry_and_replay_are_shared() {
        let now = Instant::now();
        let mut s = ScheduleState::default();
        assert!(s.apply(1, &vec![route(0, 1), route(1, 3)], now));
        let routes = vec![(0, 2), (1, 3)];
        assert!(s.apply(2, &routes, now));
        assert_eq!(s.targets(now, 100, |_| Some(1400)), Some((2, Some(1))));
        assert_eq!(s.targets(now, 100, |_| Some(1400)), Some((3, None)));
        assert!(s.apply(2, &routes, now + Duration::from_millis(900)));
        assert!(!s.apply(2, &vec![route(0, 3)], now));
        assert!(!s.apply(1, &vec![route(0, 1)], now));
        assert_eq!(
            s.targets(now + Duration::from_secs(1), 100, |_| Some(1400)),
            Some((2, None))
        );
        assert!(s.apply(3, &routes, now + Duration::from_secs(2)));
        assert_eq!(
            s.targets(now + Duration::from_secs(2), 100, |l| (l != 3)
                .then_some(1400)),
            Some((2, None))
        );
        assert!(s.apply(4, &vec![route(0, 2)], now + Duration::from_secs(3)));
        let later = now + Duration::from_secs(4);
        assert!(s.apply(5, &routes, later));
        assert_eq!(s.overlap(0, later), None, "retired overlap revived");
        assert!(s.targets(later, 100, |_| None).is_none());
    }
    #[test]
    fn reverting_to_an_overlap_never_selects_the_same_lane_twice() {
        let now = Instant::now();
        let mut s = ScheduleState::default();
        assert!(s.apply(1, &vec![route(0, 1)], now));
        assert!(s.apply(2, &vec![(0, 2)], now));
        assert_eq!(s.overlap(0, now), Some(1));
        // Lane 2 fails while lane 1 is still its overlap.
        assert!(s.apply(3, &vec![(0, 1)], now));
        assert_eq!(
            s.targets(now, 100, |id| (id == 1).then_some(1400)),
            Some((1, None))
        );
        assert!(s.apply(4, &vec![(0, 1), (1, 2)], now));
        assert_eq!(s.lanes(now).collect::<Vec<_>>(), vec![1, 2]);
    }

    #[test]
    fn forced_large_packets_leave_small_packets_in_rotation() {
        let now = Instant::now();
        let mut state = ScheduleState::default();
        let routes = vec![(0, 1), (1, 2)];
        let limit = |id| Some(if id == 1 { 1232 } else { 1400 });
        assert!(state.apply(1, &routes, now));
        for expected in [1, 2, 1, 2] {
            assert_eq!(state.targets(now, 1350, limit), Some((2, None)));
            assert_eq!(state.targets(now, 200, limit), Some((expected, None)));
        }
    }

    #[test]
    fn unequal_family_ceilings_rotate_only_fitting_groups_and_overlap() {
        let now = Instant::now();
        let mut state = ScheduleState::default();
        assert!(state.apply(1, &vec![(0, 1)], now));
        assert!(state.apply(2, &vec![(0, 2), (1, 3)], now));
        let limit = |id| Some([0, 1232, 1452, 1444][id as usize]);
        assert_eq!(state.targets(now, 1232, limit), Some((2, Some(1))));
        assert_eq!(state.targets(now, 1232, limit), Some((3, None)));
        assert_eq!(state.targets(now, 1445, limit), Some((2, None)));
        assert_eq!(state.targets(now, 1445, limit), Some((2, None)));
        assert!(state.targets(now, 1453, limit).is_none());
        assert_eq!(
            state.targets(now, 1232, |id| limit(id).filter(|_| id != 2)),
            Some((1, None))
        );
    }

    #[test]
    fn ceilings_bindings_and_group_shape_are_enforced() {
        let now = Instant::now();
        let mut s = ScheduleState::default();
        assert!(!s.apply(1, &vec![route(0, 1), route(0, 2)], now));
        assert!(!s.apply(1, &vec![route(0, 1), route(1, 1)], now));
        assert!(s.apply(1, &vec![route(0, 1), route(1, 2)], now));
        assert!(s.targets(now, 1401, |_| Some(1400)).is_none());
        assert_eq!(
            s.targets(now, 100, |id| (id == 2).then_some(1400)),
            Some((2, None))
        );
    }
}
