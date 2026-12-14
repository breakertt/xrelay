//! Sample unchanged business datagrams on each authenticated lane. A probe
//! carries uplink samples; its Pong returns the result and downlink samples.
use crate::{
    dedup::Dedup,
    hedge::{Hedge, Receipts},
    net::Counters,
    protocol::{Batch, Receipt, Report, MAX_GROUPS},
};
use siphasher::sip::SipHasher13;
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

const SAMPLES: usize = 16;
const GRACE: Duration = Duration::from_millis(30);
const MAX_AGE: Duration = Duration::from_secs(3);
const HISTORY: usize = 4096;

#[derive(Default)]
pub struct Delivery {
    pub receipts: Receipts,
    sent: VecDeque<(Instant, u64)>,
    received: VecDeque<(Instant, u64)>,
    evicted: Option<Instant>,
    down: Option<(Instant, Batch)>,
}

pub fn tag(token: &[u8; 16], data: &[u8]) -> u64 {
    SipHasher13::new_with_key(token).hash(data)
}

impl Delivery {
    pub fn sent(&mut self, token: &[u8; 16], data: &[u8], now: Instant) -> u64 {
        if self.sent.len() == 512 {
            self.sent.pop_front();
        }
        let hash = tag(token, data);
        self.sent.push_back((now, hash));
        hash
    }

    /// A duplicate still proves delivery on this lane. Record it before
    /// consulting the session-wide cache, including for repair copies.
    pub fn duplicate(
        &mut self,
        token: &[u8; 16],
        data: &[u8],
        now: Instant,
        cache: &mut Dedup,
        acknowledge: bool,
        stats: &mut Counters,
    ) -> bool {
        let hash = self.received(token, data, now);
        if acknowledge {
            self.receipts.observe(hash, now);
        }
        let duplicate = cache.duplicate(data, now);
        stats.duplicates += u64::from(duplicate);
        duplicate
    }

    pub fn receipt(
        &mut self,
        token: [u8; 16],
        lane: u64,
        ack: &Receipt,
        hedge: &mut Hedge,
        stats: &mut Counters,
    ) {
        if self.receipts.accept(token, ack) {
            stats.control_in += 1;
            hedge.confirm(lane, ack, stats);
        }
    }

    fn received(&mut self, token: &[u8; 16], data: &[u8], now: Instant) -> u64 {
        if self.received.len() == HISTORY {
            self.evicted = self.received.pop_front().map(|r| r.0);
        }
        let hash = tag(token, data);
        self.received.push_back((now, hash));
        hash
    }

    pub fn report(&mut self, now: Instant, request: Option<&Report>) -> Report {
        let result = match request {
            Some(r) => self.measure(r, now),
            None => self
                .down
                .take()
                .filter(|(at, _)| now.duration_since(*at) < MAX_AGE)
                .map(|(_, b)| b)
                .unwrap_or_default(),
        };
        // Do not count the same sample twice, even if the control packet is lost.
        let end = self
            .sent
            .partition_point(|(t, _)| now.duration_since(*t) >= GRACE);
        let tags = self
            .sent
            .drain(..end)
            .rev()
            .take(SAMPLES)
            .filter_map(|(t, hash)| {
                let age = now.duration_since(t);
                (age <= MAX_AGE).then_some((hash, age.as_millis() as u16))
            })
            .collect();
        let repair = request
            .and_then(|r| r.repair)
            .filter(|p| usize::from(p.group) < MAX_GROUPS);
        Report {
            tags,
            result,
            repair,
        }
    }

    fn measure(&self, report: &Report, now: Instant) -> Batch {
        let mut result = Batch::default();
        let mut late = 0u32;
        for &(hash, age) in report.tags.iter().take(SAMPLES) {
            let age = Duration::from_millis(age.into());
            if !(GRACE..=MAX_AGE).contains(&age)
                || self
                    .evicted
                    .is_some_and(|t| now.duration_since(t) <= age + GRACE)
            {
                continue;
            }
            result.sent += 1;
            if let Some((t, _)) = self.received.iter().rev().find(|(t, h)| {
                *h == hash && now.duration_since(*t) <= MAX_AGE + Duration::from_secs(3)
            }) {
                // Both ages are local intervals. Their difference measures
                // excess transit time relative to this probe, without clock sync.
                late += age.saturating_sub(now.duration_since(*t)).as_millis() as u32;
            } else {
                result.missed += 1;
            }
        }
        result.late_ms = (late / u32::from((result.sent - result.missed).max(1))) as u16;
        result
    }

    pub fn feedback(&mut self, pong: &Report, now: Instant) -> (Batch, Batch) {
        let down = self.measure(pong, now);
        self.down = Some((now, down));
        (pong.outcome(), down)
    }
}

impl Report {
    pub fn outcome(&self) -> Batch {
        let b = self.result;
        if b.missed <= b.sent && usize::from(b.sent) <= SAMPLES && b.late_ms <= 3000 {
            b
        } else {
            Batch::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Codec, Control, Kind, CONTROL_BUDGET};

    #[test]
    fn reports_measure_both_directions_once_and_allow_reordering() {
        let mut client = Delivery::default();
        let mut server = Delivery::default();
        let t = Instant::now();
        let key = [4; 16];
        for i in 0..8 {
            client.sent(&key, &[i], t);
            server.sent(&key, &[i + 8], t);
            if i < 6 {
                server.received(&key, &[i], t + Duration::from_millis(30));
            }
            if i < 5 {
                client.received(&key, &[i + 8], t + Duration::from_millis(70));
            }
        }
        assert!(client.report(t, None).tags.is_empty());
        let probe = client.report(t + Duration::from_millis(200), None);
        let pong = server.report(t + Duration::from_millis(230), Some(&probe));
        let (up, down) = client.feedback(&pong, t + Duration::from_millis(260));
        assert_eq!((up.sent, up.missed, up.late_ms), (8, 2, 0));
        assert_eq!((down.sent, down.missed, down.late_ms), (8, 3, 40));
        let next = client.report(t + Duration::from_secs(1), None);
        assert!(next.tags.is_empty());
        assert_eq!(next.outcome(), down);
        assert_eq!(
            client.report(t + Duration::from_secs(2), None).outcome(),
            Batch::default()
        );
        assert!(server
            .report(t + Duration::from_secs(1), None)
            .tags
            .is_empty());
    }

    #[test]
    fn evicted_history_is_unknown_and_expired_samples_are_skipped() {
        let mut d = Delivery::default();
        let t = Instant::now();
        for i in 0..=HISTORY {
            d.received(&[1; 16], &i.to_le_bytes(), t);
        }
        d.sent(&[1; 16], b"expired", t);
        let mut report = d.report(t + Duration::from_secs(4), None);
        assert!(report.tags.is_empty());
        report.tags.push((9, 1000));
        assert_eq!(
            d.measure(&report, t + Duration::from_secs(1)),
            Batch::default()
        );
    }

    #[test]
    fn largest_report_fits_baseline_pong() {
        let mut m = Control::new(Kind::Pong, [255; 16], u64::MAX, u64::MAX);
        m.token = [255; 16];
        m.budget = 1452;
        m.retire = vec![u64::MAX; crate::protocol::MAX_BINDINGS_PER_SESSION];
        m.observed = Some(
            "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff%4294967295]:65535"
                .parse()
                .unwrap(),
        );
        m.delivery = Some(Report {
            tags: vec![(u64::MAX, 3000); SAMPLES],
            repair: Some(crate::protocol::RepairPath {
                group: 7,
                wait_ms: 650,
                cost: u16::MAX,
            }),
            result: Batch {
                sent: 16,
                missed: 12,
                late_ms: 3000,
            },
        });
        let codec = Codec::new(&[0; 32]);
        let bytes = codec.seal(&m, true, CONTROL_BUDGET).unwrap();
        assert_eq!(codec.open(&bytes, true), Some(m));
    }
}
