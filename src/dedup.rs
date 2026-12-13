use std::{
    collections::{hash_map::RandomState, HashSet, VecDeque},
    hash::BuildHasher,
    sync::Arc,
    time::{Duration, Instant},
};

/// One instance belongs to one application session and one receive direction.
/// HashSet resolves collisions with full byte equality. Repeats never renew expiry.
#[derive(Default)]
pub struct Dedup<S = RandomState> {
    contents: HashSet<Arc<[u8]>, S>,
    order: VecDeque<(Instant, Arc<[u8]>)>,
}
impl<S: BuildHasher> Dedup<S> {
    pub fn duplicate(&mut self, bytes: &[u8], now: Instant) -> bool {
        while self
            .order
            .front()
            .is_some_and(|(at, _)| now.duration_since(*at) >= Duration::from_secs(2))
        {
            let (_, bytes) = self.order.pop_front().unwrap();
            self.contents.remove(&bytes);
        }
        if self.contents.contains(bytes) {
            return true;
        }
        if self.order.len() == 8192 {
            let (_, oldest) = self.order.pop_front().unwrap();
            self.contents.remove(&oldest);
        }
        let bytes: Arc<[u8]> = bytes.into();
        self.contents.insert(bytes.clone());
        self.order.push_back((now, bytes));
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn colliding_hashes_preserve_distinct_datagrams() {
        #[derive(Default)]
        struct Collision;
        impl std::hash::Hasher for Collision {
            fn finish(&self) -> u64 {
                0
            }
            fn write(&mut self, _: &[u8]) {}
        }
        let mut cache = Dedup::<std::hash::BuildHasherDefault<Collision>>::default();
        let now = Instant::now();
        assert!(!cache.duplicate(b"first", now));
        assert!(!cache.duplicate(b"second", now));
        assert!(cache.duplicate(b"first", now));
        assert!(cache.duplicate(b"second", now));
    }
    #[test]
    fn exact_content_expiry_and_session_isolation() {
        let now = Instant::now();
        let mut a = Dedup::<RandomState>::default();
        let mut b = Dedup::<RandomState>::default();
        assert!(!a.duplicate(b"abc", now));
        assert!(!a.duplicate(b"abd", now));
        assert!(!a.duplicate(b"abc\0", now));
        assert!(a.duplicate(b"abc", now + Duration::from_millis(1999)));
        assert!(!b.duplicate(b"abc", now));
        assert!(!a.duplicate(b"abc", now + Duration::from_secs(2)));
        assert!(a.duplicate(b"abc", now + Duration::from_secs(2)));
    }
    #[test]
    fn entry_count_is_bounded() {
        let now = Instant::now();
        let mut cache = Dedup::<RandomState>::default();
        for n in 0u64..8193 {
            assert!(!cache.duplicate(&n.to_be_bytes(), now));
        }
        assert_eq!(cache.contents.len(), 8192);
        assert_eq!(cache.order.len(), 8192);
        assert!(!cache.duplicate(&0u64.to_be_bytes(), now));
    }
}
