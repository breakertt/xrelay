use crate::wire::Wire;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::SocketAddr,
    time::{Duration, Instant},
};

const MAGIC: &[u8; 8] = b"\x00XRLY\x01\x00\x00";
const WIRE_SIZE: usize = 256;

/// Destination epoch and remaining drain time in milliseconds, relative to request start.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Destination(pub u64, pub Option<u16>);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct RelayTuple {
    pub peer: SocketAddr,
    pub local: SocketAddr,
    pub interface: u32,
}
#[cfg(test)]
impl From<SocketAddr> for RelayTuple {
    fn from(peer: SocketAddr) -> Self {
        Self {
            peer,
            local: "127.0.0.1:443".parse().unwrap(),
            interface: 1,
        }
    }
}

type Token = [u8; 16];

#[derive(Debug, PartialEq, Serialize, Deserialize)]
enum Request {
    Hello(Token, u64),
    Confirm(Token),
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
enum Reply {
    Challenge(Token, Token),
    Ready(Token, Destination),
}

struct RelayCodec(Wire);
pub(crate) struct Authenticated(Vec<u8>);

pub(crate) struct RelayClient {
    codec: RelayCodec,
    request: Option<Request>,
    next: Instant,
    started: Instant,
    valid_until: Instant,
    epoch: Option<u64>,
    pub drain_until: Option<Instant>,
}

impl RelayClient {
    pub(crate) fn new(key: &[u8; 32], now: Instant) -> Self {
        Self {
            codec: RelayCodec::new(key),
            request: None,
            next: now,
            started: now,
            valid_until: now,
            epoch: None,
            drain_until: None,
        }
    }
    pub(crate) fn refresh(&mut self, now: Instant) {
        if !self.refreshing() {
            self.next = now;
        }
    }
    pub(crate) fn refreshing(&self) -> bool {
        self.request.is_some()
    }
    pub(crate) fn authorized(&self, now: Instant) -> bool {
        now < self.valid_until && self.drain_until.is_none_or(|at| now < at)
    }
    pub(crate) fn poll(&mut self, now: Instant) -> Option<Vec<u8>> {
        if now < self.next {
            return None;
        }
        if now.duration_since(self.started) >= Duration::from_secs(9) {
            self.request = None;
        }
        let request = self.request.get_or_insert_with(|| {
            self.started = now;
            Request::Hello(rand::random(), unix_seconds())
        });
        self.next = now + Duration::from_secs(1);
        self.codec.seal(request, false).ok()
    }
    pub(crate) fn receive(&mut self, packet: &[u8], now: Instant) -> bool {
        let Some(plain) = self.codec.decrypt(packet, true) else {
            return false;
        };
        match (&self.request, postcard::from_bytes(&plain)) {
            (Some(Request::Hello(expected, _)), Ok(Reply::Challenge(nonce, token)))
                if *expected == nonce =>
            {
                self.request = Some(Request::Confirm(token));
                self.next = now;
            }
            (Some(Request::Confirm(expected)), Ok(Reply::Ready(token, destination)))
                if *expected == token =>
            {
                self.request = None;
                let changed = self.epoch.is_some_and(|epoch| epoch != destination.0);
                if changed || destination.1.is_some() {
                    let ms = destination.1.unwrap_or(60000).min(60000);
                    let until = self.started + Duration::from_millis(ms.into());
                    self.drain_until = Some(self.drain_until.map_or(until, |old| old.min(until)));
                }
                self.epoch = Some(destination.0);
                self.valid_until = self.started + Duration::from_secs(55);
                self.next = self.started + Duration::from_secs(30);
            }
            _ => {}
        }
        true
    }
}

pub(crate) struct RelayServer {
    codec: RelayCodec,
    admission: Admission,
}

impl RelayServer {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        Self {
            codec: RelayCodec::new(key),
            admission: Admission::default(),
        }
    }

    // Only an authentication failure permits forwarding a marker collision.
    pub(crate) fn authenticate(&self, packet: &[u8]) -> Option<Authenticated> {
        self.codec.decrypt(packet, false).map(Authenticated)
    }

    pub(crate) fn invalidate(&mut self, source: RelayTuple) {
        self.admission.replies.remove(&source);
    }
    pub(crate) fn handle_at(
        &mut self,
        Authenticated(plain): Authenticated,
        source: RelayTuple,
        now: Instant,
        install: impl FnOnce(RelayTuple) -> Option<Destination>,
    ) -> Option<Vec<u8>> {
        let reply = match postcard::from_bytes(&plain).ok()? {
            Request::Hello(nonce, issued) if unix_seconds().abs_diff(issued) <= 10 => {
                let token = self.admission.challenge(source, nonce, now)?;
                Reply::Challenge(nonce, token)
            }
            Request::Confirm(token) => self.admission.confirm(source, token, now, install)?,
            _ => return None,
        };
        self.codec.seal(&reply, true).ok()
    }
}

/// One cached reply per tuple. A fresh Hello supersedes the previous
/// exchange. A retry returns the same reply without changing its deadline.
#[derive(Default)]
struct Admission {
    replies: HashMap<RelayTuple, (Reply, Instant)>,
    seen: HashMap<Token, Instant>,
}

impl Admission {
    fn challenge(
        &mut self,
        source: impl Into<RelayTuple>,
        nonce: Token,
        now: Instant,
    ) -> Option<Token> {
        let source = source.into();
        self.replies.retain(|_, (_, until)| now < *until);
        let previous = self.replies.get(&source);
        if let Some((Reply::Challenge(old, token), _)) = previous {
            if *old == nonce {
                return Some(*token);
            }
        }
        self.seen.retain(|_, until| now < *until);
        if self.seen.contains_key(&nonce) || self.seen.len() >= 8192 {
            return None;
        }
        if !matches!(previous, Some((Reply::Challenge(..), _))) {
            let pending = self
                .replies
                .iter()
                .filter(|(_, (r, _))| matches!(r, Reply::Challenge(..)));
            if pending.clone().count() >= 1024
                || pending
                    .filter(|(s, _)| s.peer.ip() == source.peer.ip())
                    .count()
                    >= 32
            {
                return None;
            }
        }
        let token = rand::random();
        self.seen.insert(nonce, now + Duration::from_secs(30));
        self.replies.insert(
            source,
            (
                Reply::Challenge(nonce, token),
                now + Duration::from_secs(10),
            ),
        );
        Some(token)
    }

    fn confirm(
        &mut self,
        source: RelayTuple,
        token: Token,
        now: Instant,
        install: impl FnOnce(RelayTuple) -> Option<Destination>,
    ) -> Option<Reply> {
        let &(reply, until) = self.replies.get(&source)?;
        if now >= until {
            return None;
        }
        match reply {
            Reply::Ready(old, _) if old == token => Some(reply),
            Reply::Challenge(_, expected) if expected == token => {
                if self
                    .replies
                    .values()
                    .filter(|(r, t)| matches!(r, Reply::Ready(..)) && now < *t)
                    .count()
                    >= 1024
                {
                    return None;
                }
                let ready = Reply::Ready(token, install(source)?);
                self.replies
                    .insert(source, (ready, now + Duration::from_secs(10)));
                Some(ready)
            }
            _ => None,
        }
    }
}

fn unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl RelayCodec {
    fn new(key: &[u8; 32]) -> Self {
        Self(Wire::new(
            key,
            b"xrelay-relay-v2-client",
            b"xrelay-relay-v2-server",
        ))
    }

    fn seal(&self, msg: &impl Serialize, server: bool) -> Result<Vec<u8>> {
        let packet = self.0.seal(msg, server, Some(WIRE_SIZE - MAGIC.len()))?;
        Ok([MAGIC.as_slice(), &packet].concat())
    }

    fn decrypt(&self, packet: &[u8], server: bool) -> Option<Vec<u8>> {
        if packet.len() != WIRE_SIZE {
            return None;
        }
        self.0.decrypt(packet.strip_prefix(MAGIC)?, server)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl RelayCodec {
        fn open<T: serde::de::DeserializeOwned>(&self, packet: &[u8], server: bool) -> Option<T> {
            postcard::from_bytes(&self.decrypt(packet, server)?).ok()
        }
    }

    impl Admission {
        fn fresh(&mut self, source: impl Into<RelayTuple>, token: Token, now: Instant) -> bool {
            let mut installed = false;
            self.confirm(source.into(), token, now, |_| {
                installed = true;
                Some(Destination(1, None))
            });
            installed
        }
    }

    impl RelayServer {
        pub(crate) fn handle(
            &mut self,
            packet: &[u8],
            source: SocketAddr,
            now: Instant,
        ) -> Option<(Vec<u8>, bool)> {
            self.handle_with(packet, source, now, |_| true)
        }

        fn handle_with(
            &mut self,
            packet: &[u8],
            source: SocketAddr,
            now: Instant,
            install: impl FnOnce(SocketAddr) -> bool,
        ) -> Option<(Vec<u8>, bool)> {
            let mut installed = false;
            let reply =
                self.handle_at(self.authenticate(packet)?, source.into(), now, |tuple| {
                    installed = install(tuple.peer);
                    installed.then_some(Destination(0, None))
                })?;
            Some((reply, installed))
        }
    }

    #[test]
    fn destination_report_fits_wire_and_epoch_change_requires_new_lane() {
        let now = Instant::now();
        let mut client = RelayClient::new(&[3; 32], now);
        let mut server = RelayServer::new(&[3; 32]);
        let source: SocketAddr = "192.0.2.1:1234".parse().unwrap();
        let destination = Destination(u64::MAX, Some(60000));
        let codec = RelayCodec::new(&[3; 32]);
        assert_eq!(
            codec
                .seal(&Reply::Ready([255; 16], destination), true)
                .unwrap()
                .len(),
            256
        );
        for (i, epoch) in [1, 2].into_iter().enumerate() {
            let at = now + Duration::from_secs(i as u64 * 30);
            let hello = client.poll(at).unwrap();
            let packet = server.handle_with(&hello, source, at, |_| true).unwrap().0;
            client.receive(&packet, at);
            let confirm = client.poll(at).unwrap();
            let state = Destination(epoch, (epoch == 2).then_some(30000));
            let ready = server
                .handle_at(
                    server.authenticate(&confirm).unwrap(),
                    source.into(),
                    at,
                    |_| Some(state),
                )
                .unwrap();
            client.receive(&ready, at);
        }
        assert_eq!(client.drain_until.unwrap(), now + Duration::from_secs(60));
    }

    #[test]
    fn relay_authentication_includes_local_destination() {
        let mut admission = Admission::default();
        let now = Instant::now();
        let first = RelayTuple {
            peer: "192.0.2.1:1234".parse().unwrap(),
            local: "192.0.2.2:443".parse().unwrap(),
            interface: 2,
        };
        let second = RelayTuple {
            local: "192.0.2.3:443".parse().unwrap(),
            ..first
        };
        let token = admission.challenge(first, [1; 16], now).unwrap();
        assert!(!admission.fresh(second, token, now));
        assert!(admission.fresh(first, token, now));
    }

    #[test]
    fn control_packets_are_encrypted_and_direction_bound() {
        let codec = RelayCodec::new(&[3; 32]);
        let msg = Request::Hello([7; 16], unix_seconds());
        let packet = codec.seal(&msg, false).unwrap();
        assert_eq!(&packet[..8], MAGIC);
        assert!(!packet.windows(16).any(|w| w == [7; 16]));
        assert_eq!(codec.open(&packet, false), Some(msg));
        assert_eq!(codec.open::<Reply>(&packet, true), None);
    }

    #[test]
    fn authenticated_malformed_packets_are_not_marker_collisions() {
        let key = [3; 32];
        let codec = RelayCodec::new(&key);
        let mut server = RelayServer::new(&key);
        let mut client = RelayClient::new(&key, Instant::now());
        let now = Instant::now();
        let peer: SocketAddr = "192.0.2.1:443".parse().unwrap();
        // No request or reply has discriminant 42.
        let mut packet = codec.seal(&42u8, false).unwrap();
        let request = server.authenticate(&packet).expect("authenticated control");
        assert!(server
            .handle_at(request, peer.into(), now, |_| panic!())
            .is_none());
        assert!(client.receive(&codec.seal(&42u8, true).unwrap(), now));
        assert!(!client.authorized(now));
        packet[WIRE_SIZE - 1] ^= 1;
        assert!(server.authenticate(&packet).is_none());
        assert!(!client.receive(&packet, now));
    }

    #[test]
    fn tampered_and_wrong_key_packets_are_rejected() {
        let codec = RelayCodec::new(&[3; 32]);
        let mut packet = codec.seal(&Request::Confirm([9; 16]), false).unwrap();
        assert_eq!(
            RelayCodec::new(&[4; 32]).open::<Request>(&packet, false),
            None
        );
        let last = packet.len() - 1;
        packet[last] ^= 1;
        assert_eq!(codec.open::<Request>(&packet, false), None);
    }

    #[test]
    fn binding_requires_fresh_proof_from_same_source_tuple() {
        use std::{
            net::SocketAddr,
            time::{Duration, Instant},
        };
        let mut a = Admission::default();
        let now = Instant::now();
        let source: SocketAddr = "192.0.2.1:30000".parse().unwrap();
        let rebound: SocketAddr = "192.0.2.1:30001".parse().unwrap();
        let token = a.challenge(source, [1; 16], now).unwrap();
        assert!(!a.fresh(rebound, token, now));
        assert!(!a.fresh(source, [0; 16], now));
        assert!(a.fresh(source, token, now));
        assert!(!a.fresh(source, token, now));
        let token = a.challenge(source, [2; 16], now).unwrap();
        assert!(!a.fresh(source, token, now + Duration::from_secs(11)));
    }

    #[test]
    fn encrypted_handshake_binds_only_the_confirmed_tuple() {
        let codec = RelayCodec::new(&[3; 32]);
        let mut server = RelayServer::new(&[3; 32]);
        let now = Instant::now();
        let src: SocketAddr = "192.0.2.1:1234".parse().unwrap();
        let other: SocketAddr = "192.0.2.1:1235".parse().unwrap();
        let nonce = [17; 16];
        let hello = codec
            .seal(&Request::Hello(nonce, unix_seconds()), false)
            .unwrap();
        let (challenge, bound) = server.handle(&hello, src, now).unwrap();
        assert!(!bound);
        let Some(Reply::Challenge(challenge, token)) = codec.open(&challenge, true) else {
            panic!("expected challenge")
        };
        assert_eq!(challenge, nonce);
        let (retry_challenge, rebound) = server.handle(&hello, src, now).unwrap();
        assert!(!rebound);
        assert_eq!(
            codec.open(&retry_challenge, true),
            Some(Reply::Challenge(nonce, token))
        );
        let confirm = codec.seal(&Request::Confirm(token), false).unwrap();
        assert!(server.handle(&confirm, other, now).is_none());
        let (ready, bound) = server.handle(&confirm, src, now).unwrap();
        assert!(bound);
        assert_eq!(
            codec.open(&ready, true),
            Some(Reply::Ready(token, Destination(0, None)))
        );
        let (retry, rebound) = server.handle(&confirm, src, now).unwrap();
        assert!(!rebound, "retries must not extend a binding");
        assert_eq!(
            codec.open(&retry, true),
            Some(Reply::Ready(token, Destination(0, None)))
        );
        assert!(server
            .handle(&confirm, src, now + Duration::from_secs(11))
            .is_none());
        assert!(server
            .handle(&hello, src, now + Duration::from_secs(11))
            .is_none());
    }

    #[test]
    fn client_retries_and_refreshes_without_extending_on_replay() {
        let now = Instant::now();
        let src: SocketAddr = "192.0.2.1:1234".parse().unwrap();
        let mut client = RelayClient::new(&[3; 32], now);
        let mut server = RelayServer::new(&[3; 32]);
        let hello = client.poll(now).unwrap();
        assert!(!client.authorized(now));
        let challenge = server.handle(&hello, src, now).unwrap().0;
        client.receive(&challenge, now);
        let confirm = client.poll(now).unwrap();
        let ready = server.handle(&confirm, src, now).unwrap().0;
        client.receive(&ready, now);
        assert!(client.authorized(now));
        assert!(client.poll(now + Duration::from_secs(29)).is_none());
        let renew = now + Duration::from_secs(30);
        let hello = client.poll(renew).unwrap();
        assert!(client.authorized(renew));
        client.receive(&ready, renew);
        let challenge = server.handle(&hello, src, renew).unwrap().0;
        client.receive(&challenge, renew);
        let confirm = client.poll(renew).unwrap();
        let ready = server.handle(&confirm, src, renew).unwrap().0;
        client.receive(&ready, renew);
        assert!(client.authorized(now + Duration::from_secs(61)));
        assert!(!client.authorized(now + Duration::from_secs(91)));
    }

    #[test]
    fn delayed_ready_does_not_extend_the_authorization_window() {
        let now = Instant::now();
        let src: SocketAddr = "192.0.2.1:1234".parse().unwrap();
        let mut client = RelayClient::new(&[3; 32], now);
        let mut server = RelayServer::new(&[3; 32]);
        let hello = client.poll(now).unwrap();
        let challenge = server.handle(&hello, src, now).unwrap().0;
        client.receive(&challenge, now);
        let confirm = client.poll(now).unwrap();
        let ready = server.handle(&confirm, src, now).unwrap().0;
        client.receive(&ready, now + Duration::from_secs(8));
        assert!(!client.authorized(now + Duration::from_secs(55)));
    }

    #[test]
    fn failed_authorization_install_never_sends_ready_and_can_retry() {
        let now = Instant::now();
        let src: SocketAddr = "192.0.2.1:1234".parse().unwrap();
        let codec = RelayCodec::new(&[3; 32]);
        let mut server = RelayServer::new(&[3; 32]);
        let hello = codec
            .seal(&Request::Hello([7; 16], unix_seconds()), false)
            .unwrap();
        let packet = server.handle_with(&hello, src, now, |_| true).unwrap().0;
        let Some(Reply::Challenge(_, token)) = codec.open(&packet, true) else {
            panic!()
        };
        let confirm = codec.seal(&Request::Confirm(token), false).unwrap();
        assert!(server.handle_with(&confirm, src, now, |_| false).is_none());
        let (_, fresh) = server.handle_with(&confirm, src, now, |_| true).unwrap();
        assert!(fresh);
        let (_, fresh) = server
            .handle_with(&confirm, src, now, |_| {
                panic!("must not reinstall a replay")
            })
            .unwrap();
        assert!(!fresh);
    }

    #[test]
    fn new_challenge_supersedes_cached_ready_without_reinstalling() {
        let mut admission = Admission::default();
        let now = Instant::now();
        let peer: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let first = admission.challenge(peer, [1; 16], now).unwrap();
        assert!(admission.fresh(peer, first, now));
        let next = admission.challenge(peer, [2; 16], now).unwrap();
        assert!(admission
            .confirm(peer.into(), first, now, |_| panic!("stale confirm"))
            .is_none());
        assert!(admission.fresh(peer, next, now));
        assert!(!admission.fresh(peer, next, now));
    }

    #[test]
    fn captured_hello_cannot_fill_tuples_or_displace_fresh_pending() {
        let now = Instant::now();
        let victim: SocketAddr = "192.0.2.1:40000".parse().unwrap();
        let mut admission = Admission::default();
        let old = admission.challenge(victim, [1; 16], now).unwrap();
        assert!(admission.fresh(victim, old, now));
        for port in 1..1100 {
            assert!(admission
                .challenge(SocketAddr::new(victim.ip(), port), [1; 16], now)
                .is_none());
        }
        let fresh = admission.challenge(victim, [2; 16], now).unwrap();
        assert!(admission.challenge(victim, [1; 16], now).is_none());
        assert!(admission.fresh(victim, fresh, now));
    }
    #[test]
    fn stale_encrypted_hello_and_forged_confirm_are_rejected() {
        let codec = RelayCodec::new(&[3; 32]);
        let mut server = RelayServer::new(&[3; 32]);
        let src = "192.0.2.1:40000".parse().unwrap();
        let stale = codec
            .seal(&Request::Hello([7; 16], unix_seconds() - 11), false)
            .unwrap();
        assert!(server.handle(&stale, src, Instant::now()).is_none());
        let forged = codec.seal(&Request::Confirm([8; 16]), false).unwrap();
        assert!(server.handle(&forged, src, Instant::now()).is_none());
    }
    #[test]
    fn unauthenticated_marker_is_business_data_at_client() {
        let mut client = RelayClient::new(&[3; 32], Instant::now());
        assert!(!client.receive(b"\0XRLY\x01\0\0application collision", Instant::now()));
    }
}
