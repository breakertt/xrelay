use anyhow::{ensure, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::SocketAddr,
    time::{Duration, Instant},
};

const MAGIC: &[u8; 8] = b"\x00XRLY\x01\x00\x00";
const WIRE_SIZE: usize = 256;

/// Current destination epoch, this binding's destination, and absolute server-monotonic
/// drain deadline plus remaining milliseconds. Clients anchor the remainder to request start.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Destination(pub u64, pub SocketAddr, pub Option<(u64, u32)>);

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

#[derive(Debug, PartialEq, Serialize, Deserialize)]
enum RelayMessage {
    Hello {
        challenge: [u8; 16],
        issued: u64,
    },
    Challenge {
        challenge: [u8; 16],
        token: [u8; 16],
    },
    Confirm {
        challenge: [u8; 16],
    },
    Ready {
        #[serde(rename = "c")]
        challenge: [u8; 16],
        #[serde(rename = "d")]
        destination: Destination,
    },
}

struct RelayCodec(XChaCha20Poly1305);

enum ClientStage {
    Idle,
    Hello([u8; 16]),
    Confirm([u8; 16]),
}

pub(crate) struct RelayClient {
    codec: RelayCodec,
    stage: ClientStage,
    next: Instant,
    started: Instant,
    issued: u64,
    valid_until: Instant,
    epoch: Option<u64>,
    drain: Option<Instant>,
}

impl RelayClient {
    pub(crate) fn new(key: &[u8; 32], now: Instant) -> Self {
        Self {
            codec: RelayCodec::new(key),
            stage: ClientStage::Idle,
            next: now,
            started: now,
            issued: unix_seconds(),
            valid_until: now,
            epoch: None,
            drain: None,
        }
    }
    pub(crate) fn restart(&mut self, now: Instant) {
        self.stage = ClientStage::Idle;
        self.next = now;
        self.valid_until = now;
    }
    pub(crate) fn authorized(&self, now: Instant) -> bool {
        now < self.valid_until && self.drain.is_none_or(|at| now < at)
    }
    pub(crate) fn drain_until(&self) -> Option<Instant> {
        self.drain
    }
    pub(crate) fn poll(&mut self, now: Instant) -> Option<Vec<u8>> {
        if now < self.next {
            return None;
        }
        if !matches!(self.stage, ClientStage::Idle)
            && now.duration_since(self.started) >= Duration::from_secs(9)
        {
            self.stage = ClientStage::Idle;
        }
        if matches!(self.stage, ClientStage::Idle) {
            let mut nonce = [0; 16];
            OsRng.fill_bytes(&mut nonce);
            self.stage = ClientStage::Hello(nonce);
            self.started = now;
            self.issued = unix_seconds();
        }
        let msg = match self.stage {
            ClientStage::Hello(challenge) => RelayMessage::Hello {
                challenge,
                issued: self.issued,
            },
            ClientStage::Confirm(challenge) => RelayMessage::Confirm { challenge },
            ClientStage::Idle => unreachable!(),
        };
        self.next = now + Duration::from_secs(1);
        self.codec.seal(&msg, false).ok()
    }
    pub(crate) fn receive(&mut self, packet: &[u8], now: Instant) -> bool {
        if !packet.starts_with(MAGIC) {
            return false;
        }
        let Some(message) = self.codec.open(packet, true) else {
            return false;
        };
        match (&self.stage, Some(message)) {
            (ClientStage::Hello(expected), Some(RelayMessage::Challenge { challenge, token }))
                if *expected == challenge =>
            {
                self.stage = ClientStage::Confirm(token);
                self.next = now;
            }
            (
                ClientStage::Confirm(expected),
                Some(RelayMessage::Ready {
                    challenge,
                    destination,
                }),
            ) if *expected == challenge => {
                self.stage = ClientStage::Idle;
                if let Some((_, remaining)) = destination.2 {
                    let until =
                        self.started + Duration::from_millis(u64::from(remaining.min(60000)));
                    self.drain = Some(self.drain.map_or(until, |old| old.min(until)));
                } else if self.epoch.is_some_and(|epoch| epoch != destination.0) {
                    let until = self.started + Duration::from_secs(60);
                    self.drain = Some(self.drain.map_or(until, |old| old.min(until)));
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
    confirmed: HashMap<RelayTuple, ([u8; 16], Instant, Destination)>,
}

impl RelayServer {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        Self {
            codec: RelayCodec::new(key),
            admission: Admission::new(),
            confirmed: HashMap::new(),
        }
    }

    pub(crate) fn authentic(&self, packet: &[u8]) -> bool {
        self.codec.open(packet, false).is_some()
    }

    #[cfg(test)]
    pub(crate) fn handle(
        &mut self,
        packet: &[u8],
        source: SocketAddr,
        now: Instant,
    ) -> Option<(Vec<u8>, bool)> {
        self.handle_with(packet, source, now, |_| true)
    }

    #[cfg(test)]
    pub(crate) fn handle_with(
        &mut self,
        packet: &[u8],
        source: SocketAddr,
        now: Instant,
        install: impl FnOnce(SocketAddr) -> bool,
    ) -> Option<(Vec<u8>, bool)> {
        self.handle_at(packet, source.into(), now, |tuple| {
            install(tuple.peer).then_some(Destination(0, "127.0.0.1:443".parse().unwrap(), None))
        })
    }
    pub(crate) fn invalidate(&mut self, source: RelayTuple) {
        self.confirmed.remove(&source);
        self.admission.pending.remove(&source);
    }
    pub(crate) fn handle_at(
        &mut self,
        packet: &[u8],
        source: RelayTuple,
        now: Instant,
        install: impl FnOnce(RelayTuple) -> Option<Destination>,
    ) -> Option<(Vec<u8>, bool)> {
        self.confirmed.retain(|_, (_, expires, _)| *expires > now);
        let message = match self.codec.open(packet, false)? {
            RelayMessage::Hello { challenge, issued } => {
                if unix_seconds().abs_diff(issued) > 10 {
                    return None;
                }
                let token = self.admission.challenge(source, challenge, now)?;
                (RelayMessage::Challenge { challenge, token }, false)
            }
            RelayMessage::Confirm { challenge } => {
                let repeated = self
                    .confirmed
                    .get(&source)
                    .is_some_and(|(token, _, _)| *token == challenge);
                if repeated {
                    (
                        RelayMessage::Ready {
                            challenge,
                            destination: self.confirmed[&source].2,
                        },
                        false,
                    )
                } else if self.admission.matches(source, challenge, now) {
                    if self.confirmed.len() >= 1024 && !self.confirmed.contains_key(&source) {
                        return None;
                    }
                    let destination = install(source)?;
                    self.admission.confirm(source, challenge, now);
                    self.confirmed.insert(
                        source,
                        (challenge, now + Duration::from_secs(10), destination),
                    );
                    (
                        RelayMessage::Ready {
                            challenge,
                            destination,
                        },
                        true,
                    )
                } else {
                    return None;
                }
            }
            _ => return None,
        };
        Some((self.codec.seal(&message.0, true).ok()?, message.1))
    }
}

struct Admission {
    pending: HashMap<RelayTuple, ([u8; 16], [u8; 16], Instant)>,
    seen: HashMap<[u8; 16], Instant>,
}

impl Admission {
    fn new() -> Self {
        Self {
            pending: HashMap::new(),
            seen: HashMap::new(),
        }
    }
    fn challenge(
        &mut self,
        source: impl Into<RelayTuple>,
        nonce: [u8; 16],
        now: Instant,
    ) -> Option<[u8; 16]> {
        let source = source.into();
        self.pending.retain(|_, (_, _, expires)| *expires > now);
        if let Some((old_nonce, token, _)) = self.pending.get(&source) {
            if *old_nonce == nonce {
                return Some(*token);
            }
        }
        self.seen.retain(|_, expires| *expires > now);
        if self.seen.contains_key(&nonce) || self.seen.len() >= 8192 {
            return None;
        }
        if self
            .pending
            .keys()
            .filter(|s| s.peer.ip() == source.peer.ip())
            .count()
            >= 32
            && !self.pending.contains_key(&source)
        {
            return None;
        }
        if self.pending.len() >= 1024 && !self.pending.contains_key(&source) {
            return None;
        }
        let mut token = [0; 16];
        OsRng.fill_bytes(&mut token);
        self.seen.insert(nonce, now + Duration::from_secs(30));
        self.pending
            .insert(source, (nonce, token, now + Duration::from_secs(10)));
        Some(token)
    }
    fn confirm(&mut self, source: impl Into<RelayTuple>, token: [u8; 16], now: Instant) -> bool {
        let source = source.into();
        if !self.matches(source, token, now) {
            return false;
        }
        self.pending.remove(&source);
        true
    }
    fn matches(&self, source: impl Into<RelayTuple>, token: [u8; 16], now: Instant) -> bool {
        self.pending
            .get(&source.into())
            .is_some_and(|(_, expected, expires)| *expected == token && now < *expires)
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
        Self(XChaCha20Poly1305::new(key.into()))
    }

    fn seal(&self, msg: &RelayMessage, server: bool) -> Result<Vec<u8>> {
        let json = serde_json::to_vec(msg)?;
        let mut plain = vec![0; WIRE_SIZE - 8 - 24 - 16];
        ensure!(
            json.len() + 2 <= plain.len(),
            "relay control message too large"
        );
        OsRng.fill_bytes(&mut plain);
        plain[..2].copy_from_slice(&(json.len() as u16).to_be_bytes());
        plain[2..2 + json.len()].copy_from_slice(&json);
        let mut nonce = [0; 24];
        OsRng.fill_bytes(&mut nonce);
        let aad = if server {
            b"xrelay-relay-v1-server"
        } else {
            b"xrelay-relay-v1-client"
        };
        let encrypted = self
            .0
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: &plain, aad })
            .map_err(|_| anyhow::anyhow!("relay control encryption failed"))?;
        Ok([MAGIC.as_slice(), &nonce, &encrypted].concat())
    }

    fn open(&self, packet: &[u8], server: bool) -> Option<RelayMessage> {
        if packet.len() != WIRE_SIZE || &packet[..8] != MAGIC {
            return None;
        }
        let aad = if server {
            b"xrelay-relay-v1-server"
        } else {
            b"xrelay-relay-v1-client"
        };
        let plain = self
            .0
            .decrypt(
                XNonce::from_slice(&packet[8..32]),
                Payload {
                    msg: &packet[32..],
                    aad,
                },
            )
            .ok()?;
        let len = u16::from_be_bytes([plain[0], plain[1]]) as usize;
        serde_json::from_slice(plain.get(2..2 + len)?).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destination_report_fits_wire_and_epoch_change_requires_new_lane() {
        let now = Instant::now();
        let mut client = RelayClient::new(&[3; 32], now);
        let mut server = RelayServer::new(&[3; 32]);
        let source: SocketAddr = "192.0.2.1:1234".parse().unwrap();
        let destination = Destination(
            u64::MAX,
            "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535"
                .parse()
                .unwrap(),
            Some((u64::MAX, 60000)),
        );
        let codec = RelayCodec::new(&[3; 32]);
        assert_eq!(
            codec
                .seal(
                    &RelayMessage::Ready {
                        challenge: [255; 16],
                        destination
                    },
                    true
                )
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
            let state = Destination(
                epoch,
                "192.0.2.2:443".parse().unwrap(),
                (epoch == 2).then_some((60000, 30000)),
            );
            let ready = server
                .handle_at(&confirm, source.into(), at, |_| Some(state))
                .unwrap()
                .0;
            client.receive(&ready, at);
        }
        assert!(client.drain_until().is_some());
        assert_eq!(client.drain_until().unwrap(), now + Duration::from_secs(60));
    }

    #[test]
    fn relay_authentication_includes_local_destination() {
        let mut admission = Admission::new();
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
        assert!(!admission.confirm(second, token, now));
        assert!(admission.confirm(first, token, now));
    }

    #[test]
    fn control_packets_are_encrypted_and_direction_bound() {
        let codec = RelayCodec::new(&[3; 32]);
        let msg = RelayMessage::Hello {
            challenge: [7; 16],
            issued: unix_seconds(),
        };
        let packet = codec.seal(&msg, false).unwrap();
        assert_eq!(&packet[..8], MAGIC);
        assert!(!packet.windows(16).any(|w| w == [7; 16]));
        assert_eq!(codec.open(&packet, false), Some(msg));
        assert_eq!(codec.open(&packet, true), None);
    }

    #[test]
    fn tampered_and_wrong_key_packets_are_rejected() {
        let codec = RelayCodec::new(&[3; 32]);
        let mut packet = codec
            .seal(&RelayMessage::Confirm { challenge: [9; 16] }, false)
            .unwrap();
        assert_eq!(RelayCodec::new(&[4; 32]).open(&packet, false), None);
        let last = packet.len() - 1;
        packet[last] ^= 1;
        assert_eq!(codec.open(&packet, false), None);
    }

    #[test]
    fn binding_requires_fresh_proof_from_same_source_tuple() {
        use std::{
            net::SocketAddr,
            time::{Duration, Instant},
        };
        let mut a = Admission::new();
        let now = Instant::now();
        let source: SocketAddr = "192.0.2.1:30000".parse().unwrap();
        let rebound: SocketAddr = "192.0.2.1:30001".parse().unwrap();
        let token = a.challenge(source, [1; 16], now).unwrap();
        assert!(!a.confirm(rebound, token, now));
        assert!(!a.confirm(source, [0; 16], now));
        assert!(a.confirm(source, token, now));
        assert!(!a.confirm(source, token, now));
        let token = a.challenge(source, [2; 16], now).unwrap();
        assert!(!a.confirm(source, token, now + Duration::from_secs(11)));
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
            .seal(
                &RelayMessage::Hello {
                    challenge: nonce,
                    issued: unix_seconds(),
                },
                false,
            )
            .unwrap();
        let (challenge, bound) = server.handle(&hello, src, now).unwrap();
        assert!(!bound);
        let Some(RelayMessage::Challenge { challenge, token }) = codec.open(&challenge, true)
        else {
            panic!("expected challenge")
        };
        assert_eq!(challenge, nonce);
        let (retry_challenge, rebound) = server.handle(&hello, src, now).unwrap();
        assert!(!rebound);
        assert_eq!(
            codec.open(&retry_challenge, true),
            Some(RelayMessage::Challenge {
                challenge: nonce,
                token
            })
        );
        let confirm = codec
            .seal(&RelayMessage::Confirm { challenge: token }, false)
            .unwrap();
        assert!(server.handle(&confirm, other, now).is_none());
        let (ready, bound) = server.handle(&confirm, src, now).unwrap();
        assert!(bound);
        assert_eq!(
            codec.open(&ready, true),
            Some(RelayMessage::Ready {
                challenge: token,
                destination: Destination(0, "127.0.0.1:443".parse().unwrap(), None)
            })
        );
        let (retry, rebound) = server.handle(&confirm, src, now).unwrap();
        assert!(!rebound, "retries must not extend a binding");
        assert_eq!(
            codec.open(&retry, true),
            Some(RelayMessage::Ready {
                challenge: token,
                destination: Destination(0, "127.0.0.1:443".parse().unwrap(), None)
            })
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
            .seal(
                &RelayMessage::Hello {
                    challenge: [7; 16],
                    issued: unix_seconds(),
                },
                false,
            )
            .unwrap();
        let packet = server.handle_with(&hello, src, now, |_| true).unwrap().0;
        let Some(RelayMessage::Challenge { token, .. }) = codec.open(&packet, true) else {
            panic!()
        };
        let confirm = codec
            .seal(&RelayMessage::Confirm { challenge: token }, false)
            .unwrap();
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
}

#[cfg(test)]
mod replay_tests {
    use super::*;
    #[test]
    fn captured_hello_cannot_fill_tuples_or_displace_fresh_pending() {
        let now = Instant::now();
        let victim: SocketAddr = "192.0.2.1:40000".parse().unwrap();
        let mut admission = Admission::new();
        let old = admission.challenge(victim, [1; 16], now).unwrap();
        assert!(admission.confirm(victim, old, now));
        for port in 1..1100 {
            assert!(admission
                .challenge(SocketAddr::new(victim.ip(), port), [1; 16], now)
                .is_none());
        }
        let fresh = admission.challenge(victim, [2; 16], now).unwrap();
        assert!(admission.challenge(victim, [1; 16], now).is_none());
        assert!(admission.confirm(victim, fresh, now));
    }
    #[test]
    fn stale_encrypted_hello_and_forged_confirm_are_rejected() {
        let codec = RelayCodec::new(&[3; 32]);
        let mut server = RelayServer::new(&[3; 32]);
        let src = "192.0.2.1:40000".parse().unwrap();
        let stale = codec
            .seal(
                &RelayMessage::Hello {
                    challenge: [7; 16],
                    issued: unix_seconds() - 11,
                },
                false,
            )
            .unwrap();
        assert!(server.handle(&stale, src, Instant::now()).is_none());
        let forged = codec
            .seal(&RelayMessage::Confirm { challenge: [8; 16] }, false)
            .unwrap();
        assert!(server.handle(&forged, src, Instant::now()).is_none());
    }
    #[test]
    fn unauthenticated_marker_is_business_data_at_client() {
        let mut client = RelayClient::new(&[3; 32], Instant::now());
        assert!(!client.receive(b"\0XRLY\x01\0\0application collision", Instant::now()));
    }
}
