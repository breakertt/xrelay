use anyhow::{ensure, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

pub const CONTROL_BUDGET: usize = 1232;
pub const MAX_PAYLOAD: usize = 1452;
pub const CONTROL_SIZES: std::ops::RangeInclusive<usize> = 512..=MAX_PAYLOAD;
// A repair records the groups it has tried in a single byte.
pub const MAX_GROUPS: usize = u8::BITS as usize;
pub const MAX_BINDINGS_PER_SESSION: usize = 32;

/// Compact tuples keep eight groups within the proven control budget.
/// The first item is a stable configuration index, never a resolved address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRoute(pub u8, pub RouteLane, pub Option<RouteLane>);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteLane(pub u64, pub u16);
pub type Schedule = Vec<GroupRoute>;

pub type SessionId = [u8; 16];

/// The client authorizes this lane for repair copies in either direction.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct RepairPath {
    pub group: u8,
    pub wait_ms: u16,
    pub cost: u16,
}

pub const ACK_TAGS: usize = 16;
#[derive(Debug, PartialEq)]
pub struct Receipt {
    pub token: [u8; 16],
    pub seq: u64,
    pub tags: Vec<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Report {
    // (keyed fingerprint, milliseconds before this control packet)
    pub tags: Vec<(u64, u16)>,
    pub up: Batch,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Batch {
    pub sent: u8,
    pub missed: u8,
    pub late_ms: u16,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Kind {
    Hello,
    Challenge,
    Confirm,
    Ready,
    Probe,
    Pong,
    Select,
    Selected,
    Retire,
    Retired,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Control {
    pub kind: Kind,
    pub session: SessionId,
    pub lane: u64,
    pub seq: u64,
    pub token: [u8; 16],
    pub generation: u64,
    pub schedule: Schedule,
    pub observed: Option<SocketAddr>,
    pub budget: usize,
    #[serde(default)]
    pub verified: u16,
    #[serde(default)]
    pub pong: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<Report>,
    // Echo only: legacy clients compare this hint when matching Selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rescue: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repair: Option<RepairPath>,
}

impl Control {
    pub fn new(kind: Kind, session: SessionId, lane: u64, seq: u64) -> Self {
        Self {
            kind,
            session,
            lane,
            seq,
            token: [0; 16],
            generation: 0,
            schedule: Vec::new(),
            observed: None,
            budget: 0,
            verified: 0,
            pong: 0,
            delivery: None,
            rescue: None,
            repair: None,
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum Decoded {
    Unauthenticated,
    Invalid,
    Message(Control),
    Receipt(Receipt),
}

pub struct Codec(XChaCha20Poly1305);

fn context(server: bool) -> &'static [u8] {
    if server {
        b"xrelay-v1-server"
    } else {
        b"xrelay-v1-client"
    }
}

impl Codec {
    pub fn new(key: &[u8; 32]) -> Self {
        Self(XChaCha20Poly1305::new(key.into()))
    }

    /// The direction identifies the sender. The output has exactly `wire_size` bytes.
    pub fn seal(&self, msg: &Control, server: bool, wire_size: usize) -> Result<Vec<u8>> {
        ensure!(
            CONTROL_SIZES.contains(&wire_size),
            "control wire size must be {CONTROL_SIZES:?}"
        );
        let json = serde_json::to_vec(msg)?;
        let plain_size = wire_size - 24 - 16;
        ensure!(
            json.len() + 2 <= plain_size,
            "control JSON exceeds wire size"
        );
        let mut plain = vec![0; plain_size];
        OsRng.fill_bytes(&mut plain);
        plain[..2].copy_from_slice(&(json.len() as u16).to_be_bytes());
        plain[2..2 + json.len()].copy_from_slice(&json);
        self.encrypt(&plain, server)
    }

    // Receipts use a compact, disjoint wire size. The random binding token
    // identifies one incarnation of one lane, checked on its exact socket.
    pub fn receipt(&self, ack: &Receipt, server: bool) -> Result<Vec<u8>> {
        ensure!(
            (1..=ACK_TAGS).contains(&ack.tags.len()),
            "invalid receipt size"
        );
        let mut plain = b"ack1".to_vec();
        plain.extend(ack.token);
        plain.extend(ack.seq.to_be_bytes());
        for tag in &ack.tags {
            plain.extend(tag.to_be_bytes());
        }
        self.encrypt(&plain, server)
    }

    fn encrypt(&self, plain: &[u8], server: bool) -> Result<Vec<u8>> {
        let mut nonce = [0; 24];
        OsRng.fill_bytes(&mut nonce);
        let encrypted = self
            .0
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plain,
                    aad: context(server),
                },
            )
            .map_err(|_| anyhow::anyhow!("control encryption failed"))?;
        let mut packet = Vec::with_capacity(24 + encrypted.len());
        packet.extend_from_slice(&nonce);
        packet.extend_from_slice(&encrypted);
        Ok(packet)
    }

    /// Only unauthenticated packets can enter the business path.
    /// The session state must reject replay and invalid state transitions.
    pub fn decode(&self, packet: &[u8], server: bool) -> Decoded {
        if packet.len() < 40 {
            return Decoded::Unauthenticated;
        }
        let Ok(plain) = self.0.decrypt(
            XNonce::from_slice(&packet[..24]),
            Payload {
                msg: &packet[24..],
                aad: context(server),
            },
        ) else {
            return Decoded::Unauthenticated;
        };
        if plain.starts_with(b"ack1")
            && (36..=28 + 8 * ACK_TAGS).contains(&plain.len())
            && (plain.len() - 28).is_multiple_of(8)
        {
            return Decoded::Receipt(Receipt {
                token: plain[4..20].try_into().unwrap(),
                seq: u64::from_be_bytes(plain[20..28].try_into().unwrap()),
                tags: plain[28..]
                    .as_chunks::<8>()
                    .0
                    .iter()
                    .copied()
                    .map(u64::from_be_bytes)
                    .collect(),
            });
        }
        if !CONTROL_SIZES.contains(&packet.len()) || plain.len() < 2 {
            return Decoded::Invalid;
        }
        let length = u16::from_be_bytes([plain[0], plain[1]]) as usize;
        let Some(json) = plain.get(2..2 + length) else {
            return Decoded::Invalid;
        };
        match serde_json::from_slice(json) {
            Ok(msg) => Decoded::Message(msg),
            Err(_) => Decoded::Invalid,
        }
    }

    #[allow(dead_code)]
    pub fn open(&self, packet: &[u8], server: bool) -> Option<Control> {
        match self.decode(packet, server) {
            Decoded::Message(msg) => Some(msg),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chacha20poly1305::{
        aead::{Aead, KeyInit, Payload},
        XChaCha20Poly1305, XNonce,
    };

    fn message() -> Control {
        let mut msg = Control::new(Kind::Probe, [7; 16], 42, 9);
        msg.token = [8; 16];
        msg.observed = Some("[::1]:443".parse().unwrap());
        msg.budget = 1400;
        msg
    }

    fn authenticated_plaintext(mut plain: Vec<u8>) -> Vec<u8> {
        plain.resize(472, 0);
        let cipher = XChaCha20Poly1305::new((&[1; 32]).into());
        let nonce = [2; 24];
        let encrypted = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: b"xrelay-v1-client",
                },
            )
            .unwrap();
        [nonce.as_slice(), encrypted.as_slice()].concat()
    }

    #[test]
    fn maximum_complete_schedule_fits_proven_budget() {
        let codec = Codec::new(&[1; 32]);
        let mut msg = Control::new(Kind::Selected, [255; 16], u64::MAX, u64::MAX);
        msg.token = [255; 16];
        msg.generation = u64::MAX;
        msg.budget = 1452;
        msg.verified = 1452;
        msg.pong = u64::MAX;
        msg.observed = Some(
            "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff%4294967295]:65535"
                .parse()
                .unwrap(),
        );
        msg.schedule = (0..8)
            .map(|g| {
                GroupRoute(
                    g,
                    RouteLane(u64::MAX, 1452),
                    Some(RouteLane(u64::MAX - 1, 1452)),
                )
            })
            .collect();
        let wire = codec.seal(&msg, true, CONTROL_BUDGET).unwrap();
        assert_eq!(wire.len(), 1232);
        assert_eq!(codec.open(&wire, true), Some(msg));
    }

    #[test]
    fn exact_wire_size_and_all_fields_round_trip() {
        let codec = Codec::new(&[1; 32]);
        let mut msg = message();
        msg.generation = 3;
        msg.schedule = vec![GroupRoute(
            0,
            RouteLane(42, 1400),
            Some(RouteLane(99, 1400)),
        )];
        for size in [512, 575, 1280, 1400, 1452] {
            for server in [false, true] {
                let packet = codec.seal(&msg, server, size).unwrap();
                assert_eq!(packet.len(), size);
                assert_eq!(codec.open(&packet, server), Some(msg.clone()));
            }
        }
    }

    #[test]
    fn every_control_kind_round_trips() {
        let codec = Codec::new(&[1; 32]);
        for kind in [
            Kind::Hello,
            Kind::Challenge,
            Kind::Confirm,
            Kind::Ready,
            Kind::Probe,
            Kind::Pong,
            Kind::Select,
            Kind::Selected,
            Kind::Retire,
            Kind::Retired,
        ] {
            let msg = Control::new(kind, [0; 16], 0, 0);
            assert_eq!(
                codec.open(&codec.seal(&msg, false, 512).unwrap(), false),
                Some(msg)
            );
        }
    }

    #[test]
    fn tampering_wrong_key_and_direction_fail() {
        let codec = Codec::new(&[1; 32]);
        let packet = codec.seal(&message(), false, 512).unwrap();
        assert!(codec.open(&packet, true).is_none());
        assert!(Codec::new(&[2; 32]).open(&packet, false).is_none());
        for offset in [0, 23, 24, 100, 511] {
            let mut altered = packet.clone();
            altered[offset] ^= 1;
            assert!(codec.open(&altered, false).is_none());
        }
    }

    #[test]
    fn truncation_and_appended_bytes_fail() {
        let codec = Codec::new(&[1; 32]);
        let packet = codec.seal(&message(), false, 1400).unwrap();
        for length in [0, 1, 23, 24, 39, 40, 511, 512, 1399] {
            assert!(codec.open(&packet[..length], false).is_none());
        }
        let mut appended = packet;
        appended.push(0);
        assert!(codec.open(&appended, false).is_none());
    }

    #[test]
    fn wire_bounds_and_json_capacity_are_enforced() {
        let codec = Codec::new(&[1; 32]);
        for size in [0, 40, 511, 1453, usize::MAX] {
            assert!(codec.seal(&message(), false, size).is_err());
        }
        let mut msg = message();
        msg.schedule = (0..8)
            .map(|g| {
                GroupRoute(
                    g,
                    RouteLane(u64::MAX, 1452),
                    Some(RouteLane(u64::MAX - 1, 1452)),
                )
            })
            .collect();
        assert!(codec.seal(&msg, false, 512).is_err());
        assert_eq!(
            codec.open(&codec.seal(&msg, false, 1400).unwrap(), false),
            Some(msg)
        );
    }

    #[test]
    fn invalid_authenticated_lengths_and_json_fail() {
        let codec = Codec::new(&[1; 32]);
        for plain in [vec![0, 0], vec![255, 255], vec![0, 1, b'{']] {
            assert!(codec.open(&authenticated_plaintext(plain), false).is_none());
        }
        let mut json = serde_json::to_vec(&message()).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&json).unwrap();
        let mut unknown = value;
        unknown["kind"] = "Unknown".into();
        json = serde_json::to_vec(&unknown).unwrap();
        let mut plain = (json.len() as u16).to_be_bytes().to_vec();
        plain.extend(json);
        assert!(codec.open(&authenticated_plaintext(plain), false).is_none());
    }

    #[test]
    fn authenticated_invalid_messages_never_become_business_data() {
        let codec = Codec::new(&[1; 32]);
        assert_eq!(
            codec.decode(&authenticated_plaintext(vec![0, 0]), false),
            Decoded::Invalid
        );
        assert_eq!(
            codec.decode(b"business payload", false),
            Decoded::Unauthenticated
        );
        let msg = message();
        let packet = codec.seal(&msg, false, 512).unwrap();
        assert_eq!(codec.decode(&packet, false), Decoded::Message(msg));
    }

    #[test]
    fn fresh_nonces_and_stateless_replay_contract() {
        let codec = Codec::new(&[1; 32]);
        let msg = message();
        let first = codec.seal(&msg, false, 512).unwrap();
        let second = codec.seal(&msg, false, 512).unwrap();
        assert_ne!(&first[..24], &second[..24]);
        // The session state rejects replay after the codec authenticates it.
        assert_eq!(codec.open(&first, false), Some(msg.clone()));
        assert_eq!(codec.open(&first, false), Some(msg));
    }
}
