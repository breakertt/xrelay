use crate::wire::Wire;
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};

pub const CONTROL_BUDGET: usize = 1232;
pub const MAX_PAYLOAD: usize = 1452;
pub const CONTROL_SIZES: std::ops::RangeInclusive<usize> = 512..=MAX_PAYLOAD;
// A repair records the groups it has tried in a single byte.
pub const MAX_GROUPS: usize = u8::BITS as usize;
pub const MAX_BINDINGS_PER_SESSION: usize = 32;

/// Stable configuration group and primary lane, in rotation order.
pub type Schedule = Vec<(u8, u64)>;

pub type SessionId = [u8; 16];

/// The client authorizes this lane for repair copies in either direction.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct RepairPath {
    pub group: u8,
    pub wait_ms: u16,
    pub cost: u16,
}

pub const ACK_TAGS: usize = 16;
#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct Receipt {
    pub token: [u8; 16],
    pub seq: u64,
    pub tags: Vec<u64>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct Timing {
    pub session: SessionId,
    pub generation: u64,
    pub lane: u64,
    pub seq: u64,
    pub sent_us: i64,
    // Relative transit time and delivery rate, indexed by schedule position.
    pub feedback: Vec<(u64, i16, u8)>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct Index {
    pub session: SessionId,
    pub generation: u64,
    pub base: u64,
    pub tags: Vec<[u8; 4]>,
    // Three bit planes encode up to eight paths for each of 64 datagrams.
    pub routes: [u64; 3],
    pub flags: u8,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Report {
    // (keyed fingerprint, milliseconds before this control packet)
    pub tags: Vec<(u64, u16)>,
    // Outcome of the peer's last sample batch, in its send direction.
    pub result: Batch,
    pub repair: Option<RepairPath>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Batch {
    pub sent: u8,
    pub missed: u8,
    pub late_ms: u16,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub enum Kind {
    #[default]
    Probe,
    Challenge,
    Pong,
    Select,
    Selected,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Control {
    pub kind: Kind,
    pub session: SessionId,
    pub lane: u64,
    pub seq: u64,
    pub token: [u8; 16],
    pub generation: u64,
    pub schedule: Schedule,
    // Diagnostic only. Keep the IPv6 scope ID in the printable address.
    pub observed: Option<String>,
    pub budget: usize,
    pub verified: u16,
    pub pong: u64,
    pub delivery: Option<Report>,
    // Probe requests and Pong acknowledgements, scoped to this session.
    pub retire: Vec<u64>,
}

impl Control {
    pub fn new(kind: Kind, session: SessionId, lane: u64, seq: u64) -> Self {
        Self {
            kind,
            session,
            lane,
            seq,
            budget: CONTROL_BUDGET,
            ..Self::default()
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum Decoded {
    Unauthenticated,
    Invalid,
    Message(Control),
    Receipt(Receipt),
    Timing(Timing),
    Index(Index),
}

pub struct Codec(Wire);

impl Codec {
    pub fn new(key: &[u8; 32]) -> Self {
        Self(Wire::new(key, b"xrelay-v2-client", b"xrelay-v2-server"))
    }

    /// The direction identifies the sender. The output has exactly `wire_size` bytes.
    pub fn seal(&self, msg: &Control, server: bool, wire_size: usize) -> Result<Vec<u8>> {
        ensure!(
            CONTROL_SIZES.contains(&wire_size),
            "control wire size must be {CONTROL_SIZES:?}"
        );
        self.0.seal(msg, server, Some(wire_size))
    }

    // Receipts use a compact, disjoint wire size. The random binding token
    // identifies one incarnation of one lane, checked on its exact socket.
    pub fn receipt(&self, ack: &Receipt, server: bool) -> Result<Vec<u8>> {
        ensure!(
            (1..=ACK_TAGS).contains(&ack.tags.len()),
            "invalid receipt size"
        );
        self.0.seal(&(0u8, ack), server, None)
    }

    pub fn timing(&self, msg: &Timing, server: bool) -> Result<Vec<u8>> {
        ensure!(msg.feedback.len() <= MAX_GROUPS, "invalid timing vector");
        self.0.seal(&(1u8, msg), server, None)
    }

    pub fn index(&self, msg: &Index, server: bool) -> Result<Vec<u8>> {
        ensure!((1..=64).contains(&msg.tags.len()), "invalid index length");
        self.0.seal(&(2u8, msg), server, None)
    }

    /// Only unauthenticated packets can enter the business path.
    /// The session state must reject replay and invalid state transitions.
    pub fn decode(&self, packet: &[u8], server: bool) -> Decoded {
        let Some(plain) = self.0.decrypt(packet, server) else {
            return Decoded::Unauthenticated;
        };
        if CONTROL_SIZES.contains(&packet.len()) {
            return postcard::from_bytes(&plain).map_or(Decoded::Invalid, Decoded::Message);
        }
        match plain.split_first() {
            Some((0, bytes)) => match postcard::take_from_bytes::<Receipt>(bytes) {
                Ok((ack, [])) if (1..=ACK_TAGS).contains(&ack.tags.len()) => Decoded::Receipt(ack),
                _ => Decoded::Invalid,
            },
            Some((1, bytes)) => match postcard::take_from_bytes::<Timing>(bytes) {
                Ok((t, [])) if t.seq > 0 && t.feedback.len() <= MAX_GROUPS => Decoded::Timing(t),
                _ => Decoded::Invalid,
            },
            Some((2, bytes)) => match postcard::take_from_bytes::<Index>(bytes) {
                Ok((m, []))
                    if (1..=64).contains(&m.tags.len())
                        && m.base > 0
                        && m.base <= u64::MAX - 64 =>
                {
                    Decoded::Index(m)
                }
                _ => Decoded::Invalid,
            },
            _ => Decoded::Invalid,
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
                    aad: b"xrelay-v2-client",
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
        msg.schedule = (0..8).map(|g| (g, u64::MAX - u64::from(g))).collect();
        let wire = codec.seal(&msg, true, CONTROL_BUDGET).unwrap();
        assert_eq!(wire.len(), 1232);
        assert_eq!(codec.open(&wire, true), Some(msg.clone()));
        let mut pong = msg;
        pong.kind = Kind::Pong;
        pong.retire = vec![u64::MAX; MAX_BINDINGS_PER_SESSION];
        pong.delivery = Some(Report {
            tags: vec![(u64::MAX, u16::MAX); 16],
            result: Batch {
                sent: 16,
                missed: 16,
                late_ms: u16::MAX,
            },
            repair: Some(RepairPath {
                group: 7,
                wait_ms: u16::MAX,
                cost: u16::MAX,
            }),
        });
        let wire = codec.seal(&pong, true, CONTROL_BUDGET).unwrap();
        assert_eq!(codec.open(&wire, true), Some(pong));
    }

    #[test]
    fn exact_wire_size_and_all_fields_round_trip() {
        let codec = Codec::new(&[1; 32]);
        let mut msg = message();
        msg.generation = 3;
        msg.schedule = vec![(0, 42), (1, 99)];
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
            Kind::Challenge,
            Kind::Probe,
            Kind::Pong,
            Kind::Select,
            Kind::Selected,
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
    fn wire_bounds_and_capacity_are_enforced() {
        let codec = Codec::new(&[1; 32]);
        for size in [0, 40, 511, 1453, usize::MAX] {
            assert!(codec.seal(&message(), false, size).is_err());
        }
        let mut msg = message();
        msg.schedule = (0..64).map(|g| (g, u64::MAX)).collect();
        assert!(codec.seal(&msg, false, 512).is_err());
        assert_eq!(
            codec.open(&codec.seal(&msg, false, 1400).unwrap(), false),
            Some(msg)
        );
    }

    #[test]
    fn receipts_are_unpadded_and_bounded() {
        let codec = Codec::new(&[1; 32]);
        for n in [0, ACK_TAGS, ACK_TAGS + 1] {
            let ack = Receipt {
                token: [255; 16],
                seq: u64::MAX,
                tags: vec![u64::MAX; n],
            };
            let wire = codec.0.seal(&(0u8, &ack), false, None).unwrap();
            if n == ACK_TAGS {
                assert_eq!(wire.len(), 228);
                assert_eq!(codec.decode(&wire, false), Decoded::Receipt(ack));
            } else {
                assert!(codec.receipt(&ack, false).is_err());
                assert_eq!(codec.decode(&wire, false), Decoded::Invalid);
            }
        }
    }

    #[test]
    fn authenticated_invalid_messages_never_become_business_data() {
        let codec = Codec::new(&[1; 32]);
        assert_eq!(
            codec.decode(&authenticated_plaintext(vec![255, 255]), false),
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
