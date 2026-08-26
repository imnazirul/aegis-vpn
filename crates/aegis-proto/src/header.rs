//! The fixed 16-byte ATP/1 header.
//!
//! On the data path the header is **authenticated but not encrypted**: the receiver must read
//! `session_id` and `counter` before it can select a key and derive a nonce. It is passed to
//! the AEAD as associated data, so any modification fails authentication.

use crate::{ProtoError, MAX_PACKET_LEN, TAG_LEN};

/// Size of the ATP/1 header in bytes.
pub const HEADER_LEN: usize = 16;

/// ATP/1 packet types. See `docs/05-tunnel-protocol.md` §2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PacketType {
    /// Noise IK message 1 plus `mac1`/`mac2`.
    HandshakeInit = 1,
    /// Noise IK message 2 and the server's session parameters.
    HandshakeResp = 2,
    /// DoS cookie, or a structured rejection reason.
    CookieReply = 3,
    /// Payload is one complete inner IP packet.
    Data = 4,
    /// Payload is a CBOR `ControlMessage` (port forwarding, notices, path validation).
    Control = 5,
    /// Empty payload; keeps NAT bindings alive and proves liveness.
    Keepalive = 6,
    /// Begin a key rotation within the existing session.
    RekeyInit = 7,
    /// Complete a key rotation.
    RekeyResp = 8,
    /// Orderly session teardown.
    Disconnect = 9,
    /// Padded probe used for path-MTU discovery.
    MtuProbe = 10,
    /// Acknowledgement of a received [`PacketType::MtuProbe`].
    MtuProbeAck = 11,
}

impl PacketType {
    /// Parse a type byte.
    ///
    /// # Errors
    /// Returns [`ProtoError::UnknownPacketType`] for unrecognised values. Callers drop such
    /// packets silently; they are never echoed.
    pub fn from_u8(v: u8) -> Result<Self, ProtoError> {
        Ok(match v {
            1 => Self::HandshakeInit,
            2 => Self::HandshakeResp,
            3 => Self::CookieReply,
            4 => Self::Data,
            5 => Self::Control,
            6 => Self::Keepalive,
            7 => Self::RekeyInit,
            8 => Self::RekeyResp,
            9 => Self::Disconnect,
            10 => Self::MtuProbe,
            11 => Self::MtuProbeAck,
            other => return Err(ProtoError::UnknownPacketType(other)),
        })
    }

    /// The wire byte for this type.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Whether this type is part of session establishment and therefore is *not* sealed with
    /// transport keys (it carries its own Noise-level protection instead).
    #[must_use]
    pub const fn is_handshake(self) -> bool {
        matches!(self, Self::HandshakeInit | Self::HandshakeResp | Self::CookieReply)
    }

    /// Whether this type is sealed with transport keys and consumes a counter.
    ///
    /// Keepalives are included deliberately: they are ordinary AEAD packets covered by the
    /// replay window, so a captured keepalive cannot be replayed to keep a dead session alive.
    #[must_use]
    pub const fn is_sealed(self) -> bool {
        !self.is_handshake()
    }
}

/// Header flag bits. Unknown bits are rejected, not ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Flags(u16);

impl Flags {
    /// Which of the two live key generations sealed this packet. Toggling on each rekey lets
    /// in-flight packets from the previous epoch still decrypt during the changeover.
    pub const KEY_EPOCH_ODD: u16 = 0x0001;
    /// This packet echoes a path-validation challenge (`docs/05-tunnel-protocol.md` §9).
    pub const PATH_ECHO: u16 = 0x0002;
    /// Reserved and permanently rejected. See [`ProtoError::CompressionForbidden`].
    pub const COMPRESSED: u16 = 0x0004;

    const KNOWN: u16 = Self::KEY_EPOCH_ODD | Self::PATH_ECHO | Self::COMPRESSED;

    /// Empty flag set.
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Build from raw bits without validation. Use [`Flags::parse`] for wire input.
    #[must_use]
    pub const fn from_bits_unchecked(bits: u16) -> Self {
        Self(bits)
    }

    /// Validate and parse flag bits from the wire.
    ///
    /// # Errors
    /// [`ProtoError::ReservedFlagSet`] if any undefined bit is set, or
    /// [`ProtoError::CompressionForbidden`] if `COMPRESSED` is set.
    pub fn parse(bits: u16) -> Result<Self, ProtoError> {
        if bits & !Self::KNOWN != 0 {
            return Err(ProtoError::ReservedFlagSet(bits & !Self::KNOWN));
        }
        if bits & Self::COMPRESSED != 0 {
            return Err(ProtoError::CompressionForbidden);
        }
        Ok(Self(bits))
    }

    /// Raw bits.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Whether a bit is set.
    #[must_use]
    pub const fn contains(self, bit: u16) -> bool {
        self.0 & bit != 0
    }

    /// Set a bit, returning the new value.
    #[must_use]
    pub const fn with(self, bit: u16) -> Self {
        Self(self.0 | bit)
    }

    /// The key epoch parity encoded in these flags.
    #[must_use]
    pub const fn key_epoch_is_odd(self) -> bool {
        self.contains(Self::KEY_EPOCH_ODD)
    }
}

/// A parsed ATP/1 header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Wire version. See [`crate::WIRE_VERSION`].
    pub version: u8,
    /// Packet type.
    pub ptype: PacketType,
    /// Flag bits.
    pub flags: Flags,
    /// Receiver-assigned session identifier. Sessions are demultiplexed by this value and
    /// **never** by the outer 5-tuple, which is what makes roaming possible.
    pub session_id: u32,
    /// Monotonic per-epoch packet counter. Top [`crate::COUNTER_SHARD_BITS`] bits are the
    /// sender shard id.
    pub counter: u64,
}

impl Header {
    /// Construct a header for a sealed packet.
    #[must_use]
    pub const fn new(ptype: PacketType, session_id: u32, counter: u64, flags: Flags) -> Self {
        Self { version: crate::WIRE_VERSION, ptype, flags, session_id, counter }
    }

    /// Serialise to the 16 wire bytes. This byte string is also the AEAD associated data.
    #[must_use]
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0] = self.version;
        b[1] = self.ptype.as_u8();
        b[2..4].copy_from_slice(&self.flags.bits().to_le_bytes());
        b[4..8].copy_from_slice(&self.session_id.to_le_bytes());
        b[8..16].copy_from_slice(&self.counter.to_le_bytes());
        b
    }

    /// Write the header into the front of `buf`.
    ///
    /// # Errors
    /// [`ProtoError::TooShort`] if `buf` cannot hold a header.
    pub fn encode_into(&self, buf: &mut [u8]) -> Result<(), ProtoError> {
        if buf.len() < HEADER_LEN {
            return Err(ProtoError::TooShort { need: HEADER_LEN, got: buf.len() });
        }
        buf[..HEADER_LEN].copy_from_slice(&self.encode());
        Ok(())
    }

    /// Parse a header and return it alongside the remaining payload bytes.
    ///
    /// This is the first code in the system to touch attacker-controlled bytes, so it does the
    /// cheap structural checks and nothing else — no allocation, no crypto, no state lookup.
    ///
    /// # Errors
    /// Any of the [`ProtoError`] variants describing malformed input.
    pub fn decode(buf: &[u8]) -> Result<(Self, &[u8]), ProtoError> {
        if buf.len() > MAX_PACKET_LEN {
            return Err(ProtoError::TooLong { got: buf.len() });
        }
        if buf.len() < HEADER_LEN {
            return Err(ProtoError::TooShort { need: HEADER_LEN, got: buf.len() });
        }

        let version = buf[0];
        if !crate::version::is_supported_wire_version(version) {
            return Err(ProtoError::UnsupportedVersion(version));
        }

        let ptype = PacketType::from_u8(buf[1])?;
        let flags = Flags::parse(u16::from_le_bytes([buf[2], buf[3]]))?;
        let session_id = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let counter = u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]);

        let payload = &buf[HEADER_LEN..];

        // A sealed packet must carry at least an authentication tag.
        if ptype.is_sealed() && payload.len() < TAG_LEN {
            return Err(ProtoError::MissingTag);
        }

        Ok((Self { version, ptype, flags, session_id, counter }, payload))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Header {
        Header::new(PacketType::Data, 0xDEAD_BEEF, 0x0102_0304_0506_0708, Flags::empty())
    }

    #[test]
    fn header_roundtrips() {
        let h = sample();
        let mut buf = h.encode().to_vec();
        buf.extend_from_slice(&[0u8; TAG_LEN]); // minimal sealed payload
        let (parsed, payload) = Header::decode(&buf).expect("decodes");
        assert_eq!(parsed, h);
        assert_eq!(payload.len(), TAG_LEN);
    }

    #[test]
    fn header_is_exactly_sixteen_bytes() {
        assert_eq!(sample().encode().len(), HEADER_LEN);
        assert_eq!(HEADER_LEN, 16);
    }

    #[test]
    fn encoding_is_little_endian_and_stable() {
        // Pin the byte layout: a change here is a wire-compatibility break and must be
        // a deliberate version bump, not an accident.
        let h = Header {
            version: 1,
            ptype: PacketType::Data,
            flags: Flags::from_bits_unchecked(Flags::KEY_EPOCH_ODD),
            session_id: 0x0403_0201,
            counter: 0x0807_0605_0403_0201,
        };
        assert_eq!(
            h.encode(),
            [1, 4, 1, 0, 1, 2, 3, 4, 1, 2, 3, 4, 5, 6, 7, 8]
        );
    }

    #[test]
    fn rejects_short_buffers() {
        assert!(matches!(
            Header::decode(&[0u8; HEADER_LEN - 1]),
            Err(ProtoError::TooShort { .. })
        ));
    }

    #[test]
    fn rejects_oversize_buffers() {
        let big = vec![0u8; MAX_PACKET_LEN + 1];
        assert!(matches!(Header::decode(&big), Err(ProtoError::TooLong { .. })));
    }

    #[test]
    fn rejects_unknown_version() {
        let mut buf = sample().encode().to_vec();
        buf.extend_from_slice(&[0u8; TAG_LEN]);
        buf[0] = 99;
        assert_eq!(Header::decode(&buf), Err(ProtoError::UnsupportedVersion(99)));
    }

    #[test]
    fn rejects_unknown_packet_type() {
        let mut buf = sample().encode().to_vec();
        buf.extend_from_slice(&[0u8; TAG_LEN]);
        buf[1] = 200;
        assert_eq!(Header::decode(&buf), Err(ProtoError::UnknownPacketType(200)));
    }

    #[test]
    fn rejects_reserved_flags() {
        let mut buf = sample().encode().to_vec();
        buf.extend_from_slice(&[0u8; TAG_LEN]);
        buf[2] = 0x80;
        assert!(matches!(Header::decode(&buf), Err(ProtoError::ReservedFlagSet(_))));
    }

    #[test]
    fn rejects_compression_flag() {
        let mut buf = sample().encode().to_vec();
        buf.extend_from_slice(&[0u8; TAG_LEN]);
        buf[2] = Flags::COMPRESSED as u8;
        assert_eq!(Header::decode(&buf), Err(ProtoError::CompressionForbidden));
    }

    #[test]
    fn sealed_packet_without_tag_is_rejected() {
        let buf = sample().encode(); // header only, no tag
        assert_eq!(Header::decode(&buf), Err(ProtoError::MissingTag));
    }

    #[test]
    fn handshake_packets_need_no_tag() {
        let h = Header::new(PacketType::HandshakeInit, 0, 0, Flags::empty());
        let buf = h.encode();
        let (parsed, payload) = Header::decode(&buf).expect("handshake header alone is valid");
        assert_eq!(parsed.ptype, PacketType::HandshakeInit);
        assert!(payload.is_empty());
    }

    #[test]
    fn every_packet_type_roundtrips() {
        for raw in 1u8..=11 {
            let t = PacketType::from_u8(raw).expect("known type");
            assert_eq!(t.as_u8(), raw);
            assert_eq!(t.is_sealed(), !t.is_handshake());
        }
        assert!(PacketType::from_u8(0).is_err());
        assert!(PacketType::from_u8(12).is_err());
    }

    /// Structured fuzz-lite: no input of any shape may panic. The real fuzz target in CI
    /// covers this exhaustively; this keeps the invariant honest in ordinary `cargo test`.
    #[test]
    fn decode_never_panics() {
        let mut seed = 0x2545_F491_4F6C_DD1Du64;
        let mut buf = vec![0u8; MAX_PACKET_LEN + 8];
        for len in 0..=64usize {
            for _ in 0..200 {
                for byte in buf.iter_mut().take(len) {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    *byte = (seed >> 24) as u8;
                }
                let _ = Header::decode(&buf[..len]);
            }
        }
    }
}
