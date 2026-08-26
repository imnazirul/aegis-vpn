//! Protocol parse errors.
//!
//! Every variant here describes attacker-reachable input. The caller's contract is to
//! **drop the packet and increment a counter** — never to reply. An error oracle on the
//! wire is an attack tool (`docs/08-security-threat-model.md` §3).

use core::fmt;

/// A failure while parsing or validating ATP/1 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProtoError {
    /// Buffer is shorter than a header.
    TooShort {
        /// Bytes required.
        need: usize,
        /// Bytes present.
        got: usize,
    },
    /// Buffer is longer than [`crate::MAX_PACKET_LEN`].
    TooLong {
        /// Bytes present.
        got: usize,
    },
    /// The wire version byte is not one we implement.
    UnsupportedVersion(u8),
    /// The packet type byte is not one we implement.
    UnknownPacketType(u8),
    /// A reserved flag bit was set. Reserved bits are rejected rather than ignored so that
    /// a future flag can never be silently dropped by an old peer.
    ReservedFlagSet(u16),
    /// The `COMPRESSED` flag was set. Compression inside an encrypted tunnel is a
    /// CRIME/BREACH-class vulnerability and is permanently disabled
    /// (`docs/12-limitations.md` §7).
    CompressionForbidden,
    /// A sealed packet did not even have room for an authentication tag.
    MissingTag,
    /// The counter's shard sequence space is exhausted; a rekey is required.
    CounterExhausted,
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { need, got } => write!(f, "packet too short: need {need}, got {got}"),
            Self::TooLong { got } => write!(f, "packet too long: {got} bytes"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported wire version {v}"),
            Self::UnknownPacketType(t) => write!(f, "unknown packet type {t}"),
            Self::ReservedFlagSet(b) => write!(f, "reserved flag bits set: {b:#06x}"),
            Self::CompressionForbidden => f.write_str("compression flag is not permitted"),
            Self::MissingTag => f.write_str("sealed packet has no room for an auth tag"),
            Self::CounterExhausted => f.write_str("counter shard exhausted; rekey required"),
        }
    }
}

impl std::error::Error for ProtoError {}
