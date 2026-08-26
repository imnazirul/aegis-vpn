//! ATP/1 — the Aegis Tunnel Protocol wire format.
//!
//! This crate is the single definition of the bytes on the wire, shared verbatim by the
//! Windows client and the Linux edge node so the two can never disagree about framing.
//!
//! It has **no dependencies and no OS calls** on purpose: it is the layer that parses
//! attacker-controlled bytes before authentication, so it must be trivially auditable,
//! fuzzable, and testable on any machine.
//!
//! See `docs/05-tunnel-protocol.md` for the design rationale.
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |  version u8   |   type u8     |          flags u16            |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                        session_id u32                         |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                        counter u64 (LE)                       |
//! |                                                               |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                    ciphertext (variable)                      |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                     Poly1305 / GCM tag (16)                   |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod error;
pub mod header;
pub mod hello;
pub mod inner;
pub mod replay;
pub mod version;

pub use error::ProtoError;
pub use header::{Flags, Header, PacketType, HEADER_LEN};
pub use hello::{ClientHello, ServerHello};
pub use replay::{ReplayError, ReplayWindow};
pub use version::{ProtoVersion, WIRE_VERSION};

/// Length of the AEAD authentication tag. Identical for ChaCha20-Poly1305 and AES-256-GCM,
/// which is why the two can be negotiated without changing any framing arithmetic.
pub const TAG_LEN: usize = 16;

/// Length of the AEAD nonce (96-bit, as required by both negotiable AEADs).
pub const NONCE_LEN: usize = 12;

/// Smallest possible valid ATP packet: a header plus an empty, sealed payload.
pub const MIN_PACKET_LEN: usize = HEADER_LEN + TAG_LEN;

/// Largest ATP packet we will ever emit or accept.
///
/// Sized so that a full 1500-byte outer path can never be exceeded even with an IPv6 outer
/// header, and so a receiver can reject absurd lengths before allocating anything.
pub const MAX_PACKET_LEN: usize = 1500;

/// Largest inner IP packet that fits in [`MAX_PACKET_LEN`] over an IPv4/UDP outer path.
pub const MAX_INNER_LEN: usize = MAX_PACKET_LEN - HEADER_LEN - TAG_LEN;

/// Conservative inner MTU we configure before probing discovers something better.
///
/// See `docs/05-tunnel-protocol.md` §10 — 1380 survives PPPoE, most mobile carriers, and one
/// unexpected layer of encapsulation.
pub const DEFAULT_INNER_MTU: u16 = 1380;

/// Derive the AEAD nonce for a packet.
///
/// `nonce[0..4]` is the key epoch and `nonce[4..12]` is the packet counter, both little-endian.
/// Because the counter is strictly increasing within an epoch and the epoch changes on every
/// rekey, nonce reuse is structurally impossible without a bug that would also break the
/// replay window.
#[must_use]
pub fn nonce(key_epoch: u32, counter: u64) -> [u8; NONCE_LEN] {
    let mut n = [0u8; NONCE_LEN];
    n[0..4].copy_from_slice(&key_epoch.to_le_bytes());
    n[4..12].copy_from_slice(&counter.to_le_bytes());
    n
}

/// Number of high bits of `counter` reserved for the sender shard id.
///
/// A single-threaded sender always uses shard 0. Reserving the space now means adding
/// multi-threaded sealing later is not a wire-format change (`docs/05-tunnel-protocol.md` §2).
pub const COUNTER_SHARD_BITS: u32 = 8;

/// Number of counter values available to one shard before a rekey is mandatory.
pub const COUNTER_MAX_PER_SHARD: u64 = (1u64 << (64 - COUNTER_SHARD_BITS)) - 1;

/// Split a counter into `(shard, sequence)`.
#[must_use]
pub fn counter_parts(counter: u64) -> (u8, u64) {
    ((counter >> (64 - COUNTER_SHARD_BITS)) as u8, counter & COUNTER_MAX_PER_SHARD)
}

/// Build a counter from a shard id and a per-shard sequence number.
///
/// Returns `None` if the sequence has exhausted the shard's space, which is the caller's
/// signal that a rekey is required before another packet may be sent.
#[must_use]
pub fn make_counter(shard: u8, sequence: u64) -> Option<u64> {
    if sequence > COUNTER_MAX_PER_SHARD {
        return None;
    }
    Some((u64::from(shard) << (64 - COUNTER_SHARD_BITS)) | sequence)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_is_epoch_then_counter() {
        let n = nonce(1, 2);
        assert_eq!(n, [1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn nonce_never_repeats_within_an_epoch() {
        let a = nonce(7, 0);
        let b = nonce(7, 1);
        assert_ne!(a, b);
        // ...nor across epochs at the same counter.
        assert_ne!(nonce(7, 5), nonce(8, 5));
    }

    #[test]
    fn counter_shard_roundtrip() {
        for shard in [0u8, 1, 127, 255] {
            for seq in [0u64, 1, 12345, COUNTER_MAX_PER_SHARD] {
                let c = make_counter(shard, seq).expect("in range");
                assert_eq!(counter_parts(c), (shard, seq));
            }
        }
    }

    #[test]
    fn counter_rejects_shard_overflow() {
        assert!(make_counter(0, COUNTER_MAX_PER_SHARD + 1).is_none());
    }

    #[test]
    fn size_constants_are_consistent() {
        assert_eq!(MIN_PACKET_LEN, 32);
        assert_eq!(MAX_INNER_LEN, MAX_PACKET_LEN - 32);
        assert!(usize::from(DEFAULT_INNER_MTU) < MAX_INNER_LEN);
    }
}
