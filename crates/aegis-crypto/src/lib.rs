//! ATP/1 cryptography.
//!
//! **We invent no cryptography.** Every primitive here is a standard, published construction
//! used through an established implementation:
//!
//! | Role | Primitive | Crate |
//! |---|---|---|
//! | Handshake | `Noise_IK_25519_ChaChaPoly_BLAKE2s`, unmodified | `snow` |
//! | Transport AEAD | ChaCha20-Poly1305 (default) / AES-256-GCM (negotiated) | `chacha20poly1305`, `aes-gcm` |
//! | Key schedule | HKDF-SHA-256 | `hkdf`, `sha2` |
//! | DoS pre-filter MAC | keyed BLAKE2s | `blake2` |
//!
//! The rationale for each choice is in `docs/05-tunnel-protocol.md` §1.
//!
//! # Layering
//!
//! ```text
//!   handshake::Initiator / Responder     ← Noise IK, once per session
//!            │ produces
//!            ▼
//!   handshake::SplitKeys                 ← (send, recv) chaining keys
//!            │ becomes
//!            ▼
//!   transport::TransportSession          ← per-packet seal/open
//!            │ uses
//!            ├── aead::SessionKey        ← the negotiated AEAD
//!            └── aegis_proto::ReplayWindow
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod aead;
pub mod cookie;
pub mod handshake;
pub mod identity;
pub mod kdf;
pub mod transport;

pub use aead::{AeadAlgorithm, SessionKey};
pub use handshake::{Initiator, Responder, SplitKeys};
pub use identity::{StaticKeypair, StaticPublicKey, StaticSecretKey};
pub use transport::TransportSession;

use core::fmt;

/// Length of every symmetric key and public key in ATP/1.
pub const KEY_LEN: usize = 32;

/// Anything that can go wrong in this crate.
///
/// Deliberately coarse. A caller on the packet path must react identically to every
/// authentication failure — drop, count, stay silent — so distinguishing "bad tag" from
/// "wrong key" would only create an oracle (`docs/08-security-threat-model.md` §3).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptoError {
    /// The AEAD rejected the packet: wrong key, tampered ciphertext, or forged tag.
    /// **Never report the distinction to a peer.**
    Authentication,
    /// A handshake message was malformed or arrived out of order.
    Handshake(String),
    /// An output buffer was too small.
    BufferTooSmall {
        /// Bytes required.
        need: usize,
        /// Bytes available.
        got: usize,
    },
    /// A key or public key was not [`KEY_LEN`] bytes.
    BadKeyLength(usize),
    /// The packet counter space for this key epoch is exhausted; rekey before sending more.
    CounterExhausted,
    /// The packet was structurally invalid before any cryptography was attempted.
    Proto(aegis_proto::ProtoError),
    /// The packet failed the anti-replay window.
    Replay(aegis_proto::ReplayError),
    /// The system random number generator failed.
    Rng,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Authentication => f.write_str("packet failed authentication"),
            Self::Handshake(m) => write!(f, "handshake failed: {m}"),
            Self::BufferTooSmall { need, got } => {
                write!(f, "buffer too small: need {need}, got {got}")
            }
            Self::BadKeyLength(n) => write!(f, "expected a {KEY_LEN}-byte key, got {n}"),
            Self::CounterExhausted => f.write_str("counter exhausted; rekey required"),
            Self::Proto(e) => write!(f, "{e}"),
            Self::Replay(e) => write!(f, "{e}"),
            Self::Rng => f.write_str("system RNG failure"),
        }
    }
}

impl std::error::Error for CryptoError {}

impl From<aegis_proto::ProtoError> for CryptoError {
    fn from(e: aegis_proto::ProtoError) -> Self {
        Self::Proto(e)
    }
}

impl From<aegis_proto::ReplayError> for CryptoError {
    fn from(e: aegis_proto::ReplayError) -> Self {
        Self::Replay(e)
    }
}

impl From<snow::Error> for CryptoError {
    fn from(e: snow::Error) -> Self {
        Self::Handshake(e.to_string())
    }
}

/// Fill `out` with cryptographically secure random bytes from the OS.
///
/// # Errors
/// [`CryptoError::Rng`] if the system RNG fails. This is never papered over: a machine whose
/// RNG is broken must not go on to generate keys.
pub fn random_bytes(out: &mut [u8]) -> Result<()> {
    use rand_core::RngCore;
    rand_core::OsRng.try_fill_bytes(out).map_err(|_| CryptoError::Rng)
}

/// A random `u32` from the OS RNG.
///
/// # Errors
/// [`CryptoError::Rng`] if the system RNG fails.
pub fn random_u32() -> Result<u32> {
    let mut b = [0u8; 4];
    random_bytes(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

/// Convenience alias.
pub type Result<T> = core::result::Result<T, CryptoError>;
