//! Long-term X25519 identities.
//!
//! Three parties hold one of these (`docs/06-authentication.md` §1):
//!
//! * a **device** — generated once at enrolment and, on Windows, held non-exportably in the
//!   TPM so the bytes in [`StaticSecretKey`] never exist outside a test build,
//! * a **node** — generated on the node itself and enrolled by an operator,
//! * nobody else. There is no CA and no certificate chain: the client pins the node's public
//!   key through the signed node catalogue, which removes the entire PKI attack class.

use core::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{CryptoError, Result, KEY_LEN};

/// A public X25519 key. Public data — safe to log, print and compare non-constant-time.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct StaticPublicKey([u8; KEY_LEN]);

impl StaticPublicKey {
    /// Wrap raw bytes.
    #[must_use]
    pub const fn from_bytes(b: [u8; KEY_LEN]) -> Self {
        Self(b)
    }

    /// Parse from a slice.
    ///
    /// # Errors
    /// [`CryptoError::BadKeyLength`] if the slice is not [`KEY_LEN`] bytes.
    pub fn from_slice(b: &[u8]) -> Result<Self> {
        let arr: [u8; KEY_LEN] =
            b.try_into().map_err(|_| CryptoError::BadKeyLength(b.len()))?;
        Ok(Self(arr))
    }

    /// The raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for StaticPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Public keys are identifiers; showing a short prefix makes logs readable without
        // dumping 64 hex characters into every line.
        write!(f, "pub:{:02x}{:02x}{:02x}{:02x}…", self.0[0], self.0[1], self.0[2], self.0[3])
    }
}

/// A private X25519 key.
///
/// Zeroized on drop, and its `Debug` impl never reveals the bytes — a CI lint would otherwise
/// have to catch every `{:?}` on a struct that happens to contain one.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct StaticSecretKey([u8; KEY_LEN]);

impl StaticSecretKey {
    /// Wrap raw bytes.
    #[must_use]
    pub const fn from_bytes(b: [u8; KEY_LEN]) -> Self {
        Self(b)
    }

    /// Parse from a slice.
    ///
    /// # Errors
    /// [`CryptoError::BadKeyLength`] if the slice is not [`KEY_LEN`] bytes.
    pub fn from_slice(b: &[u8]) -> Result<Self> {
        let arr: [u8; KEY_LEN] =
            b.try_into().map_err(|_| CryptoError::BadKeyLength(b.len()))?;
        Ok(Self(arr))
    }

    /// The raw bytes.
    ///
    /// Only the handshake and the credential store should ever call this. On Windows the
    /// production path keeps the key in the TPM and never materialises it here at all.
    #[must_use]
    pub const fn expose(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for StaticSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StaticSecretKey([redacted])")
    }
}

/// A matched X25519 key pair.
#[derive(Debug, Clone)]
pub struct StaticKeypair {
    /// The private half.
    pub secret: StaticSecretKey,
    /// The public half.
    pub public: StaticPublicKey,
}

impl StaticKeypair {
    /// Generate a fresh key pair from the system RNG.
    ///
    /// Key generation is delegated to `snow`'s resolver so that the curve arithmetic and the
    /// clamping rules come from the same implementation that performs the handshake — there
    /// is no second, subtly different X25519 in this codebase.
    ///
    /// # Errors
    /// [`CryptoError::Rng`] if the system RNG fails, which on a healthy machine does not
    /// happen and on an unhealthy one must be fatal rather than papered over.
    pub fn generate() -> Result<Self> {
        let params = crate::handshake::noise_params()?;
        let kp = snow::Builder::new(params).generate_keypair().map_err(|_| CryptoError::Rng)?;
        Ok(Self {
            secret: StaticSecretKey::from_slice(&kp.private)?,
            public: StaticPublicKey::from_slice(&kp.public)?,
        })
    }

    /// Recover the public half of an existing secret key.
    ///
    /// Needed when a node or device loads a key file that stores only the secret.
    ///
    /// `snow` does not expose base-point multiplication, so rather than introduce a second
    /// X25519 implementation that could disagree with the one performing handshakes, we ask
    /// the same implementation: run one local handshake in which `secret` is the initiator,
    /// and read back the static key the responder authenticates. It costs two curve
    /// operations, once, at startup.
    ///
    /// # Errors
    /// [`CryptoError::Rng`] or [`CryptoError::Handshake`] if the local handshake fails.
    pub fn from_secret(secret: StaticSecretKey) -> Result<Self> {
        use crate::handshake::{Initiator, Responder, INIT_OVERHEAD, PROLOGUE};

        let peer = Self::generate()?;
        let mut initiator = Initiator::new(&secret, &peer.public, PROLOGUE)?;
        let mut msg = vec![0u8; INIT_OVERHEAD];
        let n = initiator.write_init(b"", &mut msg)?;

        let mut responder = Responder::new(&peer.secret, PROLOGUE)?;
        responder.read_init(&msg[..n], &mut [0u8; 64])?;

        let public = responder
            .remote_static()
            .ok_or_else(|| CryptoError::Handshake("could not derive public key".into()))?;
        Ok(Self { secret, public })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_keypairs_are_distinct() {
        let a = StaticKeypair::generate().expect("rng available");
        let b = StaticKeypair::generate().expect("rng available");
        assert_ne!(a.public, b.public);
        assert_ne!(a.secret.expose(), b.secret.expose());
    }

    #[test]
    fn secret_debug_never_leaks_bytes() {
        let kp = StaticKeypair::generate().unwrap();
        let rendered = format!("{:?}", kp.secret);
        assert_eq!(rendered, "StaticSecretKey([redacted])");
        // And the same must hold when it is nested inside another struct.
        let nested = format!("{:?}", kp);
        assert!(nested.contains("[redacted]"));
        let first_byte = format!("{:02x}", kp.secret.expose()[0]);
        assert!(
            !nested.contains(&format!("{first_byte}, ")),
            "secret bytes must not appear in Debug output"
        );
    }

    #[test]
    fn a_public_key_can_be_recovered_from_its_secret() {
        let original = StaticKeypair::generate().unwrap();
        let recovered = StaticKeypair::from_secret(original.secret.clone()).unwrap();
        assert_eq!(recovered.public, original.public);
        assert_eq!(recovered.secret.expose(), original.secret.expose());
    }

    #[test]
    fn key_slices_are_length_checked() {
        assert!(matches!(
            StaticPublicKey::from_slice(&[0u8; 31]),
            Err(CryptoError::BadKeyLength(31))
        ));
        assert!(matches!(
            StaticSecretKey::from_slice(&[0u8; 33]),
            Err(CryptoError::BadKeyLength(33))
        ));
        assert!(StaticPublicKey::from_slice(&[0u8; KEY_LEN]).is_ok());
    }
}
