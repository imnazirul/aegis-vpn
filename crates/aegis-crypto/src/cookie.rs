//! `mac1` / `mac2` — the handshake denial-of-service pre-filter.
//!
//! A Noise IK responder must perform an X25519 operation to discover that a `HandshakeInit`
//! is junk. That is an asymmetric operation per attacker packet, which is a denial-of-service
//! primitive. Two keyed MACs sit in front of it (`docs/05-tunnel-protocol.md` §4):
//!
//! * **`mac1`** is computed over the message with a key derived from the *node's public key*.
//!   Anyone who knows the node's public key can compute it — it is not authentication. Its
//!   job is to make unsolicited scanning traffic free to reject: a keyed BLAKE2s is orders of
//!   magnitude cheaper than a curve operation.
//!
//! * **`mac2`** is zero in normal operation. When the node is under load it replies with a
//!   `CookieReply` carrying a short-lived cookie bound to the initiator's *source address*;
//!   the initiator retries with `mac2` computed over that cookie. Since the cookie only
//!   reaches the real source address, this proves address ownership and defeats floods with
//!   spoofed sources — the attacker never sees the cookie.
//!
//! Neither MAC authenticates the peer. That is the handshake's job, and it happens after.

use blake2::digest::consts::U16;
use blake2::digest::Mac;
use blake2::{Blake2s256, Blake2sMac, Digest};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::identity::StaticPublicKey;
use crate::{CryptoError, Result, KEY_LEN};

type Blake2sMac128 = Blake2sMac<U16>;

/// Length of `mac1` and `mac2`.
pub const MAC_LEN: usize = 16;

const LABEL_MAC1: &[u8] = b"aegis/atp1/mac1";
const LABEL_COOKIE: &[u8] = b"aegis/atp1/cookie";

/// Derive the `mac1` key from a node's static public key.
///
/// Both peers compute this identically: the initiator to produce `mac1`, the node to verify
/// it. It is a public value.
#[must_use]
pub fn mac1_key(node_static: &StaticPublicKey) -> [u8; KEY_LEN] {
    let mut h = Blake2s256::new();
    h.update(LABEL_MAC1);
    h.update(node_static.as_bytes());
    h.finalize().into()
}

fn mac(key: &[u8], msg: &[u8]) -> [u8; MAC_LEN] {
    // `Mac::new_from_slice`, not `KeyInit::new_from_slice`: BLAKE2s takes a variable-length
    // key, and only the MAC trait accepts one shorter than the block size.
    let mut m = <Blake2sMac128 as Mac>::new_from_slice(key).expect("key is at most 32 bytes");
    m.update(msg);
    m.finalize().into_bytes().into()
}

/// Compute `mac1` over the message bytes that precede it.
#[must_use]
pub fn mac1(key: &[u8; KEY_LEN], message_prefix: &[u8]) -> [u8; MAC_LEN] {
    mac(key, message_prefix)
}

/// Verify `mac1` in constant time.
///
/// Constant-time comparison here is not about secrecy — `mac1` is publicly computable — but
/// about not making the rejection path's timing depend on how many leading bytes matched,
/// which would otherwise be a free oracle for an attacker probing the implementation.
#[must_use]
pub fn verify_mac1(key: &[u8; KEY_LEN], message_prefix: &[u8], tag: &[u8; MAC_LEN]) -> bool {
    mac1(key, message_prefix).ct_eq(tag).into()
}

/// Compute `mac2` over the message bytes that precede it, keyed by a cookie.
#[must_use]
pub fn mac2(cookie: &[u8; MAC_LEN], message_prefix: &[u8]) -> [u8; MAC_LEN] {
    mac(cookie, message_prefix)
}

/// Verify `mac2` in constant time.
#[must_use]
pub fn verify_mac2(cookie: &[u8; MAC_LEN], message_prefix: &[u8], tag: &[u8; MAC_LEN]) -> bool {
    mac2(cookie, message_prefix).ct_eq(tag).into()
}

/// The node-side secret used to mint cookies.
///
/// Rotated periodically (two minutes is a reasonable default) so a captured cookie has a
/// bounded lifetime. Rotation is what makes cookies stateless: the node stores one secret, not
/// a table of outstanding challenges, so a flood cannot exhaust its memory.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CookieSecret([u8; KEY_LEN]);

impl core::fmt::Debug for CookieSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CookieSecret([redacted])")
    }
}

impl CookieSecret {
    /// Generate a fresh secret from the system RNG.
    ///
    /// # Errors
    /// [`CryptoError::Rng`] if the system RNG fails.
    pub fn generate() -> Result<Self> {
        use rand_core::RngCore;
        let mut b = [0u8; KEY_LEN];
        rand_core::OsRng.try_fill_bytes(&mut b).map_err(|_| CryptoError::Rng)?;
        Ok(Self(b))
    }

    /// Mint the cookie for a given peer address.
    ///
    /// `peer` should be the source address and port in a canonical byte form. Binding the
    /// cookie to the address is the entire mechanism: a spoofed source never receives the
    /// `CookieReply`, so it can never produce a valid `mac2`.
    #[must_use]
    pub fn cookie_for(&self, peer: &[u8]) -> [u8; MAC_LEN] {
        let mut h = Blake2s256::new();
        h.update(LABEL_COOKIE);
        h.update(self.0);
        let key: [u8; KEY_LEN] = h.finalize().into();
        mac(&key, peer)
    }

    /// Replace the secret, invalidating every outstanding cookie.
    ///
    /// # Errors
    /// [`CryptoError::Rng`] if the system RNG fails.
    pub fn rotate(&mut self) -> Result<()> {
        *self = Self::generate()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::StaticKeypair;

    #[test]
    fn mac1_is_deterministic_and_verifies() {
        let node = StaticKeypair::generate().unwrap();
        let key = mac1_key(&node.public);
        let msg = b"handshake init bytes";
        let tag = mac1(&key, msg);

        assert_eq!(tag, mac1(&key, msg));
        assert!(verify_mac1(&key, msg, &tag));
    }

    #[test]
    fn mac1_rejects_a_different_message() {
        let node = StaticKeypair::generate().unwrap();
        let key = mac1_key(&node.public);
        let tag = mac1(&key, b"original");
        assert!(!verify_mac1(&key, b"modified", &tag));
    }

    #[test]
    fn mac1_rejects_a_sender_who_does_not_know_the_node_key() {
        // This is the property that makes the pre-filter useful: untargeted scan traffic
        // cannot produce a valid mac1, so it is rejected without any curve arithmetic.
        let real = StaticKeypair::generate().unwrap();
        let other = StaticKeypair::generate().unwrap();
        let msg = b"handshake init bytes";

        let tag_from_guesser = mac1(&mac1_key(&other.public), msg);
        assert!(!verify_mac1(&mac1_key(&real.public), msg, &tag_from_guesser));
    }

    #[test]
    fn mac1_keys_differ_per_node() {
        let a = StaticKeypair::generate().unwrap();
        let b = StaticKeypair::generate().unwrap();
        assert_ne!(mac1_key(&a.public), mac1_key(&b.public));
    }

    #[test]
    fn cookies_are_bound_to_the_peer_address() {
        let secret = CookieSecret::generate().unwrap();
        let a = secret.cookie_for(b"198.51.100.9:41234");
        let b = secret.cookie_for(b"203.0.113.4:41234");
        assert_ne!(a, b, "a cookie for one address must not work for another");
        assert_eq!(a, secret.cookie_for(b"198.51.100.9:41234"), "and must be stable");
    }

    #[test]
    fn rotation_invalidates_outstanding_cookies() {
        let mut secret = CookieSecret::generate().unwrap();
        let peer = b"198.51.100.9:41234";
        let before = secret.cookie_for(peer);
        secret.rotate().unwrap();
        assert_ne!(before, secret.cookie_for(peer));
    }

    #[test]
    fn mac2_binds_the_message_to_the_cookie() {
        let secret = CookieSecret::generate().unwrap();
        let cookie = secret.cookie_for(b"198.51.100.9:41234");
        let msg = b"retried handshake init";
        let tag = mac2(&cookie, msg);

        assert!(verify_mac2(&cookie, msg, &tag));
        assert!(!verify_mac2(&cookie, b"different message", &tag));

        // A cookie minted for someone else does not help.
        let other = secret.cookie_for(b"203.0.113.4:41234");
        assert!(!verify_mac2(&other, msg, &tag));
    }

    #[test]
    fn two_secrets_never_agree() {
        let a = CookieSecret::generate().unwrap();
        let b = CookieSecret::generate().unwrap();
        assert_ne!(a.cookie_for(b"peer"), b.cookie_for(b"peer"));
    }

    #[test]
    fn cookie_secret_debug_is_redacted() {
        let s = CookieSecret::generate().unwrap();
        assert_eq!(format!("{s:?}"), "CookieSecret([redacted])");
    }
}
