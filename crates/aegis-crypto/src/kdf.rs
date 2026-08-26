//! HKDF-SHA-256 key derivation.
//!
//! Used for everything *outside* the Noise handshake, which has its own internal key
//! schedule: probe tokens, cookie secrets, and any future sub-key that must be bound to a
//! session without a second round trip.
//!
//! HKDF is chosen because it is the boring, standard extract-and-expand construction and
//! because every label is explicit, so two derivations can never collide by accident.

use hkdf::Hkdf;
use sha2::Sha256;

use crate::{CryptoError, Result, KEY_LEN};

/// Prefix applied to every `info` string so that key material derived here can never collide
/// with key material derived by any other protocol sharing the same input.
const DOMAIN: &[u8] = b"aegis/atp1/";

/// Extract-and-expand into `out`.
///
/// # Errors
/// [`CryptoError::BufferTooSmall`] if `out` is longer than HKDF-SHA-256 can produce
/// (255 × 32 = 8160 bytes).
pub fn expand(ikm: &[u8], salt: &[u8], label: &[u8], out: &mut [u8]) -> Result<()> {
    let mut info = Vec::with_capacity(DOMAIN.len() + label.len());
    info.extend_from_slice(DOMAIN);
    info.extend_from_slice(label);

    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(&info, out)
        .map_err(|_| CryptoError::BufferTooSmall { need: out.len(), got: 255 * 32 })
}

/// Derive a single 32-byte key.
///
/// # Errors
/// Propagates [`expand`].
pub fn derive_key(ikm: &[u8], salt: &[u8], label: &[u8]) -> Result<[u8; KEY_LEN]> {
    let mut k = [0u8; KEY_LEN];
    expand(ikm, salt, label, &mut k)?;
    Ok(k)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hkdf::Hkdf;
    use sha2::Sha256;

    /// RFC 5869 test case 1, run against the raw library.
    ///
    /// We use HKDF through a crate rather than implementing it, but a known-answer test still
    /// earns its place: it catches a bad dependency upgrade, and it catches the case where the
    /// crate silently changes what `expand` means.
    #[test]
    fn rfc5869_case_1_known_answer() {
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0u8..=0x0c).collect();
        let info: Vec<u8> = (0xf0u8..=0xf9).collect();

        let mut okm = [0u8; 42];
        Hkdf::<Sha256>::new(Some(&salt), &ikm).expand(&info, &mut okm).unwrap();

        let expected = [
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
            0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
            0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65,
        ];
        assert_eq!(okm, expected);
    }

    #[test]
    fn labels_produce_independent_keys() {
        let ikm = [7u8; 32];
        let a = derive_key(&ikm, b"salt", b"purpose-a").unwrap();
        let b = derive_key(&ikm, b"salt", b"purpose-b").unwrap();
        assert_ne!(a, b, "distinct labels must not collide");
    }

    #[test]
    fn salts_produce_independent_keys() {
        let ikm = [7u8; 32];
        let a = derive_key(&ikm, b"salt-1", b"same").unwrap();
        let b = derive_key(&ikm, b"salt-2", b"same").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn derivation_is_deterministic() {
        let ikm = [3u8; 32];
        assert_eq!(
            derive_key(&ikm, b"s", b"l").unwrap(),
            derive_key(&ikm, b"s", b"l").unwrap()
        );
    }

    #[test]
    fn the_domain_prefix_is_actually_applied() {
        // A label of "x" must not equal a raw HKDF expansion with info "x": if the domain
        // separator were dropped, these would match.
        let ikm = [1u8; 32];
        let ours = derive_key(&ikm, b"salt", b"x").unwrap();
        let mut raw = [0u8; KEY_LEN];
        Hkdf::<Sha256>::new(Some(b"salt".as_slice()), &ikm).expand(b"x", &mut raw).unwrap();
        assert_ne!(ours, raw);
    }

    #[test]
    fn oversize_output_is_an_error_not_a_panic() {
        let mut out = vec![0u8; 255 * 32 + 1];
        assert!(expand(&[0u8; 32], b"", b"", &mut out).is_err());
    }
}
