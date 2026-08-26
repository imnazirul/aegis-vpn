//! The negotiable transport AEAD.
//!
//! Two algorithms, chosen per session in the handshake (`docs/05-tunnel-protocol.md` §1):
//!
//! * **ChaCha20-Poly1305** — the default. Constant-time in software on every CPU, so there is
//!   no timing risk on a machine without AES-NI, and it is the fastest option on ARM.
//! * **AES-256-GCM** — selected only when *both* peers advertise hardware AES. Roughly twice
//!   ChaCha's throughput with AES-NI/PCLMUL, which is every x86-64 CPU of the last decade.
//!
//! Both produce a 16-byte tag and take a 96-bit nonce, which is why the two are
//! interchangeable without changing a single length calculation anywhere else.

use core::fmt;

use aes_gcm::Aes256Gcm;
use chacha20poly1305::aead::generic_array::GenericArray;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;

use aegis_proto::{NONCE_LEN, TAG_LEN};

use crate::{CryptoError, Result, KEY_LEN};

/// Which AEAD a session uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AeadAlgorithm {
    /// RFC 8439. The default and the fallback.
    ChaCha20Poly1305 = 1,
    /// NIST SP 800-38D with a 256-bit key.
    Aes256Gcm = 2,
}

impl AeadAlgorithm {
    /// Parse the wire byte.
    ///
    /// # Errors
    /// [`CryptoError::Handshake`] for an unknown identifier. An unknown AEAD is a negotiation
    /// failure, not something to fall back from silently — silent fallback is how downgrade
    /// attacks work.
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::ChaCha20Poly1305),
            2 => Ok(Self::Aes256Gcm),
            other => Err(CryptoError::Handshake(format!("unknown AEAD id {other}"))),
        }
    }

    /// The wire byte.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Choose the algorithm for a session from both peers' preferences.
    ///
    /// AES-256-GCM is used only when both sides report hardware support; otherwise
    /// ChaCha20-Poly1305, which is never a bad answer. The rule lives here so client and node
    /// cannot disagree about it.
    #[must_use]
    pub const fn negotiate(local_has_aes_hw: bool, peer_has_aes_hw: bool) -> Self {
        if local_has_aes_hw && peer_has_aes_hw {
            Self::Aes256Gcm
        } else {
            Self::ChaCha20Poly1305
        }
    }
}

/// Whether this CPU implements AES in hardware.
///
/// Used to fill the `AES_HARDWARE` feature bit in the handshake. Software AES is both slower
/// than ChaCha and harder to make constant-time, so without this we would negotiate the worse
/// algorithm on exactly the machines that can least afford it.
#[must_use]
pub fn cpu_has_aes_hardware() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::arch::is_x86_feature_detected!("aes") && std::arch::is_x86_feature_detected!("pclmulqdq")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

enum Cipher {
    ChaCha(Box<ChaCha20Poly1305>),
    Aes(Box<Aes256Gcm>),
}

/// One direction's transport key.
///
/// A session holds two: one for sending, one for receiving. They are never the same key, so a
/// packet we sent can never be replayed back at us and decrypt.
pub struct SessionKey {
    algorithm: AeadAlgorithm,
    cipher: Cipher,
}

impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionKey").field("algorithm", &self.algorithm).finish_non_exhaustive()
    }
}

impl SessionKey {
    /// Build a key for `algorithm` from 32 bytes of key material.
    ///
    /// The underlying cipher types zeroize their expanded key state on drop.
    #[must_use]
    pub fn new(algorithm: AeadAlgorithm, key: &[u8; KEY_LEN]) -> Self {
        let k = GenericArray::from_slice(key);
        let cipher = match algorithm {
            AeadAlgorithm::ChaCha20Poly1305 => Cipher::ChaCha(Box::new(ChaCha20Poly1305::new(k))),
            AeadAlgorithm::Aes256Gcm => Cipher::Aes(Box::new(Aes256Gcm::new(k))),
        };
        Self { algorithm, cipher }
    }

    /// Which algorithm this key uses.
    #[must_use]
    pub const fn algorithm(&self) -> AeadAlgorithm {
        self.algorithm
    }

    /// Encrypt `plaintext_len` bytes in place at the front of `buf` and append the tag.
    ///
    /// Returns the total sealed length (`plaintext_len + TAG_LEN`). Nothing is allocated:
    /// the datapath reuses one buffer per packet for the whole life of the process.
    ///
    /// # Errors
    /// [`CryptoError::BufferTooSmall`] if `buf` cannot hold plaintext plus tag.
    pub fn seal(
        &self,
        epoch: u32,
        counter: u64,
        aad: &[u8],
        buf: &mut [u8],
        plaintext_len: usize,
    ) -> Result<usize> {
        let need = plaintext_len + TAG_LEN;
        if buf.len() < need {
            return Err(CryptoError::BufferTooSmall { need, got: buf.len() });
        }
        let nonce_bytes = aegis_proto::nonce(epoch, counter);
        let nonce = GenericArray::from_slice(&nonce_bytes);

        let tag = match &self.cipher {
            Cipher::ChaCha(c) => c
                .encrypt_in_place_detached(nonce, aad, &mut buf[..plaintext_len])
                .map_err(|_| CryptoError::Authentication)?,
            Cipher::Aes(c) => c
                .encrypt_in_place_detached(nonce, aad, &mut buf[..plaintext_len])
                .map_err(|_| CryptoError::Authentication)?,
        };
        buf[plaintext_len..need].copy_from_slice(&tag);
        Ok(need)
    }

    /// Decrypt in place. `buf` is ciphertext followed by the tag; on success the plaintext
    /// occupies the returned prefix length.
    ///
    /// # Errors
    /// [`CryptoError::Authentication`] on any failure. The caller must react identically to
    /// every cause: drop the packet, increment a counter, send nothing.
    pub fn open(&self, epoch: u32, counter: u64, aad: &[u8], buf: &mut [u8]) -> Result<usize> {
        if buf.len() < TAG_LEN {
            return Err(CryptoError::Authentication);
        }
        let ct_len = buf.len() - TAG_LEN;
        let nonce_bytes = aegis_proto::nonce(epoch, counter);
        let nonce = GenericArray::from_slice(&nonce_bytes);

        let (ct, tag_bytes) = buf.split_at_mut(ct_len);
        let tag = GenericArray::from_slice(tag_bytes);

        match &self.cipher {
            Cipher::ChaCha(c) => c.decrypt_in_place_detached(nonce, aad, ct, tag),
            Cipher::Aes(c) => c.decrypt_in_place_detached(nonce, aad, ct, tag),
        }
        .map_err(|_| CryptoError::Authentication)?;

        Ok(ct_len)
    }
}

/// Overhead the AEAD adds to every packet.
pub const AEAD_OVERHEAD: usize = TAG_LEN;

const _: () = assert!(NONCE_LEN == 12, "both AEADs require a 96-bit nonce");

#[cfg(test)]
mod tests {
    use super::*;

    const ALGOS: [AeadAlgorithm; 2] =
        [AeadAlgorithm::ChaCha20Poly1305, AeadAlgorithm::Aes256Gcm];

    fn key(byte: u8) -> [u8; KEY_LEN] {
        [byte; KEY_LEN]
    }

    #[test]
    fn seal_open_roundtrip() {
        for algo in ALGOS {
            let k = SessionKey::new(algo, &key(7));
            let plaintext = b"an inner IP packet would go here";
            let mut buf = vec![0u8; plaintext.len() + TAG_LEN];
            buf[..plaintext.len()].copy_from_slice(plaintext);

            let sealed = k.seal(0, 1, b"header", &mut buf, plaintext.len()).unwrap();
            assert_eq!(sealed, plaintext.len() + TAG_LEN);
            assert_ne!(&buf[..plaintext.len()], plaintext, "must actually be encrypted");

            let opened = k.open(0, 1, b"header", &mut buf[..sealed]).unwrap();
            assert_eq!(&buf[..opened], plaintext);
        }
    }

    #[test]
    fn tampering_with_ciphertext_is_rejected() {
        for algo in ALGOS {
            let k = SessionKey::new(algo, &key(9));
            let mut buf = vec![0u8; 16 + TAG_LEN];
            let n = k.seal(0, 1, b"aad", &mut buf, 16).unwrap();
            buf[3] ^= 0x01;
            assert_eq!(k.open(0, 1, b"aad", &mut buf[..n]), Err(CryptoError::Authentication));
        }
    }

    #[test]
    fn tampering_with_the_tag_is_rejected() {
        for algo in ALGOS {
            let k = SessionKey::new(algo, &key(9));
            let mut buf = vec![0u8; 16 + TAG_LEN];
            let n = k.seal(0, 1, b"aad", &mut buf, 16).unwrap();
            buf[n - 1] ^= 0x80;
            assert_eq!(k.open(0, 1, b"aad", &mut buf[..n]), Err(CryptoError::Authentication));
        }
    }

    #[test]
    fn tampering_with_the_header_is_rejected() {
        // This is the property that makes it safe to send the header in the clear: it is the
        // associated data, so flipping a bit in session_id or counter breaks authentication.
        for algo in ALGOS {
            let k = SessionKey::new(algo, &key(9));
            let mut buf = vec![0u8; 16 + TAG_LEN];
            let n = k.seal(0, 1, b"real header", &mut buf, 16).unwrap();
            assert_eq!(
                k.open(0, 1, b"fake header", &mut buf[..n]),
                Err(CryptoError::Authentication)
            );
        }
    }

    #[test]
    fn wrong_counter_or_epoch_is_rejected() {
        for algo in ALGOS {
            let k = SessionKey::new(algo, &key(3));
            let mut buf = vec![0u8; 16 + TAG_LEN];
            let n = k.seal(0, 42, b"aad", &mut buf, 16).unwrap();
            assert_eq!(k.open(0, 43, b"aad", &mut buf[..n]), Err(CryptoError::Authentication));
            assert_eq!(k.open(1, 42, b"aad", &mut buf[..n]), Err(CryptoError::Authentication));
        }
    }

    #[test]
    fn wrong_key_is_rejected() {
        for algo in ALGOS {
            let a = SessionKey::new(algo, &key(1));
            let b = SessionKey::new(algo, &key(2));
            let mut buf = vec![0u8; 16 + TAG_LEN];
            let n = a.seal(0, 1, b"aad", &mut buf, 16).unwrap();
            assert_eq!(b.open(0, 1, b"aad", &mut buf[..n]), Err(CryptoError::Authentication));
        }
    }

    #[test]
    fn algorithms_are_not_interchangeable_at_runtime() {
        let a = SessionKey::new(AeadAlgorithm::ChaCha20Poly1305, &key(5));
        let b = SessionKey::new(AeadAlgorithm::Aes256Gcm, &key(5));
        let mut buf = vec![0u8; 16 + TAG_LEN];
        let n = a.seal(0, 1, b"aad", &mut buf, 16).unwrap();
        assert_eq!(b.open(0, 1, b"aad", &mut buf[..n]), Err(CryptoError::Authentication));
    }

    #[test]
    fn undersized_buffer_is_reported_not_truncated() {
        let k = SessionKey::new(AeadAlgorithm::ChaCha20Poly1305, &key(1));
        let mut buf = vec![0u8; 20];
        assert!(matches!(
            k.seal(0, 1, b"", &mut buf, 16),
            Err(CryptoError::BufferTooSmall { need: 32, got: 20 })
        ));
    }

    #[test]
    fn empty_payload_is_still_authenticated() {
        // Keepalives carry no payload but must not be forgeable.
        for algo in ALGOS {
            let k = SessionKey::new(algo, &key(4));
            let mut buf = vec![0u8; TAG_LEN];
            let n = k.seal(0, 1, b"hdr", &mut buf, 0).unwrap();
            assert_eq!(n, TAG_LEN);
            assert_eq!(k.open(0, 1, b"hdr", &mut buf[..n]).unwrap(), 0);
            buf[0] ^= 1;
            assert_eq!(k.open(0, 1, b"hdr", &mut buf[..n]), Err(CryptoError::Authentication));
        }
    }

    #[test]
    fn negotiation_prefers_aes_only_when_both_have_hardware() {
        use AeadAlgorithm::{Aes256Gcm, ChaCha20Poly1305};
        assert_eq!(AeadAlgorithm::negotiate(true, true), Aes256Gcm);
        assert_eq!(AeadAlgorithm::negotiate(true, false), ChaCha20Poly1305);
        assert_eq!(AeadAlgorithm::negotiate(false, true), ChaCha20Poly1305);
        assert_eq!(AeadAlgorithm::negotiate(false, false), ChaCha20Poly1305);
    }

    #[test]
    fn algorithm_ids_roundtrip_and_unknown_ids_fail_closed() {
        for algo in ALGOS {
            assert_eq!(AeadAlgorithm::from_u8(algo.as_u8()).unwrap(), algo);
        }
        assert!(AeadAlgorithm::from_u8(0).is_err());
        assert!(AeadAlgorithm::from_u8(3).is_err());
    }
}
