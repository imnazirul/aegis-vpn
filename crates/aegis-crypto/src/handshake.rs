//! The ATP/1 handshake: `Noise_IK_25519_ChaChaPoly_BLAKE2s`, used unmodified.
//!
//! `IK` means the **i**nitiator's static key is transmitted (encrypted), and it already
//! **k**nows the responder's static key. That gives us, in one round trip:
//!
//! * mutual authentication — neither side can complete against an impostor,
//! * forward secrecy — fresh ephemerals every session, so compromising a static key later
//!   does not decrypt captured traffic,
//! * **initiator identity hiding** — the client's public key is encrypted to the node's key,
//!   so a passive observer cannot enumerate which devices connect where.
//!
//! ```text
//!  initiator                                              responder
//!      │  msg1: e, es, s, ss, {ClientHello}                   │
//!      │ ─────────────────────────────────────────────────────▶│  authenticates the device,
//!      │                                                       │  validates the token,
//!      │  msg2: e, ee, se, {ServerHello}                       │  allocates the tunnel IP
//!      │ ◀─────────────────────────────────────────────────────│
//!      │  split() → (send, recv) on both sides                 │
//! ```
//!
//! Handshake payloads are encrypted, which is why version and feature negotiation can live
//! inside them and stay invisible to the network (`docs/05-tunnel-protocol.md` §3).

use snow::params::NoiseParams;
use snow::{Builder, HandshakeState};
use zeroize::Zeroizing;

use crate::identity::{StaticPublicKey, StaticSecretKey};
use crate::{CryptoError, Result, KEY_LEN};

/// The Noise pattern and primitives. Changing this string is a protocol break.
pub const NOISE_PATTERN: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";

/// Domain separation mixed into the handshake hash.
///
/// Binding the protocol name and version into the transcript means a handshake captured from
/// one protocol version can never be replayed into another.
pub const PROLOGUE: &[u8] = b"ATP/1 aegis-tunnel";

/// Bytes a `HandshakeInit` message adds on top of its payload:
/// ephemeral (32) + encrypted static (32 + 16) + payload tag (16).
pub const INIT_OVERHEAD: usize = 96;

/// Bytes a `HandshakeResp` message adds on top of its payload:
/// ephemeral (32) + payload tag (16).
pub const RESP_OVERHEAD: usize = 48;

/// Parse the pattern string once.
///
/// # Errors
/// Only if [`NOISE_PATTERN`] is malformed, which a unit test rules out.
pub fn noise_params() -> Result<NoiseParams> {
    NOISE_PATTERN
        .parse()
        .map_err(|_| CryptoError::Handshake(format!("bad noise pattern {NOISE_PATTERN}")))
}

/// The two directional keys produced when the handshake completes.
///
/// Held in `Zeroizing` so they are wiped when the session ends, and consumed by
/// [`crate::TransportSession`] rather than being passed around.
#[derive(Clone)]
pub struct SplitKeys {
    /// Key this peer seals outbound packets with.
    pub send: Zeroizing<[u8; KEY_LEN]>,
    /// Key this peer opens inbound packets with.
    pub recv: Zeroizing<[u8; KEY_LEN]>,
}

impl core::fmt::Debug for SplitKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SplitKeys { send: [redacted], recv: [redacted] }")
    }
}

/// Turn Noise's `(c1, c2)` into this peer's `(send, recv)`.
///
/// Noise defines `c1` as initiator→responder and `c2` as responder→initiator, so the two
/// peers assign them oppositely. Getting this backwards produces a session where both sides
/// complete the handshake and then silently fail to decrypt anything, which is a confusing
/// bug to chase — hence one shared function and a test that pins it.
fn assign(is_initiator: bool, c1: [u8; KEY_LEN], c2: [u8; KEY_LEN]) -> SplitKeys {
    if is_initiator {
        SplitKeys { send: Zeroizing::new(c1), recv: Zeroizing::new(c2) }
    } else {
        SplitKeys { send: Zeroizing::new(c2), recv: Zeroizing::new(c1) }
    }
}

/// The client half of the handshake.
#[derive(Debug)]
pub struct Initiator {
    state: HandshakeState,
}

impl Initiator {
    /// Start a handshake against a node whose static key we already know.
    ///
    /// The node's key comes from the Ed25519-signed node catalogue, which is what makes this
    /// pinning rather than trust-on-first-use (`docs/06-authentication.md` §3).
    ///
    /// # Errors
    /// [`CryptoError::Handshake`] if the keys are rejected by the Noise implementation.
    pub fn new(local: &StaticSecretKey, remote: &StaticPublicKey, prologue: &[u8]) -> Result<Self> {
        let state = Builder::new(noise_params()?)
            .local_private_key(local.expose())?
            .remote_public_key(remote.as_bytes())?
            .prologue(prologue)?
            .build_initiator()?;
        Ok(Self { state })
    }

    /// Write `HandshakeInit`. `payload` is the encrypted `ClientHello`.
    ///
    /// # Errors
    /// [`CryptoError::Handshake`] if `out` is too small or the state machine is out of order.
    pub fn write_init(&mut self, payload: &[u8], out: &mut [u8]) -> Result<usize> {
        Ok(self.state.write_message(payload, out)?)
    }

    /// Read `HandshakeResp` and recover the `ServerHello` payload.
    ///
    /// # Errors
    /// [`CryptoError::Handshake`] if the message fails authentication — which for `IK` means
    /// the responder did not hold the private key we pinned. **A failure here is an impostor
    /// node, and must be surfaced to the user, not retried silently.**
    pub fn read_response(&mut self, msg: &[u8], payload_out: &mut [u8]) -> Result<usize> {
        Ok(self.state.read_message(msg, payload_out)?)
    }

    /// Whether both messages have been processed.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.state.is_handshake_finished()
    }

    /// Derive the transport keys. Call once, after [`Initiator::read_response`].
    ///
    /// # Errors
    /// [`CryptoError::Handshake`] if the handshake has not completed.
    pub fn split(&mut self) -> Result<SplitKeys> {
        if !self.is_finished() {
            return Err(CryptoError::Handshake("split before handshake completed".into()));
        }
        let (c1, c2) = self.state.dangerously_get_raw_split();
        Ok(assign(true, c1, c2))
    }
}

/// The node half of the handshake.
#[derive(Debug)]
pub struct Responder {
    state: HandshakeState,
}

impl Responder {
    /// Prepare to accept a handshake.
    ///
    /// A responder does not know who is calling until it has read the first message, which is
    /// the whole point of `IK`.
    ///
    /// # Errors
    /// [`CryptoError::Handshake`] if the local key is rejected.
    pub fn new(local: &StaticSecretKey, prologue: &[u8]) -> Result<Self> {
        let state = Builder::new(noise_params()?)
            .local_private_key(local.expose())?
            .prologue(prologue)?
            .build_responder()?;
        Ok(Self { state })
    }

    /// Read `HandshakeInit` and recover the `ClientHello` payload.
    ///
    /// On success the initiator's static key is authenticated and available from
    /// [`Responder::remote_static`].
    ///
    /// # Errors
    /// [`CryptoError::Handshake`] for a malformed or unauthentic message. The caller drops it
    /// and sends nothing — an unauthenticated peer never gets a reply.
    pub fn read_init(&mut self, msg: &[u8], payload_out: &mut [u8]) -> Result<usize> {
        Ok(self.state.read_message(msg, payload_out)?)
    }

    /// The initiator's authenticated static public key.
    ///
    /// This is the device identity. It must be checked against the `device_pub` field of the
    /// `ConnectionToken` in the payload before a session is created — the token authorises a
    /// specific device, and this proves the peer *is* that device
    /// (`docs/06-authentication.md` §2).
    #[must_use]
    pub fn remote_static(&self) -> Option<StaticPublicKey> {
        self.state.get_remote_static().and_then(|b| StaticPublicKey::from_slice(b).ok())
    }

    /// Write `HandshakeResp` carrying the encrypted `ServerHello`.
    ///
    /// # Errors
    /// [`CryptoError::Handshake`] if `out` is too small or the state machine is out of order.
    pub fn write_response(&mut self, payload: &[u8], out: &mut [u8]) -> Result<usize> {
        Ok(self.state.write_message(payload, out)?)
    }

    /// Whether both messages have been processed.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.state.is_handshake_finished()
    }

    /// Derive the transport keys. Call once, after [`Responder::write_response`].
    ///
    /// # Errors
    /// [`CryptoError::Handshake`] if the handshake has not completed.
    pub fn split(&mut self) -> Result<SplitKeys> {
        if !self.is_finished() {
            return Err(CryptoError::Handshake("split before handshake completed".into()));
        }
        let (c1, c2) = self.state.dangerously_get_raw_split();
        Ok(assign(false, c1, c2))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aead::{AeadAlgorithm, SessionKey};
    use crate::identity::StaticKeypair;
    use aegis_proto::TAG_LEN;

    struct Peers {
        initiator: Initiator,
        responder: Responder,
        device: StaticKeypair,
    }

    fn setup() -> Peers {
        let device = StaticKeypair::generate().unwrap();
        let node = StaticKeypair::generate().unwrap();
        let initiator = Initiator::new(&device.secret, &node.public, PROLOGUE).unwrap();
        let responder = Responder::new(&node.secret, PROLOGUE).unwrap();
        Peers { initiator, responder, device }
    }

    /// Drive a complete handshake, returning both sides' keys and both payloads.
    fn run(p: &mut Peers, hello: &[u8], server_hello: &[u8]) -> (SplitKeys, SplitKeys, Vec<u8>, Vec<u8>) {
        let mut msg1 = vec![0u8; hello.len() + INIT_OVERHEAD];
        let n1 = p.initiator.write_init(hello, &mut msg1).unwrap();

        let mut got_hello = vec![0u8; 512];
        let h = p.responder.read_init(&msg1[..n1], &mut got_hello).unwrap();
        got_hello.truncate(h);

        let mut msg2 = vec![0u8; server_hello.len() + RESP_OVERHEAD];
        let n2 = p.responder.write_response(server_hello, &mut msg2).unwrap();

        let mut got_sh = vec![0u8; 512];
        let s = p.initiator.read_response(&msg2[..n2], &mut got_sh).unwrap();
        got_sh.truncate(s);

        let ik = p.initiator.split().unwrap();
        let rk = p.responder.split().unwrap();
        (ik, rk, got_hello, got_sh)
    }

    #[test]
    fn pattern_parses() {
        noise_params().expect("NOISE_PATTERN must be valid");
    }

    #[test]
    fn full_handshake_exchanges_payloads_and_agrees_on_keys() {
        let mut p = setup();
        let (ik, rk, hello, sh) = run(&mut p, b"ClientHello", b"ServerHello");

        assert_eq!(hello, b"ClientHello");
        assert_eq!(sh, b"ServerHello");
        // The directional keys must be mirrored, not identical.
        assert_eq!(ik.send, rk.recv);
        assert_eq!(ik.recv, rk.send);
        assert_ne!(ik.send, ik.recv, "the two directions must never share a key");
    }

    #[test]
    fn split_direction_is_not_swapped() {
        // The regression this pins: if `assign` were wrong, both sides would still complete
        // the handshake and then fail to decrypt every packet.
        let mut p = setup();
        let (ik, rk, _, _) = run(&mut p, b"", b"");

        let client = SessionKey::new(AeadAlgorithm::ChaCha20Poly1305, &ik.send);
        let node = SessionKey::new(AeadAlgorithm::ChaCha20Poly1305, &rk.recv);

        let msg = b"client to node";
        let mut buf = vec![0u8; msg.len() + TAG_LEN];
        buf[..msg.len()].copy_from_slice(msg);
        let n = client.seal(0, 0, b"hdr", &mut buf, msg.len()).unwrap();
        let opened = node.open(0, 0, b"hdr", &mut buf[..n]).unwrap();
        assert_eq!(&buf[..opened], msg);
    }

    #[test]
    fn responder_learns_the_authenticated_device_key() {
        let mut p = setup();
        let mut msg1 = vec![0u8; INIT_OVERHEAD];
        let n = p.initiator.write_init(b"", &mut msg1).unwrap();
        assert!(p.responder.remote_static().is_none(), "unknown before msg1 is read");
        p.responder.read_init(&msg1[..n], &mut [0u8; 64]).unwrap();
        assert_eq!(
            p.responder.remote_static().expect("known after msg1"),
            p.device.public,
            "the key the node authenticates must be the device's own"
        );
    }

    #[test]
    fn initiator_identity_is_not_sent_in_the_clear() {
        // IK's headline privacy property: a passive observer cannot enumerate devices.
        let mut p = setup();
        let mut msg1 = vec![0u8; INIT_OVERHEAD];
        let n = p.initiator.write_init(b"", &mut msg1).unwrap();
        let needle = p.device.public.as_bytes();
        assert!(
            !msg1[..n].windows(needle.len()).any(|w| w == needle),
            "the device public key must never appear verbatim on the wire"
        );
    }

    #[test]
    fn handshake_against_the_wrong_node_key_fails() {
        // An impostor server, or a tampered node catalogue.
        let device = StaticKeypair::generate().unwrap();
        let real_node = StaticKeypair::generate().unwrap();
        let impostor = StaticKeypair::generate().unwrap();

        let mut initiator = Initiator::new(&device.secret, &real_node.public, PROLOGUE).unwrap();
        let mut responder = Responder::new(&impostor.secret, PROLOGUE).unwrap();

        let mut msg1 = vec![0u8; INIT_OVERHEAD];
        let n = initiator.write_init(b"", &mut msg1).unwrap();
        assert!(
            responder.read_init(&msg1[..n], &mut [0u8; 64]).is_err(),
            "a node that does not hold the pinned private key cannot read msg1"
        );
    }

    #[test]
    fn tampered_handshake_messages_are_rejected() {
        let mut p = setup();
        let mut msg1 = vec![0u8; INIT_OVERHEAD];
        let n = p.initiator.write_init(b"", &mut msg1).unwrap();
        msg1[40] ^= 0x01;
        assert!(p.responder.read_init(&msg1[..n], &mut [0u8; 64]).is_err());
    }

    #[test]
    fn a_different_prologue_breaks_the_handshake() {
        // This is what binds a handshake to the protocol version and prevents cross-protocol
        // replay.
        let device = StaticKeypair::generate().unwrap();
        let node = StaticKeypair::generate().unwrap();
        let mut initiator = Initiator::new(&device.secret, &node.public, b"ATP/1").unwrap();
        let mut responder = Responder::new(&node.secret, b"ATP/2").unwrap();

        let mut msg1 = vec![0u8; INIT_OVERHEAD];
        let n = initiator.write_init(b"", &mut msg1).unwrap();
        assert!(responder.read_init(&msg1[..n], &mut [0u8; 64]).is_err());
    }

    #[test]
    fn overheads_match_the_documented_constants() {
        let mut p = setup();
        let payload = b"0123456789";
        let mut msg1 = vec![0u8; 256];
        let n1 = p.initiator.write_init(payload, &mut msg1).unwrap();
        assert_eq!(n1, payload.len() + INIT_OVERHEAD);

        p.responder.read_init(&msg1[..n1], &mut [0u8; 64]).unwrap();
        let mut msg2 = vec![0u8; 256];
        let n2 = p.responder.write_response(payload, &mut msg2).unwrap();
        assert_eq!(n2, payload.len() + RESP_OVERHEAD);
    }

    #[test]
    fn splitting_early_is_refused() {
        let mut p = setup();
        assert!(p.initiator.split().is_err());
        assert!(p.responder.split().is_err());
    }

    #[test]
    fn two_sessions_between_the_same_peers_use_different_keys() {
        // Forward secrecy: fresh ephemerals every time, so compromising a static key later
        // does not decrypt anything captured earlier.
        let device = StaticKeypair::generate().unwrap();
        let node = StaticKeypair::generate().unwrap();

        let keys = |()| {
            let mut i = Initiator::new(&device.secret, &node.public, PROLOGUE).unwrap();
            let mut r = Responder::new(&node.secret, PROLOGUE).unwrap();
            let mut m1 = vec![0u8; INIT_OVERHEAD];
            let n = i.write_init(b"", &mut m1).unwrap();
            r.read_init(&m1[..n], &mut [0u8; 64]).unwrap();
            let mut m2 = vec![0u8; RESP_OVERHEAD];
            let n = r.write_response(b"", &mut m2).unwrap();
            i.read_response(&m2[..n], &mut [0u8; 64]).unwrap();
            i.split().unwrap()
        };

        let a = keys(());
        let b = keys(());
        assert_ne!(a.send, b.send);
        assert_ne!(a.recv, b.recv);
    }

    #[test]
    fn split_keys_debug_is_redacted() {
        let mut p = setup();
        let (ik, _, _, _) = run(&mut p, b"", b"");
        assert_eq!(format!("{ik:?}"), "SplitKeys { send: [redacted], recv: [redacted] }");
    }
}
