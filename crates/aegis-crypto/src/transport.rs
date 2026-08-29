//! The per-packet transport layer: header, AEAD, counters, anti-replay, rekey.
//!
//! This is the hot path. It is shared verbatim by the Windows client and the Linux node so
//! the two can never disagree about what a valid packet is.
//!
//! Receive order is cheapest-check-first, because everything before the AEAD is work an
//! unauthenticated attacker can make us do (`docs/05-tunnel-protocol.md` §5):
//!
//! ```text
//!   1. structural parse        (no allocation, no crypto)
//!   2. session id matches
//!   3. replay pre-check        (cheap rejection of obvious floods)
//!   4. AEAD open               ← the only authoritative check
//!   5. commit the counter      ← only ever after step 4 succeeds
//! ```
//!
//! Step 5 is not an optimisation detail. Committing a counter before authentication would let
//! an off-path attacker advance the window with forged packets and cause genuine traffic to be
//! rejected.

use aegis_proto::{
    make_counter, Flags, Header, PacketType, ReplayWindow, HEADER_LEN, TAG_LEN,
};

use crate::aead::{AeadAlgorithm, SessionKey};
use crate::handshake::SplitKeys;
use crate::{CryptoError, Result};

/// Counters observed for one key generation.
#[derive(Debug)]
struct RecvEpoch {
    number: u32,
    key: SessionKey,
    replay: ReplayWindow,
}

/// Running counters for a session. Cheap to copy; reported to the UI once per second.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionStats {
    /// Packets sealed.
    pub tx_packets: u64,
    /// Plaintext bytes sealed.
    pub tx_bytes: u64,
    /// Packets opened successfully.
    pub rx_packets: u64,
    /// Plaintext bytes opened.
    pub rx_bytes: u64,
    /// Packets that failed authentication. A non-zero value on a healthy network means
    /// someone is injecting.
    pub rx_auth_failures: u64,
    /// Packets rejected by the replay window.
    pub rx_replays: u64,
    /// Packets addressed to a different session, or otherwise unusable before crypto.
    pub rx_malformed: u64,
}

/// An established ATP/1 session.
#[derive(Debug)]
pub struct TransportSession {
    session_id: u32,
    algorithm: AeadAlgorithm,

    send_key: SessionKey,
    send_epoch: u32,
    send_shard: u8,
    send_seq: u64,

    recv: RecvEpoch,
    /// Kept alive briefly after a rekey so packets already in flight still decrypt.
    recv_prev: Option<RecvEpoch>,

    stats: SessionStats,
}

impl TransportSession {
    /// Build a session from a completed handshake.
    #[must_use]
    pub fn new(session_id: u32, algorithm: AeadAlgorithm, keys: SplitKeys) -> Self {
        Self::with_shard(session_id, algorithm, keys, 0)
    }

    /// As [`TransportSession::new`], but for a sender that owns one shard of the counter
    /// space.
    ///
    /// Multi-threaded sealing gives each worker its own shard so their counters can never
    /// collide. The space is reserved in the wire format from day one precisely so that
    /// adding workers later is not a protocol change (`docs/05-tunnel-protocol.md` §2).
    #[must_use]
    pub fn with_shard(
        session_id: u32,
        algorithm: AeadAlgorithm,
        keys: SplitKeys,
        send_shard: u8,
    ) -> Self {
        Self {
            session_id,
            algorithm,
            send_key: SessionKey::new(algorithm, &keys.send),
            send_epoch: 0,
            send_shard,
            send_seq: 0,
            recv: RecvEpoch {
                number: 0,
                key: SessionKey::new(algorithm, &keys.recv),
                replay: ReplayWindow::new(),
            },
            recv_prev: None,
            stats: SessionStats::default(),
        }
    }

    /// This session's identifier, as it appears in every header.
    #[must_use]
    pub const fn session_id(&self) -> u32 {
        self.session_id
    }

    /// The negotiated AEAD.
    #[must_use]
    pub const fn algorithm(&self) -> AeadAlgorithm {
        self.algorithm
    }

    /// Current send-side key generation.
    #[must_use]
    pub const fn send_epoch(&self) -> u32 {
        self.send_epoch
    }

    /// Packets sealed under the current send epoch.
    #[must_use]
    pub const fn packets_sent_this_epoch(&self) -> u64 {
        self.send_seq
    }

    /// A snapshot of the counters.
    #[must_use]
    pub const fn stats(&self) -> SessionStats {
        self.stats
    }

    /// Total bytes a sealed packet occupies on the wire for a given payload size.
    #[must_use]
    pub const fn wire_len(payload_len: usize) -> usize {
        HEADER_LEN + payload_len + TAG_LEN
    }

    /// Seal one packet into `out`, returning its wire length.
    ///
    /// `out` must be at least `wire_len(plaintext.len())` bytes. Nothing is allocated.
    ///
    /// # Errors
    /// * [`CryptoError::BufferTooSmall`] if `out` cannot hold the result.
    /// * [`CryptoError::CounterExhausted`] when this shard's counter space is used up, which
    ///   is the caller's signal to rekey before sending anything further. It is a hard error
    ///   rather than a wrap, because wrapping would reuse a nonce.
    pub fn seal(&mut self, ptype: PacketType, plaintext: &[u8], out: &mut [u8]) -> Result<usize> {
        debug_assert!(ptype.is_sealed(), "handshake packets are not sealed with transport keys");

        let need = Self::wire_len(plaintext.len());
        if out.len() < need {
            return Err(CryptoError::BufferTooSmall { need, got: out.len() });
        }

        let counter =
            make_counter(self.send_shard, self.send_seq).ok_or(CryptoError::CounterExhausted)?;

        let mut flags = Flags::empty();
        if self.send_epoch % 2 == 1 {
            flags = flags.with(Flags::KEY_EPOCH_ODD);
        }
        let header = Header::new(ptype, self.session_id, counter, flags);

        let (hdr_buf, body) = out.split_at_mut(HEADER_LEN);
        hdr_buf.copy_from_slice(&header.encode());
        body[..plaintext.len()].copy_from_slice(plaintext);

        // The header is the associated data. That is what makes it safe to send in the clear:
        // flipping any bit of it breaks authentication.
        let sealed = self.send_key.seal(
            self.send_epoch,
            counter,
            hdr_buf,
            body,
            plaintext.len(),
        )?;

        self.send_seq += 1;
        self.stats.tx_packets += 1;
        self.stats.tx_bytes += plaintext.len() as u64;
        Ok(HEADER_LEN + sealed)
    }

    /// Open one packet in place, returning its header and the plaintext.
    ///
    /// # Errors
    /// * [`CryptoError::Proto`] — structurally invalid, rejected before any crypto.
    /// * [`CryptoError::Authentication`] — forged, tampered, or for another session.
    /// * [`CryptoError::Replay`] — a duplicate or a counter behind the window.
    ///
    /// Every one of these means the same thing to the caller: **drop the packet and send
    /// nothing.** Distinguishing them on the wire would build an oracle.
    pub fn open<'a>(&mut self, wire: &'a mut [u8]) -> Result<(Header, &'a [u8])> {
        // Destructured so the borrow checker can see that the chosen key generation and the
        // statistics counters are disjoint fields.
        let Self { session_id, recv, recv_prev, stats, .. } = self;
        let session_id = *session_id;

        let header = match Header::decode(wire) {
            Ok((h, _)) => h,
            Err(e) => {
                stats.rx_malformed += 1;
                return Err(e.into());
            }
        };

        if header.session_id != session_id || !header.ptype.is_sealed() {
            stats.rx_malformed += 1;
            return Err(CryptoError::Authentication);
        }

        // Pick the key generation by epoch parity. Two generations are live at once during a
        // rekey, never three, so a single bit distinguishes them.
        let want_odd = header.flags.key_epoch_is_odd();
        let epoch: &mut RecvEpoch = if (recv.number % 2 == 1) == want_odd {
            recv
        } else if let Some(prev) =
            recv_prev.as_mut().filter(|p| (p.number % 2 == 1) == want_odd)
        {
            prev
        } else {
            stats.rx_auth_failures += 1;
            return Err(CryptoError::Authentication);
        };

        if !epoch.replay.precheck(header.counter) {
            stats.rx_replays += 1;
            return Err(CryptoError::Replay(aegis_proto::ReplayError::TooOld {
                counter: header.counter,
                highest: epoch.replay.highest().unwrap_or(0),
            }));
        }

        let (hdr_buf, body) = wire.split_at_mut(HEADER_LEN);
        let plaintext_len = match epoch.key.open(epoch.number, header.counter, hdr_buf, body) {
            Ok(n) => n,
            Err(e) => {
                stats.rx_auth_failures += 1;
                return Err(e);
            }
        };

        // Authenticated. Only now may the counter advance the window.
        if let Err(e) = epoch.replay.commit(header.counter) {
            stats.rx_replays += 1;
            return Err(CryptoError::Replay(e));
        }

        stats.rx_packets += 1;
        stats.rx_bytes += plaintext_len as u64;
        Ok((header, &body[..plaintext_len]))
    }

    /// Install a new key generation after a rekey handshake.
    ///
    /// The previous receive key stays usable until [`TransportSession::retire_previous_epoch`]
    /// so packets already in flight are not lost. The send side switches immediately.
    pub fn rekey(&mut self, keys: SplitKeys) {
        let new_epoch = self.recv.number.wrapping_add(1);

        let old = std::mem::replace(
            &mut self.recv,
            RecvEpoch {
                number: new_epoch,
                key: SessionKey::new(self.algorithm, &keys.recv),
                replay: ReplayWindow::new(),
            },
        );
        self.recv_prev = Some(old);

        self.send_key = SessionKey::new(self.algorithm, &keys.send);
        self.send_epoch = self.send_epoch.wrapping_add(1);
        self.send_seq = 0;
    }

    /// Drop the previous key generation. Call after roughly two round trips.
    pub fn retire_previous_epoch(&mut self) {
        self.recv_prev = None;
    }

    /// Whether a rekey is due.
    ///
    /// Triggered by whichever limit is reached first. The counter limit is the one that must
    /// never be missed: exhausting it would otherwise force nonce reuse.
    #[must_use]
    pub fn needs_rekey(&self, max_packets: u64, max_bytes: u64) -> bool {
        self.send_seq >= max_packets
            || self.stats.tx_bytes >= max_bytes
            || self.send_seq >= aegis_proto::COUNTER_MAX_PER_SHARD / 2
    }
}

/// The sealing half of a split session.
///
/// Owns the send key, epoch and counter. Nothing here is touched by the receive path, so a
/// sender thread and a receiver thread share no state and never contend — which is the whole
/// reason for splitting (`docs/03-windows-client.md` §6).
#[derive(Debug)]
pub struct TxHalf {
    session_id: u32,
    key: SessionKey,
    epoch: u32,
    shard: u8,
    seq: u64,
    packets: u64,
    bytes: u64,
}

impl TxHalf {
    /// Seal one packet. See [`TransportSession::seal`].
    ///
    /// # Errors
    /// [`CryptoError::BufferTooSmall`] or [`CryptoError::CounterExhausted`].
    pub fn seal(&mut self, ptype: PacketType, plaintext: &[u8], out: &mut [u8]) -> Result<usize> {
        let need = TransportSession::wire_len(plaintext.len());
        if out.len() < need {
            return Err(CryptoError::BufferTooSmall { need, got: out.len() });
        }
        let counter = make_counter(self.shard, self.seq).ok_or(CryptoError::CounterExhausted)?;

        let mut flags = Flags::empty();
        if self.epoch % 2 == 1 {
            flags = flags.with(Flags::KEY_EPOCH_ODD);
        }
        let header = Header::new(ptype, self.session_id, counter, flags);

        let (hdr_buf, body) = out.split_at_mut(HEADER_LEN);
        hdr_buf.copy_from_slice(&header.encode());
        body[..plaintext.len()].copy_from_slice(plaintext);
        let sealed = self.key.seal(self.epoch, counter, hdr_buf, body, plaintext.len())?;

        self.seq += 1;
        self.packets += 1;
        self.bytes += plaintext.len() as u64;
        Ok(HEADER_LEN + sealed)
    }

    /// Packets and plaintext bytes sealed so far.
    #[must_use]
    pub const fn counters(&self) -> (u64, u64) {
        (self.packets, self.bytes)
    }

    /// Whether a rekey is due on the send side.
    #[must_use]
    pub fn needs_rekey(&self, max_packets: u64, max_bytes: u64) -> bool {
        self.seq >= max_packets
            || self.bytes >= max_bytes
            || self.seq >= aegis_proto::COUNTER_MAX_PER_SHARD / 2
    }
}

/// The opening half of a split session.
#[derive(Debug)]
pub struct RxHalf {
    session_id: u32,
    recv: RecvEpoch,
    recv_prev: Option<RecvEpoch>,
    packets: u64,
    bytes: u64,
    auth_failures: u64,
    replays: u64,
    malformed: u64,
}

impl RxHalf {
    /// Open one packet. See [`TransportSession::open`].
    ///
    /// # Errors
    /// [`CryptoError::Proto`], [`CryptoError::Authentication`] or [`CryptoError::Replay`] —
    /// all of which mean the same thing to the caller: drop it and send nothing.
    pub fn open<'a>(&mut self, wire: &'a mut [u8]) -> Result<(Header, &'a [u8])> {
        let header = match Header::decode(wire) {
            Ok((h, _)) => h,
            Err(e) => {
                self.malformed += 1;
                return Err(e.into());
            }
        };

        if header.session_id != self.session_id || !header.ptype.is_sealed() {
            self.malformed += 1;
            return Err(CryptoError::Authentication);
        }

        let want_odd = header.flags.key_epoch_is_odd();
        let epoch: &mut RecvEpoch = if (self.recv.number % 2 == 1) == want_odd {
            &mut self.recv
        } else if let Some(prev) =
            self.recv_prev.as_mut().filter(|p| (p.number % 2 == 1) == want_odd)
        {
            prev
        } else {
            self.auth_failures += 1;
            return Err(CryptoError::Authentication);
        };

        if !epoch.replay.precheck(header.counter) {
            self.replays += 1;
            return Err(CryptoError::Replay(aegis_proto::ReplayError::TooOld {
                counter: header.counter,
                highest: epoch.replay.highest().unwrap_or(0),
            }));
        }

        let (hdr_buf, body) = wire.split_at_mut(HEADER_LEN);
        let plaintext_len = match epoch.key.open(epoch.number, header.counter, hdr_buf, body) {
            Ok(n) => n,
            Err(e) => {
                self.auth_failures += 1;
                return Err(e);
            }
        };
        if let Err(e) = epoch.replay.commit(header.counter) {
            self.replays += 1;
            return Err(CryptoError::Replay(e));
        }

        self.packets += 1;
        self.bytes += plaintext_len as u64;
        Ok((header, &body[..plaintext_len]))
    }

    /// Packets opened, bytes opened, and packets refused.
    #[must_use]
    pub const fn counters(&self) -> (u64, u64, u64) {
        (self.packets, self.bytes, self.auth_failures + self.replays + self.malformed)
    }
}

impl TransportSession {
    /// Split into independent sending and receiving halves.
    ///
    /// The two share no state, so the client's two packet pumps — OS→tunnel and tunnel→OS —
    /// run without a lock between them. Rekeying a split session is a Phase 6 concern: it
    /// needs a rendezvous between the halves, and until then a session is re-established
    /// rather than rotated in place.
    #[must_use]
    pub fn split(self) -> (TxHalf, RxHalf) {
        (
            TxHalf {
                session_id: self.session_id,
                key: self.send_key,
                epoch: self.send_epoch,
                shard: self.send_shard,
                seq: self.send_seq,
                packets: self.stats.tx_packets,
                bytes: self.stats.tx_bytes,
            },
            RxHalf {
                session_id: self.session_id,
                recv: self.recv,
                recv_prev: self.recv_prev,
                packets: self.stats.rx_packets,
                bytes: self.stats.rx_bytes,
                auth_failures: self.stats.rx_auth_failures,
                replays: self.stats.rx_replays,
                malformed: self.stats.rx_malformed,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::{Initiator, Responder, INIT_OVERHEAD, PROLOGUE, RESP_OVERHEAD};
    use crate::identity::StaticKeypair;

    const SESSION_ID: u32 = 0x1234_5678;

    /// Run a real handshake between two fresh identities and return both sides' keys.
    /// No hand-made key material appears anywhere in these tests.
    fn handshake_keys() -> (SplitKeys, SplitKeys) {
        let device = StaticKeypair::generate().unwrap();
        let node = StaticKeypair::generate().unwrap();
        let mut i = Initiator::new(&device.secret, &node.public, PROLOGUE).unwrap();
        let mut r = Responder::new(&node.secret, PROLOGUE).unwrap();

        let mut m1 = vec![0u8; INIT_OVERHEAD];
        let n = i.write_init(b"", &mut m1).unwrap();
        r.read_init(&m1[..n], &mut [0u8; 64]).unwrap();
        let mut m2 = vec![0u8; RESP_OVERHEAD];
        let n = r.write_response(b"", &mut m2).unwrap();
        i.read_response(&m2[..n], &mut [0u8; 64]).unwrap();

        (i.split().unwrap(), r.split().unwrap())
    }

    /// A connected client/node session pair.
    fn pair(algo: AeadAlgorithm) -> (TransportSession, TransportSession) {
        let (ik, rk) = handshake_keys();
        (
            TransportSession::new(SESSION_ID, algo, ik),
            TransportSession::new(SESSION_ID, algo, rk),
        )
    }

    fn send(from: &mut TransportSession, payload: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; TransportSession::wire_len(payload.len())];
        let n = from.seal(PacketType::Data, payload, &mut buf).unwrap();
        buf.truncate(n);
        buf
    }

    #[test]
    fn packets_flow_in_both_directions() {
        for algo in [AeadAlgorithm::ChaCha20Poly1305, AeadAlgorithm::Aes256Gcm] {
            let (mut client, mut node) = pair(algo);

            let mut wire = send(&mut client, b"inner ip packet");
            let (h, pt) = node.open(&mut wire).unwrap();
            assert_eq!(pt, b"inner ip packet");
            assert_eq!(h.ptype, PacketType::Data);
            assert_eq!(h.session_id, 0x1234_5678);
            assert_eq!(h.counter, 0);

            let mut wire = send(&mut node, b"reply packet");
            let (_, pt) = client.open(&mut wire).unwrap();
            assert_eq!(pt, b"reply packet");
        }
    }

    #[test]
    fn counters_increase_and_are_reflected_in_stats() {
        let (mut client, mut node) = pair(AeadAlgorithm::ChaCha20Poly1305);
        for expected in 0..100u64 {
            let mut wire = send(&mut client, b"x");
            let (h, _) = node.open(&mut wire).unwrap();
            assert_eq!(h.counter, expected);
        }
        assert_eq!(client.stats().tx_packets, 100);
        assert_eq!(node.stats().rx_packets, 100);
        assert_eq!(node.stats().rx_bytes, 100);
    }

    #[test]
    fn a_replayed_packet_is_rejected() {
        let (mut client, mut node) = pair(AeadAlgorithm::ChaCha20Poly1305);
        let wire = send(&mut client, b"once");

        let mut first = wire.clone();
        node.open(&mut first).unwrap();

        let mut second = wire;
        assert!(matches!(node.open(&mut second), Err(CryptoError::Replay(_))));
        assert_eq!(node.stats().rx_replays, 1);
    }

    #[test]
    fn out_of_order_delivery_is_accepted() {
        let (mut client, mut node) = pair(AeadAlgorithm::ChaCha20Poly1305);
        let packets: Vec<Vec<u8>> = (0..8).map(|_| send(&mut client, b"y")).collect();

        // Deliver reversed — ordinary on a multi-queue path.
        for mut p in packets.into_iter().rev() {
            node.open(&mut p).expect("reordered packets must still be accepted");
        }
        assert_eq!(node.stats().rx_packets, 8);
    }

    #[test]
    fn a_packet_for_another_session_is_rejected() {
        let (mut client, _) = pair(AeadAlgorithm::ChaCha20Poly1305);
        let (_, mut other_node) = pair(AeadAlgorithm::ChaCha20Poly1305);
        let mut wire = send(&mut client, b"z");
        // Same session id, unrelated keys.
        assert_eq!(other_node.open(&mut wire), Err(CryptoError::Authentication));
        assert_eq!(other_node.stats().rx_auth_failures, 1);
    }

    #[test]
    fn tampering_anywhere_is_rejected() {
        let algo = AeadAlgorithm::ChaCha20Poly1305;
        let (ik, rk) = handshake_keys();
        let mut client = TransportSession::new(SESSION_ID, algo, ik);
        let wire = send(&mut client, b"payload here");

        // Every byte is covered: the header because it is the associated data, the body and
        // tag because they are the AEAD's own input. A fresh receiver per iteration keeps the
        // replay window from confounding the result.
        for i in 0..wire.len() {
            let mut copy = wire.clone();
            copy[i] ^= 0x01;
            let mut node = TransportSession::new(SESSION_ID, algo, rk.clone());
            assert!(
                node.open(&mut copy).is_err(),
                "flipping byte {i} must invalidate the packet"
            );
        }

        // ...and the untouched packet still opens, so the loop above is not passing vacuously.
        let mut untouched = wire;
        let mut node = TransportSession::new(SESSION_ID, algo, rk);
        assert!(node.open(&mut untouched).is_ok());
    }

    #[test]
    fn rekey_switches_keys_and_keeps_in_flight_packets_readable() {
        let (mut client, mut node) = pair(AeadAlgorithm::ChaCha20Poly1305);

        // One packet is already in flight when the rekey happens.
        let mut in_flight = send(&mut client, b"before rekey");

        let (ik2, rk2) = handshake_keys();
        client.rekey(ik2);
        node.rekey(rk2);

        assert_eq!(client.send_epoch(), 1);
        assert_eq!(client.packets_sent_this_epoch(), 0, "counters restart each epoch");

        // The old packet still opens, under the retained previous epoch.
        let (h, pt) = node.open(&mut in_flight).unwrap();
        assert!(!h.flags.key_epoch_is_odd());
        assert_eq!(pt, b"before rekey");

        // And new traffic works under the new epoch.
        let mut fresh = send(&mut client, b"after rekey");
        let (h, pt) = node.open(&mut fresh).unwrap();
        assert!(h.flags.key_epoch_is_odd(), "epoch parity must flip");
        assert_eq!(pt, b"after rekey");

        // Once retired, the old generation is gone for good.
        node.retire_previous_epoch();
        let mut late = send(&mut client, b"x");
        assert!(node.open(&mut late).is_ok());
    }

    #[test]
    fn counters_restart_per_epoch_without_nonce_reuse() {
        // Counter 0 appears in both epochs; the nonce differs because the epoch is part of it.
        let (mut client, _) = pair(AeadAlgorithm::ChaCha20Poly1305);
        let first = send(&mut client, b"same plaintext");

        let (ik2, _) = handshake_keys();
        client.rekey(ik2);

        let second = send(&mut client, b"same plaintext");
        assert_eq!(first.len(), second.len());
        assert_ne!(
            first[HEADER_LEN..],
            second[HEADER_LEN..],
            "identical plaintext at the same counter must not produce identical ciphertext"
        );
    }

    #[test]
    fn oversize_output_buffer_is_reported() {
        let (mut client, _) = pair(AeadAlgorithm::ChaCha20Poly1305);
        let mut small = [0u8; 8];
        assert!(matches!(
            client.seal(PacketType::Data, b"too big for this", &mut small),
            Err(CryptoError::BufferTooSmall { .. })
        ));
    }

    #[test]
    fn keepalives_are_authenticated_too() {
        let (mut client, mut node) = pair(AeadAlgorithm::ChaCha20Poly1305);
        let mut buf = vec![0u8; TransportSession::wire_len(0)];
        let n = client.seal(PacketType::Keepalive, b"", &mut buf).unwrap();
        buf.truncate(n);

        let replay = buf.clone();
        let (h, pt) = node.open(&mut buf).unwrap();
        assert_eq!(h.ptype, PacketType::Keepalive);
        assert!(pt.is_empty());

        // A captured keepalive must not be replayable to keep a dead session alive.
        let mut again = replay;
        assert!(matches!(node.open(&mut again), Err(CryptoError::Replay(_))));
    }

    #[test]
    fn rekey_threshold_is_reported_before_the_counter_runs_out() {
        let (client, _) = pair(AeadAlgorithm::ChaCha20Poly1305);
        assert!(!client.needs_rekey(1000, 1 << 30));
        assert!(client.needs_rekey(0, u64::MAX), "packet limit trips it");
        assert!(client.needs_rekey(u64::MAX, 0), "byte limit trips it");
    }

    #[test]
    fn split_halves_behave_like_the_whole_session() {
        let algo = AeadAlgorithm::ChaCha20Poly1305;
        let (ik, rk) = handshake_keys();
        let (mut tx, _) = TransportSession::new(SESSION_ID, algo, ik).split();
        let (_, mut rx) = TransportSession::new(SESSION_ID, algo, rk).split();

        for i in 0..64u64 {
            let payload = format!("packet {i}");
            let mut buf = vec![0u8; TransportSession::wire_len(payload.len())];
            let n = tx.seal(PacketType::Data, payload.as_bytes(), &mut buf).unwrap();
            let (h, pt) = rx.open(&mut buf[..n]).unwrap();
            assert_eq!(h.counter, i, "the split half must keep counting");
            assert_eq!(pt, payload.as_bytes());
        }
        assert_eq!(tx.counters().0, 64);
        assert_eq!(rx.counters().0, 64);
        assert_eq!(rx.counters().2, 0, "nothing was refused");
    }

    #[test]
    fn a_split_receiver_still_refuses_replays_and_forgeries() {
        let algo = AeadAlgorithm::ChaCha20Poly1305;
        let (ik, rk) = handshake_keys();
        let (mut tx, _) = TransportSession::new(SESSION_ID, algo, ik).split();
        let (_, mut rx) = TransportSession::new(SESSION_ID, algo, rk).split();

        let mut buf = vec![0u8; TransportSession::wire_len(4)];
        let n = tx.seal(PacketType::Data, b"once", &mut buf).unwrap();
        let captured = buf[..n].to_vec();

        rx.open(&mut buf[..n]).unwrap();
        let mut again = captured.clone();
        assert!(matches!(rx.open(&mut again), Err(CryptoError::Replay(_))));

        let mut forged = captured;
        *forged.last_mut().unwrap() ^= 0xFF;
        assert_eq!(rx.open(&mut forged), Err(CryptoError::Authentication));
        assert_eq!(rx.counters().2, 2);
    }

    #[test]
    fn wire_length_is_exact() {
        let (mut client, _) = pair(AeadAlgorithm::ChaCha20Poly1305);
        for len in [0usize, 1, 64, 1380] {
            let payload = vec![0u8; len];
            let mut buf = vec![0u8; TransportSession::wire_len(len)];
            let n = client.seal(PacketType::Data, &payload, &mut buf).unwrap();
            assert_eq!(n, TransportSession::wire_len(len));
            assert_eq!(n, HEADER_LEN + len + TAG_LEN);
        }
    }
}
