//! The node's packet state machine.
//!
//! Deliberately free of sockets and threads: [`Node::handle_datagram`] takes bytes and returns
//! a decision. That makes every branch — including the ones that only happen under attack —
//! reachable from an ordinary unit test, and it lets the same logic sit behind a blocking
//! socket loop, an `io_uring` loop, or a test harness without changing.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use aegis_crypto::aead::{cpu_has_aes_hardware, AeadAlgorithm};
use aegis_crypto::cookie::{mac1_key, verify_mac1, MAC_LEN};
use aegis_crypto::handshake::{Responder, PROLOGUE, RESP_OVERHEAD};
use aegis_crypto::identity::StaticKeypair;
use aegis_crypto::{CryptoError, TransportSession};
use aegis_proto::inner::InnerPacket;
use aegis_proto::version::{negotiate, FeatureBits, ProtoVersion};
use aegis_proto::{ClientHello, Flags, Header, PacketType, ServerHello, HEADER_LEN};

use crate::pool::{Ipv4Pool, PoolError};
use crate::session::{Session, SessionState, SessionTable};

/// Why a datagram was discarded. Every variant is a metric the node exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// Not parseable as ATP/1, or a packet type a node never receives.
    Malformed,
    /// Failed the cheap `mac1` pre-filter — rejected before any curve arithmetic.
    BadMac1,
    /// No live session with that identifier.
    UnknownSession,
    /// The Noise handshake or its payload was rejected.
    HandshakeFailed,
    /// The AEAD rejected it: forged, tampered, or for another session.
    AuthFailed,
    /// Refused by the anti-replay window.
    Replay,
    /// The inner source address was not the one leased to this session.
    ///
    /// This is one client trying to impersonate another, not a mistake.
    SpoofedSource,
    /// No tunnel address available.
    PoolExhausted,
    /// The node is at its session limit.
    AtCapacity,
    /// No protocol version in common.
    VersionMismatch,
}

/// What the caller should do with the contents of `out`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// `out` holds a datagram to send back to the sender's address.
    Reply,
    /// `out` holds an inner IP packet to write to the TUN device.
    DeliverInner {
        /// The session it came from.
        session: u32,
    },
    /// Handled; nothing to send, nothing to forward.
    Handled,
    /// Discarded. **Send nothing** — a reply here would be an oracle.
    Drop(DropReason),
}

/// Static configuration for a node.
#[derive(Debug, Clone)]
pub struct NodeConfig {
    /// The tunnel-side gateway address, which clients route through.
    pub gateway_v4: Ipv4Addr,
    /// First and last assignable tunnel addresses.
    pub pool_first: Ipv4Addr,
    /// Last assignable tunnel address, inclusive.
    pub pool_last: Ipv4Addr,
    /// Prefix length clients configure on their interface.
    pub client_prefix_len: u8,
    /// Resolvers advertised to clients.
    pub dns: Vec<Ipv4Addr>,
    /// Inner MTU advertised to clients.
    pub mtu: u16,
    /// Keepalive interval advertised to clients.
    pub keepalive_secs: u8,
    /// How long a released address stays unusable by another device.
    pub address_quarantine: Duration,
    /// Quiet time after which a session is marked idle.
    pub idle_after: Duration,
    /// Further quiet time before an idle session is dropped.
    pub session_grace: Duration,
    /// Hard cap on concurrent sessions.
    pub max_sessions: usize,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            gateway_v4: Ipv4Addr::new(10, 99, 0, 1),
            pool_first: Ipv4Addr::new(10, 99, 1, 0),
            pool_last: Ipv4Addr::new(10, 99, 255, 254),
            client_prefix_len: 32,
            dns: vec![Ipv4Addr::new(10, 99, 0, 53)],
            mtu: aegis_proto::DEFAULT_INNER_MTU,
            keepalive_secs: 15,
            address_quarantine: Duration::from_secs(300),
            idle_after: Duration::from_secs(25),
            session_grace: Duration::from_secs(180),
            max_sessions: 4096,
        }
    }
}

/// Counters exported to Prometheus (`docs/04-vpn-server.md` §9).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NodeStats {
    /// Handshakes that produced a session.
    pub handshakes_ok: u64,
    /// Data packets accepted and forwarded to the TUN device.
    pub rx_forwarded: u64,
    /// Packets sealed and sent to clients.
    pub tx_sealed: u64,
    /// Datagrams dropped, by reason.
    pub dropped_malformed: u64,
    /// Dropped by the `mac1` pre-filter.
    pub dropped_bad_mac1: u64,
    /// Dropped for referencing no live session.
    pub dropped_unknown_session: u64,
    /// Dropped by the AEAD.
    pub dropped_auth: u64,
    /// Dropped by the replay window.
    pub dropped_replay: u64,
    /// Dropped for an inner source address the session does not own.
    pub dropped_spoofed: u64,
    /// Handshakes refused for lack of resources.
    pub refused_capacity: u64,
    /// Sessions that moved to a new peer address.
    pub path_migrations: u64,
}

/// An edge node.
#[derive(Debug)]
pub struct Node {
    cfg: NodeConfig,
    keys: StaticKeypair,
    mac1_key: [u8; 32],
    has_aes_hw: bool,
    sessions: SessionTable,
    pool: Ipv4Pool,
    stats: NodeStats,
}

impl Node {
    /// Build a node.
    ///
    /// # Errors
    /// [`CryptoError::Rng`] if the system RNG fails while seeding session identifiers.
    pub fn new(cfg: NodeConfig, keys: StaticKeypair) -> Result<Self, CryptoError> {
        let mac1_key = mac1_key(&keys.public);
        let pool = Ipv4Pool::new(cfg.pool_first, cfg.pool_last, cfg.address_quarantine);
        Ok(Self {
            cfg,
            keys,
            mac1_key,
            has_aes_hw: cpu_has_aes_hardware(),
            sessions: SessionTable::new(aegis_crypto::random_u32()?),
            pool,
            stats: NodeStats::default(),
        })
    }

    /// This node's public key — what clients pin via the signed catalogue.
    #[must_use]
    pub fn public_key(&self) -> &aegis_crypto::StaticPublicKey {
        &self.keys.public
    }

    /// A snapshot of the counters.
    #[must_use]
    pub const fn stats(&self) -> NodeStats {
        self.stats
    }

    /// Live session count.
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// The address leased to a device, if it has one.
    #[must_use]
    pub fn address_of(&self, device: &[u8; 32]) -> Option<Ipv4Addr> {
        self.sessions.get_by_device(device).map(|s| s.assigned_v4)
    }

    /// Process one datagram received from `from`.
    ///
    /// `datagram` is decrypted in place. `out` is cleared and filled according to the
    /// returned [`Outcome`].
    pub fn handle_datagram(
        &mut self,
        from: SocketAddr,
        datagram: &mut [u8],
        out: &mut Vec<u8>,
        now: Instant,
    ) -> Outcome {
        out.clear();

        let Ok((header, _)) = Header::decode(datagram) else {
            self.stats.dropped_malformed += 1;
            return Outcome::Drop(DropReason::Malformed);
        };

        match header.ptype {
            PacketType::HandshakeInit => self.handle_handshake(from, datagram, out, now),
            // A node is never the responder's peer for these; receiving one means the sender
            // is confused or probing.
            PacketType::HandshakeResp | PacketType::CookieReply => {
                self.stats.dropped_malformed += 1;
                Outcome::Drop(DropReason::Malformed)
            }
            _ => self.handle_transport(from, header, datagram, out, now),
        }
    }

    fn handle_handshake(
        &mut self,
        from: SocketAddr,
        datagram: &mut [u8],
        out: &mut Vec<u8>,
        now: Instant,
    ) -> Outcome {
        let Self { cfg, keys, mac1_key, has_aes_hw, sessions, pool, stats } = self;

        // ── the cheap pre-filter, before any asymmetric work ─────────────────────────────
        if datagram.len() < HEADER_LEN + MAC_LEN {
            stats.dropped_malformed += 1;
            return Outcome::Drop(DropReason::Malformed);
        }
        let split = datagram.len() - MAC_LEN;
        let tag: [u8; MAC_LEN] = datagram[split..].try_into().expect("sized above");
        if !verify_mac1(mac1_key, &datagram[..split], &tag) {
            stats.dropped_bad_mac1 += 1;
            return Outcome::Drop(DropReason::BadMac1);
        }

        // ── Noise ─────────────────────────────────────────────────────────────────────────
        let Ok(mut responder) = Responder::new(&keys.secret, PROLOGUE) else {
            stats.dropped_malformed += 1;
            return Outcome::Drop(DropReason::HandshakeFailed);
        };
        let mut hello_buf = [0u8; 1024];
        let Ok(len) = responder.read_init(&datagram[HEADER_LEN..split], &mut hello_buf) else {
            return Outcome::Drop(DropReason::HandshakeFailed);
        };
        let (Ok(hello), Some(device_key)) =
            (ClientHello::decode(&hello_buf[..len]), responder.remote_static())
        else {
            return Outcome::Drop(DropReason::HandshakeFailed);
        };
        let device = *device_key.as_bytes();

        // ── negotiation ───────────────────────────────────────────────────────────────────
        let client_versions: Vec<ProtoVersion> =
            hello.proto_versions.iter().copied().map(ProtoVersion).collect();
        let Some(version) = negotiate(ProtoVersion::IMPLEMENTED, &client_versions) else {
            return Outcome::Drop(DropReason::VersionMismatch);
        };
        let client_wants_aes = hello.aead_prefs.contains(&AeadAlgorithm::Aes256Gcm.as_u8());
        let aead = AeadAlgorithm::negotiate(*has_aes_hw, client_wants_aes);
        let features =
            FeatureBits(hello.features).intersect(FeatureBits::all_implemented());

        // ── resources ─────────────────────────────────────────────────────────────────────
        let reconnecting = sessions.get_by_device(&device).is_some();
        if !reconnecting && sessions.len() >= cfg.max_sessions {
            stats.refused_capacity += 1;
            return Outcome::Drop(DropReason::AtCapacity);
        }
        let assigned_v4 = match pool.acquire(device, hello.requested_v4, now) {
            Ok(a) => a,
            // A requested address that belongs to someone else is not fatal: fall back to any
            // free address rather than refusing the connection.
            Err(PoolError::InUse(_) | PoolError::OutOfRange(_)) => {
                match pool.acquire(device, None, now) {
                    Ok(a) => a,
                    Err(_) => {
                        stats.refused_capacity += 1;
                        return Outcome::Drop(DropReason::PoolExhausted);
                    }
                }
            }
            Err(PoolError::Exhausted) => {
                stats.refused_capacity += 1;
                return Outcome::Drop(DropReason::PoolExhausted);
            }
        };

        let session_id = sessions.allocate_id();
        let server_hello = ServerHello {
            proto_version: version.0,
            aead: aead.as_u8(),
            features: features.0,
            session_id,
            assigned_v4,
            prefix_len: cfg.client_prefix_len,
            gateway_v4: cfg.gateway_v4,
            dns: cfg.dns.clone(),
            mtu: cfg.mtu,
            keepalive_secs: cfg.keepalive_secs,
        }
        .encode();

        out.resize(HEADER_LEN + server_hello.len() + RESP_OVERHEAD, 0);
        if Header::new(PacketType::HandshakeResp, session_id, 0, Flags::empty())
            .encode_into(out)
            .is_err()
        {
            return Outcome::Drop(DropReason::HandshakeFailed);
        }
        let Ok(written) = responder.write_response(&server_hello, &mut out[HEADER_LEN..]) else {
            return Outcome::Drop(DropReason::HandshakeFailed);
        };
        out.truncate(HEADER_LEN + written);

        let Ok(split_keys) = responder.split() else {
            return Outcome::Drop(DropReason::HandshakeFailed);
        };

        sessions.insert(Session {
            id: session_id,
            device,
            assigned_v4,
            transport: TransportSession::new(session_id, aead, split_keys),
            path: from,
            last_seen: now,
            // Pending until the first authenticated data packet: the node sends nothing
            // unsolicited to an address that has not proven it can receive.
            state: SessionState::Pending,
        });

        stats.handshakes_ok += 1;
        Outcome::Reply
    }

    fn handle_transport(
        &mut self,
        from: SocketAddr,
        header: Header,
        datagram: &mut [u8],
        out: &mut Vec<u8>,
        now: Instant,
    ) -> Outcome {
        let Self { sessions, pool, stats, .. } = self;

        let Some(session) = sessions.get_mut(header.session_id) else {
            stats.dropped_unknown_session += 1;
            return Outcome::Drop(DropReason::UnknownSession);
        };

        let (opened_header, plaintext) = match session.transport.open(datagram) {
            Ok(v) => v,
            Err(CryptoError::Replay(_)) => {
                stats.dropped_replay += 1;
                return Outcome::Drop(DropReason::Replay);
            }
            Err(_) => {
                stats.dropped_auth += 1;
                return Outcome::Drop(DropReason::AuthFailed);
            }
        };

        // Everything below runs only on an authenticated, non-replayed packet.

        // Path migration. Moving the peer address here is safe because the packet just passed
        // both the AEAD and the replay window: an off-path attacker can produce neither, and a
        // captured packet cannot be re-used. PATH_CHALLENGE (docs/05 §9) hardens this further
        // against an on-path attacker who can delay traffic; it lands with Phase 6.
        if session.path != from {
            session.path = from;
            stats.path_migrations += 1;
        }
        session.touch(now);

        match opened_header.ptype {
            PacketType::Data => {
                // Anti-spoofing: a client may only send from the address leased to it.
                // Without this, any client could impersonate any other.
                let Some(parsed) = InnerPacket::parse(plaintext) else {
                    stats.dropped_malformed += 1;
                    return Outcome::Drop(DropReason::Malformed);
                };
                if !parsed.source_is(session.assigned_v4.into()) {
                    stats.dropped_spoofed += 1;
                    return Outcome::Drop(DropReason::SpoofedSource);
                }
                out.extend_from_slice(plaintext);
                stats.rx_forwarded += 1;
                Outcome::DeliverInner { session: opened_header.session_id }
            }
            PacketType::Disconnect => {
                let device = session.device;
                sessions.remove(opened_header.session_id);
                pool.release(&device, now);
                Outcome::Handled
            }
            // Keepalives, control messages and rekey are accepted and counted; the control
            // channel itself is Phase 7 (docs/07-port-forwarding.md §11).
            _ => Outcome::Handled,
        }
    }

    /// Seal an inner packet that came off the TUN device for whichever session owns its
    /// destination address.
    ///
    /// Returns the address to send to, or `None` if there is no live, confirmed session for
    /// that address — in which case the packet is dropped rather than queued. Queueing would
    /// add latency spikes and unbounded memory for a client that may never come back.
    pub fn seal_for_client(&mut self, inner: &[u8], out: &mut Vec<u8>) -> Option<SocketAddr> {
        out.clear();
        let parsed = InnerPacket::parse(inner)?;
        let std::net::IpAddr::V4(dst) = parsed.dst else {
            return None; // IPv6 arrives with Phase 4
        };

        let session = self.sessions.get_mut_by_ip(dst)?;
        if !session.is_confirmed() {
            return None;
        }

        out.resize(TransportSession::wire_len(inner.len()), 0);
        let n = session.transport.seal(PacketType::Data, inner, out).ok()?;
        out.truncate(n);
        self.stats.tx_sealed += 1;
        Some(session.path)
    }

    /// Expire quiet sessions and return their addresses to quarantine.
    ///
    /// Returns the number of sessions dropped.
    pub fn housekeep(&mut self, now: Instant) -> usize {
        let expired = self.sessions.reap(now, self.cfg.idle_after, self.cfg.session_grace);
        for s in &expired {
            self.pool.release(&s.device, now);
        }
        self.pool.sweep(now);
        expired.len()
    }
}
