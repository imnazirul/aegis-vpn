//! The node's packet state machine.
//!
//! Deliberately free of sockets and threads: [`Node::handle_datagram`] takes bytes and returns
//! a decision. That makes every branch — including the ones that only happen under attack —
//! reachable from an ordinary unit test, and it lets the same logic sit behind a blocking
//! socket loop, an `io_uring` loop, or a test harness without changing.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aegis_crypto::aead::{cpu_has_aes_hardware, AeadAlgorithm};
use aegis_crypto::cookie::{mac1_key, verify_mac1, MAC_LEN};
use aegis_crypto::handshake::{Responder, PROLOGUE, RESP_OVERHEAD};
use aegis_crypto::identity::StaticKeypair;
use aegis_crypto::{CryptoError, TransportSession};
use aegis_proto::inner::InnerPacket;
use aegis_proto::version::{negotiate, FeatureBits, ProtoVersion};
use aegis_proto::{ClientHello, Flags, Header, PacketType, ServerHello, HEADER_LEN};

use crate::control::{Authority, UsageReport, Verdict};
use crate::nat::NatRule;
use crate::pool::{Ipv4Pool, PoolError};
use crate::portfwd::{ForwardPolicy, ForwardRegistry};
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
    /// The control plane says this device may not connect — blocked, out of quota, or not
    /// enrolled to any account.
    NotAuthorized,
    /// Nothing is known about this device yet and a lookup has been started.
    ///
    /// Distinct from [`DropReason::NotAuthorized`] because it is not a refusal: the client's
    /// next attempt, a second or two later, will find a warm cache. Counting the two together
    /// would make a healthy first connection look like an attack.
    AuthorityPending,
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
    /// What port forwarding this node offers.
    pub forwarding: ForwardPolicy,
    /// The public address forwarded ports are published on, for display in the client.
    pub public_ip: Option<String>,
    /// Whether the node can actually carry forwarded traffic yet.
    ///
    /// Reserving a port is useful on its own — it is yours, and nobody else can take it — but
    /// a client must not tell the user a port is open when the datapath to carry it does not
    /// exist. This flag is what keeps that honest.
    pub forwarding_traffic_ready: bool,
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
            forwarding: ForwardPolicy::default(),
            public_ip: None,
            forwarding_traffic_ready: false,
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
    /// Handshakes the control plane refused.
    pub refused_unauthorized: u64,
    /// Handshakes dropped while waiting for a first answer about that device.
    pub pending_authorization: u64,
    /// Sessions torn down because their authorization was withdrawn.
    pub revoked: u64,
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
    forwards: ForwardRegistry,
    stats: NodeStats,
    /// Who may connect. `None` runs the node standalone, with the device key as the account —
    /// which is what it did before accounts existed, and what `--no-control` still does.
    authority: Option<Arc<Authority>>,
}

impl Node {
    /// Build a node.
    ///
    /// # Errors
    /// [`CryptoError::Rng`] if the system RNG fails while seeding session identifiers.
    pub fn new(cfg: NodeConfig, keys: StaticKeypair) -> Result<Self, CryptoError> {
        let mac1_key = mac1_key(&keys.public);
        let pool = Ipv4Pool::new(cfg.pool_first, cfg.pool_last, cfg.address_quarantine);
        let forwards = ForwardRegistry::new(
            cfg.forwarding.clone(),
            cfg.public_ip.clone(),
            cfg.forwarding_traffic_ready,
        );
        Ok(Self {
            cfg,
            keys,
            mac1_key,
            has_aes_hw: cpu_has_aes_hardware(),
            sessions: SessionTable::new(aegis_crypto::random_u32()?),
            pool,
            forwards,
            stats: NodeStats::default(),
            authority: None,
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

    /// How many forwarded ports are reserved across all devices.
    #[must_use]
    pub fn forward_count(&self) -> usize {
        self.forwards.len()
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
        let Self { cfg, keys, mac1_key, has_aes_hw, sessions, pool, stats, authority, .. } = self;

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

        // ── authorization ─────────────────────────────────────────────────────────────────
        //
        // Placed here on purpose: after Noise has proved the device holds this key, and before
        // an address is taken from the pool or a session id is allocated. A refused handshake
        // must cost us nothing that a successful one would have consumed, or refusing becomes
        // its own denial of service.
        if let Some(authority) = authority.as_ref() {
            match authority.verdict(&device, false) {
                Verdict::Allow => {}
                Verdict::Deny { .. } => {
                    stats.refused_unauthorized += 1;
                    return Outcome::Drop(DropReason::NotAuthorized);
                }
                Verdict::Unknown => {
                    // Fail closed, but leave a note. The lookup happens on another thread and
                    // the client's own handshake retry — a second or so later — finds the
                    // answer waiting.
                    authority.request(device);
                    stats.pending_authorization += 1;
                    return Outcome::Drop(DropReason::AuthorityPending);
                }
            }
        }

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
            bytes_up: 0,
            bytes_down: 0,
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
        let Self { sessions, pool, forwards, stats, .. } = self;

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
                session.bytes_up += plaintext.len() as u64;
                stats.rx_forwarded += 1;
                Outcome::DeliverInner { session: opened_header.session_id }
            }
            PacketType::Disconnect => {
                let device = session.device;
                sessions.remove(opened_header.session_id);
                pool.release(&device, now);
                Outcome::Handled
            }
            PacketType::Control => {
                use aegis_control::ControlMessage;
                let Some(reply) = handle_control(forwards, &session.device, plaintext, now) else {
                    return Outcome::Handled;
                };
                let Ok(bytes) = aegis_control::encode(&ControlMessage::Response(reply)) else {
                    stats.dropped_malformed += 1;
                    return Outcome::Handled;
                };
                out.resize(TransportSession::wire_len(bytes.len()), 0);
                match session.transport.seal(PacketType::Control, &bytes, out) {
                    Ok(n) => {
                        out.truncate(n);
                        Outcome::Reply
                    }
                    Err(_) => {
                        out.clear();
                        Outcome::Handled
                    }
                }
            }
            // Keepalives and rekey are accepted and counted.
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
        session.bytes_down += inner.len() as u64;
        self.stats.tx_sealed += 1;
        Some(session.path)
    }

    /// The forwarding registry, for the node binary's status output.
    #[must_use]
    pub fn forwards(&self) -> &ForwardRegistry {
        &self.forwards
    }

    /// Every NAT rule the kernel should hold right now.
    ///
    /// This is where the two halves of a forwarded port meet: the registry says the port is
    /// reserved and switched on, and the session table says where its owner currently is. A
    /// forward whose owner is offline — or whose session has not yet proved it can receive —
    /// yields nothing, so the port is *closed* rather than pointed at whatever device holds
    /// that tunnel address next. Getting that wrong would deliver one user's inbound traffic
    /// to another, which is the single worst thing port forwarding can do.
    ///
    /// A set rather than a list: the reconciler works by difference, and duplicate rules for
    /// one `(protocol, port)` cannot exist because the registry guarantees one owner.
    #[must_use]
    pub fn desired_nat(&self) -> std::collections::BTreeSet<NatRule> {
        self.forwards
            .active_v4_rules()
            .into_iter()
            .filter_map(|(device, proto, public_port)| {
                let session = self.sessions.get_by_device(&device)?;
                // Pending sessions have not yet sent an authenticated packet from their
                // current address, and the node sends nothing unsolicited to an address that
                // has not proved it can receive.
                if !session.is_confirmed() {
                    return None;
                }
                Some(NatRule { proto, public_port, client_v4: session.assigned_v4 })
            })
            .collect()
    }

    /// Tell clients whether forwarded traffic can actually flow.
    ///
    /// Driven by the NAT reconciler's health. A reserved port is worth having on its own, but
    /// a client must never show it as open while the datapath that would carry it is broken.
    pub fn set_forwarding_ready(&mut self, ready: bool) {
        self.forwards.set_traffic_ready(ready);
    }

    /// Attach a control plane. Called once, before the listener starts.
    pub fn set_authority(&mut self, authority: Arc<Authority>) {
        self.authority = Some(authority);
    }

    /// The control plane, if there is one.
    #[must_use]
    pub fn authority(&self) -> Option<&Arc<Authority>> {
        self.authority.as_ref()
    }

    /// Every device with traffic to report, resetting the counters as it goes.
    ///
    /// Taking and resetting in one step is what makes a report a *delta*. If it merely read the
    /// counters, a failed request would be reported again next time and the traffic counted
    /// twice — and double-counting somebody's bandwidth is worse than losing a little of it.
    pub fn take_usage(&mut self) -> Vec<UsageReport> {
        let mut out = Vec::new();
        for session in self.sessions.iter_mut() {
            if session.bytes_up == 0 && session.bytes_down == 0 {
                continue;
            }
            out.push(UsageReport {
                public_key: crate::control::device_hex(&session.device),
                bytes_up: std::mem::take(&mut session.bytes_up),
                bytes_down: std::mem::take(&mut session.bytes_down),
            });
        }
        out
    }

    /// Drop the session belonging to `device`, if it has one.
    ///
    /// Returns whether anything was there. Used when authorization is withdrawn mid-session:
    /// blocking somebody has to end the tunnel they are already using, not merely stop the next
    /// one.
    pub fn revoke(&mut self, device: &crate::pool::DeviceId, now: Instant) -> bool {
        let Some(id) = self.sessions.get_by_device(device).map(|s| s.id) else { return false };
        self.sessions.remove(id);
        self.pool.release(device, now);
        self.stats.revoked += 1;
        true
    }

    /// Drop every live session the control plane no longer allows.
    ///
    /// Returns what was revoked and why, for the log. This is the step that makes blocking
    /// somebody mean something for a tunnel that is *already running* — without it, a block
    /// would only stop the next handshake, and a connected client could keep going for as long
    /// as it liked.
    ///
    /// Sessions are judged as established, so a control plane that is merely unreachable does
    /// not tear down the platform; see `control::Authority`.
    pub fn enforce(&mut self, now: Instant) -> Vec<(crate::pool::DeviceId, String)> {
        let Some(authority) = self.authority.clone() else { return Vec::new() };

        let doomed: Vec<(crate::pool::DeviceId, String)> = self
            .sessions
            .iter_mut()
            .filter_map(|s| match authority.verdict(&s.device, true) {
                Verdict::Deny { reason, .. } => Some((s.device, reason)),
                Verdict::Allow | Verdict::Unknown => None,
            })
            .collect();

        for (device, _) in &doomed {
            self.revoke(device, now);
        }
        doomed
    }

    /// The devices with a live session, for the periodic authorization refresh.
    #[must_use]
    pub fn live_devices(&mut self) -> Vec<crate::pool::DeviceId> {
        self.sessions.iter_mut().map(|s| s.device).collect()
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
        self.forwards.sweep(now);
        expired.len()
    }
}

/// Act on one control message from an authenticated device.
///
/// The device key is the identity: every operation is scoped to the device that sent it, so a
/// request naming another device's forward is answered `NotFound` rather than refused, and
/// cannot be used to discover that the forward exists (`aegis_control` module docs).
fn handle_control(
    forwards: &mut ForwardRegistry,
    device: &crate::pool::DeviceId,
    plaintext: &[u8],
    now: Instant,
) -> Option<aegis_control::Response> {
    use aegis_control::{ControlMessage, Request, Response};

    // Authenticated bytes are still not trusted bytes: a malformed message is dropped, not
    // answered, so a peer cannot use the error path as an oracle.
    let ControlMessage::Request(request) = aegis_control::decode(plaintext).ok()? else {
        return None;
    };

    let (request_id, error) = match request {
        Request::CreateForward { request_id, public_port, protocol, ip_layer } => (
            request_id,
            forwards.create(*device, public_port, protocol, ip_layer, now).err(),
        ),
        Request::DeleteForward { request_id, id } => {
            (request_id, forwards.delete(device, id, now).err())
        }
        Request::SetForwardEnabled { request_id, id, enabled } => {
            (request_id, forwards.set_enabled(device, id, enabled).err())
        }
        Request::ListForwards { request_id } => (request_id, None),
        // `Request` is `#[non_exhaustive]`: a newer client may send something this node does
        // not implement. Dropping it silently is right — answering would mean guessing.
        _ => return None,
    };

    Some(Response::Ack {
        request_id,
        error,
        generation: forwards.generation(),
        forwards: forwards.list(device),
    })
}
