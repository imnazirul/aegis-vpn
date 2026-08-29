//! The client side of an ATP/1 session.
//!
//! Deliberately platform-independent: it owns a UDP socket and a [`TransportSession`] and
//! knows nothing about adapters, routes or firewalls. That is what lets the whole client
//! protocol stack be tested against a real node on any machine, and it keeps the
//! Windows-specific parts ([`crate::dataplane`], [`crate::netcfg`], the kill switch) free of
//! protocol logic.
//!
//! ```text
//!   supervisor
//!       │  connect()
//!       ▼
//!   Tunnel ──send_inner()──▶ seal ──▶ UDP ──▶ node
//!          ◀─recv_inner()─── open ◀── UDP ◀── node
//! ```

use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aegis_crypto::aead::{cpu_has_aes_hardware, AeadAlgorithm};
use aegis_crypto::cookie::{mac1, mac1_key, MAC_LEN};
use aegis_crypto::handshake::{Initiator, INIT_OVERHEAD, PROLOGUE};
use aegis_crypto::identity::{StaticKeypair, StaticPublicKey};
use aegis_crypto::{CryptoError, TransportSession};
use aegis_proto::version::{FeatureBits, ProtoVersion};
use aegis_proto::{
    ClientHello, Flags, Header, PacketType, ProtoError, ServerHello, HEADER_LEN, MAX_PACKET_LEN,
};

/// Everything needed to open a tunnel.
#[derive(Debug, Clone)]
pub struct TunnelConfig {
    /// The node's UDP address.
    pub node_addr: SocketAddr,
    /// The node's static public key, pinned from the signed catalogue. A handshake that does
    /// not complete against this key means an impostor, not a retryable error.
    pub node_public: StaticPublicKey,
    /// This device's identity.
    pub device: StaticKeypair,
    /// A previously held tunnel address, so a reconnect keeps its number.
    pub requested_v4: Option<Ipv4Addr>,
    /// Opaque connection token from the control plane. Empty until Phase 9.
    pub token: Vec<u8>,
    /// How long to wait for a handshake response before retrying.
    pub handshake_timeout: Duration,
    /// How many handshake attempts before giving up.
    pub handshake_attempts: u32,
}

impl TunnelConfig {
    /// A configuration with sensible timeouts.
    #[must_use]
    pub fn new(
        node_addr: SocketAddr,
        node_public: StaticPublicKey,
        device: StaticKeypair,
    ) -> Self {
        Self {
            node_addr,
            node_public,
            device,
            requested_v4: None,
            token: Vec::new(),
            handshake_timeout: Duration::from_secs(3),
            handshake_attempts: 4,
        }
    }
}

/// What the node granted us.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelParams {
    /// Session identifier.
    pub session_id: u32,
    /// Our tunnel address.
    pub assigned_v4: Ipv4Addr,
    /// Prefix length to configure.
    pub prefix_len: u8,
    /// The tunnel gateway.
    pub gateway_v4: Ipv4Addr,
    /// Resolvers to install.
    pub dns: Vec<Ipv4Addr>,
    /// Inner MTU to configure on the adapter.
    pub mtu: u16,
    /// Keepalive interval.
    pub keepalive: Duration,
    /// The AEAD in use.
    pub aead: AeadAlgorithm,
    /// Features both peers agreed on.
    pub features: FeatureBits,
}

/// Failures opening or running a tunnel.
#[derive(Debug)]
#[non_exhaustive]
pub enum TunnelError {
    /// Socket failure.
    Io(io::Error),
    /// Cryptographic failure.
    Crypto(CryptoError),
    /// Malformed protocol bytes.
    Proto(ProtoError),
    /// The node did not answer within the configured attempts.
    ///
    /// Distinct from [`TunnelError::Impostor`] on purpose: this one is worth retrying against
    /// another node, that one never is.
    Timeout,
    /// The peer could not complete the handshake against the pinned node key.
    ///
    /// **Do not retry silently.** Either the catalogue is wrong or something is impersonating
    /// the node; both must reach the user.
    Impostor,
    /// The node's parameters were unusable.
    BadParameters(String),
}

impl std::fmt::Display for TunnelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Crypto(e) => write!(f, "{e}"),
            Self::Proto(e) => write!(f, "{e}"),
            Self::Timeout => f.write_str("no response from the node"),
            Self::Impostor => {
                f.write_str("the peer does not hold the node's private key — refusing to connect")
            }
            Self::BadParameters(m) => write!(f, "unusable session parameters: {m}"),
        }
    }
}

impl std::error::Error for TunnelError {}

impl From<io::Error> for TunnelError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<CryptoError> for TunnelError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}
impl From<ProtoError> for TunnelError {
    fn from(e: ProtoError) -> Self {
        Self::Proto(e)
    }
}

/// An established client session.
#[derive(Debug)]
pub struct Tunnel {
    socket: UdpSocket,
    session: TransportSession,
    params: TunnelParams,
    last_sent: Instant,
    scratch: Vec<u8>,
}

impl Tunnel {
    /// Perform the handshake and return a live tunnel.
    ///
    /// # Errors
    /// See [`TunnelError`]. A [`TunnelError::Impostor`] must be surfaced to the user rather
    /// than retried.
    pub fn connect(cfg: &TunnelConfig) -> Result<Self, TunnelError> {
        let socket = UdpSocket::bind(if cfg.node_addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })?;
        socket.connect(cfg.node_addr)?;
        socket.set_read_timeout(Some(cfg.handshake_timeout))?;

        let has_aes = cpu_has_aes_hardware();
        let mut features = FeatureBits::all_implemented();
        if has_aes {
            features = FeatureBits(features.0 | FeatureBits::AES_HARDWARE);
        }

        let hello = ClientHello {
            proto_versions: ProtoVersion::IMPLEMENTED.iter().map(|v| v.0).collect(),
            aead_prefs: if has_aes {
                vec![AeadAlgorithm::Aes256Gcm.as_u8(), AeadAlgorithm::ChaCha20Poly1305.as_u8()]
            } else {
                vec![AeadAlgorithm::ChaCha20Poly1305.as_u8()]
            },
            features: features.0,
            requested_v4: cfg.requested_v4,
            client_time: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            token: cfg.token.clone(),
        }
        .encode();

        let mac_key = mac1_key(&cfg.node_public);
        let mut buf = vec![0u8; MAX_PACKET_LEN];
        let mut authentic_reply_seen = false;

        for attempt in 0..cfg.handshake_attempts.max(1) {
            // A fresh initiator per attempt: Noise state is single-use, and reusing the same
            // ephemeral across retries would weaken the handshake.
            let mut initiator = Initiator::new(&cfg.device.secret, &cfg.node_public, PROLOGUE)?;

            let mut wire = vec![0u8; HEADER_LEN + hello.len() + INIT_OVERHEAD + MAC_LEN];
            Header::new(PacketType::HandshakeInit, 0, 0, Flags::empty()).encode_into(&mut wire)?;
            let written = initiator.write_init(&hello, &mut wire[HEADER_LEN..])?;
            let end = HEADER_LEN + written;
            let tag = mac1(&mac_key, &wire[..end]);
            wire[end..end + MAC_LEN].copy_from_slice(&tag);
            wire.truncate(end + MAC_LEN);

            socket.send(&wire)?;

            match socket.recv(&mut buf) {
                Ok(n) => {
                    match Self::finish(&socket, &mut initiator, &buf[..n]) {
                        Ok(tunnel) => return Ok(tunnel),
                        // A reply we cannot authenticate is not a lost packet. Note it and let
                        // the loop finish so the caller learns "impostor", not "timeout".
                        Err(TunnelError::Impostor) => authentic_reply_seen = true,
                        Err(e) => return Err(e),
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                // Windows reports a previous send's ICMP port-unreachable on the next receive.
                // It means nobody is listening, which is worth another try, not a hard error.
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
                Err(e) => return Err(e.into()),
            }

            // Linear backoff; the supervisor applies the longer exponential schedule between
            // whole connection attempts (docs/02-packet-flows.md §4).
            if attempt + 1 < cfg.handshake_attempts {
                std::thread::sleep(Duration::from_millis(200) * (attempt + 1));
            }
        }

        Err(if authentic_reply_seen { TunnelError::Impostor } else { TunnelError::Timeout })
    }

    fn finish(
        socket: &UdpSocket,
        initiator: &mut Initiator,
        datagram: &[u8],
    ) -> Result<Self, TunnelError> {
        let (header, body) = Header::decode(datagram)?;
        if header.ptype != PacketType::HandshakeResp {
            return Err(TunnelError::Impostor);
        }

        let mut payload = [0u8; 1024];
        let len = initiator
            .read_response(body, &mut payload)
            .map_err(|_| TunnelError::Impostor)?;
        let sh = ServerHello::decode(&payload[..len])?;

        let aead = AeadAlgorithm::from_u8(sh.aead)?;
        if sh.mtu < 576 || usize::from(sh.mtu) > aegis_proto::MAX_INNER_LEN {
            return Err(TunnelError::BadParameters(format!("mtu {} is out of range", sh.mtu)));
        }
        if sh.assigned_v4.is_unspecified() || sh.assigned_v4.is_broadcast() {
            return Err(TunnelError::BadParameters(format!(
                "{} is not a usable tunnel address",
                sh.assigned_v4
            )));
        }

        let params = TunnelParams {
            session_id: sh.session_id,
            assigned_v4: sh.assigned_v4,
            prefix_len: sh.prefix_len,
            gateway_v4: sh.gateway_v4,
            dns: sh.dns,
            mtu: sh.mtu,
            keepalive: Duration::from_secs(u64::from(sh.keepalive_secs.max(1))),
            aead,
            features: FeatureBits(sh.features),
        };

        Ok(Self {
            socket: socket.try_clone()?,
            session: TransportSession::new(sh.session_id, aead, initiator.split()?),
            params,
            last_sent: Instant::now(),
            scratch: vec![0u8; MAX_PACKET_LEN],
        })
    }

    /// The parameters the node granted.
    #[must_use]
    pub const fn params(&self) -> &TunnelParams {
        &self.params
    }

    /// Session counters.
    #[must_use]
    pub fn stats(&self) -> aegis_crypto::transport::SessionStats {
        self.session.stats()
    }

    /// Set how long [`Tunnel::recv_inner`] blocks.
    ///
    /// # Errors
    /// Propagates the socket error.
    pub fn set_read_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        self.socket.set_read_timeout(t)
    }

    /// Seal and send one inner IP packet.
    ///
    /// # Errors
    /// [`TunnelError::Crypto`] if the counter space is exhausted (rekey first), or
    /// [`TunnelError::Io`] on a socket failure.
    pub fn send_inner(&mut self, pkt: &[u8]) -> Result<(), TunnelError> {
        let n = self.session.seal(PacketType::Data, pkt, &mut self.scratch)?;
        self.socket.send(&self.scratch[..n])?;
        self.last_sent = Instant::now();
        Ok(())
    }

    /// Receive and open one packet, classifying what came out.
    ///
    /// A data packet's payload is copied into `buf`; a control message is returned owned.
    /// [`Inbound::Nothing`] covers everything handled internally or dropped — a keepalive, a
    /// forgery, a replay. The caller loops rather than treating it as an error, because on a
    /// hostile network drops are routine.
    ///
    /// # Errors
    /// [`TunnelError::Io`] on socket failure, including a read timeout.
    pub fn recv(&mut self, buf: &mut [u8]) -> Result<Inbound, TunnelError> {
        let mut wire = [0u8; MAX_PACKET_LEN];
        let n = self.socket.recv(&mut wire)?;

        let Ok((header, plaintext)) = self.session.open(&mut wire[..n]) else {
            return Ok(Inbound::Nothing);
        };
        match header.ptype {
            PacketType::Data if plaintext.len() <= buf.len() => {
                buf[..plaintext.len()].copy_from_slice(plaintext);
                Ok(Inbound::Data(plaintext.len()))
            }
            // Control messages are rare and small, so owning one costs nothing and keeps the
            // borrow of the receive buffer from leaking into the caller.
            PacketType::Control => Ok(Inbound::Control(plaintext.to_vec())),
            _ => Ok(Inbound::Nothing),
        }
    }

    /// Receive one inner IP packet, ignoring anything else.
    ///
    /// Control messages seen by this method are **discarded**. A caller that manages forwarded
    /// ports must use [`Tunnel::recv`], or split the tunnel and use [`TunnelRx::recv`].
    ///
    /// # Errors
    /// [`TunnelError::Io`], including a read timeout.
    pub fn recv_inner(&mut self, buf: &mut [u8]) -> Result<Option<usize>, TunnelError> {
        match self.recv(buf)? {
            Inbound::Data(n) => Ok(Some(n)),
            Inbound::Control(_) | Inbound::Nothing => Ok(None),
        }
    }

    /// Send a keepalive if the session has been quiet for its interval.
    ///
    /// Returns whether one was sent. Keepalives are ordinary sealed packets, so they consume a
    /// counter and are covered by the replay window — a captured one cannot be replayed to
    /// hold a dead session open.
    ///
    /// # Errors
    /// [`TunnelError::Crypto`] or [`TunnelError::Io`].
    pub fn keepalive_if_due(&mut self, now: Instant) -> Result<bool, TunnelError> {
        if now.duration_since(self.last_sent) < self.params.keepalive {
            return Ok(false);
        }
        self.send_keepalive()?;
        Ok(true)
    }

    /// Send a keepalive now, regardless of the schedule.
    ///
    /// Used after a network change to re-establish the NAT binding on the new path without
    /// waiting out the interval, and by a client whose traffic is inbound-only: until the node
    /// has seen one authenticated packet it treats the session as unconfirmed and sends
    /// nothing to it, so a device that only receives — one serving a forwarded port — must
    /// announce itself first.
    ///
    /// # Errors
    /// [`TunnelError::Crypto`] or [`TunnelError::Io`].
    pub fn send_keepalive(&mut self) -> Result<(), TunnelError> {
        let n = self.session.seal(PacketType::Keepalive, &[], &mut self.scratch)?;
        self.socket.send(&self.scratch[..n])?;
        self.last_sent = Instant::now();
        Ok(())
    }

    /// Send a control message over the whole tunnel.
    ///
    /// # Errors
    /// [`TunnelError::Crypto`] or [`TunnelError::Io`].
    pub fn send_control(&mut self, message: &[u8]) -> Result<(), TunnelError> {
        let n = self.session.seal(PacketType::Control, message, &mut self.scratch)?;
        self.socket.send(&self.scratch[..n])?;
        self.last_sent = Instant::now();
        Ok(())
    }

    /// Tell the node we are going away, so it releases the session immediately instead of
    /// waiting out the grace period.
    ///
    /// Best-effort: a failure here changes nothing the caller can act on.
    pub fn disconnect(&mut self) {
        if let Ok(n) = self.session.seal(PacketType::Disconnect, &[], &mut self.scratch) {
            let _ = self.socket.send(&self.scratch[..n]);
        }
    }

    /// Clone the underlying socket so a reader and a writer thread can share the tunnel.
    ///
    /// # Errors
    /// Propagates the socket error.
    pub fn try_clone_socket(&self) -> io::Result<UdpSocket> {
        self.socket.try_clone()
    }

    /// Split into a sender and a receiver that share no state.
    ///
    /// This is what lets the two packet pumps — OS→tunnel and tunnel→OS — run on separate
    /// threads without a lock between them. A mutex here would put every packet in one
    /// direction behind a blocking receive in the other.
    ///
    /// # Errors
    /// Propagates the socket-duplication error.
    pub fn into_halves(self) -> io::Result<(TunnelTx, TunnelRx)> {
        let rx_socket = self.socket.try_clone()?;
        let (tx, rx) = self.session.split();
        Ok((
            TunnelTx {
                socket: self.socket,
                tx,
                scratch: vec![0u8; MAX_PACKET_LEN],
                last_sent: self.last_sent,
                keepalive: self.params.keepalive,
            },
            TunnelRx { socket: rx_socket, rx },
        ))
    }
}

/// What arrived on the tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inbound {
    /// An inner IP packet, occupying the first `usize` bytes of the caller's buffer.
    Data(usize),
    /// A control message (`aegis_control`).
    Control(Vec<u8>),
    /// Handled internally, or discarded. Not an error.
    Nothing,
}

/// The sending half of a split tunnel.
#[derive(Debug)]
pub struct TunnelTx {
    socket: UdpSocket,
    tx: aegis_crypto::transport::TxHalf,
    scratch: Vec<u8>,
    last_sent: Instant,
    keepalive: Duration,
}

impl TunnelTx {
    /// Seal and send one inner IP packet.
    ///
    /// # Errors
    /// [`TunnelError::Crypto`] or [`TunnelError::Io`].
    pub fn send_inner(&mut self, pkt: &[u8]) -> Result<(), TunnelError> {
        let n = self.tx.seal(PacketType::Data, pkt, &mut self.scratch)?;
        self.socket.send(&self.scratch[..n])?;
        self.last_sent = Instant::now();
        Ok(())
    }

    /// Send a keepalive now.
    ///
    /// # Errors
    /// [`TunnelError::Crypto`] or [`TunnelError::Io`].
    pub fn send_keepalive(&mut self) -> Result<(), TunnelError> {
        let n = self.tx.seal(PacketType::Keepalive, &[], &mut self.scratch)?;
        self.socket.send(&self.scratch[..n])?;
        self.last_sent = Instant::now();
        Ok(())
    }

    /// Send a control message.
    ///
    /// Control travels inside the same authenticated session as the user's traffic, which is
    /// what keeps port forwarding from needing a second networking system
    /// (`docs/07-port-forwarding.md` §21).
    ///
    /// # Errors
    /// [`TunnelError::Crypto`] or [`TunnelError::Io`].
    pub fn send_control(&mut self, message: &[u8]) -> Result<(), TunnelError> {
        let n = self.tx.seal(PacketType::Control, message, &mut self.scratch)?;
        self.socket.send(&self.scratch[..n])?;
        self.last_sent = Instant::now();
        Ok(())
    }

    /// Send a keepalive only if the interval has elapsed.
    ///
    /// # Errors
    /// [`TunnelError::Crypto`] or [`TunnelError::Io`].
    pub fn keepalive_if_due(&mut self, now: Instant) -> Result<bool, TunnelError> {
        if now.duration_since(self.last_sent) < self.keepalive {
            return Ok(false);
        }
        self.send_keepalive()?;
        Ok(true)
    }

    /// Best-effort teardown notice so the node frees the session at once.
    pub fn disconnect(&mut self) {
        if let Ok(n) = self.tx.seal(PacketType::Disconnect, &[], &mut self.scratch) {
            let _ = self.socket.send(&self.scratch[..n]);
        }
    }

    /// Packets and bytes sent.
    #[must_use]
    pub fn counters(&self) -> (u64, u64) {
        self.tx.counters()
    }
}

/// The receiving half of a split tunnel.
#[derive(Debug)]
pub struct TunnelRx {
    socket: UdpSocket,
    rx: aegis_crypto::transport::RxHalf,
}

impl TunnelRx {
    /// Set how long [`TunnelRx::recv_inner`] blocks.
    ///
    /// # Errors
    /// Propagates the socket error.
    pub fn set_read_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        self.socket.set_read_timeout(t)
    }

    /// Receive and classify one packet.
    ///
    /// [`Inbound::Nothing`] covers everything handled internally or discarded — a keepalive, a
    /// forgery, a replay. On a hostile network those are routine, so the caller loops rather
    /// than treating them as failures.
    ///
    /// # Errors
    /// [`TunnelError::Io`], including a read timeout.
    pub fn recv(&mut self, buf: &mut [u8]) -> Result<Inbound, TunnelError> {
        let mut wire = [0u8; MAX_PACKET_LEN];
        let n = self.socket.recv(&mut wire)?;

        let Ok((header, plaintext)) = self.rx.open(&mut wire[..n]) else {
            return Ok(Inbound::Nothing);
        };
        match header.ptype {
            PacketType::Data if plaintext.len() <= buf.len() => {
                buf[..plaintext.len()].copy_from_slice(plaintext);
                Ok(Inbound::Data(plaintext.len()))
            }
            // Control messages are rare and small, so owning one costs nothing and keeps the
            // borrow of the receive buffer from leaking into the caller.
            PacketType::Control => Ok(Inbound::Control(plaintext.to_vec())),
            _ => Ok(Inbound::Nothing),
        }
    }

    /// Receive one inner IP packet, ignoring anything else.
    ///
    /// # Errors
    /// [`TunnelError::Io`], including a read timeout.
    pub fn recv_inner(&mut self, buf: &mut [u8]) -> Result<Option<usize>, TunnelError> {
        match self.recv(buf)? {
            Inbound::Data(n) => Ok(Some(n)),
            Inbound::Control(_) | Inbound::Nothing => Ok(None),
        }
    }

    /// Packets received, bytes received, and packets refused.
    #[must_use]
    pub fn counters(&self) -> (u64, u64, u64) {
        self.rx.counters()
    }
}
