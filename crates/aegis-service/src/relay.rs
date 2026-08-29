//! Local delivery for forwarded ports.
//!
//! Inbound traffic arrives out of the tunnel addressed to this machine's tunnel address on the
//! reserved public port. Something then has to put it in front of the user's application. There
//! are only two honest ways to do that, and this client offers both because neither is right
//! for every case (`docs/07-port-forwarding.md` §7):
//!
//! * **Direct** — nothing in this module runs. The packet is written to the adapter and
//!   Windows delivers it to whatever is listening on the tunnel address at that port. The
//!   application sees the Internet peer's real address. It only works if the application is
//!   willing to listen on the tunnel address (or `0.0.0.0`) on exactly that port.
//!
//! * **Relay** — what this module does. The service listens on the tunnel address and proxies
//!   to any local target, including `127.0.0.1`, including a different port, including another
//!   machine on the LAN. The cost is that the application sees the connection coming from the
//!   tunnel address rather than from the real peer.
//!
//! Relaying is not an implementation shortcut; it is the only way to reach an application bound
//! to loopback. A packet whose destination is `127.0.0.1` cannot simply be injected into the
//! adapter — Windows discards loopback-destined packets that arrive on a real interface, as
//! every other operating system does — so "just rewrite the destination" is not available.
//!
//! # What this module refuses to do
//!
//! It will not deliver to a public address. A forward pointed at one would turn the user's
//! machine into an open relay reachable from the Internet, laundering traffic through their
//! connection. Names are re-checked *after* resolution, every time a connection arrives,
//! because a name that resolved to `192.168.1.10` this morning can resolve to anything now.

use std::collections::HashMap;
use std::io;
use std::net::{
    IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, ToSocketAddrs, UdpSocket,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use aegis_control::{ForwardId, WireProtocol};

/// Concurrent connections one forward may carry.
///
/// A forwarded port is reachable by anyone on the Internet, so this is the bound that stops a
/// stranger from exhausting the machine's descriptors with a connect flood.
pub const MAX_CONNS_PER_FORWARD: usize = 64;

/// Concurrent UDP flows one forward may carry.
pub const MAX_UDP_FLOWS: usize = 128;

/// How long a UDP flow with no traffic in either direction is kept.
pub const UDP_FLOW_IDLE: Duration = Duration::from_secs(90);

/// How long to wait for the local application to accept a connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How often a blocked accept/read wakes to check whether it should stop.
const POLL: Duration = Duration::from_millis(200);

/// One listener to run.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RelaySpec {
    /// The forward this serves, for reporting.
    pub id: ForwardId,
    /// TCP or UDP. A `TcpUdp` forward produces two specs.
    pub proto: WireProtocol,
    /// Where to listen: the tunnel address and the reserved public port.
    ///
    /// Never `0.0.0.0`. Binding the wildcard would publish the user's forwarded port on their
    /// home LAN as well as through the tunnel, which is not what they asked for.
    pub bind: SocketAddrV4,
    /// Local host to deliver to.
    pub target_host: String,
    /// Local port to deliver to.
    pub target_port: u16,
}

/// Whether a relay is carrying traffic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayHealth {
    /// Listening and ready.
    Listening,
    /// The listener could not be created; the reason is for the user, not the log.
    Failed(String),
}

/// A running listener.
struct Relay {
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Relay {
    fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Starts and stops relays so the running set matches what the user configured.
#[derive(Default)]
pub struct RelayManager {
    running: HashMap<RelaySpec, Relay>,
    health: HashMap<(ForwardId, WireProtocol), RelayHealth>,
}

impl std::fmt::Debug for RelayManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayManager").field("running", &self.running.len()).finish()
    }
}

impl RelayManager {
    /// Nothing running.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How many listeners are up.
    #[must_use]
    pub fn len(&self) -> usize {
        self.running.len()
    }

    /// Whether nothing is running.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.running.is_empty()
    }

    /// How a forward's listeners are doing.
    ///
    /// A `TcpUdp` forward has two, and the worst answer wins: telling the user a port is fine
    /// when half of it failed to bind is how someone spends an evening debugging their game
    /// server instead of playing it.
    #[must_use]
    pub fn health(&self, id: ForwardId) -> Option<RelayHealth> {
        let mut seen = None;
        for proto in [WireProtocol::Tcp, WireProtocol::Udp] {
            match self.health.get(&(id, proto)) {
                Some(RelayHealth::Failed(why)) => return Some(RelayHealth::Failed(why.clone())),
                Some(RelayHealth::Listening) => seen = Some(RelayHealth::Listening),
                None => {}
            }
        }
        seen
    }

    /// Make the running set equal `desired`, and report what changed.
    ///
    /// Idempotent: a spec that is already running is left strictly alone, so calling this on
    /// every state change does not drop live connections. That matters because the supervisor
    /// calls it whenever *anything* about the forward list changes, including edits to a
    /// completely different forward.
    pub fn reconcile(&mut self, desired: &[RelaySpec]) -> RelayChange {
        let wanted: std::collections::HashSet<&RelaySpec> = desired.iter().collect();

        let doomed: Vec<RelaySpec> =
            self.running.keys().filter(|s| !wanted.contains(*s)).cloned().collect();
        let stopped = doomed.len();
        for spec in doomed {
            if let Some(mut relay) = self.running.remove(&spec) {
                relay.stop();
            }
        }

        // Health is pruned against `desired`, not against what was stopped. A listener that
        // *failed* to start never entered `running`, so pruning from there would strand its
        // verdict forever — and a forward switched to direct delivery, where no listener
        // exists at all, would keep reporting a bind failure that no longer means anything.
        let live: std::collections::HashSet<(ForwardId, WireProtocol)> =
            desired.iter().map(|s| (s.id, s.proto)).collect();
        self.health.retain(|key, _| live.contains(key));

        let mut started = 0;
        let mut failed = 0;
        for spec in desired {
            if self.running.contains_key(spec) {
                continue;
            }
            let key = (spec.id, spec.proto);
            match start(spec.clone()) {
                Ok(relay) => {
                    self.running.insert(spec.clone(), relay);
                    self.health.insert(key, RelayHealth::Listening);
                    started += 1;
                }
                Err(e) => {
                    // A failed spec is retried on every pass, so `failed` counts only what is
                    // *newly* wrong. Counting every retry would have the caller log the same
                    // warning each time the forward list is read, which is often.
                    let verdict = RelayHealth::Failed(explain(&e, spec));
                    if self.health.get(&key) != Some(&verdict) {
                        failed += 1;
                    }
                    self.health.insert(key, verdict);
                }
            }
        }

        RelayChange { started, stopped, failed }
    }

    /// Stop everything, for disconnect and shutdown.
    pub fn stop_all(&mut self) {
        for (_, mut relay) in self.running.drain() {
            relay.stop();
        }
        self.health.clear();
    }
}

impl Drop for RelayManager {
    fn drop(&mut self) {
        self.stop_all();
    }
}

/// What one reconciliation did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelayChange {
    /// Listeners started.
    pub started: usize,
    /// Listeners stopped.
    pub stopped: usize,
    /// Listeners that could not be started.
    pub failed: usize,
}

impl RelayChange {
    /// Whether anything happened.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.started == 0 && self.stopped == 0 && self.failed == 0
    }
}

/// Turn a bind failure into something the user can act on.
fn explain(e: &io::Error, spec: &RelaySpec) -> String {
    if e.kind() == io::ErrorKind::AddrInUse {
        return format!(
            "something on this machine already holds port {} on the tunnel address. \
             If that is the application you are forwarding to, use direct delivery instead.",
            spec.bind.port()
        );
    }
    if e.kind() == io::ErrorKind::AddrNotAvailable {
        return "the tunnel address is not configured yet".to_owned();
    }
    format!("could not listen on the tunnel address: {e}")
}

fn start(spec: RelaySpec) -> io::Result<Relay> {
    let stop = Arc::new(AtomicBool::new(false));
    // Bind on *this* thread so a failure is reported to the caller rather than disappearing
    // into a worker. "Port already in use" is the single most likely thing to go wrong here,
    // and the user needs to be told, not left with a forward that silently carries nothing.
    let handle = match spec.proto {
        WireProtocol::Tcp => {
            let listener = TcpListener::bind(spec.bind)?;
            listener.set_nonblocking(true)?;
            let stop = Arc::clone(&stop);
            thread::Builder::new()
                .name(format!("aegis-relay-tcp-{}", spec.bind.port()))
                .spawn(move || run_tcp(&spec, &listener, &stop))?
        }
        WireProtocol::Udp => {
            let socket = UdpSocket::bind(spec.bind)?;
            socket.set_read_timeout(Some(POLL))?;
            let stop = Arc::clone(&stop);
            thread::Builder::new()
                .name(format!("aegis-relay-udp-{}", spec.bind.port()))
                .spawn(move || run_udp(&spec, &socket, &stop))?
        }
    };
    Ok(Relay { stop, handle: Some(handle) })
}

/// Resolve a delivery target and refuse anything that is not local.
///
/// Re-checked on every connection rather than once at configuration time: a name that resolved
/// to a private address when the user typed it can resolve to a public one now, and a forward
/// that quietly became an open Internet relay is exactly the failure this must not have.
fn resolve_local(host: &str, port: u16) -> io::Result<SocketAddr> {
    let candidates = (host, port).to_socket_addrs().map_err(|e| {
        io::Error::new(io::ErrorKind::NotFound, format!("cannot resolve {host}: {e}"))
    })?;
    for addr in candidates {
        let ok = match addr.ip() {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
            // fc00::/7 by hand rather than `is_unique_local`, which is newer than this crate's
            // MSRV.
            IpAddr::V6(v6) => v6.is_loopback() || (v6.octets()[0] & 0xfe) == 0xfc,
        };
        if ok {
            return Ok(addr);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("{host} is not a local address; refusing to relay Internet traffic to it"),
    ))
}

fn run_tcp(spec: &RelaySpec, listener: &TcpListener, stop: &Arc<AtomicBool>) {
    let live = Arc::new(AtomicUsize::new(0));

    while !stop.load(Ordering::Acquire) {
        let (inbound, _peer) = match listener.accept() {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(POLL);
                continue;
            }
            // A failed accept says nothing about the listener's health — the peer may simply
            // have gone away between SYN and accept.
            Err(_) => continue,
        };

        if live.load(Ordering::Acquire) >= MAX_CONNS_PER_FORWARD {
            drop(inbound); // refuse rather than queue: the peer learns immediately
            continue;
        }

        let host = spec.target_host.clone();
        let port = spec.target_port;
        let counted = Arc::clone(&live);
        live.fetch_add(1, Ordering::AcqRel);
        let spawned = thread::Builder::new()
            .name("aegis-relay-conn".to_owned())
            .spawn(move || {
                serve_tcp(inbound, &host, port);
                counted.fetch_sub(1, Ordering::AcqRel);
            });
        if spawned.is_err() {
            // Could not spawn: undo the count we optimistically took, or the forward would
            // creep towards its cap and stop accepting anything.
            live.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

fn serve_tcp(inbound: TcpStream, host: &str, port: u16) {
    let Ok(target) = resolve_local(host, port) else { return };
    let Ok(outbound) = TcpStream::connect_timeout(&target, CONNECT_TIMEOUT) else { return };

    let _ = inbound.set_nonblocking(false);
    let (Ok(in_r), Ok(out_r)) = (inbound.try_clone(), outbound.try_clone()) else { return };

    // One direction on this thread, the other on a helper. Each half-close is propagated so a
    // protocol that signals end-of-request by shutting down its write side still works.
    let up = thread::Builder::new().name("aegis-relay-up".to_owned()).spawn(move || {
        let mut r = in_r;
        let mut w = out_r;
        let _ = io::copy(&mut r, &mut w);
        let _ = w.shutdown(std::net::Shutdown::Write);
    });

    let mut r = outbound;
    let mut w = inbound;
    let _ = io::copy(&mut r, &mut w);
    let _ = w.shutdown(std::net::Shutdown::Write);

    if let Ok(h) = up {
        let _ = h.join();
    }
}

/// One UDP conversation with one Internet peer.
struct Flow {
    to_target: Sender<Vec<u8>>,
    last_seen: Instant,
}

fn run_udp(spec: &RelaySpec, socket: &UdpSocket, stop: &Arc<AtomicBool>) {
    let mut flows: HashMap<SocketAddr, Flow> = HashMap::new();
    let mut buf = vec![0u8; 65_535];

    while !stop.load(Ordering::Acquire) {
        let now = Instant::now();
        flows.retain(|_, f| now.duration_since(f.last_seen) < UDP_FLOW_IDLE);

        let (len, peer) = match socket.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            // On Windows an ICMP port-unreachable from a previous send surfaces here. It says
            // nothing about this socket's health and must not kill the relay.
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
            Err(_) => continue,
        };

        if let Some(flow) = flows.get_mut(&peer) {
            flow.last_seen = now;
            // A dead worker means the flow expired on its side; drop it and let the next
            // datagram from this peer start a fresh one.
            if flow.to_target.send(buf[..len].to_vec()).is_err() {
                flows.remove(&peer);
            }
            continue;
        }

        if flows.len() >= MAX_UDP_FLOWS {
            continue;
        }
        let Some(flow) = open_flow(spec, socket, peer) else { continue };
        let _ = flow.to_target.send(buf[..len].to_vec());
        flows.insert(peer, flow);
    }
}

/// Give one Internet peer its own socket towards the local application.
///
/// A socket per peer is what makes replies unambiguous: the application answers on the socket
/// the request came from, so there is never a question of which Internet peer a reply belongs
/// to. It is also the bound that [`MAX_UDP_FLOWS`] enforces.
fn open_flow(spec: &RelaySpec, socket: &UdpSocket, peer: SocketAddr) -> Option<Flow> {
    let target = resolve_local(&spec.target_host, spec.target_port).ok()?;
    let bind: SocketAddr = if target.is_ipv4() {
        SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let upstream = UdpSocket::bind(bind).ok()?;
    upstream.connect(target).ok()?;
    upstream.set_read_timeout(Some(POLL)).ok()?;

    let back = socket.try_clone().ok()?;
    let (tx, rx) = mpsc::channel::<Vec<u8>>();

    thread::Builder::new()
        .name("aegis-relay-udp-flow".to_owned())
        .spawn(move || {
            let mut buf = vec![0u8; 65_535];
            let mut last = Instant::now();
            loop {
                // Outbound: everything the reader thread has handed us, drained in one go.
                // Taking a single datagram per pass would put the read timeout between every
                // two packets of a burst.
                loop {
                    match rx.try_recv() {
                        Ok(datagram) => {
                            if upstream.send(&datagram).is_err() {
                                return;
                            }
                            last = Instant::now();
                        }
                        Err(mpsc::TryRecvError::Empty) => break,
                        Err(mpsc::TryRecvError::Disconnected) => return,
                    }
                }

                // Inbound: whatever the local application answered.
                match upstream.recv(&mut buf) {
                    Ok(n) => {
                        if back.send_to(&buf[..n], peer).is_err() {
                            return;
                        }
                        last = Instant::now();
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::TimedOut
                                | io::ErrorKind::ConnectionReset
                        ) => {}
                    Err(_) => return,
                }

                if last.elapsed() >= UDP_FLOW_IDLE {
                    return;
                }
            }
        })
        .ok()?;

    Some(Flow { to_target: tx, last_seen: Instant::now() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    fn loopback(port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)
    }

    /// A TCP server that upper-cases one line, so a test can prove bytes went both ways.
    fn echo_server() -> (u16, thread::JoinHandle<()>) {
        let listener = TcpListener::bind(loopback(0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf) {
                    let up = buf[..n].to_ascii_uppercase();
                    let _ = s.write_all(&up);
                }
            }
        });
        (port, handle)
    }

    fn free_port(proto: WireProtocol) -> u16 {
        match proto {
            WireProtocol::Tcp => {
                TcpListener::bind(loopback(0)).unwrap().local_addr().unwrap().port()
            }
            WireProtocol::Udp => {
                UdpSocket::bind(loopback(0)).unwrap().local_addr().unwrap().port()
            }
        }
    }

    /// Start one relay on a port that is genuinely free, and return the spec that took it.
    ///
    /// `free_port` can only report a port that was free a moment ago. Tests run in parallel, so
    /// another one can claim it in between — which is a flake in the test, not a fault in the
    /// code under test. Retrying removes the race without weakening any assertion.
    fn start_one(
        mgr: &mut RelayManager,
        id: ForwardId,
        proto: WireProtocol,
        target_port: u16,
    ) -> RelaySpec {
        for _ in 0..20 {
            let spec = RelaySpec {
                id,
                proto,
                bind: loopback(free_port(proto)),
                target_host: "127.0.0.1".into(),
                target_port,
            };
            if mgr.reconcile(std::slice::from_ref(&spec)).started == 1 {
                return spec;
            }
        }
        panic!("no port stayed free long enough to listen on");
    }

    #[test]
    fn tcp_traffic_reaches_the_local_application_and_comes_back() {
        let (target_port, server) = echo_server();

        let mut mgr = RelayManager::new();
        let spec = start_one(&mut mgr, 1, WireProtocol::Tcp, target_port);
        assert_eq!(mgr.health(1), Some(RelayHealth::Listening));

        let mut client = TcpStream::connect(spec.bind).unwrap();
        client.write_all(b"hello").unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let mut got = String::new();
        client.read_to_string(&mut got).unwrap();
        assert_eq!(got, "HELLO");

        server.join().unwrap();
    }

    #[test]
    fn a_port_already_in_use_is_reported_rather_than_swallowed() {
        // The most likely thing to go wrong, and the one the user must be told about: an
        // unexplained dead port sends people hunting through their router for an evening.
        let squatter = TcpListener::bind(loopback(0)).unwrap();
        let taken = squatter.local_addr().unwrap().port();

        let mut mgr = RelayManager::new();
        let change = mgr.reconcile(&[RelaySpec {
            id: 7,
            proto: WireProtocol::Tcp,
            bind: loopback(taken),
            target_host: "127.0.0.1".into(),
            target_port: 9,
        }]);
        assert_eq!((change.started, change.failed), (0, 1));
        match mgr.health(7) {
            Some(RelayHealth::Failed(why)) => {
                assert!(why.contains("already holds"), "unhelpful message: {why}");
            }
            other => panic!("expected a failure, got {other:?}"),
        }
    }

    #[test]
    fn reconciling_an_unchanged_set_does_not_restart_anything() {
        // The supervisor calls this on every forward change. Restarting a listener because a
        // *different* forward was renamed would drop live connections.
        let mut mgr = RelayManager::new();
        let spec = start_one(&mut mgr, 1, WireProtocol::Tcp, 9);
        let again = mgr.reconcile(std::slice::from_ref(&spec));
        assert!(again.is_empty(), "an unchanged spec must be left alone");
        assert_eq!(mgr.len(), 1);
    }

    #[test]
    fn a_removed_forward_stops_listening() {
        let mut mgr = RelayManager::new();
        let port = start_one(&mut mgr, 1, WireProtocol::Tcp, 9).bind.port();
        assert_eq!(mgr.reconcile(&[]).stopped, 1);
        assert!(mgr.is_empty());
        assert!(mgr.health(1).is_none());

        // The port really is released, not merely forgotten.
        TcpListener::bind(loopback(port)).expect("the relay let go of the port");
    }

    #[test]
    fn a_failed_listener_stops_being_reported_once_the_forward_no_longer_wants_one() {
        // Switching a forward to direct delivery removes its listener from the desired set.
        // The old bind failure must go with it: direct delivery opens no listener, so it can
        // never be "not listening", and a stuck badge is indistinguishable from a real fault.
        let squatter = TcpListener::bind(loopback(0)).unwrap();
        let taken = squatter.local_addr().unwrap().port();
        let spec = RelaySpec {
            id: 4,
            proto: WireProtocol::Tcp,
            bind: loopback(taken),
            target_host: "127.0.0.1".into(),
            target_port: 9,
        };

        let mut mgr = RelayManager::new();
        mgr.reconcile(std::slice::from_ref(&spec));
        assert!(matches!(mgr.health(4), Some(RelayHealth::Failed(_))));

        mgr.reconcile(&[]);
        assert_eq!(mgr.health(4), None, "the verdict must not outlive the listener it judged");
    }

    #[test]
    fn a_listener_that_keeps_failing_is_only_reported_once() {
        // Reconciliation runs every time the forward list is read. Counting each retry as new
        // would have the caller log the same warning on every refresh.
        let squatter = TcpListener::bind(loopback(0)).unwrap();
        let taken = squatter.local_addr().unwrap().port();
        let spec = RelaySpec {
            id: 8,
            proto: WireProtocol::Tcp,
            bind: loopback(taken),
            target_host: "127.0.0.1".into(),
            target_port: 9,
        };

        let mut mgr = RelayManager::new();
        assert_eq!(mgr.reconcile(std::slice::from_ref(&spec)).failed, 1);
        assert_eq!(
            mgr.reconcile(std::slice::from_ref(&spec)).failed,
            0,
            "the same failure is not news the second time"
        );
        assert!(matches!(mgr.health(8), Some(RelayHealth::Failed(_))), "but it is still broken");
    }

    #[test]
    fn a_public_target_is_refused() {
        // Delivering Internet traffic to a public address would make this machine an open
        // relay. The check is at delivery time because names are re-resolved.
        let err = resolve_local("1.1.1.1", 80).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        assert!(resolve_local("127.0.0.1", 80).is_ok());
        assert!(resolve_local("192.168.1.10", 80).is_ok());
        assert!(resolve_local("10.99.1.0", 80).is_ok());
        assert!(resolve_local("169.254.1.1", 80).is_ok());
    }

    #[test]
    fn a_tcp_and_udp_forward_is_two_listeners_and_the_worse_one_wins() {
        let squatter = UdpSocket::bind(loopback(0)).unwrap();
        let taken = squatter.local_addr().unwrap().port();

        let mut mgr = RelayManager::new();
        mgr.reconcile(&[
            RelaySpec {
                id: 3,
                proto: WireProtocol::Tcp,
                bind: loopback(free_port(WireProtocol::Tcp)),
                target_host: "127.0.0.1".into(),
                target_port: 9,
            },
            RelaySpec {
                id: 3,
                proto: WireProtocol::Udp,
                bind: loopback(taken),
                target_host: "127.0.0.1".into(),
                target_port: 9,
            },
        ]);
        assert!(
            matches!(mgr.health(3), Some(RelayHealth::Failed(_))),
            "half a working forward is not a working forward"
        );
    }

    #[test]
    fn udp_traffic_reaches_the_local_application_and_comes_back() {
        let app = UdpSocket::bind(loopback(0)).unwrap();
        let target_port = app.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let mut buf = [0u8; 64];
            if let Ok((n, from)) = app.recv_from(&mut buf) {
                let up = buf[..n].to_ascii_uppercase();
                let _ = app.send_to(&up, from);
            }
        });

        let mut mgr = RelayManager::new();
        let spec = start_one(&mut mgr, 5, WireProtocol::Udp, target_port);

        let client = UdpSocket::bind(loopback(0)).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        client.send_to(b"ping", spec.bind).unwrap();

        let mut buf = [0u8; 64];
        let (n, _) = client.recv_from(&mut buf).expect("a reply came back through the relay");
        assert_eq!(&buf[..n], b"PING");

        server.join().unwrap();
    }
}
