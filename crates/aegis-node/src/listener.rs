//! The blocking socket loop that drives [`crate::Node`].
//!
//! Two threads share the node behind a mutex:
//!
//! * **downstream** — `recv_from` the UDP socket, hand the datagram to the node, act on the
//!   returned [`Outcome`],
//! * **upstream** — read the TUN device, ask the node to seal the packet, send it.
//!
//! One mutex is the right shape for a skeleton and for a node serving tens of clients. Scaling
//! past that means sharding the session table and giving each worker its own `SO_REUSEPORT`
//! socket and TUN queue (`docs/04-vpn-server.md` §3) — the split is by session id, so it is a
//! change to this file and not to [`crate::Node`].

use std::io;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aegis_proto::MAX_PACKET_LEN;

use crate::node::{Node, Outcome};
use crate::tun::PacketSink;

/// How often idle sessions are reaped and the address pool is swept.
pub const HOUSEKEEP_INTERVAL: Duration = Duration::from_secs(5);

/// A running node.
pub struct Listener {
    node: Arc<Mutex<Node>>,
    socket: Arc<UdpSocket>,
    running: Arc<AtomicBool>,
}

impl std::fmt::Debug for Listener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Listener").finish_non_exhaustive()
    }
}

impl Listener {
    /// Bind and prepare, without starting any threads.
    ///
    /// # Errors
    /// Propagates bind failures.
    pub fn bind(node: Node, addr: &str) -> io::Result<Self> {
        let socket = UdpSocket::bind(addr)?;
        // A read timeout is what lets the loop notice a shutdown request and run housekeeping
        // on a quiet node, without a second wakeup mechanism.
        socket.set_read_timeout(Some(HOUSEKEEP_INTERVAL))?;
        Ok(Self {
            node: Arc::new(Mutex::new(node)),
            socket: Arc::new(socket),
            running: Arc::new(AtomicBool::new(true)),
        })
    }

    /// The address actually bound, useful when port 0 was requested.
    ///
    /// # Errors
    /// Propagates the underlying socket error.
    pub fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.socket.local_addr()
    }

    /// Shared handle to the node, for stats and tests.
    #[must_use]
    pub fn node(&self) -> Arc<Mutex<Node>> {
        Arc::clone(&self.node)
    }

    /// A flag that stops both loops when cleared.
    #[must_use]
    pub fn running_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.running)
    }

    /// Run the downstream loop until stopped. Blocks the calling thread.
    ///
    /// # Errors
    /// Only for socket errors that are not timeouts; a poisoned node mutex aborts the loop.
    pub fn run_downstream(&self, sink: &mut dyn PacketSink) -> io::Result<()> {
        let mut datagram = vec![0u8; MAX_PACKET_LEN];
        let mut out = Vec::with_capacity(MAX_PACKET_LEN);
        let mut last_housekeep = Instant::now();

        while self.running.load(Ordering::Acquire) {
            let now = Instant::now();
            if now.duration_since(last_housekeep) >= HOUSEKEEP_INTERVAL {
                last_housekeep = now;
                if let Ok(mut node) = self.node.lock() {
                    node.housekeep(now);
                }
            }

            let (len, from) = match self.socket.recv_from(&mut datagram) {
                Ok(v) => v,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                // On Windows a UDP socket can surface an ICMP port-unreachable from a previous
                // send as a receive error. It says nothing about this socket's health, so it
                // must not kill the loop.
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(e) => return Err(e),
            };

            let Ok(mut node) = self.node.lock() else {
                return Err(io::Error::other("node mutex poisoned"));
            };
            let outcome = node.handle_datagram(from, &mut datagram[..len], &mut out, now);
            drop(node);

            match outcome {
                Outcome::Reply => {
                    let _ = self.socket.send_to(&out, from);
                }
                Outcome::DeliverInner { .. } => {
                    if let Err(e) = sink.write_packet(&out) {
                        eprintln!("tun write failed: {e}");
                    }
                }
                // A dropped datagram is never answered: a reply would tell an attacker which
                // of their guesses was closest.
                Outcome::Handled | Outcome::Drop(_) => {}
            }
        }
        Ok(())
    }

    /// Run the upstream loop until stopped. Blocks the calling thread.
    ///
    /// # Errors
    /// Only for unrecoverable TUN read errors.
    pub fn run_upstream(&self, sink: &mut dyn PacketSink) -> io::Result<()> {
        let mut inner = vec![0u8; MAX_PACKET_LEN];
        let mut out = Vec::with_capacity(MAX_PACKET_LEN);

        while self.running.load(Ordering::Acquire) {
            let len = match sink.read_packet(&mut inner) {
                Ok(n) => n,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            };

            let Ok(mut node) = self.node.lock() else {
                return Err(io::Error::other("node mutex poisoned"));
            };
            let target = node.seal_for_client(&inner[..len], &mut out);
            drop(node);

            // No live session owns that address: drop it. Queueing for a client that may never
            // return costs latency and unbounded memory.
            if let Some(peer) = target {
                let _ = self.socket.send_to(&out, peer);
            }
        }
        Ok(())
    }

    /// Stop both loops. They exit within [`HOUSEKEEP_INTERVAL`].
    pub fn stop(&self) {
        self.running.store(false, Ordering::Release);
    }
}
