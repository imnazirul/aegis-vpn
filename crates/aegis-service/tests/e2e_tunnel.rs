//! Client ↔ node, end to end, over real sockets.
//!
//! This is the Phase 3 exit criterion minus the virtual adapter: a real `aegis-node` with its
//! session table, address pool and anti-spoofing, a real `Tunnel` client, and IPv4 packets
//! travelling in both directions. It runs on any platform, which is the point — only the last
//! hop (Wintun on Windows, `/dev/net/tun` on Linux) is platform-specific, and both sit behind
//! a trait.

use std::io;
use std::net::Ipv4Addr;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use aegis_crypto::identity::StaticKeypair;
use aegis_node::listener::Listener;
use aegis_node::node::{Node, NodeConfig};
use aegis_node::tun::PacketSink;
use aegis_proto::inner::{checksum, proto, InnerPacket};
use aegis_service::tunnel::{Tunnel, TunnelConfig, TunnelError};

/// A packet sink wired to the test rather than to a kernel interface.
///
/// Everything the node would have written to `tun0` arrives on a channel, and anything the
/// test pushes in comes back out of the node addressed to whichever client owns it. That
/// exercises the node's forwarding decisions — including the reverse-path session lookup —
/// without needing a TUN device or root.
struct ChannelSink {
    to_test: Sender<Vec<u8>>,
    from_test: Arc<Mutex<Receiver<Vec<u8>>>>,
}

impl PacketSink for ChannelSink {
    fn write_packet(&mut self, pkt: &[u8]) -> io::Result<()> {
        let _ = self.to_test.send(pkt.to_vec());
        Ok(())
    }

    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let rx = self.from_test.lock().map_err(|_| io::Error::other("poisoned"))?;
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(pkt) => {
                let n = pkt.len().min(buf.len());
                buf[..n].copy_from_slice(&pkt[..n]);
                Ok(n)
            }
            Err(_) => Err(io::Error::new(io::ErrorKind::WouldBlock, "idle")),
        }
    }

    fn name(&self) -> &str {
        "channel"
    }
}

struct Harness {
    listener: Arc<Listener>,
    node_public: aegis_crypto::StaticPublicKey,
    node_addr: std::net::SocketAddr,
    /// Packets the node forwarded towards the Internet.
    forwarded: Receiver<Vec<u8>>,
    /// Packets to inject as if they arrived from the Internet.
    inject: Sender<Vec<u8>>,
    threads: Vec<thread::JoinHandle<()>>,
}

impl Harness {
    fn start(cfg: NodeConfig) -> Self {
        let keys = StaticKeypair::generate().unwrap();
        let node_public = keys.public;
        let node = Node::new(cfg, keys).unwrap();
        let listener = Arc::new(Listener::bind(node, "127.0.0.1:0").unwrap());
        let node_addr = listener.local_addr().unwrap();

        let (fwd_tx, fwd_rx) = mpsc::channel();
        let (inj_tx, inj_rx) = mpsc::channel();
        let inj_rx = Arc::new(Mutex::new(inj_rx));

        let mut threads = Vec::new();
        {
            let l = Arc::clone(&listener);
            let mut sink = ChannelSink {
                to_test: fwd_tx.clone(),
                from_test: Arc::clone(&inj_rx),
            };
            threads.push(thread::spawn(move || {
                let _ = l.run_downstream(&mut sink);
            }));
        }
        {
            let l = Arc::clone(&listener);
            let mut sink = ChannelSink { to_test: fwd_tx, from_test: inj_rx };
            threads.push(thread::spawn(move || {
                let _ = l.run_upstream(&mut sink);
            }));
        }

        Self { listener, node_public, node_addr, forwarded: fwd_rx, inject: inj_tx, threads }
    }

    fn connect(&self, device: StaticKeypair, requested: Option<Ipv4Addr>) -> Result<Tunnel, TunnelError> {
        let mut cfg = TunnelConfig::new(self.node_addr, self.node_public, device);
        cfg.requested_v4 = requested;
        cfg.handshake_timeout = Duration::from_millis(800);
        Tunnel::connect(&cfg)
    }

    fn stats(&self) -> aegis_node::NodeStats {
        self.listener.node().lock().unwrap().stats()
    }

    fn stop(self) {
        self.listener.stop();
        for t in self.threads {
            let _ = t.join();
        }
    }
}

/// Build a minimal IPv4 packet with a valid header checksum.
fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let total = 20 + payload.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = proto::UDP;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    let ck = checksum(&p[..20]);
    p[10..12].copy_from_slice(&ck.to_be_bytes());
    p[20..].copy_from_slice(payload);
    p
}

#[test]
fn a_client_connects_and_traffic_flows_both_ways() {
    let h = Harness::start(NodeConfig::default());
    let mut tunnel = h.connect(StaticKeypair::generate().unwrap(), None).expect("connects");

    // ── the node's grant ─────────────────────────────────────────────────────────────────
    let params = tunnel.params().clone();
    assert_eq!(params.gateway_v4, Ipv4Addr::new(10, 99, 0, 1));
    assert_eq!(params.assigned_v4, Ipv4Addr::new(10, 99, 1, 0), "first address in the pool");
    assert_eq!(params.prefix_len, 32);
    assert_eq!(params.dns, vec![Ipv4Addr::new(10, 99, 0, 53)]);
    assert_eq!(params.mtu, aegis_proto::DEFAULT_INNER_MTU);
    assert_eq!(params.keepalive, Duration::from_secs(15));

    // ── client → Internet ────────────────────────────────────────────────────────────────
    let out = ipv4(params.assigned_v4, Ipv4Addr::new(93, 184, 216, 34), b"hello internet");
    tunnel.send_inner(&out).unwrap();

    let forwarded = h.forwarded.recv_timeout(Duration::from_secs(5)).expect("node forwarded it");
    assert_eq!(forwarded, out, "the inner packet must arrive unmodified");

    // ── Internet → client ────────────────────────────────────────────────────────────────
    // The node has to find the session from the destination address alone.
    let back = ipv4(Ipv4Addr::new(93, 184, 216, 34), params.assigned_v4, b"hello client");
    h.inject.send(back.clone()).unwrap();

    tunnel.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = vec![0u8; 2048];
    let n = loop {
        match tunnel.recv_inner(&mut buf) {
            Ok(Some(n)) => break n,
            Ok(None) => continue,
            Err(e) => panic!("no reply: {e}"),
        }
    };
    assert_eq!(&buf[..n], &back[..]);

    let parsed = InnerPacket::parse(&buf[..n]).unwrap();
    assert_eq!(parsed.dst, std::net::IpAddr::V4(params.assigned_v4));

    let stats = h.stats();
    assert_eq!(stats.handshakes_ok, 1);
    assert_eq!(stats.rx_forwarded, 1);
    assert_eq!(stats.tx_sealed, 1);

    tunnel.disconnect();
    h.stop();
}

#[test]
fn a_client_cannot_spoof_another_clients_source_address() {
    // Without this check any client could inject packets that appear to originate from any
    // other client — the single most important thing the node enforces on inbound traffic.
    let h = Harness::start(NodeConfig::default());
    let mut tunnel = h.connect(StaticKeypair::generate().unwrap(), None).expect("connects");
    let mine = tunnel.params().assigned_v4;

    let honest = ipv4(mine, Ipv4Addr::new(1, 1, 1, 1), b"mine");
    tunnel.send_inner(&honest).unwrap();
    assert!(h.forwarded.recv_timeout(Duration::from_secs(5)).is_ok());

    let spoofed = ipv4(Ipv4Addr::new(10, 99, 1, 200), Ipv4Addr::new(1, 1, 1, 1), b"not mine");
    tunnel.send_inner(&spoofed).unwrap();

    assert!(
        h.forwarded.recv_timeout(Duration::from_millis(600)).is_err(),
        "a packet with someone else's source address must never be forwarded"
    );

    // Give the node a moment to have counted it.
    thread::sleep(Duration::from_millis(100));
    let stats = h.stats();
    assert_eq!(stats.dropped_spoofed, 1);
    assert_eq!(stats.rx_forwarded, 1, "only the honest packet got through");

    tunnel.disconnect();
    h.stop();
}

#[test]
fn a_reconnecting_device_keeps_its_address() {
    let h = Harness::start(NodeConfig::default());
    let device = StaticKeypair::generate().unwrap();

    let first = h.connect(device.clone(), None).expect("connects");
    let addr = first.params().assigned_v4;
    drop(first); // a hard drop: no Disconnect, as if the network vanished

    // Another device takes an address in between, so a naive implementation would hand the
    // reconnecting device a different one.
    let other = h.connect(StaticKeypair::generate().unwrap(), None).expect("connects");
    assert_ne!(other.params().assigned_v4, addr);

    let again = h.connect(device, Some(addr)).expect("reconnects");
    assert_eq!(
        again.params().assigned_v4,
        addr,
        "a reconnecting device must not be renumbered — its routes and port forwards depend on it"
    );

    // ...and the old session was superseded rather than left behind.
    let node = h.listener.node();
    assert_eq!(node.lock().unwrap().session_count(), 2, "one session per device");

    h.stop();
}

#[test]
fn connecting_with_the_wrong_pinned_key_fails_without_an_oracle() {
    let h = Harness::start(NodeConfig::default());

    let mut cfg = TunnelConfig::new(
        h.node_addr,
        StaticKeypair::generate().unwrap().public, // not this node's key
        StaticKeypair::generate().unwrap(),
    );
    cfg.handshake_timeout = Duration::from_millis(300);
    cfg.handshake_attempts = 2;

    let err = Tunnel::connect(&cfg).expect_err("must not connect");

    // Pinning the wrong key also produces the wrong `mac1`, so the node discards the datagram
    // in its pre-filter and answers nothing at all. The client therefore cannot distinguish
    // "impostor" from "node unreachable" — which is correct: silence is what stops the node
    // becoming an oracle for key guessing. The UI must say "could not connect", not accuse.
    assert!(matches!(err, TunnelError::Timeout), "got {err:?}");

    thread::sleep(Duration::from_millis(100));
    let stats = h.stats();
    assert_eq!(stats.dropped_bad_mac1, 2, "both attempts died in the pre-filter");
    assert_eq!(stats.handshakes_ok, 0);

    h.stop();
}

#[test]
fn the_address_pool_refuses_to_overlap_and_reports_exhaustion() {
    let mut cfg = NodeConfig::default();
    cfg.pool_first = Ipv4Addr::new(10, 99, 1, 0);
    cfg.pool_last = Ipv4Addr::new(10, 99, 1, 1); // exactly two addresses
    let h = Harness::start(cfg);

    let a = h.connect(StaticKeypair::generate().unwrap(), None).expect("first");
    let b = h.connect(StaticKeypair::generate().unwrap(), None).expect("second");
    assert_ne!(a.params().assigned_v4, b.params().assigned_v4);

    // One attempt only, so the refusal count is exactly the number of handshakes we sent.
    let mut third = TunnelConfig::new(
        h.node_addr,
        h.node_public,
        StaticKeypair::generate().unwrap(),
    );
    third.handshake_timeout = Duration::from_millis(400);
    third.handshake_attempts = 1;
    assert!(
        Tunnel::connect(&third).is_err(),
        "the node must refuse rather than double-assign an address"
    );

    thread::sleep(Duration::from_millis(100));
    assert_eq!(h.stats().refused_capacity, 1);

    h.stop();
}

#[test]
fn several_clients_are_isolated_from_each_other() {
    let h = Harness::start(NodeConfig::default());

    let mut a = h.connect(StaticKeypair::generate().unwrap(), None).expect("a");
    let mut b = h.connect(StaticKeypair::generate().unwrap(), None).expect("b");
    let (addr_a, addr_b) = (a.params().assigned_v4, b.params().assigned_v4);
    assert_ne!(addr_a, addr_b);

    a.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    b.set_read_timeout(Some(Duration::from_millis(500))).unwrap();

    // Both announce themselves first. Until the node has seen one authenticated packet from a
    // session it will not send to it — that is what stops the node being turned into a
    // reflector by a handshake with a spoofed source address.
    a.send_keepalive().unwrap();
    b.send_keepalive().unwrap();
    thread::sleep(Duration::from_millis(150));

    // A packet addressed to B must reach B and only B.
    h.inject.send(ipv4(Ipv4Addr::new(8, 8, 8, 8), addr_b, b"for b")).unwrap();

    let mut buf = vec![0u8; 2048];
    let mut got_b = false;
    for _ in 0..10 {
        if let Ok(Some(n)) = b.recv_inner(&mut buf) {
            assert_eq!(&buf[20..n], b"for b");
            got_b = true;
            break;
        }
    }
    assert!(got_b, "B never received its packet");
    assert!(
        matches!(a.recv_inner(&mut buf), Err(_) | Ok(None)),
        "A must not receive traffic addressed to B"
    );

    a.disconnect();
    b.disconnect();
    h.stop();
}

#[test]
fn keepalives_are_sent_on_schedule_and_keep_the_session_alive() {
    let mut cfg = NodeConfig::default();
    cfg.keepalive_secs = 1;
    let h = Harness::start(cfg);

    let mut tunnel = h.connect(StaticKeypair::generate().unwrap(), None).expect("connects");
    assert_eq!(tunnel.params().keepalive, Duration::from_secs(1));

    let now = Instant::now();
    assert!(!tunnel.keepalive_if_due(now).unwrap(), "not due immediately after connecting");
    assert!(
        tunnel.keepalive_if_due(now + Duration::from_secs(2)).unwrap(),
        "due once the interval has passed"
    );

    // The session is still usable afterwards: a keepalive consumes a counter like any other
    // packet, and must not disturb the sequence.
    let out = ipv4(tunnel.params().assigned_v4, Ipv4Addr::new(1, 1, 1, 1), b"after keepalive");
    tunnel.send_inner(&out).unwrap();
    assert_eq!(h.forwarded.recv_timeout(Duration::from_secs(5)).unwrap(), out);

    tunnel.disconnect();
    h.stop();
}

#[test]
fn a_disconnect_releases_the_session_immediately() {
    let h = Harness::start(NodeConfig::default());
    let mut tunnel = h.connect(StaticKeypair::generate().unwrap(), None).expect("connects");
    assert_eq!(h.listener.node().lock().unwrap().session_count(), 1);

    tunnel.disconnect();

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if h.listener.node().lock().unwrap().session_count() == 0 {
            h.stop();
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("the node did not drop the session on Disconnect");
}
