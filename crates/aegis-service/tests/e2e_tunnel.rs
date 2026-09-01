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
use aegis_node::control::{Authority, ControlTransport, Decision, FakeTransport};
use aegis_node::listener::Listener;
use aegis_node::node::{Node, NodeConfig};
use aegis_node::tun::PacketSink;
use aegis_proto::inner::{checksum, proto, InnerPacket};
use aegis_service::tunnel::{Inbound, Tunnel, TunnelConfig, TunnelError};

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
        Self::start_with(cfg, None)
    }

    /// A node that answers to a control plane.
    fn start_with(cfg: NodeConfig, authority: Option<Arc<Authority>>) -> Self {
        let keys = StaticKeypair::generate().unwrap();
        let node_public = keys.public;
        let mut node = Node::new(cfg, keys).unwrap();
        if let Some(authority) = authority {
            node.set_authority(authority);
        }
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

/// Ask the node for something over the tunnel's control channel and wait for its answer.
///
/// This is the whole point of the design: forwarded ports are managed on the same
/// authenticated, encrypted session that carries the traffic, not over a second channel that
/// would need its own authentication and its own way of going wrong.
fn control(tunnel: &mut Tunnel, request: aegis_control::Request) -> aegis_control::Response {
    let bytes = aegis_control::encode(&aegis_control::ControlMessage::Request(request)).unwrap();
    tunnel.send_control(&bytes).unwrap();
    tunnel.set_read_timeout(Some(Duration::from_millis(200))).unwrap();

    let mut buf = vec![0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(Inbound::Control(payload)) = tunnel.recv(&mut buf) {
            if let Ok(aegis_control::ControlMessage::Response(r)) = aegis_control::decode(&payload)
            {
                return r;
            }
        }
    }
    panic!("the node never answered");
}

fn nat_rules(h: &Harness) -> Vec<aegis_node::nat::NatRule> {
    h.listener.node().lock().unwrap().desired_nat().into_iter().collect()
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
    let h = Harness::start(NodeConfig {
        pool_first: Ipv4Addr::new(10, 99, 1, 0),
        pool_last: Ipv4Addr::new(10, 99, 1, 1), // exactly two addresses
        ..Default::default()
    });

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
    let h = Harness::start(NodeConfig { keepalive_secs: 1, ..Default::default() });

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

#[test]
fn a_reserved_port_becomes_a_kernel_rule_pointed_at_its_owner() {
    // The forwarding datapath in one test: reserve a port over the tunnel, and the node should
    // then want the kernel to send that port's inbound traffic to this device and no other.
    let h = Harness::start(NodeConfig::default());
    let mut tunnel = h.connect(StaticKeypair::generate().unwrap(), None).expect("connects");
    let mine = tunnel.params().assigned_v4;

    assert!(nat_rules(&h).is_empty(), "nothing is forwarded before anything is reserved");

    let reply = control(
        &mut tunnel,
        aegis_control::Request::CreateForward {
            request_id: 1,
            public_port: Some(10_005),
            protocol: aegis_control::Protocol::TcpUdp,
            ip_layer: aegis_control::IpLayer::V4,
        },
    );
    match &reply {
        aegis_control::Response::Ack { error, forwards, .. } => {
            assert!(error.is_none(), "the node refused: {error:?}");
            assert_eq!(forwards.len(), 1);
            assert_eq!(forwards[0].public_port, 10_005);
        }
        other => panic!("unexpected answer: {other:?}"),
    }

    let rules = nat_rules(&h);
    assert_eq!(rules.len(), 2, "TCP and UDP are separate rules");
    for rule in &rules {
        assert_eq!(rule.public_port, 10_005);
        assert_eq!(rule.client_v4, mine, "a forwarded port must point at its owner alone");
    }

    h.stop();
}

#[test]
fn switching_a_forward_off_closes_the_port_in_the_kernel() {
    // The switch in the UI has to mean something. A reservation kept but not carried is the
    // difference between "nobody else can take my port" and "the Internet can reach me".
    let h = Harness::start(NodeConfig::default());
    let mut tunnel = h.connect(StaticKeypair::generate().unwrap(), None).expect("connects");

    let created = control(
        &mut tunnel,
        aegis_control::Request::CreateForward {
            request_id: 1,
            public_port: Some(10_006),
            protocol: aegis_control::Protocol::Tcp,
            ip_layer: aegis_control::IpLayer::V4,
        },
    );
    let aegis_control::Response::Ack { forwards, .. } = &created else {
        panic!("unexpected answer: {created:?}")
    };
    let id = forwards[0].id;
    assert_eq!(nat_rules(&h).len(), 1);

    control(
        &mut tunnel,
        aegis_control::Request::SetForwardEnabled { request_id: 2, id, enabled: false },
    );
    assert!(nat_rules(&h).is_empty(), "a disabled forward must not stay open");

    control(
        &mut tunnel,
        aegis_control::Request::SetForwardEnabled { request_id: 3, id, enabled: true },
    );
    assert_eq!(nat_rules(&h).len(), 1, "and switching it back on must reopen it");

    h.stop();
}

#[test]
fn a_forwarded_port_is_never_inherited_by_the_next_device() {
    // The worst thing port forwarding can do is deliver one person's inbound traffic to
    // someone else. That happens if a rule outlives the session it was written for, so the
    // rule is derived from the live session table and disappears with it.
    let h = Harness::start(NodeConfig::default());
    let device = StaticKeypair::generate().unwrap();
    let mut tunnel = h.connect(device.clone(), None).expect("connects");
    let first_addr = tunnel.params().assigned_v4;

    control(
        &mut tunnel,
        aegis_control::Request::CreateForward {
            request_id: 1,
            public_port: Some(10_007),
            protocol: aegis_control::Protocol::Tcp,
            ip_layer: aegis_control::IpLayer::V4,
        },
    );
    assert_eq!(nat_rules(&h)[0].client_v4, first_addr);

    tunnel.disconnect();
    drop(tunnel);
    thread::sleep(Duration::from_millis(200));
    assert!(
        nat_rules(&h).is_empty(),
        "the port must close when its owner leaves, not point at whoever comes next"
    );

    // Somebody else connects and is given an address. They must not inherit the forward.
    let other = h.connect(StaticKeypair::generate().unwrap(), None).expect("connects");
    assert!(nat_rules(&h).is_empty(), "another device must never receive our inbound traffic");
    drop(other);

    // The owner comes back, on a different address, and the rule follows them.
    let mut again = h.connect(device, None).expect("reconnects");
    let second_addr = again.params().assigned_v4;
    // Confirm the session: the node sends nothing to an address that has not proved itself.
    again.send_keepalive().unwrap();
    thread::sleep(Duration::from_millis(100));

    let rules = nat_rules(&h);
    assert_eq!(rules.len(), 1, "the reservation survived the disconnect");
    assert_eq!(rules[0].client_v4, second_addr, "and now points at where the owner actually is");

    h.stop();
}

#[test]
fn a_device_cannot_reserve_a_port_another_device_holds() {
    // Per-account isolation at the datapath level: two devices, one port, one winner, and no
    // way for the loser to learn anything about the winner.
    let h = Harness::start(NodeConfig::default());
    let mut first = h.connect(StaticKeypair::generate().unwrap(), None).expect("connects");
    let mut second = h.connect(StaticKeypair::generate().unwrap(), None).expect("connects");

    let mine = first.params().assigned_v4;
    control(
        &mut first,
        aegis_control::Request::CreateForward {
            request_id: 1,
            public_port: Some(10_008),
            protocol: aegis_control::Protocol::Tcp,
            ip_layer: aegis_control::IpLayer::V4,
        },
    );

    let refused = control(
        &mut second,
        aegis_control::Request::CreateForward {
            request_id: 1,
            public_port: Some(10_008),
            protocol: aegis_control::Protocol::Tcp,
            ip_layer: aegis_control::IpLayer::V4,
        },
    );
    match &refused {
        aegis_control::Response::Ack { error, forwards, .. } => {
            assert_eq!(*error, Some(aegis_control::ForwardError::PortUnavailable { port: 10_008 }));
            assert!(forwards.is_empty(), "and it learns nothing about the holder");
        }
        other => panic!("unexpected answer: {other:?}"),
    }

    let rules = nat_rules(&h);
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].client_v4, mine, "the port still belongs to the device that took it");

    h.stop();
}

// ─────────────────────────────────────────────────────────────────────────────────────────────
// Accounts
//
// The node authenticates a device key; the control plane says whose it is and whether that
// account may connect. These drive both halves against a real handshake, with the control plane
// replaced by a scripted transport so the failure cases — blocked, out of quota, unreachable —
// are reachable without a database.
// ─────────────────────────────────────────────────────────────────────────────────────────────

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn with_control() -> (Arc<FakeTransport>, Arc<Authority>) {
    let fake = Arc::new(FakeTransport::default());
    let authority = Arc::new(Authority::new(
        Arc::clone(&fake) as Arc<dyn ControlTransport>,
        Duration::from_secs(60),
        Duration::from_secs(300),
    ));
    (fake, authority)
}

#[test]
fn a_device_the_control_plane_refuses_cannot_connect() {
    // The whole point of accounts. Holding a valid device key is no longer enough.
    let (fake, authority) = with_control();
    let h = Harness::start_with(NodeConfig::default(), Some(Arc::clone(&authority)));

    let device = StaticKeypair::generate().unwrap();
    fake.set(&hex(device.public.as_bytes()), false, "blocked");
    authority.refresh(device.public.as_bytes());

    let refused = h.connect(device, None);
    assert!(refused.is_err(), "a blocked account must not get a tunnel");

    thread::sleep(Duration::from_millis(100));
    // The client retries a handshake several times before giving up, so each attempt is
    // counted. What matters is that none of them succeeded.
    assert!(h.stats().refused_unauthorized >= 1);
    assert_eq!(h.stats().handshakes_ok, 0, "and nothing was allocated for it");

    h.stop();
}

#[test]
fn a_device_it_allows_connects_normally() {
    let (fake, authority) = with_control();
    let h = Harness::start_with(NodeConfig::default(), Some(Arc::clone(&authority)));

    let device = StaticKeypair::generate().unwrap();
    fake.set(&hex(device.public.as_bytes()), true, "");
    authority.refresh(device.public.as_bytes());

    let tunnel = h.connect(device, None).expect("an allowed account connects");
    assert_eq!(tunnel.params().assigned_v4, Ipv4Addr::new(10, 99, 1, 0));
    h.stop();
}

#[test]
fn an_unknown_device_fails_closed_and_the_retry_succeeds() {
    // Nothing cached must never read as "probably fine". The first attempt is dropped and a
    // lookup queued; by the time the client retries — which it does anyway — the answer is
    // waiting. That is what keeps an HTTP request off the packet path without making the first
    // connection fail outright.
    let (fake, authority) = with_control();
    let h = Harness::start_with(NodeConfig::default(), Some(Arc::clone(&authority)));

    let device = StaticKeypair::generate().unwrap();
    fake.set(&hex(device.public.as_bytes()), true, "");

    let first = h.connect(device.clone(), None);
    assert!(first.is_err(), "nothing is known about this device yet");
    thread::sleep(Duration::from_millis(100));
    assert!(h.stats().pending_authorization >= 1);
    assert_eq!(h.stats().refused_unauthorized, 0, "pending is not a refusal");

    // What the node's background loop does: serve the queued lookups. Several handshake
    // attempts produced one queue entry, which is the deduplication doing its job — otherwise
    // a client retrying every second would have us open a connection every second.
    let wanted = authority.take_wanted();
    assert_eq!(wanted.len(), 1, "retries collapse into a single lookup");
    for d in wanted {
        authority.refresh(&d);
    }

    h.connect(device, None).expect("the retry finds a warm cache");
    h.stop();
}

#[test]
fn blocking_an_account_ends_the_tunnel_it_is_already_using() {
    // Blocking that only stopped the *next* handshake would let a connected client keep going
    // for as long as it liked, which is not blocking.
    let (fake, authority) = with_control();
    let h = Harness::start_with(NodeConfig::default(), Some(Arc::clone(&authority)));

    let device = StaticKeypair::generate().unwrap();
    let key = hex(device.public.as_bytes());
    fake.set(&key, true, "");
    authority.refresh(device.public.as_bytes());

    let mut tunnel = h.connect(device, None).expect("connects");
    let mine = tunnel.params().assigned_v4;
    tunnel.send_inner(&ipv4(mine, Ipv4Addr::new(1, 1, 1, 1), b"before")).unwrap();
    assert!(h.forwarded.recv_timeout(Duration::from_secs(5)).is_ok());

    let node = h.listener.node();
    assert_eq!(node.lock().unwrap().session_count(), 1);

    // The control plane changes its mind, and the node re-reads it.
    authority.store(*device_id(&key), Decision { allowed: false, reason: Some("blocked".into()), message: None, user_id: None });

    let revoked = node.lock().unwrap().enforce(Instant::now());
    assert_eq!(revoked.len(), 1);
    assert_eq!(revoked[0].1, "blocked");
    assert_eq!(node.lock().unwrap().session_count(), 0, "the session is gone");

    // And the tunnel really is dead: the node has no session for that address any more.
    tunnel.send_inner(&ipv4(mine, Ipv4Addr::new(1, 1, 1, 1), b"after")).unwrap();
    assert!(
        h.forwarded.recv_timeout(Duration::from_millis(600)).is_err(),
        "traffic after a revocation must not be carried"
    );

    h.stop();
}

#[test]
fn usage_is_reported_as_a_delta_and_the_counters_reset() {
    // The control plane adds what it is given. Reporting a running total would double-count
    // every interval; reporting the same delta twice would do the same.
    let (fake, authority) = with_control();
    let h = Harness::start_with(NodeConfig::default(), Some(Arc::clone(&authority)));

    let device = StaticKeypair::generate().unwrap();
    fake.set(&hex(device.public.as_bytes()), true, "");
    authority.refresh(device.public.as_bytes());

    let mut tunnel = h.connect(device, None).expect("connects");
    let mine = tunnel.params().assigned_v4;

    let packet = ipv4(mine, Ipv4Addr::new(1, 1, 1, 1), b"0123456789");
    tunnel.send_inner(&packet).unwrap();
    h.forwarded.recv_timeout(Duration::from_secs(5)).expect("forwarded");

    let node = h.listener.node();
    let first = node.lock().unwrap().take_usage();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].bytes_up, packet.len() as u64, "exactly the inner packet");

    let second = node.lock().unwrap().take_usage();
    assert!(second.is_empty(), "taking it resets the counters, so nothing is counted twice");

    h.stop();
}

#[test]
fn a_node_with_no_control_plane_still_works() {
    // Standalone: the device key is the account. This is what a single-user deployment does,
    // and it must not have quietly become dependent on a web service.
    let h = Harness::start(NodeConfig::default());
    let tunnel = h.connect(StaticKeypair::generate().unwrap(), None).expect("connects");
    assert_eq!(tunnel.params().assigned_v4, Ipv4Addr::new(10, 99, 1, 0));

    let node = h.listener.node();
    assert!(node.lock().unwrap().enforce(Instant::now()).is_empty(), "nothing to enforce");
    h.stop();
}

/// The device id behind a hex key, for tests that hold the hex form.
fn device_id(hex_key: &str) -> Box<[u8; 32]> {
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex_key[i * 2..i * 2 + 2], 16).unwrap();
    }
    Box::new(out)
}
