//! End-to-end ATP/1 over a real UDP socket.
//!
//! The unit tests in `aegis-crypto` cover the primitives in isolation. This exercises the
//! whole path a packet actually takes — framing, sockets, both state machines — and asserts
//! the rejection behaviour rather than printing it, so CI catches a regression that the
//! `p2_loopback` example would only make visible to a human reading the output.

use std::net::{SocketAddr, UdpSocket};
use std::thread;
use std::time::Duration;

use aegis_crypto::aead::AeadAlgorithm;
use aegis_crypto::cookie::{mac1, mac1_key, verify_mac1, MAC_LEN};
use aegis_crypto::handshake::{Initiator, Responder, INIT_OVERHEAD, PROLOGUE, RESP_OVERHEAD};
use aegis_crypto::identity::StaticKeypair;
use aegis_crypto::transport::SessionStats;
use aegis_crypto::{CryptoError, TransportSession};
use aegis_proto::{Flags, Header, PacketType, HEADER_LEN, MAX_PACKET_LEN};

const SESSION_ID: u32 = 0x00A1_0001;
const ALGO: AeadAlgorithm = AeadAlgorithm::ChaCha20Poly1305;

/// Build a `HandshakeInit` datagram: `[header][noise msg1][mac1]`.
fn build_init(initiator: &mut Initiator, mac_key: &[u8; 32], hello: &[u8]) -> Vec<u8> {
    let mut wire = vec![0u8; HEADER_LEN + hello.len() + INIT_OVERHEAD + MAC_LEN];
    Header::new(PacketType::HandshakeInit, SESSION_ID, 0, Flags::empty())
        .encode_into(&mut wire)
        .unwrap();
    let n = initiator.write_init(hello, &mut wire[HEADER_LEN..]).unwrap();
    let end = HEADER_LEN + n;
    let tag = mac1(mac_key, &wire[..end]);
    wire[end..end + MAC_LEN].copy_from_slice(&tag);
    wire.truncate(end + MAC_LEN);
    wire
}

/// A node that serves exactly one session and then reports its counters.
fn spawn_node(
    socket: UdpSocket,
    keys: StaticKeypair,
) -> (SocketAddr, thread::JoinHandle<SessionStats>) {
    let addr = socket.local_addr().unwrap();
    // A read timeout means a test can end by simply going quiet; the harness reports its
    // counters either way, so a test that never sends Disconnect still gets its assertions.
    socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let handle = thread::spawn(move || {
        let mac_key = mac1_key(&keys.public);
        let mut buf = [0u8; MAX_PACKET_LEN];
        let mut session: Option<TransportSession> = None;

        loop {
            let Ok((n, from)) = socket.recv_from(&mut buf) else {
                return session.as_ref().map(TransportSession::stats).unwrap_or_default();
            };
            let Ok((header, _)) = Header::decode(&buf[..n]) else { continue };

            if header.ptype == PacketType::HandshakeInit {
                if n < HEADER_LEN + MAC_LEN {
                    continue;
                }
                let split = n - MAC_LEN;
                let tag: [u8; MAC_LEN] = buf[split..n].try_into().unwrap();
                // The cheap pre-filter, before any curve arithmetic.
                if !verify_mac1(&mac_key, &buf[..split], &tag) {
                    continue;
                }
                let mut responder = Responder::new(&keys.secret, PROLOGUE).unwrap();
                let mut hello = [0u8; 256];
                if responder.read_init(&buf[HEADER_LEN..split], &mut hello).is_err() {
                    continue;
                }
                let sh = b"ServerHello{ip:10.99.4.23/32}";
                let mut out = vec![0u8; HEADER_LEN + sh.len() + RESP_OVERHEAD];
                Header::new(PacketType::HandshakeResp, SESSION_ID, 0, Flags::empty())
                    .encode_into(&mut out)
                    .unwrap();
                let w = responder.write_response(sh, &mut out[HEADER_LEN..]).unwrap();
                socket.send_to(&out[..HEADER_LEN + w], from).unwrap();
                session = Some(TransportSession::new(SESSION_ID, ALGO, responder.split().unwrap()));
                continue;
            }

            let Some(sess) = session.as_mut() else { continue };
            let mut packet = buf[..n].to_vec();
            match sess.open(&mut packet) {
                Ok((h, plaintext)) => {
                    if h.ptype == PacketType::Disconnect {
                        return sess.stats();
                    }
                    let echo = format!("echo:{}", String::from_utf8_lossy(plaintext));
                    let mut out = vec![0u8; MAX_PACKET_LEN];
                    let w = sess.seal(PacketType::Data, echo.as_bytes(), &mut out).unwrap();
                    socket.send_to(&out[..w], from).unwrap();
                }
                Err(_) => { /* dropped, counted in stats, nothing sent back */ }
            }
        }
    });
    (addr, handle)
}

#[test]
fn full_session_over_udp_with_all_rejection_paths() {
    let device = StaticKeypair::generate().unwrap();
    let node = StaticKeypair::generate().unwrap();
    let (node_addr, node_thread) =
        spawn_node(UdpSocket::bind("127.0.0.1:0").unwrap(), node.clone());

    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(node_addr).unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

    // ── handshake ────────────────────────────────────────────────────────────────────────
    let mac_key = mac1_key(&node.public);
    let mut initiator = Initiator::new(&device.secret, &node.public, PROLOGUE).unwrap();
    let init = build_init(&mut initiator, &mac_key, b"ClientHello");
    socket.send(&init).unwrap();

    let mut buf = [0u8; MAX_PACKET_LEN];
    let n = socket.recv(&mut buf).unwrap();
    let (header, body) = Header::decode(&buf[..n]).unwrap();
    assert_eq!(header.ptype, PacketType::HandshakeResp);

    let mut sh = [0u8; 256];
    let len = initiator.read_response(body, &mut sh).unwrap();
    assert_eq!(&sh[..len], b"ServerHello{ip:10.99.4.23/32}");

    let mut session = TransportSession::new(header.session_id, ALGO, initiator.split().unwrap());

    // ── data in both directions ──────────────────────────────────────────────────────────
    let mut out = vec![0u8; MAX_PACKET_LEN];
    for msg in ["one", "two", "three"] {
        let w = session.seal(PacketType::Data, msg.as_bytes(), &mut out).unwrap();
        socket.send(&out[..w]).unwrap();
        let n = socket.recv(&mut buf).unwrap();
        let mut reply = buf[..n].to_vec();
        let (_, plaintext) = session.open(&mut reply).unwrap();
        assert_eq!(plaintext, format!("echo:{msg}").as_bytes());
    }

    // ── a captured packet, replayed ──────────────────────────────────────────────────────
    let w = session.seal(PacketType::Data, b"capture", &mut out).unwrap();
    let captured = out[..w].to_vec();
    socket.send(&captured).unwrap();
    let n = socket.recv(&mut buf).unwrap();
    session.open(&mut buf[..n].to_vec()).unwrap();

    socket.send(&captured).unwrap(); // replay — must produce no reply

    // ── a forged packet ──────────────────────────────────────────────────────────────────
    let mut forged = captured.clone();
    *forged.last_mut().unwrap() ^= 0xFF;
    socket.send(&forged).unwrap();

    // ── a handshake with a bad mac1 ──────────────────────────────────────────────────────
    let mut junk = vec![0u8; HEADER_LEN + 64 + MAC_LEN];
    Header::new(PacketType::HandshakeInit, 0xDEAD, 0, Flags::empty())
        .encode_into(&mut junk)
        .unwrap();
    socket.send(&junk).unwrap();

    // Neither the replay, the forgery, nor the junk handshake may elicit a response.
    socket.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    assert!(
        socket.recv(&mut buf).is_err(),
        "a rejected packet must never produce a reply — that would be an oracle"
    );

    let w = session.seal(PacketType::Disconnect, b"", &mut out).unwrap();
    socket.send(&out[..w]).unwrap();

    let stats = node_thread.join().unwrap();
    assert_eq!(stats.rx_packets, 5, "3 echoes + 1 capture + the disconnect");
    assert_eq!(stats.rx_replays, 1, "the replayed packet");
    assert_eq!(stats.rx_auth_failures, 1, "the forged packet");
    // The junk handshake never reached the crypto layer at all: it was dropped by mac1, so it
    // appears in none of these counters. That is the point of the pre-filter.
}

#[test]
fn a_client_cannot_complete_a_handshake_against_an_impostor_node() {
    let device = StaticKeypair::generate().unwrap();
    let real = StaticKeypair::generate().unwrap();
    let impostor = StaticKeypair::generate().unwrap();

    // The impostor answers on the address the client dials, but holds a different key.
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (node_addr, _handle) = spawn_node(socket, impostor);

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.connect(node_addr).unwrap();
    client.set_read_timeout(Some(Duration::from_millis(500))).unwrap();

    // The client pins the real node's key, taken from the signed catalogue.
    let mut initiator = Initiator::new(&device.secret, &real.public, PROLOGUE).unwrap();
    let init = build_init(&mut initiator, &mac1_key(&real.public), b"ClientHello");
    client.send(&init).unwrap();

    let mut buf = [0u8; MAX_PACKET_LEN];
    assert!(
        client.recv(&mut buf).is_err(),
        "an impostor cannot read msg1, so it cannot answer — the client simply times out"
    );
}

#[test]
fn a_session_rejects_packets_from_a_different_session() {
    // Cross-session injection: two live sessions must be cryptographically independent even
    // when an attacker copies the session id from one into the other.
    let mk = || {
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
        (
            TransportSession::new(SESSION_ID, ALGO, i.split().unwrap()),
            TransportSession::new(SESSION_ID, ALGO, r.split().unwrap()),
        )
    };

    let (mut client_a, _node_a) = mk();
    let (_client_b, mut node_b) = mk();

    let mut out = vec![0u8; MAX_PACKET_LEN];
    let w = client_a.seal(PacketType::Data, b"for session A", &mut out).unwrap();
    let mut stolen = out[..w].to_vec();

    assert_eq!(node_b.open(&mut stolen), Err(CryptoError::Authentication));
}

#[test]
fn a_one_sided_rekey_is_rejected_rather_than_silently_accepted() {
    // A rekey is a two-party operation. If one side rotates and the other does not, the
    // epoch parity in the header no longer selects a key the receiver holds. The packet must
    // fail authentication — never be accepted under the old key, and never produce a reply.
    let device = StaticKeypair::generate().unwrap();
    let node = StaticKeypair::generate().unwrap();
    let (node_addr, node_thread) =
        spawn_node(UdpSocket::bind("127.0.0.1:0").unwrap(), node.clone());

    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(node_addr).unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

    let mut initiator = Initiator::new(&device.secret, &node.public, PROLOGUE).unwrap();
    let init = build_init(&mut initiator, &mac1_key(&node.public), b"ClientHello");
    socket.send(&init).unwrap();

    let mut buf = [0u8; MAX_PACKET_LEN];
    let n = socket.recv(&mut buf).unwrap();
    let (header, body) = Header::decode(&buf[..n]).unwrap();
    initiator.read_response(body, &mut [0u8; 256]).unwrap();
    let mut session = TransportSession::new(header.session_id, ALGO, initiator.split().unwrap());

    // Baseline: the channel works.
    let mut out = vec![0u8; MAX_PACKET_LEN];
    let w = session.seal(PacketType::Data, b"before", &mut out).unwrap();
    socket.send(&out[..w]).unwrap();
    let n = socket.recv(&mut buf).unwrap();
    let mut reply = buf[..n].to_vec();
    let (_, plaintext) = session.open(&mut reply).unwrap();
    assert_eq!(plaintext, b"echo:before");
    assert_eq!(session.send_epoch(), 0);

    // Now rotate only the client.
    session.rekey(fresh_keys().0);
    assert_eq!(session.send_epoch(), 1, "the epoch must advance");

    let w = session.seal(PacketType::Data, b"after", &mut out).unwrap();
    socket.send(&out[..w]).unwrap();
    socket.set_read_timeout(Some(Duration::from_millis(400))).unwrap();
    assert!(socket.recv(&mut buf).is_err(), "a one-sided rekey must not be silently accepted");

    let stats = node_thread.join().unwrap();
    assert_eq!(stats.rx_packets, 1, "only the pre-rekey packet was accepted");
    assert_eq!(stats.rx_auth_failures, 1, "the post-rekey packet must be counted as a failure");
}

/// A completed handshake between two throwaway identities, for tests that need key material
/// they can install but do not care where it came from.
fn fresh_keys() -> (aegis_crypto::SplitKeys, aegis_crypto::SplitKeys) {
    let d = StaticKeypair::generate().unwrap();
    let n = StaticKeypair::generate().unwrap();
    let mut i = Initiator::new(&d.secret, &n.public, PROLOGUE).unwrap();
    let mut r = Responder::new(&n.secret, PROLOGUE).unwrap();
    let mut m1 = vec![0u8; INIT_OVERHEAD];
    let x = i.write_init(b"", &mut m1).unwrap();
    r.read_init(&m1[..x], &mut [0u8; 64]).unwrap();
    let mut m2 = vec![0u8; RESP_OVERHEAD];
    let x = r.write_response(b"", &mut m2).unwrap();
    i.read_response(&m2[..x], &mut [0u8; 64]).unwrap();
    (i.split().unwrap(), r.split().unwrap())
}
