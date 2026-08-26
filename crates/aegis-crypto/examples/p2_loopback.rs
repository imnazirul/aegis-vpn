//! **Prototype P2** — a complete ATP/1 session over a real UDP socket.
//!
//! This is the Phase 2 exit criterion from `docs/11-roadmap.md`: *client and node complete a
//! handshake and exchange authenticated packets*. Both ends run in one process over
//! localhost so the whole protocol stack is exercisable on any machine, with no VPS, no
//! adapter, and no Administrator rights.
//!
//! It also demonstrates the three rejection paths that matter, so they can be seen working
//! rather than taken on trust:
//!
//! * a packet with a bad `mac1` is dropped **before** any curve arithmetic,
//! * a forged data packet fails authentication,
//! * a captured packet replayed later is refused by the replay window.
//!
//! ```text
//! cargo run -p aegis-crypto --example p2_loopback
//! ```

use std::net::{SocketAddr, UdpSocket};
use std::sync::mpsc;
use std::thread;

use aegis_crypto::aead::{cpu_has_aes_hardware, AeadAlgorithm};
use aegis_crypto::cookie::{mac1, mac1_key, verify_mac1, MAC_LEN};
use aegis_crypto::handshake::{Initiator, Responder, INIT_OVERHEAD, PROLOGUE, RESP_OVERHEAD};
use aegis_crypto::identity::StaticKeypair;
use aegis_crypto::{CryptoError, TransportSession};
use aegis_proto::{Flags, Header, PacketType, HEADER_LEN, MAX_PACKET_LEN};

const SESSION_ID: u32 = 0x00A1_0001;

type Fallible<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn main() -> Fallible {
    println!("aegis P2 — ATP/1 handshake and encrypted transport over UDP\n");

    // Identities. In production the device key lives in the TPM and the node key is enrolled
    // by an operator; here both are ephemeral.
    let device = StaticKeypair::generate()?;
    let node = StaticKeypair::generate()?;
    println!("  device  {:?}", device.public);
    println!("  node    {:?}", node.public);

    let algorithm =
        AeadAlgorithm::negotiate(cpu_has_aes_hardware(), cpu_has_aes_hardware());
    println!("  aead    {algorithm:?}  (hardware AES: {})\n", cpu_has_aes_hardware());

    let node_socket = UdpSocket::bind("127.0.0.1:0")?;
    let node_addr = node_socket.local_addr()?;
    let (ready_tx, ready_rx) = mpsc::channel();

    let node_keys = node.clone();
    let node_thread = thread::spawn(move || run_node(&node_socket, &node_keys, algorithm, &ready_tx));

    ready_rx.recv()?; // node is listening
    run_client(node_addr, &device, &node, algorithm)?;

    node_thread.join().expect("node thread panicked")?;
    println!("\nP2 complete: handshake, encrypted transport, and all three rejection paths.");
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────── client ──

fn run_client(
    node_addr: SocketAddr,
    device: &StaticKeypair,
    node: &StaticKeypair,
    algorithm: AeadAlgorithm,
) -> Fallible {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.connect(node_addr)?;

    let mac_key = mac1_key(&node.public);
    let mut initiator = Initiator::new(&device.secret, &node.public, PROLOGUE)?;

    // ── HandshakeInit ────────────────────────────────────────────────────────────────────
    // Wire layout: [ATP header 16][Noise msg1][mac1 16]
    let hello = b"ClientHello{versions:[1.0],features:PF|MTU|MIG}";
    let mut wire = vec![0u8; HEADER_LEN + hello.len() + INIT_OVERHEAD + MAC_LEN];

    Header::new(PacketType::HandshakeInit, SESSION_ID, 0, Flags::empty())
        .encode_into(&mut wire)?;
    let n = initiator.write_init(hello, &mut wire[HEADER_LEN..])?;
    let end = HEADER_LEN + n;
    let tag = mac1(&mac_key, &wire[..end]);
    wire[end..end + MAC_LEN].copy_from_slice(&tag);
    let total = end + MAC_LEN;

    socket.send(&wire[..total])?;
    println!("  → HandshakeInit          {total:>4} bytes");

    // ── HandshakeResp ────────────────────────────────────────────────────────────────────
    let mut buf = [0u8; MAX_PACKET_LEN];
    let n = socket.recv(&mut buf)?;
    let (header, body) = Header::decode(&buf[..n])?;
    assert_eq!(header.ptype, PacketType::HandshakeResp);

    let mut server_hello = [0u8; 256];
    let len = initiator.read_response(body, &mut server_hello)?;
    println!("  ← HandshakeResp          {n:>4} bytes");
    println!("     {}", String::from_utf8_lossy(&server_hello[..len]));

    let mut session = TransportSession::new(header.session_id, algorithm, initiator.split()?);
    println!("     session {:#010x} established\n", session.session_id());

    // ── Encrypted data ───────────────────────────────────────────────────────────────────
    let mut out = vec![0u8; MAX_PACKET_LEN];
    for msg in ["first inner packet", "second inner packet", "third inner packet"] {
        let n = session.seal(PacketType::Data, msg.as_bytes(), &mut out)?;
        socket.send(&out[..n])?;
        println!("  → Data  {n:>4}B  ct={}…", hex(&out[HEADER_LEN..HEADER_LEN + 8]));

        let n = socket.recv(&mut buf)?;
        let mut reply = buf[..n].to_vec();
        let (_, plaintext) = session.open(&mut reply)?;
        println!("  ← Data  {n:>4}B  \"{}\"", String::from_utf8_lossy(plaintext));
    }

    // ── Rejection path 3: replay ─────────────────────────────────────────────────────────
    // Capture a packet, then send it again. The node must refuse the duplicate.
    let n = session.seal(PacketType::Data, b"replay me", &mut out)?;
    let captured = out[..n].to_vec();
    socket.send(&captured)?;
    let n = socket.recv(&mut buf)?;
    let mut reply = buf[..n].to_vec();
    session.open(&mut reply)?;
    println!("\n  → replaying a captured packet…");
    socket.send(&captured)?;

    // ── Rejection path 2: forgery ────────────────────────────────────────────────────────
    let mut forged = captured.clone();
    let last = forged.len() - 1;
    forged[last] ^= 0xFF;
    println!("  → sending a forged packet…");
    socket.send(&forged)?;

    // ── Rejection path 1: bad mac1 ───────────────────────────────────────────────────────
    let mut junk = vec![0u8; HEADER_LEN + 64 + MAC_LEN];
    Header::new(PacketType::HandshakeInit, 0xDEAD, 0, Flags::empty()).encode_into(&mut junk)?;
    println!("  → sending a handshake with a bad mac1…");
    socket.send(&junk)?;

    // Tell the node we are finished.
    let n = session.seal(PacketType::Disconnect, b"", &mut out)?;
    socket.send(&out[..n])?;

    let s = session.stats();
    println!(
        "\n  client stats: tx {} pkts / {} B, rx {} pkts / {} B",
        s.tx_packets, s.tx_bytes, s.rx_packets, s.rx_bytes
    );
    Ok(())
}

// ───────────────────────────────────────────────────────────────────────────────── node ──

fn run_node(
    socket: &UdpSocket,
    keys: &StaticKeypair,
    algorithm: AeadAlgorithm,
    ready: &mpsc::Sender<()>,
) -> Fallible {
    // The mac1 key is derived from the node's own public key — the same value every client
    // computes from the signed node catalogue.
    let mac_key = mac1_key(&keys.public);
    let secret = &keys.secret;

    ready.send(()).ok();

    let mut buf = [0u8; MAX_PACKET_LEN];
    let mut session: Option<TransportSession> = None;
    let mut peer: Option<SocketAddr> = None;

    loop {
        let (n, from) = socket.recv_from(&mut buf)?;
        let Ok((header, _)) = Header::decode(&buf[..n]) else {
            println!("     [node] malformed packet dropped");
            continue;
        };

        match header.ptype {
            PacketType::HandshakeInit => {
                // Cheap pre-filter first: reject junk without touching X25519.
                if n < HEADER_LEN + MAC_LEN {
                    continue;
                }
                let split = n - MAC_LEN;
                let tag: [u8; MAC_LEN] = buf[split..n].try_into().expect("sized");
                if !verify_mac1(&mac_key, &buf[..split], &tag) {
                    println!("     [node] DROP: bad mac1 — rejected before any curve operation");
                    continue;
                }

                let mut responder = Responder::new(secret, PROLOGUE)?;
                let mut hello = [0u8; 256];
                let len = responder.read_init(&buf[HEADER_LEN..split], &mut hello)?;
                println!(
                    "     [node] authenticated device {:?}",
                    responder.remote_static().expect("known after msg1")
                );
                println!("     [node] {}", String::from_utf8_lossy(&hello[..len]));

                let server_hello =
                    b"ServerHello{ip:10.99.4.23/32,dns:10.99.0.53,mtu:1380,keepalive:15}";
                let mut out = vec![0u8; HEADER_LEN + server_hello.len() + RESP_OVERHEAD];
                Header::new(PacketType::HandshakeResp, SESSION_ID, 0, Flags::empty())
                    .encode_into(&mut out)?;
                let w = responder.write_response(server_hello, &mut out[HEADER_LEN..])?;
                socket.send_to(&out[..HEADER_LEN + w], from)?;

                session = Some(TransportSession::new(SESSION_ID, algorithm, responder.split()?));
                peer = Some(from);
            }

            _ => {
                let Some(sess) = session.as_mut() else { continue };
                let mut packet = buf[..n].to_vec();
                match sess.open(&mut packet) {
                    Ok((h, plaintext)) if h.ptype == PacketType::Disconnect => {
                        let s = sess.stats();
                        println!(
                            "     [node] stats: rx {} ok, {} auth failures, {} replays",
                            s.rx_packets, s.rx_auth_failures, s.rx_replays
                        );
                        let _ = plaintext;
                        return Ok(());
                    }
                    Ok((_, plaintext)) => {
                        let echo = format!("echo: {}", String::from_utf8_lossy(plaintext));
                        let mut out = vec![0u8; MAX_PACKET_LEN];
                        let w = sess.seal(PacketType::Data, echo.as_bytes(), &mut out)?;
                        socket.send_to(&out[..w], peer.unwrap_or(from))?;
                    }
                    Err(CryptoError::Replay(e)) => {
                        println!("     [node] DROP: replay — {e}");
                    }
                    Err(CryptoError::Authentication) => {
                        println!("     [node] DROP: authentication failed (forged or tampered)");
                    }
                    Err(e) => println!("     [node] DROP: {e}"),
                }
            }
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
