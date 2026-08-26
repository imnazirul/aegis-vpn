//! `aegis-node` — the edge node daemon.
//!
//! ```text
//! # Linux, with CAP_NET_ADMIN:
//! aegis-node --listen 0.0.0.0:51820 --tun aegis0 --key /etc/aegis/node.key
//!
//! # any platform, for development — everything except the final hop to the Internet:
//! aegis-node --listen 127.0.0.1:51820 --no-tun --print-key
//! ```
//!
//! On Linux the caller is responsible for the interface's address, the routes and the NAT
//! rules; the node only moves packets. That separation is deliberate — `docs/04-vpn-server.md`
//! §4 keeps the nftables ruleset declarative and auditable rather than generated implicitly by
//! whatever the daemon happens to do at startup.

use std::io;
use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Duration;

use aegis_crypto::identity::{StaticKeypair, StaticSecretKey};
use aegis_node::listener::Listener;
use aegis_node::node::{Node, NodeConfig};
use aegis_node::tun::{NullSink, PacketSink};

fn main() {
    if let Err(e) = run() {
        eprintln!("aegis-node: {e}");
        std::process::exit(1);
    }
}

fn run() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if flag(&args, "--help") || flag(&args, "-h") {
        print_usage();
        return Ok(());
    }

    let listen = value(&args, "--listen").unwrap_or_else(|| "0.0.0.0:51820".to_owned());
    let tun_name = value(&args, "--tun").unwrap_or_else(|| "aegis0".to_owned());
    let use_tun = !flag(&args, "--no-tun");

    let keys = match value(&args, "--key") {
        Some(path) => load_key(&path)?,
        None => {
            eprintln!("no --key given: generating an ephemeral identity (development only)");
            StaticKeypair::generate().map_err(io::Error::other)?
        }
    };

    let mut cfg = NodeConfig::default();
    if let Some(g) = value(&args, "--gateway").and_then(|s| s.parse::<Ipv4Addr>().ok()) {
        cfg.gateway_v4 = g;
    }
    if let Some(m) = value(&args, "--mtu").and_then(|s| s.parse::<u16>().ok()) {
        cfg.mtu = m;
    }
    if let Some(n) = value(&args, "--max-sessions").and_then(|s| s.parse::<usize>().ok()) {
        cfg.max_sessions = n;
    }

    let public = keys.public;
    let node = Node::new(cfg.clone(), keys).map_err(io::Error::other)?;
    let listener = Listener::bind(node, &listen)?;

    println!("aegis-node listening on {}", listener.local_addr()?);
    println!("  gateway     {}", cfg.gateway_v4);
    println!("  pool        {} – {}", cfg.pool_first, cfg.pool_last);
    println!("  mtu         {}", cfg.mtu);
    println!("  public key  {}", hex(public.as_bytes()));
    println!();
    println!("  Clients must pin this public key. In production it reaches them inside the");
    println!("  Ed25519-signed node catalogue (docs/06-authentication.md §3).");

    let mut downstream_sink = open_sink(&tun_name, use_tun)?;
    let mut upstream_sink = open_sink(&tun_name, use_tun)?;
    println!("  data plane  {}\n", downstream_sink.name());

    // Shutdown today is process termination (Ctrl+C / SIGTERM); the loops hold no state that
    // needs flushing and sessions re-handshake in one round trip. `running_flag` exists so
    // tests and the systemd integration in Phase 12 can stop the loops cleanly.
    thread::scope(|s| {
        s.spawn(|| {
            if let Err(e) = listener.run_upstream(upstream_sink.as_mut()) {
                eprintln!("upstream loop stopped: {e}");
            }
        });

        let stats_node = listener.node();
        let stats_running = listener.running_flag();
        s.spawn(move || {
            while stats_running.load(Ordering::Acquire) {
                thread::sleep(Duration::from_secs(10));
                if let Ok(node) = stats_node.lock() {
                    let st = node.stats();
                    println!(
                        "  sessions {:<4} hs {:<6} fwd {:<8} sealed {:<8} \
                         drop[mac1 {} auth {} replay {} spoof {} unknown {}]",
                        node.session_count(),
                        st.handshakes_ok,
                        st.rx_forwarded,
                        st.tx_sealed,
                        st.dropped_bad_mac1,
                        st.dropped_auth,
                        st.dropped_replay,
                        st.dropped_spoofed,
                        st.dropped_unknown_session,
                    );
                }
            }
        });

        if let Err(e) = listener.run_downstream(downstream_sink.as_mut()) {
            eprintln!("downstream loop stopped: {e}");
        }
        listener.stop();
    });

    println!("\naegis-node stopped.");
    Ok(())
}

fn open_sink(name: &str, use_tun: bool) -> io::Result<Box<dyn PacketSink>> {
    if !use_tun {
        return Ok(Box::new(NullSink::default()));
    }
    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(aegis_node::tun::LinuxTun::open(name, true)?))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = name;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "a TUN device needs Linux; pass --no-tun to run the protocol stack without one",
        ))
    }
}

fn load_key(path: &str) -> io::Result<StaticKeypair> {
    let raw = std::fs::read_to_string(path)?;
    let bytes = decode_hex(raw.trim()).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "key file must be 64 hex characters")
    })?;
    let secret = StaticSecretKey::from_slice(&bytes).map_err(io::Error::other)?;
    StaticKeypair::from_secret(secret).map_err(io::Error::other)
}

fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn value(args: &[String], name: &str) -> Option<String> {
    let i = args.iter().position(|a| a == name)?;
    args.get(i + 1).cloned()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn print_usage() {
    println!(
        "\
aegis-node — Aegis VPN edge node

  --listen <addr:port>   UDP address to bind        (default 0.0.0.0:51820)
  --tun <name>           TUN interface name         (default aegis0, Linux only)
  --no-tun               run without a TUN device   (development)
  --key <path>           node secret key, 64 hex characters
  --gateway <ipv4>       tunnel gateway advertised to clients
  --mtu <n>              inner MTU advertised to clients
  --max-sessions <n>     concurrent session cap
  -h, --help             this message

The node does not configure addresses, routes or NAT. See docs/04-vpn-server.md §4 for the
nftables ruleset and sysctls it expects to be in place."
    );
}
