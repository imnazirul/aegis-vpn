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
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use aegis_crypto::identity::{StaticKeypair, StaticSecretKey};
use aegis_node::control::{
    Authority, ControlTransport, HttpTransport, SessionEvent, DEFAULT_GRACE, DEFAULT_TTL,
};
use aegis_node::listener::Listener;
use aegis_node::nat::{NatBackend, NatSync, NftBackend, RESYNC_EVERY};
use aegis_node::node::{Node, NodeConfig};
use aegis_node::tun::{NullSink, PacketSink};

/// How often the control-plane loop wakes.
///
/// Short, because a handshake from a device we know nothing about is dropped and the client
/// retries within a second or two — this is what has to have fetched the answer by then.
const CONTROL_TICK: Duration = Duration::from_secs(2);

/// How often usage is reported and live sessions re-checked.
///
/// Every fifteenth tick. Reporting more often would spend a request on a few kilobytes;
/// reporting less often would lose more when the node dies, since anything not yet reported is
/// never counted.
const REPORT_EVERY_TICKS: u32 = 15;

/// How often the kernel's NAT state is compared with what the node wants.
///
/// Short enough that a reconnecting client's forwarded ports come back within a couple of
/// seconds, long enough that a node with no forwards never execs anything.
const NAT_INTERVAL: Duration = Duration::from_secs(2);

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

    if let Some(path) = value(&args, "--generate-key") {
        let keys = StaticKeypair::generate().map_err(io::Error::other)?;
        if std::path::Path::new(&path).exists() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{path} already exists; refusing to overwrite a node identity"),
            ));
        }
        std::fs::write(&path, hex(keys.secret.expose()))?;
        // Only the public half goes to stdout, so a shell transcript never contains the
        // secret. Clients pin this value.
        println!("{}", hex(keys.public.as_bytes()));
        eprintln!("secret written to {path}");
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
    // What clients should show as the address their forwarded ports live on. On a cloud host
    // the machine cannot see its own public address — it sits behind 1:1 NAT — so it has to be
    // told.
    cfg.public_ip = value(&args, "--public-ip");

    // Which resolver clients should use. `none` leaves the client's existing DNS alone, which
    // leaks queries to their ISP but is useful when first bringing a node up. Anything else is
    // a comma-separated list, reached *through* the tunnel like any other traffic.
    if let Some(spec) = value(&args, "--dns") {
        cfg.dns = if spec.eq_ignore_ascii_case("none") {
            Vec::new()
        } else {
            spec.split(',').filter_map(|s| s.trim().parse::<Ipv4Addr>().ok()).collect()
        };
    }

    // Port forwarding needs the kernel to redirect inbound traffic at the client that
    // reserved the port. Probing here rather than lazily means the node knows at startup
    // whether it can honour a reservation, and says so to every client that asks — a port
    // shown as open when nothing could arrive is worse than one shown as merely reserved.
    let mut nat = match value(&args, "--nat").unwrap_or_else(|| "nft".to_owned()).as_str() {
        "none" => None,
        "nft" => Some(NatSync::new(
            Box::new(NftBackend::default()) as Box<dyn NatBackend>,
            RESYNC_EVERY,
        )),
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("--nat must be `nft` or `none`, not `{other}`"),
            ))
        }
    };
    let mut forwarding_note = "disabled (--nat none)".to_owned();
    if let Some(sync) = nat.as_mut() {
        match sync.probe() {
            Ok(()) => forwarding_note = "nftables DNAT".to_owned(),
            Err(e) => {
                // Not fatal. A node that cannot forward ports is still a working VPN, and
                // refusing to start would turn a port-forwarding problem into an outage.
                forwarding_note = format!("unavailable: {e}");
                nat = None;
            }
        }
    }
    cfg.forwarding_traffic_ready = nat.is_some();

    // The control plane. Without one the node runs standalone and the device key *is* the
    // account — which is what it did before accounts existed, and is still useful for a
    // single-user deployment.
    let control_url = value(&args, "--control");
    let control_token = value(&args, "--control-token")
        .or_else(|| std::env::var("AEGIS_CONTROL_TOKEN").ok());

    let authority = match (&control_url, &control_token) {
        (Some(url), Some(token)) => {
            let transport: Arc<dyn ControlTransport> =
                Arc::new(HttpTransport::new(url, token));
            Some(Arc::new(Authority::new(transport, DEFAULT_TTL, DEFAULT_GRACE)))
        }
        (Some(_), None) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--control needs a token: set AEGIS_CONTROL_TOKEN or pass --control-token",
            ))
        }
        // A token with no URL is a misconfiguration worth naming rather than ignoring — it
        // almost certainly means somebody meant to enable accounts and did it half way.
        (None, Some(_)) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AEGIS_CONTROL_TOKEN is set but --control is not; accounts would not be enforced",
            ))
        }
        (None, None) => None,
    };

    let public = keys.public;
    let mut node = Node::new(cfg.clone(), keys).map_err(io::Error::other)?;
    if let Some(authority) = &authority {
        node.set_authority(Arc::clone(authority));
    }
    let listener = Listener::bind(node, &listen)?;

    println!("aegis-node listening on {}", listener.local_addr()?);
    println!("  gateway     {}", cfg.gateway_v4);
    println!("  pool        {} – {}", cfg.pool_first, cfg.pool_last);
    println!("  mtu         {}", cfg.mtu);
    if cfg.dns.is_empty() {
        println!("  dns         none advertised (clients keep their own resolver)");
    } else {
        let list: Vec<String> = cfg.dns.iter().map(ToString::to_string).collect();
        println!("  dns         {}", list.join(", "));
    }
    if let Some(ip) = &cfg.public_ip {
        println!("  public ip   {ip}");
    }
    println!(
        "  port fwd    {}  ports {}-{}",
        forwarding_note,
        cfg.forwarding.allowed_range.start(),
        cfg.forwarding.allowed_range.end()
    );
    match &control_url {
        Some(url) => println!("  accounts    enforced via {url}"),
        None => println!("  accounts    not enforced (standalone: the device key is the account)"),
    }
    println!("  public key  {}", hex(public.as_bytes()));
    println!();
    println!("  Clients must pin this public key. In production it reaches them inside the");
    println!("  Ed25519-signed node catalogue (docs/06-authentication.md §3).");

    let (mut downstream_sink, mut upstream_sink) = open_sinks(&tun_name, use_tun)?;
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

        if let Some(mut sync) = nat {
            let nat_node = listener.node();
            let nat_running = listener.running_flag();
            s.spawn(move || {
                while nat_running.load(Ordering::Acquire) {
                    thread::sleep(NAT_INTERVAL);
                    let Ok(node) = nat_node.lock() else { break };
                    let desired = node.desired_nat();
                    drop(node);

                    match sync.reconcile(&desired) {
                        Ok(change) if !change.is_empty() => println!(
                            "  portfwd nat: +{} -{}{}",
                            change.added,
                            change.removed,
                            if change.resynced { " (full resync)" } else { "" }
                        ),
                        Ok(_) => {}
                        Err(e) => eprintln!("portfwd nat: {e}"),
                    }

                    // Clients are told the truth about whether their ports can carry traffic,
                    // and it is this loop that knows.
                    if let Ok(mut node) = nat_node.lock() {
                        node.set_forwarding_ready(sync.is_healthy());
                    }
                }
                // Leaving rules behind would point a public port at whatever device holds that
                // tunnel address after we are gone.
                if let Err(e) = sync.shutdown() {
                    eprintln!("portfwd nat: could not clear rules on shutdown: {e}");
                }
            });
        }

        if let Some(authority) = authority.clone() {
            let control_node = listener.node();
            let control_running = listener.running_flag();
            s.spawn(move || {
                // Which devices had a session last time round. Diffing this is how session
                // start and end are noticed without putting an HTTP call anywhere near the
                // packet path.
                let mut seen: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();
                let mut tick = 0u32;

                while control_running.load(Ordering::Acquire) {
                    thread::sleep(CONTROL_TICK);
                    tick = tick.wrapping_add(1);

                    // Devices the datapath asked about and could not answer. Served first and
                    // every tick, because a client is retrying its handshake right now.
                    for device in authority.take_wanted() {
                        authority.refresh(&device);
                    }

                    let Ok(mut node) = control_node.lock() else { break };
                    let live: std::collections::HashSet<[u8; 32]> =
                        node.live_devices().into_iter().collect();
                    let reports =
                        if tick % REPORT_EVERY_TICKS == 0 { node.take_usage() } else { Vec::new() };
                    drop(node);

                    for device in live.difference(&seen) {
                        let _ = authority.transport().session(
                            &aegis_node::control::device_hex(device),
                            SessionEvent::Start,
                            None,
                        );
                    }
                    for device in seen.difference(&live) {
                        let _ = authority.transport().session(
                            &aegis_node::control::device_hex(device),
                            SessionEvent::End,
                            None,
                        );
                    }
                    seen = live.clone();

                    if tick % REPORT_EVERY_TICKS != 0 {
                        continue;
                    }

                    // Reporting doubles as a re-check: the answer carries a fresh verdict per
                    // device, so blocking somebody takes effect on the next flush.
                    if !reports.is_empty() {
                        match authority.transport().report(&reports) {
                            Ok(verdicts) => {
                                for keyed in verdicts {
                                    if let Some(device) = parse_device(&keyed.public_key) {
                                        authority.store(device, keyed.decision);
                                    }
                                }
                            }
                            Err(e) => {
                                // The counters were already reset, so this traffic is now lost.
                                // Reporting it again would risk counting it twice, which is
                                // worse than losing an interval of it.
                                eprintln!("usage report failed, {} device(s) not counted: {e}", reports.len());
                            }
                        }
                    }

                    // Devices with no traffic get no verdict from the report, so refresh them.
                    for device in &live {
                        if authority.is_stale(device) {
                            authority.refresh(device);
                        }
                    }

                    // Finally, act on it. The decision lives in `Node::enforce` rather than
                    // here, so it is exercised by the test suite rather than only in production.
                    if let Ok(mut node) = control_node.lock() {
                        for (_, reason) in node.enforce(Instant::now()) {
                            println!("  revoked a session: {reason}");
                        }
                    }
                }
            });
        }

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

/// One TUN queue, shared by the read loop and the write loop.
///
/// Opening the device twice would attach two queues, and the kernel would then deliver
/// arriving packets to whichever it chose — including the one only ever written to, where they
/// would be dropped unread. Duplicating the descriptor keeps both loops on the same queue.
fn open_sinks(
    name: &str,
    use_tun: bool,
) -> io::Result<(Box<dyn PacketSink>, Box<dyn PacketSink>)> {
    if !use_tun {
        return Ok((Box::new(NullSink::default()), Box::new(NullSink::default())));
    }
    #[cfg(target_os = "linux")]
    {
        let reader = aegis_node::tun::LinuxTun::open(name, true)?;
        let writer = reader.try_clone()?;
        Ok((Box::new(writer), Box::new(reader)))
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

/// Turn the control plane's hex key back into a device id.
fn parse_device(hex: &str) -> Option<[u8; 32]> {
    let bytes = decode_hex(hex)?;
    bytes.try_into().ok()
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
  --generate-key <path>  create a node identity, print its public key, exit
  --gateway <ipv4>       tunnel gateway advertised to clients
  --mtu <n>              inner MTU advertised to clients
  --max-sessions <n>     concurrent session cap
  --public-ip <addr>     public address to show clients for forwarded ports
  --dns <a,b|none>       resolvers advertised to clients (default 10.99.0.53)
  --nat <nft|none>       how forwarded ports are redirected  (default nft)
  --control <url>        control plane base URL; enables accounts, limits and blocking
  --control-token <t>    its service token (or set AEGIS_CONTROL_TOKEN)
  -h, --help             this message

The node does not configure addresses, routes or NAT. See docs/04-vpn-server.md §4 for the
nftables ruleset and sysctls it expects to be in place."
    );
}
