//! **Prototype P1** — virtual adapter and packet I/O (`docs/11-roadmap.md` §3).
//!
//! Retires risk R1, the highest-impact risk in the project: *can we create an L3 adapter,
//! read the packets Windows sends to it, and inject packets Windows accepts, from a Rust
//! process?*
//!
//! Acceptance criteria:
//! 1. `ping 10.99.0.1` is answered — by this program, not by any kernel component.
//! 2. Packets flow in both directions with no leak, no crash and no allocation per packet.
//! 3. The adapter disappears when the process exits, including on Ctrl+C.
//!
//! # Running
//!
//! ```text
//! # from an ELEVATED shell, with wintun.dll beside the executable:
//! cargo build -p aegis-service --bin p1-tundump
//! copy <path-to>\wintun.dll target\debug\
//! target\debug\p1-tundump.exe
//!
//! # then, in another shell:
//! ping 10.99.0.1
//! ```

#![allow(unsafe_code)] // console control handler only

// Everything below is Windows-only, including the state: this prototype exists to prove the
// Wintun adapter works, and there is no meaningful non-Windows version of that. Off Windows
// the binary still builds — so `cargo build --workspace` is not a lie there — and says why it
// cannot run.

#[cfg(windows)]
use std::io::{self, Write};
#[cfg(windows)]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(windows)]
use std::sync::Mutex;
#[cfg(windows)]
use std::time::Instant;

#[cfg(windows)]
use aegis_proto::inner::{make_icmp_echo_reply, proto, InnerPacket};
#[cfg(windows)]
use aegis_proto::MAX_INNER_LEN;

#[cfg(windows)]
use aegis_service::dataplane::wintun::{WintunDevice, WintunShutdown};
#[cfg(windows)]
use aegis_service::dataplane::{DataPlaneDevice, DataPlaneShutdown};

#[cfg(windows)]
const ADAPTER_NAME: &str = "Aegis";
#[cfg(windows)]
const TUNNEL_TYPE: &str = "Aegis";
#[cfg(windows)]
const CLIENT_ADDR: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 99, 4, 23);
#[cfg(windows)]
const PREFIX_LEN: u8 = 16;
#[cfg(windows)]
const GATEWAY_ADDR: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 99, 0, 1);

#[cfg(windows)]
static SHUTDOWN: Mutex<Option<WintunShutdown>> = Mutex::new(None);
#[cfg(windows)]
static PACKETS_IN: AtomicU64 = AtomicU64::new(0);
#[cfg(windows)]
static PACKETS_OUT: AtomicU64 = AtomicU64::new(0);

#[cfg(windows)]
fn main() {
    if let Err(e) = run() {
        eprintln!("\nP1 failed: {e}");
        std::process::exit(1);
    }
}

#[cfg(windows)]
fn run() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let dll_path = arg_value(&args, "--dll");
    let mtu: u32 = arg_value(&args, "--mtu")
        .and_then(|s| s.parse().ok())
        .unwrap_or(u32::from(aegis_proto::DEFAULT_INNER_MTU));

    println!("aegis P1 — virtual adapter and packet I/O prototype");
    println!("  adapter : {ADAPTER_NAME}");
    println!("  address : {CLIENT_ADDR}/{PREFIX_LEN}");
    println!("  gateway : {GATEWAY_ADDR}  (answered in user mode by this process)");
    println!("  mtu     : {mtu}");

    let device = WintunDevice::create_with_dll(ADAPTER_NAME, TUNNEL_TYPE, None, dll_path.as_deref())
        .map_err(explain_create_failure)?;

    let (maj, min) = device.driver_version();
    println!("  driver  : wintun {maj}.{min}");
    println!("  luid    : {:#018x}", device.luid());

    aegis_service::netcfg::assign_ipv4(device.luid(), CLIENT_ADDR, PREFIX_LEN)?;
    device.set_mtu(mtu)?;
    aegis_service::netcfg::set_interface_metric(
        device.luid(),
        windows_sys::Win32::Networking::WinSock::AF_INET,
        Some(5),
    )?;

    install_ctrl_handler(device.shutdown_handle());

    println!("\nready. try:  ping {GATEWAY_ADDR}\npress Ctrl+C to stop.\n");

    // One reusable buffer for the whole run. Zero allocation on the packet path is an
    // explicit requirement (docs/03-windows-client.md §6), so this loop must not grow one.
    let mut buf = vec![0u8; MAX_INNER_LEN];
    let started = Instant::now();

    loop {
        let len = match device.read_packet(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => break,
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
                eprintln!("oversize packet dropped: {e}");
                continue;
            }
            Err(e) => return Err(e),
        };
        PACKETS_IN.fetch_add(1, Ordering::Relaxed);

        let pkt = &mut buf[..len];
        let Some(parsed) = InnerPacket::parse(pkt) else {
            println!("  <unparseable {len} byte packet>");
            continue;
        };

        println!(
            "  in  {:>15} -> {:<15} {:<6} {len:>5}B",
            parsed.src,
            parsed.dst,
            proto_name(parsed.protocol),
        );

        // Answer pings to the gateway address so the loop is provably end to end: Windows
        // built this packet, we received it in user mode, and Windows must accept what we
        // send back.
        if parsed.dst == std::net::IpAddr::V4(GATEWAY_ADDR)
            && parsed.protocol == proto::ICMP
            && make_icmp_echo_reply(pkt)
        {
            match device.write_packet(pkt) {
                Ok(()) => {
                    PACKETS_OUT.fetch_add(1, Ordering::Relaxed);
                    let replied = InnerPacket::parse(pkt).expect("we just built this");
                    println!(
                        "  out {:>15} -> {:<15} {:<6} {len:>5}B  (echo reply)",
                        replied.src,
                        replied.dst,
                        proto_name(replied.protocol),
                    );
                }
                Err(e) => eprintln!("  !! injection failed: {e}"),
            }
        }
        io::stdout().flush().ok();
    }

    let elapsed = started.elapsed();
    println!(
        "\nstopped after {:.1}s — {} packets in, {} packets out",
        elapsed.as_secs_f64(),
        PACKETS_IN.load(Ordering::Relaxed),
        PACKETS_OUT.load(Ordering::Relaxed),
    );
    // Dropping the device ends the session, closes the adapter and unloads the DLL, which is
    // acceptance criterion 3. Verify with `Get-NetAdapter` after exit.
    drop(device);
    println!("adapter removed.");
    Ok(())
}

#[cfg(not(windows))]
fn main() {
    eprintln!("P1 exercises the Wintun datapath and only runs on Windows.");
    eprintln!("The macOS datapath is `dataplane::utun`, exercised by aegis-service itself.");
    std::process::exit(1);
}

#[cfg(windows)]
fn arg_value(args: &[String], flag: &str) -> Option<String> {
    let i = args.iter().position(|a| a == flag)?;
    args.get(i + 1).cloned()
}

#[cfg(windows)]
fn proto_name(p: u8) -> &'static str {
    match p {
        proto::ICMP => "icmp",
        proto::TCP => "tcp",
        proto::UDP => "udp",
        proto::ICMPV6 => "icmp6",
        _ => "other",
    }
}

#[cfg(windows)]
fn explain_create_failure(e: io::Error) -> io::Error {
    let hint = match e.raw_os_error() {
        Some(5) => "\n  hint: run this from an ELEVATED shell — creating an adapter needs \
                    Administrator.",
        Some(_) | None if e.kind() == io::ErrorKind::NotFound => {
            "\n  hint: wintun.dll was not found. Put it next to the executable, or pass \
             --dll <path>. See docs/00-overview.md §1 — this dependency is a decision you \
             still have to make."
        }
        _ => "",
    };
    io::Error::new(e.kind(), format!("{e}{hint}"))
}

#[cfg(windows)]
fn install_ctrl_handler(handle: WintunShutdown) {
    use windows_sys::Win32::Foundation::BOOL;
    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;

    *SHUTDOWN.lock().expect("fresh mutex is never poisoned") = Some(handle);

    unsafe extern "system" fn handler(_ctrl_type: u32) -> BOOL {
        if let Ok(guard) = SHUTDOWN.lock() {
            if let Some(h) = *guard {
                h.shutdown();
            }
        }
        1 // handled: do not let the default handler kill us before teardown runs
    }

    // SAFETY: `handler` has the required signature and static lifetime.
    unsafe { SetConsoleCtrlHandler(Some(handler), 1) };
}
