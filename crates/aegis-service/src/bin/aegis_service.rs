//! `aegis-service` — the privileged networking service.
//!
//! ```text
//! # run in the foreground (what you want during development):
//! aegis-service --console
//!
//! # without touching the virtual adapter, even if one is available:
//! aegis-service --console --no-adapter
//! ```
//!
//! Registration with the Service Control Manager, the SCM dispatcher and the power/session
//! notifications come with Phase 12 (`docs/03-windows-client.md` §2). Running in the
//! foreground exercises exactly the same supervisor, IPC server and datapath.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use aegis_service::config::{config_path, Config};
use aegis_service::supervisor::{DeviceFactory, Supervisor};

fn main() {
    if let Err(e) = run() {
        eprintln!("aegis-service: {e}");
        std::process::exit(1);
    }
}

fn run() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_usage();
        return Ok(());
    }
    let use_adapter = !args.iter().any(|a| a == "--no-adapter");

    // Claim the machine before doing anything else. Two services cannot share the control
    // pipe, and the second one would be a zombie rather than an error the user ever sees.
    let _singleton = match aegis_service::ipc::acquire_single_instance() {
        Ok(guard) => guard,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            println!("An Aegis service is already running; nothing to do.");
            return Ok(());
        }
        Err(e) => return Err(e),
    };

    println!("aegis-service");
    println!("  config      {}", config_path().display());

    let config = Config::load_or_create()?;
    if config.nodes.is_empty() {
        println!();
        println!("  No nodes are configured yet. Add one to the config file above:");
        println!();
        println!("    {{");
        println!("      \"version\": 1,");
        println!("      \"nodes\": [{{");
        println!("        \"id\": \"dev-local\",");
        println!("        \"name\": \"Local dev node\",");
        println!("        \"country\": \"XX\",");
        println!("        \"endpoint\": \"127.0.0.1:51820\",");
        println!("        \"public_key\": \"<the key aegis-node printed on startup>\"");
        println!("      }}]");
        println!("    }}");
        println!();
    } else {
        for n in &config.nodes {
            println!("  node        {} — {} ({})", n.id, n.name, n.endpoint);
        }
    }

    let factory: Option<DeviceFactory> = if use_adapter { Some(adapter_factory()) } else { None };
    if !use_adapter {
        println!("  adapter     disabled by --no-adapter (tunnel only, no traffic capture)");
    }

    let supervisor = Supervisor::start(factory)?;
    println!("  device key  {}", device_key_line(&supervisor));

    let stop = Arc::new(AtomicBool::new(false));
    let ipc = aegis_service::ipc::spawn(Arc::clone(&supervisor), Arc::clone(&stop))?;
    println!("  ipc         {}", aegis_ipc::PIPE_NAME);
    println!("\nrunning. press Ctrl+C to stop.\n");

    // Mirror events to the console so the service is observable without the UI attached.
    let events = supervisor.subscribe().events;
    let printer = thread::spawn(move || {
        while let Ok(event) = events.recv() {
            match event {
                aegis_ipc::Event::Log(record) => {
                    println!("  [{}] {}: {}", level(&record.level), record.target, record.message);
                }
                aegis_ipc::Event::StatusChanged(status) => {
                    println!("  status: {}", describe(&status));
                }
                aegis_ipc::Event::Notice { severity, text } => {
                    println!("  [{}] {text}", level(&severity));
                }
                aegis_ipc::Event::ForwardsChanged(forwards) => {
                    println!("  forwarded ports: {}", forwards.len());
                    for f in &forwards {
                        println!(
                            "    {:>5}/{:<9} {:?} → {}:{}",
                            f.public_port, f.protocol, f.state, f.local_host, f.local_port
                        );
                    }
                }
                // One line per second of throughput would drown the log; the UI shows these.
                aegis_ipc::Event::Stats(_) => {}
            }
        }
    });

    // The supervisor thread is the process's reason to live; park here until it stops.
    while !stop.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(500));
    }

    supervisor.shutdown();
    let _ = ipc.join();
    let _ = printer.join();
    Ok(())
}

fn device_key_line(supervisor: &Arc<Supervisor>) -> String {
    match supervisor.handle(aegis_ipc::Request::GetDeviceKey) {
        aegis_ipc::Response::DeviceKey(k) => k,
        _ => "<unavailable>".to_owned(),
    }
}

fn level(s: &aegis_ipc::Severity) -> &'static str {
    match s {
        aegis_ipc::Severity::Info => "info",
        aegis_ipc::Severity::Warning => "warn",
        aegis_ipc::Severity::Error => "err ",
    }
}

fn describe(status: &aegis_ipc::ConnectionStatus) -> String {
    use aegis_ipc::ConnectionStatus as S;
    match status {
        S::Disconnected => "disconnected".to_owned(),
        S::Authenticating => "authenticating".to_owned(),
        S::Handshaking { node } => format!("handshaking with {node}"),
        S::ConfiguringNetwork => "configuring network".to_owned(),
        S::Connected(info) => {
            format!("connected to {} as {}", info.node_name, info.tunnel_ip)
        }
        S::Reconnecting { attempt, next_in_secs, reason } => {
            format!("reconnecting (attempt {attempt}, retrying in {next_in_secs}s): {reason}")
        }
        S::Failed { reason } => format!("failed: {reason}"),
    }
}

/// Build the virtual adapter once the node has told us which address to configure.
#[cfg(windows)]
fn adapter_factory() -> DeviceFactory {
    use aegis_service::dataplane::wintun::WintunDevice;
    use aegis_service::dataplane::DataPlaneDevice;

    Box::new(|params| {
        // Only the adapter itself and its own properties. The address, routes and DNS are
        // applied by the supervisor through the rollback journal, so a crash cannot leave them
        // behind (`docs/03-windows-client.md` §4).
        let device = WintunDevice::create("Aegis", "Aegis", None)?;
        device.set_mtu(u32::from(params.mtu))?;
        aegis_service::netcfg::set_interface_metric(
            device.luid(),
            windows_sys::Win32::Networking::WinSock::AF_INET,
            Some(5),
        )?;
        Ok(Box::new(device) as Box<dyn DataPlaneDevice>)
    })
}

/// Build the virtual interface on macOS.
///
/// Shorter than the Windows one because there is nothing to install: `utun` is in the kernel,
/// so this is a socket and an MTU. The interface metric has no macOS equivalent — route
/// preference there is a property of the route, not the interface, so it is set when the
/// routes are.
#[cfg(target_os = "macos")]
fn adapter_factory() -> DeviceFactory {
    use aegis_service::dataplane::utun::UtunDevice;
    use aegis_service::dataplane::DataPlaneDevice;

    Box::new(|params| {
        // `None`: let the kernel pick the first free unit. Asking for a specific utunN fails
        // outright when anything else on the machine already holds it, and other VPN clients
        // commonly do.
        let device = UtunDevice::create(None)?;
        device.set_mtu(u32::from(params.mtu))?;
        Ok(Box::new(device) as Box<dyn DataPlaneDevice>)
    })
}

#[cfg(not(any(windows, target_os = "macos")))]
fn adapter_factory() -> DeviceFactory {
    Box::new(|_params| {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no virtual adapter is implemented for this platform; pass --no-adapter",
        ))
    })
}

fn print_usage() {
    println!(
        "\
aegis-service — Aegis VPN networking service

  --console      run in the foreground (currently the only mode)
  --no-adapter   do not create a virtual adapter; maintain the tunnel only
  -h, --help     this message

The UI connects over the named pipe and holds no authority of its own: every request is
re-authorized here (docs/03-windows-client.md §7)."
    );
}
