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
    // Started by the service manager rather than by a person. This has to be the very first
    // thing: Windows expects the dispatcher within about 30 seconds of process start, and a
    // service that prints to a console it does not have will panic on the first line. launchd
    // is less demanding, but the path is the same one.
    #[cfg(any(windows, target_os = "macos"))]
    if std::env::args().any(|a| a == aegis_service::scm::SERVICE_ARG) {
        if let Err(e) = aegis_service::scm::run(service_body) {
            eprintln!("aegis-service: {e}");
            std::process::exit(1);
        }
        return;
    }

    if let Err(e) = run() {
        eprintln!("aegis-service: {e}");
        std::process::exit(1);
    }
}

/// What the service does once the system has been told it is running.
///
/// Silent by design: there is no console to print to. Everything worth saying goes to the
/// supervisor's log, which the app shows.
#[cfg(any(windows, target_os = "macos"))]
fn service_body(stop: &Arc<AtomicBool>) -> io::Result<()> {
    serve(true, stop, |_| {})
}

fn run() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_usage();
        return Ok(());
    }
    #[cfg(any(windows, target_os = "macos"))]
    {
        use aegis_service::scm;

        if args.iter().any(|a| a == "--install") {
            let exe = std::env::current_exe()?;
            scm::install(&exe)?;
            println!("Installed and started {}.", scm::DISPLAY_NAME);
            println!("  binary  {}", exe.display());
            println!();
            #[cfg(windows)]
            {
                println!("It now starts with Windows and runs as LocalSystem, so the app no");
                println!("longer needs to be run as Administrator. Remove it with --uninstall.");
            }
            #[cfg(target_os = "macos")]
            {
                println!("It now starts with the machine and runs as root, so the app itself");
                println!("never needs privilege. Remove it with --uninstall.");
            }
            return Ok(());
        }
        if args.iter().any(|a| a == "--uninstall") {
            scm::uninstall()?;
            println!("Removed {}.", scm::DISPLAY_NAME);
            return Ok(());
        }
        if args.iter().any(|a| a == "--status") {
            match scm::state()? {
                Some(state) => println!("{} is {}.", scm::DISPLAY_NAME, scm::describe_state(state)),
                None => println!("{} is not installed. Install it with --install.", scm::DISPLAY_NAME),
            }
            return Ok(());
        }
    }

    let use_adapter = !args.iter().any(|a| a == "--no-adapter");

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

    if !use_adapter {
        println!("  adapter     disabled by --no-adapter (tunnel only, no traffic capture)");
    }

    let stop = Arc::new(AtomicBool::new(false));
    let result = serve(use_adapter, &stop, |supervisor| {
        println!("  device key  {}", device_key_line(supervisor));
        println!("  ipc         {}", aegis_ipc::PIPE_NAME);
        println!("\nrunning. press Ctrl+C to stop.\n");

        // Mirror events to the console so the service is observable without the UI attached.
        // Detached rather than joined: the channel closes when the supervisor shuts down, so
        // the thread ends on its own and there is nothing left to wait for.
        let events = supervisor.subscribe().events;
        thread::spawn(move || {
            while let Ok(event) = events.recv() {
                match event {
                    aegis_ipc::Event::Log(record) => {
                        println!(
                            "  [{}] {}: {}",
                            level(&record.level),
                            record.target,
                            record.message
                        );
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
                    aegis_ipc::Event::AccountChanged(account) => {
                        println!(
                            "  account: {}",
                            match (&account.email, account.signed_in) {
                                (Some(email), true) => format!("signed in as {email}"),
                                _ => "signed out".to_owned(),
                            }
                        );
                    }
                    // One line per second of throughput would drown the log; the UI shows it.
                    aegis_ipc::Event::Stats(_) => {}
                }
            }
        });
    });

    if result.as_ref().is_err_and(|e| e.kind() == io::ErrorKind::AlreadyExists) {
        println!("An Aegis service is already running; nothing to do.");
        return Ok(());
    }
    result
}

/// Everything the service actually is, shared by the console and the SCM.
///
/// `ready` runs once the pipe is open, and is where the console prints its banner and starts
/// mirroring events. As a service it does nothing, because there is nowhere for output to go.
fn serve(
    use_adapter: bool,
    stop: &Arc<AtomicBool>,
    ready: impl FnOnce(&Arc<Supervisor>),
) -> io::Result<()> {
    // Claim the machine before doing anything else. Two services cannot share the control
    // pipe, and the second one would be a zombie rather than an error the user ever sees.
    // Propagated rather than swallowed. As a service, exiting silently the moment something
    // else holds the pipe looks to Windows like a service that starts and immediately stops,
    // with no reason given anywhere — which is exactly the situation a stray console copy
    // creates.
    let _singleton = aegis_service::ipc::acquire_single_instance()?;

    let factory: Option<DeviceFactory> = if use_adapter { Some(adapter_factory()) } else { None };
    let supervisor = Supervisor::start(factory)?;
    let ipc = aegis_service::ipc::spawn(Arc::clone(&supervisor), Arc::clone(stop))?;

    ready(&supervisor);

    // The supervisor thread is the process's reason to live; park here until it stops.
    while !stop.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(500));
    }

    supervisor.shutdown();
    let _ = ipc.join();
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
        S::Disconnecting => "disconnecting".to_owned(),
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

  --console      run in the foreground
  --no-adapter   do not create a virtual adapter; maintain the tunnel only
  --install      register as a Windows service, start it, and start it at every boot
  --uninstall    stop and remove that service
  --status       report whether the service is installed and running
  -h, --help     this message

--install and --uninstall need an elevated prompt. Once installed, the service runs as
LocalSystem and the app does not need to be elevated at all.

The UI connects over the named pipe and holds no authority of its own: every request is
re-authorized here (docs/03-windows-client.md §7)."
    );
}
