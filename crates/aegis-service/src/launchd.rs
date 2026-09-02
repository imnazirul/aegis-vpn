//! launchd integration — the macOS counterpart of [`crate::scm`].
//!
//! The public surface here is deliberately identical to the Windows one, so
//! `bin/aegis_service.rs` needs no structure of its own per platform: `install`, `uninstall`,
//! `state`, `describe_state`, `run`, and the same four constants. `lib.rs` exposes whichever is
//! real as `scm`.
//!
//! # Why the binary is copied
//!
//! `install` does not point launchd at the executable it was run from. A `.app` bundle lives
//! somewhere the user can write — `/Applications` is group-writable by `admin`, and a bundle in
//! `~/Downloads` is writable by anyone at all. A root daemon whose binary can be replaced by an
//! unprivileged process is a root escalation with extra steps, and it is the mistake that has
//! produced a long line of macOS privilege-escalation advisories.
//!
//! So the binary is copied into `/Library/Application Support/Aegis`, owned by `root:wheel` and
//! not writable by anyone else, and that copy is what the daemon runs.
//!
//! # Why not `SMJobBless`
//!
//! `SMJobBless` is the framework-blessed way to install a privileged helper, and it is better
//! than this: it verifies a code signature before installing. It also *requires* one — the app
//! and the helper must both be signed with a Developer ID and carry matching
//! `SMPrivilegedExecutables` requirements. Until this project is signed there is nothing for it
//! to verify, so installation goes through an administrator authorization prompt instead. That
//! is a real difference in assurance and is recorded here rather than glossed over: an attacker
//! who can already prompt the user for admin credentials can install anything.

use std::io;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// The service's name, as it appears in messages.
pub const SERVICE_NAME: &str = "AegisVPN";

/// The name shown to a person.
pub const DISPLAY_NAME: &str = "Aegis VPN";

/// What the service is for.
pub const DESCRIPTION: &str =
    "Carries Aegis VPN tunnels and applies the network configuration they need.";

/// The argument launchd starts the daemon with.
pub const SERVICE_ARG: &str = "--service";

/// launchd's identifier for the job. Reverse-DNS by convention, and the key for every
/// `launchctl` operation below.
const LABEL: &str = "com.aegisvpn.service";

/// Where the job definition lives. `LaunchDaemons`, not `LaunchAgents`: this runs as root,
/// before and independently of anyone logging in.
const PLIST_PATH: &str = "/Library/LaunchDaemons/com.aegisvpn.service.plist";

/// Where the daemon's own copy of the binary lives.
const INSTALL_DIR: &str = "/Library/Application Support/Aegis";

/// The binary launchd actually runs.
const INSTALLED_BINARY: &str = "/Library/Application Support/Aegis/aegis-service";

/// Reported by [`state`] when the job is loaded and running.
const RUNNING: u32 = 4;

/// Reported by [`state`] when the job is loaded but not running.
const STOPPED: u32 = 1;

/// What the service does once launchd has started it.
///
/// Returns when the flag is set. The flag is what a stop request sets, so the body's only
/// obligation is to notice it.
pub type ServiceBody = fn(&Arc<AtomicBool>) -> io::Result<()>;

/// Set by the `SIGTERM` handler. A signal handler may touch essentially nothing else.
static TERMINATED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_terminate(_signal: libc::c_int) {
    TERMINATED.store(true, Ordering::Release);
}

/// Load a job, working on both the modern and the legacy `launchctl`.
///
/// `bootstrap` arrived in macOS 10.11 and is the right call; `load -w` is deprecated but still
/// works and is all that some systems have. Trying the modern one first and falling back costs
/// one failed process and removes a whole class of "works on my machine".
fn launchctl_load() -> io::Result<()> {
    match run_tool("/bin/launchctl", &["bootstrap", "system", PLIST_PATH]) {
        Ok(_) => Ok(()),
        Err(modern) => run_tool("/bin/launchctl", &["load", "-w", PLIST_PATH])
            .map(|_| ())
            .map_err(|legacy| {
                io::Error::other(format!(
                    "launchd would not load the service.\n  bootstrap: {modern}\n  load: {legacy}"
                ))
            }),
    }
}

/// Unload a job. Never an error: this also runs before an install, when there may be nothing
/// loaded at all.
fn launchctl_unload() {
    let target = format!("system/{LABEL}");
    if run_tool("/bin/launchctl", &["bootout", &target]).is_err() {
        let _ = run_tool("/bin/launchctl", &["unload", "-w", PLIST_PATH]);
    }
}

/// Run a command, quoting what it said when it fails.
fn run_tool(program: &str, args: &[&str]) -> io::Result<String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| io::Error::new(e.kind(), format!("could not run {program}: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if stderr.trim().is_empty() { stdout } else { stderr };
        return Err(io::Error::other(format!(
            "{program} {}: {}",
            args.join(" "),
            detail.trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Whether this process is root.
fn is_root() -> bool {
    // SAFETY: `geteuid` takes nothing and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

fn require_root(action: &str) -> io::Result<()> {
    if is_root() {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("{action} needs root: run it with sudo, or let the app ask for permission"),
    ))
}

/// Set an owner and mode on a path.
fn own_root(path: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;

    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::other("path contains a NUL"))?;
    // `wheel` is gid 0 on macOS, as root's group always is.
    // SAFETY: a NUL-terminated path that outlives both calls.
    unsafe {
        if libc::chown(c_path.as_ptr(), 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::chmod(c_path.as_ptr(), mode as libc::mode_t) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// The job definition.
///
/// `KeepAlive` rather than `RunAtLoad` alone: the daemon holds the tunnel, and a crash that
/// left it stopped until the next reboot would look to the user like the VPN silently dying.
fn plist() -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{INSTALLED_BINARY}</string>
        <string>{SERVICE_ARG}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ProcessType</key>
    <string>Interactive</string>
    <key>StandardErrorPath</key>
    <string>/var/log/aegis-service.log</string>
    <key>StandardOutPath</key>
    <string>/var/log/aegis-service.log</string>
</dict>
</plist>
"#
    )
}

/// Install the daemon and start it.
///
/// Safe to run twice: an existing job is torn down and replaced, which is what makes this the
/// app's "start it" action as well as its "set it up" action.
///
/// # Errors
/// If not running as root, or if any step fails.
pub fn install(exe: &Path) -> io::Result<()> {
    require_root("installing the service")?;

    if !exe.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the service path must be absolute; launchd stores it verbatim",
        ));
    }

    std::fs::create_dir_all(INSTALL_DIR)?;
    // `0700`, not `0755`: this directory also holds `device.key`, which is this machine's
    // identity to the node. Only root runs the binary and only root reads the key, so nobody
    // else needs to be able to look.
    own_root(Path::new(INSTALL_DIR), 0o700)?;

    // Copying onto a running daemon's binary fails with ETXTBSY, so the old job goes first.
    launchctl_unload();

    let installed = Path::new(INSTALLED_BINARY);
    if exe != installed {
        std::fs::copy(exe, installed)?;
    }
    own_root(installed, 0o755)?;

    std::fs::write(PLIST_PATH, plist())?;
    own_root(Path::new(PLIST_PATH), 0o644)?;

    launchctl_load()?;
    // Loading starts it because of `RunAtLoad`, but say so explicitly rather than relying on
    // it: a job that loaded but did not run would otherwise look installed and be silently
    // absent. `kickstart` does not exist on older systems, hence best effort.
    let _ = run_tool("/bin/launchctl", &["kickstart", "-k", &format!("system/{LABEL}")]);

    // Confirm rather than assume. An install that reports success while nothing is listening
    // is the failure that wastes the most time, because every later symptom points elsewhere.
    if state()? == Some(RUNNING) {
        return Ok(());
    }
    Err(io::Error::other(
        "the service was installed but is not running; see /var/log/aegis-service.log",
    ))
}

/// Remove the daemon.
///
/// # Errors
/// If not running as root, or the plist cannot be removed.
pub fn uninstall() -> io::Result<()> {
    require_root("removing the service")?;

    // Not an error if it was not loaded — this is also how a half-finished install is cleaned
    // up, and refusing to proceed there would leave the plist behind for ever.
    launchctl_unload();

    if Path::new(PLIST_PATH).exists() {
        std::fs::remove_file(PLIST_PATH)?;
    }
    if Path::new(INSTALLED_BINARY).exists() {
        std::fs::remove_file(INSTALLED_BINARY)?;
    }
    Ok(())
}

/// Whether the daemon is installed, and what it is doing.
///
/// `None` means not installed. The numbers match the Windows service states they stand in for,
/// so [`describe_state`] reads the same on both.
///
/// # Errors
/// Never, in practice: an unloaded job is `Ok(None)` rather than a failure.
pub fn state() -> io::Result<Option<u32>> {
    if !Path::new(PLIST_PATH).exists() {
        return Ok(None);
    }
    // `print` exits non-zero when the label is not loaded, which is exactly the question. It
    // is also the newer subcommand, so `list` answers for systems that do not have it.
    if let Ok(text) = run_tool("/bin/launchctl", &["print", &format!("system/{LABEL}")]) {
        // A loaded job reports `state = running` while its process is alive.
        let running = text.contains("state = running") || text.contains("pid = ");
        return Ok(Some(if running { RUNNING } else { STOPPED }));
    }
    match run_tool("/bin/launchctl", &["list", LABEL]) {
        // `list` prints a PID key for a job that is actually running, and `"PID" = 0` or no
        // PID line at all for one that is merely loaded.
        Ok(text) => Ok(Some(if text.contains("\"PID\"") { RUNNING } else { STOPPED })),
        Err(_) => Ok(None),
    }
}

/// A state in words.
#[must_use]
pub fn describe_state(state: u32) -> &'static str {
    match state {
        RUNNING => "running",
        STOPPED => "installed but not running",
        _ => "in an unknown state",
    }
}

/// Run as launchd's child.
///
/// Unlike Windows there is no dispatcher to register with: launchd starts the binary and
/// expects it to stay in the foreground until told to stop. "Told to stop" is `SIGTERM`, so
/// that is what gets wired to the stop flag the body watches.
///
/// # Errors
/// Whatever the body returns.
pub fn run(body: ServiceBody) -> io::Result<()> {
    let stop = Arc::new(AtomicBool::new(false));

    // SAFETY: installing a handler that only stores to an atomic is sound; `SIG_ERR` is the
    // documented failure value.
    unsafe {
        if libc::signal(libc::SIGTERM, on_terminate as *const () as libc::sighandler_t) == libc::SIG_ERR {
            return Err(io::Error::last_os_error());
        }
        // launchd sends SIGTERM, but a person running this by hand sends SIGINT. Both should
        // put the machine's routing back rather than leaving the journal to recover it.
        if libc::signal(libc::SIGINT, on_terminate as *const () as libc::sighandler_t) == libc::SIG_ERR {
            return Err(io::Error::last_os_error());
        }
        // A write to a socket whose peer has gone would otherwise kill the daemon outright.
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    // The signal handler cannot touch an `Arc`, so it sets a plain static and this thread
    // forwards it. A 200ms poll is imperceptible against a teardown that takes seconds.
    let watcher_stop = Arc::clone(&stop);
    std::thread::Builder::new().name("aegis-signal".into()).spawn(move || {
        while !watcher_stop.load(Ordering::Acquire) {
            if TERMINATED.load(Ordering::Acquire) {
                watcher_stop.store(true, Ordering::Release);
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    })?;

    body(&stop)
}

#[cfg(test)]
mod tests {
    use super::{plist, INSTALLED_BINARY, LABEL, SERVICE_ARG};

    #[test]
    fn the_job_runs_the_installed_copy_and_not_whatever_was_registered() {
        // The whole point of copying the binary: if this ever names a path inside the app
        // bundle, a user-writable file is being run as root.
        let text = plist();
        assert!(text.contains(INSTALLED_BINARY), "{text}");
        assert!(
            INSTALLED_BINARY.starts_with("/Library/"),
            "the daemon's binary must live somewhere only root can write"
        );
    }

    #[test]
    fn the_job_is_labelled_and_takes_the_service_argument() {
        let text = plist();
        assert!(text.contains(LABEL));
        assert!(text.contains(SERVICE_ARG));
    }

    #[test]
    fn the_job_comes_back_by_itself() {
        // Without KeepAlive a crashed daemon stays dead until the next reboot, which reads to
        // the user as the VPN silently failing.
        assert!(plist().contains("<key>KeepAlive</key>"));
    }
}
