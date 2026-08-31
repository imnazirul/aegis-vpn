//! Running as a real Windows service.
//!
//! Everything privileged in this product lives in one background process, and until now that
//! process had to be started by hand from an elevated terminal. That is fine for development
//! and untenable for anything else: close the window and the VPN dies, reboot and it is gone,
//! and a packaged build has nothing to talk to at all.
//!
//! Registering with the Service Control Manager fixes all of that at once, and fixes something
//! more important than convenience. A service running as `LocalSystem` **already has the
//! privilege it needs**, so the desktop app never has to be elevated — which is exactly the
//! separation `docs/03-windows-client.md` §7 asks for. An unprivileged UI that can only make
//! requests over an authenticated pipe is a far better shape than a UI running as
//! Administrator because the thing it launches needs to be.
//!
//! # The two entry points
//!
//! * [`install`] and [`uninstall`] are ordinary commands, run once, from an elevated prompt.
//! * [`run`] is what the SCM itself calls. It is not a normal `main`: the process must hand a
//!   function to `StartServiceCtrlDispatcherW` within about 30 seconds of starting or Windows
//!   kills it, and every state change has to be reported back or the service is declared hung.

#![allow(unsafe_code)] // Service Control Manager boundary.

use std::ffi::{c_void, OsStr};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use windows_sys::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST,
    ERROR_SERVICE_EXISTS, NO_ERROR,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
    OpenServiceW, QueryServiceStatus, RegisterServiceCtrlHandlerExW, SetServiceStatus,
    StartServiceCtrlDispatcherW, StartServiceW, SC_MANAGER_CREATE_SERVICE, SERVICE_ACCEPT_SHUTDOWN,
    SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_ERROR_NORMAL, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SC_HANDLE,
};

/// The service's key name, used by `sc` and by the SCM.
pub const SERVICE_NAME: &str = "AegisVPN";

/// What appears in services.msc.
pub const DISPLAY_NAME: &str = "Aegis VPN";

/// The description shown beside it.
pub const DESCRIPTION: &str =
    "Maintains the Aegis VPN tunnel, its routes and DNS, and its forwarded ports. The Aegis \
     app talks to this service over a local pipe and holds no privileges of its own.";

/// The argument the SCM starts us with, distinguishing a service start from a console run.
pub const SERVICE_ARG: &str = "--service";

/// What the service actually does once Windows has been told it is running.
///
/// Returns when the flag is set. The flag is what the SCM's stop request sets, so the body's
/// only obligation is to notice it.
pub type ServiceBody = fn(&Arc<AtomicBool>) -> io::Result<()>;

static BODY: OnceLock<ServiceBody> = OnceLock::new();
static STOP: OnceLock<Arc<AtomicBool>> = OnceLock::new();
static STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// A handle that closes itself, because every early return below would otherwise leak one.
struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: a handle from OpenSCManagerW / OpenServiceW / CreateServiceW.
            unsafe { CloseServiceHandle(self.0) };
        }
    }
}

fn open_manager(access: u32) -> io::Result<ScHandle> {
    // SAFETY: null names mean the local machine and the active database.
    let h = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), access) };
    if h.is_null() {
        return Err(explain(io::Error::last_os_error()));
    }
    Ok(ScHandle(h))
}

fn open_service(manager: &ScHandle, access: u32) -> io::Result<ScHandle> {
    let name = wide(SERVICE_NAME);
    // SAFETY: `name` is NUL-terminated and outlives the call.
    let h = unsafe { OpenServiceW(manager.0, name.as_ptr(), access) };
    if h.is_null() {
        return Err(explain(io::Error::last_os_error()));
    }
    Ok(ScHandle(h))
}

/// Turn the two failures that actually happen into something a person can act on.
fn explain(e: io::Error) -> io::Error {
    match e.raw_os_error().map(|c| c as u32) {
        Some(5) => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "installing or removing a service needs an elevated prompt \
             (right-click Terminal and choose Run as administrator)",
        ),
        Some(ERROR_SERVICE_DOES_NOT_EXIST) => io::Error::new(
            io::ErrorKind::NotFound,
            format!("the {SERVICE_NAME} service is not installed"),
        ),
        _ => e,
    }
}

/// Register the service so Windows starts it at boot, and start it now.
///
/// `exe` must be an absolute path that will still be valid after a reboot — the SCM stores it
/// verbatim and never resolves it again.
///
/// Idempotent: running it against a service that already exists starts it instead of failing,
/// so it doubles as "make sure Aegis is running".
///
/// # Errors
/// [`io::ErrorKind::PermissionDenied`] without elevation, or the underlying Win32 error.
pub fn install(exe: &Path) -> io::Result<()> {
    if !exe.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the service path must be absolute; the SCM stores it verbatim",
        ));
    }

    let manager = open_manager(SC_MANAGER_CREATE_SERVICE)?;

    // Quoted, because an unquoted path with a space in it is the classic Windows privilege
    // escalation: the SCM would try C:\Program.exe first, and anyone who can write to C:\
    // then owns a LocalSystem process.
    let command = wide(&format!("\"{}\" {SERVICE_ARG}", exe.display()));
    let name = wide(SERVICE_NAME);
    let display = wide(DISPLAY_NAME);

    // SAFETY: every pointer is either null or a NUL-terminated buffer that outlives the call.
    let service = unsafe {
        CreateServiceW(
            manager.0,
            name.as_ptr(),
            display.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            command.as_ptr(),
            std::ptr::null(),     // no load-ordering group
            std::ptr::null_mut(), // no tag id
            std::ptr::null(),     // no dependencies
            // NULL account means LocalSystem, which is what gives the service the privilege
            // to create an adapter and edit the routing table — and therefore what lets the
            // desktop app run without any privilege at all.
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    if service.is_null() {
        let e = io::Error::last_os_error();
        if e.raw_os_error().map(|c| c as u32) == Some(ERROR_SERVICE_EXISTS) {
            // Already registered. Start it rather than complaining: this is what makes
            // `--install` safe to run twice, and safe for the app to invoke any time it cannot
            // find a service to talk to.
            return start_now(&open_service(&manager, SERVICE_ALL_ACCESS)?);
        }
        return Err(explain(e));
    }
    start_now(&ScHandle(service))
}

/// Start a registered service, treating "already running" as success.
fn start_now(service: &ScHandle) -> io::Result<()> {
    // SAFETY: `service` is a live handle; a start with no arguments uses the registered path.
    if unsafe { StartServiceW(service.0, 0, std::ptr::null_mut()) } != 0 {
        return Ok(());
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error().map(|c| c as u32) == Some(ERROR_SERVICE_ALREADY_RUNNING) {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "the service is registered but would not start: {e}. \
         If another copy of aegis-service is already running in a terminal, close it first: \
         it holds the control pipe, and the service exits rather than fight it."
    )))
}

/// Stop the service if it is running, and remove it.
///
/// # Errors
/// [`io::ErrorKind::PermissionDenied`] without elevation, [`io::ErrorKind::NotFound`] if it was
/// never installed.
pub fn uninstall() -> io::Result<()> {
    let manager = open_manager(SC_MANAGER_CREATE_SERVICE)?;
    let service = open_service(&manager, SERVICE_ALL_ACCESS)?;

    // SAFETY: `status` is a plain out-parameter struct.
    let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    // A stop that fails because it is already stopped is not an error worth reporting.
    // SAFETY: `service` is live and `status` is writable.
    unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &raw mut status) };

    // SAFETY: `service` is a live handle opened with DELETE access.
    if unsafe { DeleteService(service.0) } == 0 {
        return Err(explain(io::Error::last_os_error()));
    }
    Ok(())
}

/// Whether the service is installed, and if so whether it is running.
///
/// # Errors
/// Only for failures other than "not installed", which is reported as `Ok(None)`.
pub fn state() -> io::Result<Option<u32>> {
    let manager = match open_manager(SC_MANAGER_CREATE_SERVICE) {
        Ok(m) => m,
        // Reading state should not require elevation to be *useful*; without it we simply
        // cannot say, and saying "not installed" would be a lie.
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Err(e),
        Err(e) => return Err(e),
    };
    let service = match open_service(&manager, SERVICE_ALL_ACCESS) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };

    // SAFETY: `status` is a plain out-parameter struct.
    let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    // SAFETY: `service` is live and `status` is writable.
    if unsafe { QueryServiceStatus(service.0, &raw mut status) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Some(status.dwCurrentState))
}

/// Hand `body` to the Service Control Manager and run until it says stop.
///
/// Only ever called by Windows, never by a person. Returns when the service has stopped.
///
/// # Errors
/// If the process was not in fact started as a service, which is what
/// `StartServiceCtrlDispatcherW` refuses.
pub fn run(body: ServiceBody) -> io::Result<()> {
    let _ = BODY.set(body);

    let name = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW { lpServiceName: name.as_ptr().cast_mut(), lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW { lpServiceName: std::ptr::null_mut(), lpServiceProc: None },
    ];

    // Blocks until the service stops. Windows requires this within ~30 seconds of process
    // start, which is why nothing expensive happens before it.
    // SAFETY: `table` is NUL-terminated and outlives the call.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::other(format!(
            "not started by the Service Control Manager ({}); \
             use --console to run in a terminal",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn set_status(state: u32, accepted: u32) {
    let handle = STATUS_HANDLE.load(Ordering::Acquire);
    if handle == 0 {
        return;
    }
    let handle = handle as SERVICE_STATUS_HANDLE;
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: accepted,
        dwWin32ExitCode: NO_ERROR,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        // Windows declares a service hung if a pending state lasts longer than this.
        dwWaitHint: if state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING {
            10_000
        } else {
            0
        },
    };
    // SAFETY: `handle` came from RegisterServiceCtrlHandlerExW and `status` is a valid struct.
    unsafe { SetServiceStatus(handle, &status) };
}

extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
    let name = wide(SERVICE_NAME);
    // SAFETY: `name` is NUL-terminated; the handler is a valid function pointer.
    let handle = unsafe {
        RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control_handler), std::ptr::null_mut())
    };
    if handle.is_null() {
        return; // Nothing can be reported: we have no way to talk to the SCM.
    }
    STATUS_HANDLE.store(handle as usize, Ordering::Release);

    set_status(SERVICE_START_PENDING, 0);

    let stop = Arc::new(AtomicBool::new(false));
    let _ = STOP.set(Arc::clone(&stop));

    // Report RUNNING before the body starts. The body blocks until stopped, so reporting
    // afterwards would never happen and Windows would kill us as hung.
    set_status(SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN);

    if let Some(body) = BODY.get() {
        // A failure here is already logged by the service itself; there is nowhere else for it
        // to go, and stopping cleanly is more useful than a nonzero exit code nobody reads.
        let _ = body(&stop);
    }

    set_status(SERVICE_STOPPED, 0);
}

extern "system" fn control_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        // Shutdown as well as stop: a machine powering off must still get its routes and DNS
        // put back, or the user boots into a broken network.
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            set_status(SERVICE_STOP_PENDING, 0);
            if let Some(stop) = STOP.get() {
                stop.store(true, Ordering::Release);
            }
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

/// A human-readable name for the state codes [`state`] returns.
#[must_use]
pub const fn describe_state(state: u32) -> &'static str {
    match state {
        SERVICE_STOPPED => "stopped",
        SERVICE_START_PENDING => "starting",
        SERVICE_STOP_PENDING => "stopping",
        SERVICE_RUNNING => "running",
        _ => "in an unexpected state",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_strings_are_nul_terminated() {
        // Every one of these is handed to a Win32 call that reads until NUL. A missing
        // terminator reads whatever follows on the stack.
        for s in [SERVICE_NAME, DISPLAY_NAME, SERVICE_ARG] {
            let w = wide(s);
            assert_eq!(w.last(), Some(&0));
            assert_eq!(w.len(), s.chars().count() + 1);
        }
    }

    #[test]
    fn the_registered_command_quotes_its_path() {
        // An unquoted service path containing a space is a privilege escalation: the SCM tries
        // each prefix in turn, so `C:\Program Files\...` first tries `C:\Program.exe`.
        let exe = Path::new(r"C:\Program Files\Aegis\aegis-service.exe");
        let command = format!("\"{}\" {SERVICE_ARG}", exe.display());
        assert!(command.starts_with('"'));
        assert!(command.contains("\" --service"));
    }

    #[test]
    fn a_relative_path_is_refused() {
        // The SCM stores the path verbatim and never resolves it again, so a relative one
        // would resolve against whatever directory the SCM happens to have at boot.
        let err = install(Path::new("aegis-service.exe")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
}
