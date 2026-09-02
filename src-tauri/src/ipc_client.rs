//! The UI's connection to the privileged service.
//!
//! This is the *only* place the UI process touches anything outside itself. It opens the
//! service's named pipe, sends requests and receives responses and events. It holds no keys,
//! opens no sockets to a VPN node, and cannot change the machine's network configuration —
//! every request is re-authorized inside the service (`docs/03-windows-client.md` §7).
//!
//! The transport comes from `aegis-pipe`. Using it rather than a second hand-rolled copy is
//! deliberate: this end has exactly the same requirement as the server — a reader thread
//! parked on the pipe while the request path writes to it — and exactly the same way to get
//! it wrong.

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use aegis_ipc::{Message, Request, Response, PIPE_NAME};
use aegis_pipe::{PipeEnd, PipeHandle};
use tauri::{AppHandle, Emitter};

/// How long a request waits for the service before giving up.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(4);

/// How long to wait before trying the pipe again, by consecutive failure count.
///
/// # Why this exists
///
/// Without it, a link that connects and then immediately drops is a hot loop: connect, emit
/// "link up", the UI refreshes, the request kills the connection, reconnect. Each turn pushes
/// events at the webview, and the webview's message queue is not unbounded — it fills, and
/// every subsequent post fails with "not enough quota".
///
/// The case that produced it was a version mismatch: a UI sending a request the running service
/// could not decode, which the service answers by closing the pipe. That is a reasonable thing
/// for the service to do, and it must still not be able to melt the client.
const BACKOFF_MS: [u64; 6] = [0, 250, 500, 1_000, 2_500, 5_000];

/// The Tauri event name every service event is forwarded under.
pub const EVENT_CHANNEL: &str = "aegis://event";

/// The Tauri event name emitted when the pipe connects or drops.
pub const LINK_CHANNEL: &str = "aegis://link";

type Pending = Arc<Mutex<HashMap<u64, Sender<Response>>>>;

struct Connection {
    /// Kept alive for as long as the connection is; closing it ends the reader thread.
    _handle: Arc<PipeHandle>,
    writer: Mutex<PipeEnd>,
    pending: Pending,
    alive: Arc<AtomicBool>,
}

/// The UI's handle on the service.
pub struct ServiceClient {
    app: AppHandle,
    connection: Mutex<Option<Arc<Connection>>>,
    next_id: AtomicU64,
    /// Whether a development auto-start has already been attempted, so a service that refuses
    /// to come up is not spawned again on every request.
    autostart_tried: AtomicBool,
    /// Consecutive failures, for the reconnect backoff.
    failures: AtomicU64,
    /// Nothing is attempted before this instant.
    cooldown_until: Mutex<Option<Instant>>,
    /// The last link state pushed to the UI, so a reconnect that changes nothing is not an
    /// event. Without this the UI refreshes on every reconnect, which is what turned a
    /// reconnect loop into an event storm.
    link_reported: Mutex<Option<bool>>,
}

impl ServiceClient {
    /// Create a client. No connection is opened until the first request.
    #[must_use]
    pub fn new(app: AppHandle) -> Self {
        Self {
            app,
            connection: Mutex::new(None),
            next_id: AtomicU64::new(1),
            autostart_tried: AtomicBool::new(false),
            failures: AtomicU64::new(0),
            cooldown_until: Mutex::new(None),
            link_reported: Mutex::new(None),
        }
    }

    /// Whether a live connection to the service exists right now.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.connection
            .lock()
            .ok()
            .and_then(|c| c.as_ref().map(|c| c.alive.load(Ordering::Acquire)))
            .unwrap_or(false)
    }

    /// Send a request and wait for its response.
    ///
    /// Reconnects transparently if the pipe has dropped, so the UI only has to model whether
    /// the last call succeeded.
    ///
    /// # Errors
    /// A message describing why the service could not be reached or did not answer.
    pub fn request(&self, request: Request) -> Result<Response, String> {
        // One retry: the common case is the service having restarted since the last call.
        match self.try_request(&request) {
            Ok(r) => Ok(r),
            Err(_) => {
                self.drop_connection();
                self.try_request(&request)
            }
        }
    }

    fn try_request(&self, request: &Request) -> Result<Response, String> {
        let conn = self.ensure_connected()?;

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        conn.pending.lock().map_err(|_| "client state poisoned")?.insert(id, tx);

        let message = Message::Request { id, body: request.clone() };
        let sent = {
            let mut writer = conn.writer.lock().map_err(|_| "client state poisoned")?;
            aegis_ipc::write_message(&mut *writer, &message)
        };
        if let Err(e) = sent {
            conn.pending.lock().ok().and_then(|mut p| p.remove(&id));
            return Err(format!("could not send to the service: {e}"));
        }

        match rx.recv_timeout(REQUEST_TIMEOUT) {
            Ok(response) => {
                // A completed round trip is the only real proof the link works. Connecting is
                // not: a version mismatch connects perfectly and then closes the pipe.
                self.note_success();
                Ok(response)
            }
            Err(_) => {
                conn.pending.lock().ok().and_then(|mut p| p.remove(&id));
                self.note_failure();
                Err("the service did not respond".to_owned())
            }
        }
    }

    fn ensure_connected(&self) -> Result<Arc<Connection>, String> {
        let mut slot = self.connection.lock().map_err(|_| "client state poisoned")?;

        if let Some(conn) = slot.as_ref() {
            if conn.alive.load(Ordering::Acquire) {
                return Ok(Arc::clone(conn));
            }
        }

        // Refuse immediately while backing off, rather than opening the pipe again. This is
        // what turns a persistent fault into "the service is not responding" instead of a loop
        // that floods the UI with link events.
        if self.cooling_down() {
            return Err("the Aegis service is not responding".to_owned());
        }

        let mut opened = PipeHandle::connect_client(PIPE_NAME);

        // Distinct from "not there": the service is running and refused us. On Unix that means
        // the socket's group does not include this account, which no amount of retrying fixes
        // and which nothing else would explain.
        if opened.as_ref().err().is_some_and(|e| e.kind() == io::ErrorKind::PermissionDenied) {
            return Err(format!(
                "the Aegis service refused this account's connection to {}. \
                 Reinstalling the service usually fixes it.",
                aegis_pipe::endpoint(PIPE_NAME)
            ));
        }
        let absent =
            |r: &io::Result<PipeHandle>| r.as_ref().err().is_some_and(|e| e.kind() == io::ErrorKind::NotFound);

        // The service is registered to start with Windows, so on a fresh login it is often
        // still coming up when the user opens the app. Waiting a moment is the difference
        // between "connect" and a screen telling them something is wrong when nothing is.
        if absent(&opened) {
            for _ in 0..12 {
                thread::sleep(Duration::from_millis(150));
                opened = PipeHandle::connect_client(PIPE_NAME);
                if !absent(&opened) {
                    break;
                }
            }
        }

        // Still nothing. In a development build there is no installer to have registered it,
        // so offer to do that now; the elevation prompt is the user's, not ours. Tried once
        // per session, so a service that refuses to come up is not asked for repeatedly.
        if absent(&opened)
            && cfg!(debug_assertions)
            && !self.autostart_tried.swap(true, Ordering::AcqRel)
            && start_service().is_ok()
        {
            for _ in 0..30 {
                thread::sleep(Duration::from_millis(100));
                opened = PipeHandle::connect_client(PIPE_NAME);
                if !absent(&opened) {
                    break;
                }
            }
        }

        let handle = Arc::new(opened.map_err(|e| {
            self.note_failure();
            if e.kind() == io::ErrorKind::NotFound {
                "the Aegis service is not running".to_owned()
            } else {
                format!("could not reach the Aegis service: {e}")
            }
        })?);

        // Separate endpoints so the reader thread's blocking read does not stall writes.
        let writer = handle.end().map_err(|e| format!("could not open the pipe: {e}"))?;
        let reader = handle.end().map_err(|e| format!("could not open the pipe: {e}"))?;

        let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));

        spawn_reader(
            self.app.clone(),
            Arc::clone(&handle),
            reader,
            Arc::clone(&pending),
            Arc::clone(&alive),
        );

        let conn = Arc::new(Connection {
            _handle: handle,
            writer: Mutex::new(writer),
            pending,
            alive,
        });

        *slot = Some(Arc::clone(&conn));
        Ok(conn)
    }

    /// Note that the link failed, and hold off for a while.
    fn note_failure(&self) {
        let n = self.failures.fetch_add(1, Ordering::AcqRel) as usize;
        let wait = BACKOFF_MS[n.min(BACKOFF_MS.len() - 1)];
        if let Ok(mut until) = self.cooldown_until.lock() {
            *until = Some(Instant::now() + Duration::from_millis(wait));
        }
        self.report_link(false);
    }

    /// Note that the link is working.
    fn note_success(&self) {
        self.failures.store(0, Ordering::Release);
        if let Ok(mut until) = self.cooldown_until.lock() {
            *until = None;
        }
        self.report_link(true);
    }

    /// Whether we are still waiting out a previous failure.
    fn cooling_down(&self) -> bool {
        self.cooldown_until
            .lock()
            .ok()
            .and_then(|u| *u)
            .is_some_and(|until| Instant::now() < until)
    }

    /// Tell the UI the link changed — but only when it actually changed.
    fn report_link(&self, up: bool) {
        let Ok(mut last) = self.link_reported.lock() else { return };
        if *last == Some(up) {
            return;
        }
        *last = Some(up);
        let _ = self.app.emit(LINK_CHANNEL, up);
    }

    fn drop_connection(&self) {
        if let Ok(mut slot) = self.connection.lock() {
            if let Some(conn) = slot.take() {
                conn.alive.store(false, Ordering::Release);
            }
        }
    }
}

fn spawn_reader(
    app: AppHandle,
    handle: Arc<PipeHandle>,
    mut reader: PipeEnd,
    pending: Pending,
    alive: Arc<AtomicBool>,
) {
    thread::spawn(move || {
        loop {
            match aegis_ipc::read_message(&mut reader) {
                Ok(Message::Response { id, body }) => {
                    let waiter = pending.lock().ok().and_then(|mut p| p.remove(&id));
                    if let Some(tx) = waiter {
                        let _ = tx.send(body);
                    }
                }
                Ok(Message::Event(event)) => {
                    let _ = app.emit(EVENT_CHANNEL, &event);
                }
                // A request arriving from the service means something is wrong; drop the link
                // rather than trying to interpret it.
                Ok(Message::Request { .. }) | Err(_) => break,
            }
        }
        alive.store(false, Ordering::Release);
        drop(handle);
    });
}

/// Start a service process.
///
/// Ask Windows to install and start the privileged service, with a UAC prompt.
///
/// The app never elevates itself and never starts a privileged process directly. It asks the
/// shell to run `aegis-service --install` with the `runas` verb, which is a prompt the *user*
/// approves. Everything the elevated process then does is fixed at compile time and visible in
/// `scm::install`: register the service to run as LocalSystem, and start it.
///
/// This replaced spawning an ordinary unelevated copy, which was worse than useless. That copy
/// could open the control pipe and answer the UI, so the app looked connected to a working
/// service — but it had no privilege to create a network adapter, so every connection attempt
/// failed with "needs to run as Administrator" and the only way out was to elevate the whole
/// app, which is precisely the shape this design exists to avoid.
///
/// # Errors
/// If the service binary cannot be found, or the user declines the prompt.
pub fn start_service() -> io::Result<()> {
    let exe = locate_service()?;

    #[cfg(windows)]
    {
        elevated_install(&exe)
    }
    #[cfg(target_os = "macos")]
    {
        authorized_install(&exe)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = exe;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "starting the service from the app is implemented on Windows and macOS",
        ))
    }
}

/// Quote a path so a POSIX shell sees it as exactly one word.
///
/// Single quotes, because inside them a shell expands nothing at all. The only character that
/// needs care is a single quote itself, which cannot be escaped inside single quotes — the
/// idiom is to close the quoting, emit an escaped quote, and reopen.
#[cfg(target_os = "macos")]
fn shell_quote(path: &std::path::Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\'', r"'\''"))
}

/// Escape a string so AppleScript reads it as one literal.
#[cfg(target_os = "macos")]
fn applescript_quote(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', r"\\").replace('"', "\\\""))
}

/// Run `aegis-service --install` as root, behind the system's administrator prompt.
///
/// # Why `osascript`
///
/// macOS has no `ShellExecute "runas"`. The framework answer is `SMJobBless`, which refuses to
/// install an unsigned helper — see `crates/aegis-service/src/launchd.rs` — so until this
/// project is signed, `do shell script ... with administrator privileges` is what is left. It
/// shows the system's own authorization dialog and runs the command as root.
///
/// The command is assembled by quoting rather than by interpolation. The app can be anywhere,
/// including a path containing spaces or an apostrophe, and a path that reaches a root shell
/// unquoted is a command injection into that shell.
///
/// # Errors
/// If the person declines the prompt, or the install itself fails.
#[cfg(target_os = "macos")]
fn authorized_install(exe: &std::path::Path) -> io::Result<()> {
    use std::process::Command;

    let command = format!("{} --install", shell_quote(exe));
    let script =
        format!("do shell script {} with administrator privileges", applescript_quote(&command));

    let output = Command::new("/usr/bin/osascript").arg("-e").arg(&script).output()?;
    if output.status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    // -128 is AppleScript's "user cancelled". That is a decision, not a fault, and deserves a
    // sentence rather than a stack of detail.
    if stderr.contains("-128") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "permission was declined, so the Aegis service was not started",
        ));
    }
    Err(io::Error::other(format!("could not start the service: {}", stderr.trim())))
}

/// Run `aegis-service --install` through the shell's elevation prompt.
#[cfg(windows)]
fn elevated_install(exe: &std::path::Path) -> io::Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    let verb = wide(OsStr::new("runas"));
    let file = wide(exe.as_os_str());
    let args = wide(OsStr::new("--install"));

    // SAFETY: every pointer is a NUL-terminated buffer that outlives the call, or null.
    let rc = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            args.as_ptr(),
            std::ptr::null(),
            SW_HIDE,
        )
    };

    // ShellExecuteW returns a value greater than 32 on success. It is typed as a handle for
    // historical reasons and is not one.
    let code = rc as isize;
    if code > 32 {
        return Ok(());
    }
    Err(match u32::try_from(code).unwrap_or(0) {
        // SE_ERR_ACCESSDENIED — the user dismissed the prompt.
        5 => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Windows asked for permission to install the Aegis service and the request was \
             declined. The service needs it once, to register itself; after that the app runs \
             with no privileges at all.",
        ),
        other => io::Error::other(format!("could not start the installer (shell error {other})")),
    })
}

/// Find the service binary.
///
/// An installed build has it beside the app, because the MSI puts them there. A checkout has
/// it in the workspace's target directory, which is a *development* layout and is therefore
/// only consulted in a debug build — deriving paths by walking up from an installed
/// executable produces nonsense like `C:\Users\You\target\Aegis\aegis-service.exe`.
fn locate_service() -> io::Result<std::path::PathBuf> {
    let name = if cfg!(windows) { "aegis-service.exe" } else { "aegis-service" };

    let exe = std::env::current_exe()?;
    let dir = exe.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "could not determine the app's directory")
    })?;

    let beside = dir.join(name);
    if beside.is_file() {
        return Ok(beside);
    }

    if cfg!(debug_assertions) {
        // src-tauri/target/<profile>/app.exe → <repo>/target/<profile>/aegis-service.exe.
        // The repo root is confirmed by its Cargo.toml rather than assumed from depth.
        if let (Some(profile), Some(repo)) = (dir.file_name(), dir.ancestors().nth(3)) {
            if repo.join("Cargo.toml").is_file() {
                let candidate = repo.join("target").join(profile).join(name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("{name} has not been built yet. Run:\n    cargo build -p aegis-service"),
                ));
            }
        }
    }

    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "{name} is not beside the app ({}).\n\n\
             It is bundled as a sidecar, so this usually means the app was packaged without \
             staging it. Build with `npm run app:build` rather than `tauri build` — that \
             compiles the service and puts it where the bundler expects it.\n\n\
             Once you have it, register it once from an elevated prompt:\n\
             \x20   {name} --install\n\n\
             After that it starts with Windows as LocalSystem and this app never needs to be \
             elevated.",
            dir.display()
        ),
    ))
}
