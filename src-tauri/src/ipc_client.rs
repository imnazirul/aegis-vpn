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
use std::time::Duration;

use aegis_ipc::{Message, Request, Response, PIPE_NAME};
use aegis_pipe::{PipeEnd, PipeHandle};
use tauri::{AppHandle, Emitter};

/// How long a request waits for the service before giving up.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(4);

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
            Ok(response) => Ok(response),
            Err(_) => {
                conn.pending.lock().ok().and_then(|mut p| p.remove(&id));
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

        let mut opened = PipeHandle::connect_client(PIPE_NAME);

        // Nothing is listening. In a development build that means no service has been started
        // yet, so start one and wait briefly for its pipe. In a release build the service is
        // installed by the MSI as an auto-start Windows service and is already running, so a
        // failure here is a real fault to report rather than paper over.
        let absent = opened.as_ref().err().is_some_and(|e| e.kind() == io::ErrorKind::NotFound);
        if absent
            && cfg!(debug_assertions)
            && !self.autostart_tried.swap(true, Ordering::AcqRel)
            && start_service().is_ok()
        {
            for _ in 0..30 {
                thread::sleep(Duration::from_millis(100));
                opened = PipeHandle::connect_client(PIPE_NAME);
                if opened.is_ok() {
                    break;
                }
            }
        }

        let handle = Arc::new(opened.map_err(|e| {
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

        let _ = self.app.emit(LINK_CHANNEL, true);
        *slot = Some(Arc::clone(&conn));
        Ok(conn)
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
        let _ = app.emit(LINK_CHANNEL, false);
    });
}

/// Start a service process.
///
/// **Development convenience only.** A shipped build installs `aegis-service` through the MSI
/// as an auto-start Windows service running as LocalSystem, so it is already running before
/// the app opens, and the UI never launches it: an unprivileged process that could start a
/// privileged one would be an escalation path. What this spawns is an ordinary, unelevated
/// copy — the same thing a developer would type in a terminal.
///
/// # Errors
/// If the binary cannot be found or the process cannot be created.
pub fn start_service() -> io::Result<()> {
    let exe = locate_service()?;
    let mut command = std::process::Command::new(&exe);
    command.arg("--console");

    // No `--no-adapter`. It was here while the Wintun data plane was still being written, and
    // it meant every service the app started came up tunnel-only: handshaking, taking an
    // address, reporting Connected, and routing nothing. Set AEGIS_NO_ADAPTER to get that mode
    // back deliberately.
    if std::env::var_os("AEGIS_NO_ADAPTER").is_some() {
        command.arg("--no-adapter");
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW: the service's output is surfaced in the app's Logs tab, so a
        // console window would only be noise.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }

    command.spawn().map(|_| ())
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
            "{name} is not installed alongside the app ({}).\n\n\
             A packaged build expects the installer to place the service there and register \
             it to start automatically. That installer does not exist yet — see \
             docs/10-build-deploy.md §3 — so a build produced with `tauri build` has no \
             service to talk to. Run from a checkout for now.",
            dir.display()
        ),
    ))
}
