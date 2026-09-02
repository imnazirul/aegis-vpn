//! The named-pipe server the UI talks to.
//!
//! This is trust boundary 1 (`docs/01-system-architecture.md` §5). Three things protect it:
//!
//! 1. **A restrictive DACL.** Only SYSTEM, Administrators, this service's own account, and
//!    *interactively* logged-on users can open the pipe. A service account, a network logon or
//!    an AppContainer cannot.
//! 2. **Peer identification.** Every connection's process id is recorded, so an unexpected
//!    client is visible in the log rather than silent.
//! 3. **Re-authorization.** [`crate::supervisor::Supervisor::handle`] validates every request
//!    against the service's own configuration. Nothing the UI sends grants authority.
//!
//! Item 2 is not yet a *check*: verifying the peer's Authenticode signature requires the
//! binaries to be signed, which happens with the EV certificate in Phase 12
//! (`docs/10-build-deploy.md` §2). Until then it is identification, not authentication, and
//! the DACL is what actually constrains who can connect.
//!
//! The transport lives in `aegis-pipe`, which explains why every operation is overlapped: a
//! synchronous handle cannot carry a blocked read and a concurrent write at the same time.

#![allow(unsafe_code)] // token lookup for the pipe's security descriptor

use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::Arc;
use std::thread;

use aegis_ipc::{FrameError, Message, PIPE_NAME};
use aegis_pipe::PipeHandle;

use crate::supervisor::Supervisor;

/// How many UI connections may be open at once.
///
/// Each costs a couple of threads, so an unbounded count would be a local denial of service.
/// Four leaves room for an app restarting before its previous instance has finished closing.
const MAX_CLIENTS: usize = 4;

/// The machine-wide mutex that keeps one service running at a time.
#[cfg(windows)]
const SINGLETON_NAME: &str = "Global\\AegisServiceSingleton";

/// Security descriptor for the pipe, in SDDL.
///
/// * `SY` — LocalSystem: full control (what a shipped service runs as).
/// * `BA` — Administrators: full control, so support tooling works.
/// * `<us>` — the account this process actually runs as: full control. **Required**, not
///   redundant. Every pipe instance after the first is access-checked against the pipe's own
///   DACL and needs `FILE_CREATE_PIPE_INSTANCE`. A service that does not grant itself that
///   right creates one instance, serves one client, then dies with `ERROR_ACCESS_DENIED` —
///   invisible in production, where `SY` covers it, and fatal anywhere else.
/// * `IU` — **Interactive** users: read and write only.
///
/// `0x12019b` is `FILE_GENERIC_READ | FILE_GENERIC_WRITE | SYNCHRONIZE`. It deliberately
/// excludes `FILE_CREATE_PIPE_INSTANCE` (`0x0004`): granting that to `IU` would let any
/// interactive process stand up its own instance of this pipe and impersonate the service.
#[cfg(windows)]
fn pipe_sddl() -> &'static str {
    use std::sync::OnceLock;
    static SDDL: OnceLock<String> = OnceLock::new();

    SDDL.get_or_init(|| {
        let base = "D:(A;;GA;;;SY)(A;;GA;;;BA)";
        match current_user_sid() {
            Ok(sid) => format!("{base}(A;;GA;;;{sid})(A;;0x12019b;;;IU)"),
            Err(_) => format!("{base}(A;;0x12019b;;;IU)"),
        }
    })
}

/// The SID of the account this process runs under, as an SDDL string.
#[cfg(windows)]
fn current_user_sid() -> io::Result<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    struct Token(HANDLE);
    impl Drop for Token {
        fn drop(&mut self) {
            // SAFETY: an owned token handle, closed exactly once.
            unsafe { CloseHandle(self.0) };
        }
    }

    let mut raw: HANDLE = std::ptr::null_mut();
    // SAFETY: `raw` is a valid out-parameter; the pseudo-handle needs no cleanup.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = Token(raw);

    let mut size = 0u32;
    // SAFETY: a null buffer with zero length is the documented way to query the size.
    unsafe { GetTokenInformation(token.0, TokenUser, std::ptr::null_mut(), 0, &mut size) };
    if size == 0 {
        return Err(io::Error::last_os_error());
    }

    let mut buf = vec![0u8; size as usize];
    // SAFETY: `buf` is writable for `size` bytes, which is what the sizing call asked for.
    if unsafe { GetTokenInformation(token.0, TokenUser, buf.as_mut_ptr().cast(), size, &mut size) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: on success the buffer holds a TOKEN_USER whose `Sid` points inside it, and `buf`
    // outlives this borrow.
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };

    let mut text: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: `sid` is valid and `text` is a valid out-parameter.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `text` is a NUL-terminated wide string allocated by the call above.
    let s = unsafe {
        let mut len = 0usize;
        while *text.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(text, len))
    };
    // SAFETY: releasing exactly what ConvertSidToStringSidW allocated.
    unsafe { LocalFree(text.cast()) };
    Ok(s)
}

/// Proof that this process is the only service running.
///
/// Present on every platform, holding a mutex handle on Windows and nothing elsewhere. The
/// shape matters as much as the contents: a stub that returned `()` instead would make
/// `let _singleton = acquire_single_instance()?` a binding of unit — correct on Windows, a
/// lint error everywhere else, and the same code either way.
#[cfg(windows)]
#[derive(Debug)]
pub struct SingleInstance(isize);

/// Nothing to hold, but the Windows type releases a mutex when it is dropped and callers rely
/// on holding it for the process's lifetime.
#[cfg(not(windows))]
#[derive(Debug)]
pub struct SingleInstance;

#[cfg(not(windows))]
impl Drop for SingleInstance {
    fn drop(&mut self) {}
}

#[cfg(windows)]
impl Drop for SingleInstance {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        // SAFETY: an owned mutex handle, released exactly once.
        unsafe { CloseHandle(self.0 as _) };
    }
}

/// Claim the right to be *the* service on this machine.
///
/// # Errors
/// [`io::ErrorKind::AlreadyExists`] if another service already holds the claim. That is not a
/// crash: the caller should exit quietly, because the service the user wants is already there.
#[cfg(windows)]
pub fn acquire_single_instance() -> io::Result<SingleInstance> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;

    let name: Vec<u16> = SINGLETON_NAME.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `name` is a valid NUL-terminated wide string that outlives the call.
    let handle = unsafe { CreateMutexW(std::ptr::null(), 1, name.as_ptr()) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: reads thread-local error state set by the call above.
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        // SAFETY: we own this handle and close it exactly once.
        unsafe { CloseHandle(handle) };
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "another Aegis service is already running",
        ));
    }
    Ok(SingleInstance(handle as isize))
}

/// Not applicable off Windows: nothing enforces a single instance there yet.
///
/// # Errors
/// Never.
#[cfg(not(windows))]
pub fn acquire_single_instance() -> io::Result<SingleInstance> {
    Ok(SingleInstance)
}

/// Serve UI connections until `stop` is set.
///
/// Each accepted connection is handed to its own thread and the next instance is created
/// immediately, so a second UI connects rather than being told the pipe is busy.
///
/// # Errors
/// If a pipe instance cannot be created. That is fatal for the service: see [`spawn`].
pub fn serve(supervisor: &Arc<Supervisor>, stop: &Arc<AtomicBool>) -> io::Result<()> {
    #[cfg(windows)]
    let sddl = pipe_sddl();
    #[cfg(not(windows))]
    let sddl = "";

    let live = Arc::new(AtomicUsize::new(0));
    let mut announced = false;

    while !stop.load(Ordering::Acquire) {
        let pipe = PipeHandle::create_server_instance(PIPE_NAME, sddl)?;
        if !announced {
            // After the first instance, because that is the call that actually creates the
            // endpoint. If the UI cannot reach the service, this line is the first thing worth
            // looking at — it says exactly what to check the permissions of.
            announced = true;
            supervisor.log_listening(&aegis_pipe::endpoint(PIPE_NAME));
        }
        if pipe.accept().is_err() {
            continue;
        }

        if live.load(Ordering::Acquire) >= MAX_CLIENTS {
            supervisor.note_ipc_protocol_error("refused a UI connection: too many already open");
            drop(pipe);
            continue;
        }

        live.fetch_add(1, Ordering::AcqRel);
        let supervisor = Arc::clone(supervisor);
        let stop = Arc::clone(stop);
        let live_for_thread = Arc::clone(&live);
        let spawned = thread::Builder::new().name("aegis-ipc-client".into()).spawn(move || {
            supervisor.note_ipc_peer(pipe.client_process_id().ok(), None);
            serve_connection(&pipe, &supervisor, &stop);
            drop(pipe);
            live_for_thread.fetch_sub(1, Ordering::AcqRel);
        });
        if spawned.is_err() {
            live.fetch_sub(1, Ordering::AcqRel);
        }
    }
    Ok(())
}

fn serve_connection(pipe: &PipeHandle, supervisor: &Arc<Supervisor>, stop: &Arc<AtomicBool>) {
    // Two endpoints over one handle, each with its own overlapped state, so the blocked read
    // and the concurrent writes do not serialize against each other.
    let (Ok(mut reader), Ok(mut writer_end)) = (pipe.end(), pipe.end()) else {
        supervisor.note_ipc_protocol_error("could not create pipe endpoints");
        return;
    };

    let (out_tx, out_rx) = mpsc::channel::<Message>();
    let subscription = supervisor.subscribe();
    let subscription_id = subscription.id;
    let events = subscription.events;

    thread::scope(|scope| {
        // Writer: the only thread that writes, so responses and events never interleave
        // inside a frame.
        scope.spawn(move || {
            while let Ok(msg) = out_rx.recv() {
                if aegis_ipc::write_message(&mut writer_end, &msg).is_err() {
                    break;
                }
            }
        });

        // Event pump: forwards supervisor events to the writer.
        let event_tx = out_tx.clone();
        scope.spawn(move || {
            while let Ok(event) = events.recv() {
                if event_tx.send(Message::Event(event)).is_err() {
                    break;
                }
            }
        });

        // Reader: this thread. Ends when the client disconnects or the service stops.
        loop {
            if stop.load(Ordering::Acquire) {
                break;
            }
            match aegis_ipc::read_message(&mut reader) {
                Ok(Message::Request { id, body }) => {
                    let response = supervisor.handle(body);
                    if out_tx.send(Message::Response { id, body: response }).is_err() {
                        break;
                    }
                }
                // A UI that sends a response or an event is confused or hostile. Close the
                // connection rather than trying to interpret it.
                Ok(_) | Err(FrameError::Io(_)) => break,
                Err(e) => {
                    supervisor.note_ipc_protocol_error(&e.to_string());
                    break;
                }
            }
        }

        // Detach from the event stream first: the pump is parked in `recv()` and owns its
        // receiver, so only removing the sender can wake it. Without this the scope never ends
        // and every connection leaks a thread and a pipe instance.
        supervisor.unsubscribe(subscription_id);
        drop(out_tx);
    });
}

/// Spawn the IPC server on its own thread.
///
/// # Errors
/// Propagates thread-spawn failures.
pub fn spawn(
    supervisor: Arc<Supervisor>,
    stop: Arc<AtomicBool>,
) -> io::Result<thread::JoinHandle<()>> {
    thread::Builder::new().name("aegis-ipc".into()).spawn(move || {
        if let Err(e) = serve(&supervisor, &stop) {
            supervisor.note_ipc_protocol_error(&format!("IPC server stopped: {e}"));
            // A service that cannot serve its pipe is useless, and a useless one that keeps
            // running is worse than none: it looks alive, so nothing starts a working
            // replacement. Bring the process down instead.
            stop.store(true, Ordering::Release);
        }
    })
}

/// A channel the UI writer uses; exposed for tests.
pub type Outbox = Sender<Message>;
