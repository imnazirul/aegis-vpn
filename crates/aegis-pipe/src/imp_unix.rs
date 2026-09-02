//! The Unix implementation, for macOS.
//!
//! # Why this is not a straight port
//!
//! The crate exists because a Windows pipe handle serializes a blocked read against a
//! concurrent write unless it is overlapped. **That problem does not exist here.** A Unix
//! socket supports a reader and a writer at the same time with no special flag, so none of the
//! overlapped machinery has an analogue and none is needed.
//!
//! What has to match is the *shape*, because everything above this file is written against it:
//! `create_server_instance` then `accept` then `end`, with `drop` meaning disconnect.
//!
//! # One listener, many "instances"
//!
//! Windows models a server as N independent pipe instances, each created up front and each
//! accepting one client. Unix models it as one listening socket that yields a new connection
//! per `accept`. The caller's loop is written the Windows way — create an instance, accept on
//! it, hand it off, create the next — so the listener is created once, on the first call, and
//! kept for the life of the process. Each later `create_server_instance` borrows it.
//!
//! The listening descriptor is copied into the handle rather than read back out of the static
//! on every accept. `accept` blocks indefinitely, and holding the lock across it would stall
//! the next `create_server_instance` until a client happened to turn up.
//!
//! # Who may connect
//!
//! There is no SDDL, so the filesystem is the access control:
//!
//! * the directory is root-owned and `0755`, so **only root can create or replace the socket**
//!   — without that, any user could delete ours, bind their own, and be handed the requests the
//!   UI meant for the service;
//! * the socket itself is `0660`, owned by `root:staff`, which on macOS is every ordinary login
//!   account and no daemon account. That is the closest equivalent to the Windows DACL's
//!   "interactive users, not service accounts".
//!
//! As on Windows this is identification rather than authentication — the real constraint is
//! that [`crate`]'s callers re-authorize every request — but it keeps the socket out of reach
//! of software running as `_www`, `daemon`, or any other service account.

use std::ffi::CString;
use std::io::{self, Read, Write};
use std::mem;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixListener;
use std::os::unix::io::{AsRawFd, IntoRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// Where the control socket lives.
///
/// Under `/var/run` because it is root-owned, cleared on boot (so a stale socket from a crashed
/// run never outlives the reboot), and the conventional place for exactly this.
const SOCKET_DIR: &str = "/var/run/aegis";

/// The group allowed to talk to the service.
///
/// On macOS every human login account is in `staff`; service accounts are not.
#[cfg(target_os = "macos")]
const CLIENT_GROUP: &str = "staff";

/// On anything else, nothing but root. The desktop client is macOS and Windows; a Linux build
/// exists to keep the code honest, not to be shipped, so it fails closed.
#[cfg(not(target_os = "macos"))]
const CLIENT_GROUP: &str = "root";

/// The process-wide listener, created on the first [`PipeHandle::create_server_instance`].
static LISTENER: OnceLock<Mutex<Option<UnixListener>>> = OnceLock::new();

/// Translate a Windows pipe name into a socket path.
///
/// The callers share one name constant across platforms, so rather than make them branch, the
/// last element is taken and given a `.sock` suffix: `\\.\pipe\Aegis\control` becomes
/// `/var/run/aegis/control.sock`.
fn socket_path(name: &str) -> PathBuf {
    let tail = name.rsplit('\\').find(|s| !s.is_empty()).unwrap_or("control");
    Path::new(SOCKET_DIR).join(format!("{tail}.sock"))
}

fn last_error() -> io::Error {
    io::Error::last_os_error()
}

/// `staff` is gid 20 on every macOS. Used only if the name will not resolve, which happens when
/// the directory service is not answering yet — early boot, most likely, since this daemon
/// starts before anyone logs in.
#[cfg(target_os = "macos")]
const STAFF_GID: u32 = 20;

/// Look up a group id by name.
fn group_id(name: &str) -> io::Result<u32> {
    let c_name = CString::new(name).map_err(|_| io::Error::other("group name contains a NUL"))?;
    // SAFETY: `c_name` is NUL-terminated and outlives the call. The returned pointer is owned
    // by libc and only read here.
    let entry = unsafe { libc::getgrnam(c_name.as_ptr()) };
    if !entry.is_null() {
        // SAFETY: non-null, and `getgrnam` guarantees a fully initialised `group`.
        return Ok(unsafe { (*entry).gr_gid });
    }

    #[cfg(target_os = "macos")]
    if name == CLIENT_GROUP {
        // Falling back rather than failing: a daemon that cannot name `staff` at boot would
        // otherwise refuse to start at all, and the socket would never appear.
        return Ok(STAFF_GID);
    }

    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("no group named {name}: cannot decide who may talk to the service"),
    ))
}

/// Create the socket directory, owned by root and not writable by anyone else.
fn prepare_dir() -> io::Result<()> {
    std::fs::create_dir_all(SOCKET_DIR)?;
    let dir = CString::new(SOCKET_DIR).map_err(|_| io::Error::other("bad socket directory"))?;
    // SAFETY: a NUL-terminated path that outlives the call.
    if unsafe { libc::chmod(dir.as_ptr(), 0o755) } != 0 {
        return Err(last_error());
    }
    Ok(())
}

/// Bind the listening socket and set its ownership.
fn bind(path: &Path) -> io::Result<UnixListener> {
    // Everything below needs root, and the error the OS gives for each individual step names
    // the step rather than the cause. Saying it once, up front, is the difference between a
    // five-second diagnosis and an hour of it.
    // SAFETY: `geteuid` takes nothing and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "the Aegis service must run as root to create {}; \
                 start it with sudo, or install it so launchd runs it",
                path.display()
            ),
        ));
    }
    prepare_dir()?;

    // A socket left behind by a crash would make `bind` fail with EADDRINUSE even though
    // nothing is listening. Removing it first is safe because the directory is root-only, so
    // the file we are removing can only be ours.
    if path.exists() {
        std::fs::remove_file(path)?;
    }

    let listener = UnixListener::bind(path)?;

    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::other("socket path contains a NUL"))?;
    let gid = group_id(CLIENT_GROUP)?;

    // Group first, then mode. The other way round there is a window in which the socket is
    // group-accessible and the group is still whatever the process happened to run as.
    // SAFETY: a NUL-terminated path that outlives the call.
    if unsafe { libc::chown(c_path.as_ptr(), 0, gid) } != 0 {
        return Err(last_error());
    }
    // SAFETY: as above.
    if unsafe { libc::chmod(c_path.as_ptr(), 0o660) } != 0 {
        return Err(last_error());
    }

    Ok(listener)
}

/// One end of a connection: an owned descriptor for the same socket.
///
/// Separate descriptors so that dropping the reader does not close the writer, matching what
/// the Windows type does with its per-end overlapped state.
#[derive(Debug)]
pub struct PipeEnd(RawFd);

impl PipeEnd {
    fn dup(fd: RawFd) -> io::Result<Self> {
        // SAFETY: `fd` is a live descriptor owned by the `PipeHandle` that produced it.
        let copy = unsafe { libc::dup(fd) };
        if copy < 0 {
            return Err(last_error());
        }
        Ok(Self(copy))
    }
}

impl Drop for PipeEnd {
    fn drop(&mut self) {
        // SAFETY: an owned descriptor, closed exactly once.
        unsafe { libc::close(self.0) };
    }
}

impl Read for PipeEnd {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // SAFETY: `buf` is a valid writable slice of the length given.
        let n = unsafe { libc::read(self.0, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            return Err(last_error());
        }
        // A cast is safe: `n` is non-negative and at most `buf.len()`.
        Ok(n as usize)
    }
}

impl Write for PipeEnd {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // `MSG_NOSIGNAL` has no macOS equivalent, and a write to a socket whose peer has gone
        // raises SIGPIPE, which kills the process by default. `send` with `MSG_NOSIGNAL` on
        // Linux and the `SO_NOSIGPIPE` option on macOS both avoid it; the option is set once
        // when the connection is adopted, so a plain write is safe here.
        // SAFETY: `buf` is a valid readable slice of the length given.
        let n = unsafe { libc::write(self.0, buf.as_ptr().cast(), buf.len()) };
        if n < 0 {
            return Err(last_error());
        }
        Ok(n as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        // Sockets are not buffered in userspace here; `write` has already reached the kernel.
        Ok(())
    }
}

/// A connection, or a server slot waiting for one.
#[derive(Debug)]
pub struct PipeHandle {
    /// The listening descriptor, for a server slot that has not accepted yet.
    listening: Option<RawFd>,
    /// The connected descriptor, once there is one.
    connected: Mutex<Option<RawFd>>,
}

impl PipeHandle {
    /// Take the connected descriptor, or fail if there is not one yet.
    fn fd(&self) -> io::Result<RawFd> {
        self.connected
            .lock()
            .map_err(|_| io::Error::other("pipe state poisoned"))?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "no connection yet"))
    }

    /// Stop a socket raising `SIGPIPE` when the peer disappears.
    ///
    /// Without this the first write after the UI quits terminates the service, which would make
    /// closing the window look exactly like a crash.
    fn suppress_sigpipe(fd: RawFd) {
        #[cfg(target_os = "macos")]
        {
            let on: libc::c_int = 1;
            // SAFETY: `on` outlives the call and its length is given correctly.
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_NOSIGPIPE,
                    std::ptr::addr_of!(on).cast(),
                    u32::try_from(mem::size_of::<libc::c_int>()).unwrap_or(4),
                );
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            // Linux has no `SO_NOSIGPIPE`; the signal is ignored process-wide instead.
            // SAFETY: setting a signal to ignored is always sound.
            unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
            let _ = fd;
        }
    }

    /// A server slot on the control socket.
    ///
    /// The first call binds the socket; later calls reuse it. `sddl` is ignored: access is
    /// decided by the socket's ownership and mode, which [`bind`] sets.
    ///
    /// # Errors
    /// If the socket cannot be created, or the client group does not exist.
    pub fn create_server_instance(name: &str, _sddl: &str) -> io::Result<Self> {
        let slot = LISTENER.get_or_init(|| Mutex::new(None));
        let mut guard = slot.lock().map_err(|_| io::Error::other("listener state poisoned"))?;
        if guard.is_none() {
            *guard = Some(bind(&socket_path(name))?);
        }
        let fd = guard.as_ref().expect("just created").as_raw_fd();
        Ok(Self { listening: Some(fd), connected: Mutex::new(None) })
    }

    /// Connect to the service.
    ///
    /// # Errors
    /// [`io::ErrorKind::NotFound`] when the socket does not exist, which is what the caller
    /// treats as "the service is not running yet" and retries.
    pub fn connect_client(name: &str) -> io::Result<Self> {
        let path = socket_path(name);
        // `UnixStream::connect` maps a missing socket to `NotFound`, which is exactly the
        // distinction the reconnect logic depends on.
        let stream = std::os::unix::net::UnixStream::connect(&path)?;
        let fd = stream.into_raw_fd();
        Self::suppress_sigpipe(fd);
        Ok(Self { listening: None, connected: Mutex::new(Some(fd)) })
    }

    /// Wait for a client.
    ///
    /// # Errors
    /// If this handle is a client, or the accept fails.
    pub fn accept(&self) -> io::Result<()> {
        let listening = self
            .listening
            .ok_or_else(|| io::Error::other("accept called on a client connection"))?;

        // SAFETY: a live listening descriptor; a null address means "do not report the peer",
        // which is right for an unnamed Unix socket.
        let fd = unsafe { libc::accept(listening, std::ptr::null_mut(), std::ptr::null_mut()) };
        if fd < 0 {
            return Err(last_error());
        }
        Self::suppress_sigpipe(fd);
        *self.connected.lock().map_err(|_| io::Error::other("pipe state poisoned"))? = Some(fd);
        Ok(())
    }

    /// Another endpoint over the same connection.
    ///
    /// # Errors
    /// If nothing is connected, or the descriptor cannot be duplicated.
    pub fn end(&self) -> io::Result<PipeEnd> {
        PipeEnd::dup(self.fd()?)
    }

    /// The process id at the other end, for logging.
    ///
    /// # Errors
    /// If nothing is connected, or the kernel will not say.
    pub fn client_process_id(&self) -> io::Result<u32> {
        let fd = self.fd()?;

        #[cfg(target_os = "macos")]
        {
            // `<sys/un.h>`: SOL_LOCAL is 0 and LOCAL_PEERPID is 0x002. libc does not expose
            // either on every version, so they are spelled out rather than risking a build
            // that only fails on someone else's machine.
            const SOL_LOCAL: libc::c_int = 0;
            const LOCAL_PEERPID: libc::c_int = 0x002;

            let mut pid: libc::pid_t = 0;
            let mut len = u32::try_from(mem::size_of::<libc::pid_t>()).unwrap_or(4);
            // SAFETY: both out-parameters are valid for the length given.
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    SOL_LOCAL,
                    LOCAL_PEERPID,
                    std::ptr::addr_of_mut!(pid).cast(),
                    &mut len,
                )
            };
            if rc != 0 {
                return Err(last_error());
            }
            u32::try_from(pid).map_err(|_| io::Error::other("implausible peer pid"))
        }

        #[cfg(not(target_os = "macos"))]
        {
            let mut cred: libc::ucred = unsafe { mem::zeroed() };
            let mut len = u32::try_from(mem::size_of::<libc::ucred>()).unwrap_or(12);
            // SAFETY: both out-parameters are valid for the length given.
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    std::ptr::addr_of_mut!(cred).cast(),
                    &mut len,
                )
            };
            if rc != 0 {
                return Err(last_error());
            }
            u32::try_from(cred.pid).map_err(|_| io::Error::other("implausible peer pid"))
        }
    }

}

impl Drop for PipeHandle {
    fn drop(&mut self) {
        // The listening descriptor belongs to the static listener and outlives every handle, so
        // it is never closed here — only the connection is.
        let Ok(mut slot) = self.connected.lock() else { return };
        if let Some(fd) = slot.take() {
            // `shutdown` before `close`, and for the same reason Windows disconnects before it
            // closes: `end()` handed out duplicate descriptors, so closing this one alone would
            // leave the connection open. A drop has to actually disconnect.
            // SAFETY: an owned, connected descriptor.
            unsafe {
                libc::shutdown(fd, libc::SHUT_RDWR);
                libc::close(fd);
            }
        }
    }
}

/// Where the control channel lives, in words, for the log.
#[must_use]
pub fn endpoint(name: &str) -> String {
    socket_path(name).display().to_string()
}

#[cfg(test)]
mod tests {
    use super::socket_path;

    #[test]
    fn a_windows_pipe_name_becomes_a_socket_path() {
        // The callers share one name constant across platforms rather than branching, so this
        // translation is what makes that possible.
        assert_eq!(
            socket_path(r"\\.\pipe\Aegis\control"),
            std::path::Path::new("/var/run/aegis/control.sock")
        );
    }

    #[test]
    fn a_name_with_no_backslashes_still_works() {
        assert_eq!(socket_path("control"), std::path::Path::new("/var/run/aegis/control.sock"));
    }
}
