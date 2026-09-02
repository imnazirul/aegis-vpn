//! The Windows implementation. See the crate docs for why everything here is overlapped.

use std::io::{self, Read, Write};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE,
    HANDLE, INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject, INFINITE};
use windows_sys::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};

/// Buffer size for each direction of a pipe instance.
const PIPE_BUFFER: u32 = 64 * 1024;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// One end of a pipe connection: a handle, plus an owned event for its overlapped operations.
///
/// The handle is *borrowed* — [`PipeHandle`] closes it. The event is owned here, which is what
/// makes two `PipeEnd`s over the same handle independent.
#[derive(Debug)]
pub struct PipeEnd {
    handle: isize,
    event: isize,
}

// SAFETY: both values are opaque kernel handles rather than pointers into this process. Each
// `PipeEnd` has its own event, so two of them never share operation state.
unsafe impl Send for PipeEnd {}

impl PipeEnd {
    fn new(handle: isize) -> io::Result<Self> {
        // Manual-reset, initially unsignalled. Manual reset is the documented choice for an
        // event used with OVERLAPPED and GetOverlappedResult.
        // SAFETY: null attributes and name are valid; the call only allocates an event.
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { handle, event: event as isize })
    }

    /// Run one overlapped operation and wait for it, returning the bytes transferred.
    fn complete(&self, started: i32, ov: &mut OVERLAPPED) -> io::Result<u32> {
        if started == 0 {
            // SAFETY: reads thread-local error state.
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            // SAFETY: the event belongs to this end and to this operation.
            if unsafe { WaitForSingleObject(self.event as HANDLE, INFINITE) } != WAIT_OBJECT_0 {
                return Err(io::Error::last_os_error());
            }
        }

        let mut transferred = 0u32;
        // SAFETY: `ov` describes the operation just issued on `handle`; `transferred` is a
        // valid out-parameter.
        let ok = unsafe {
            GetOverlappedResult(self.handle as HANDLE, ov, &mut transferred, 1)
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(transferred)
    }

    fn overlapped(&self) -> OVERLAPPED {
        // SAFETY: OVERLAPPED is a plain C struct that must be zeroed before use.
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = self.event as HANDLE;
        ov
    }
}

impl Drop for PipeEnd {
    fn drop(&mut self) {
        // SAFETY: the event is owned by this struct and closed exactly once. The pipe handle
        // is not ours to close.
        unsafe { CloseHandle(self.event as HANDLE) };
    }
}

impl Read for PipeEnd {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let mut ov = self.overlapped();
        // SAFETY: `buf` is writable for `len` bytes and `ov` outlives the wait inside
        // `complete`, which does not return until the operation has finished.
        let started = unsafe {
            ReadFile(
                self.handle as HANDLE,
                buf.as_mut_ptr(),
                len,
                std::ptr::null_mut(),
                &mut ov,
            )
        };
        let n = self.complete(started, &mut ov)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the peer closed the pipe"));
        }
        Ok(n as usize)
    }
}

impl Write for PipeEnd {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let mut ov = self.overlapped();
        // SAFETY: as above; `buf` is readable for `len` bytes.
        let started = unsafe {
            WriteFile(self.handle as HANDLE, buf.as_ptr(), len, std::ptr::null_mut(), &mut ov)
        };
        Ok(self.complete(started, &mut ov)? as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// An owned pipe handle — one server instance, or one client connection.
#[derive(Debug)]
pub struct PipeHandle(isize);

// SAFETY: an opaque kernel handle, closed exactly once by `Drop`, which requires ownership.
unsafe impl Send for PipeHandle {}

impl PipeHandle {
    /// Create one server-side instance of a named pipe.
    ///
    /// `sddl` is applied to every instance. Note that instances after the first are
    /// access-checked against the existing pipe's descriptor and need
    /// `FILE_CREATE_PIPE_INSTANCE`, so the descriptor must grant that to the account the
    /// server runs as.
    ///
    /// # Errors
    /// Propagates `CreateNamedPipeW` failures, including the access-denied case above.
    pub fn create_server_instance(name: &str, sddl: &str) -> io::Result<Self> {
        let name = wide(name);
        let sddl = wide(sddl);

        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `sddl` is NUL-terminated; the out-parameter is valid. On success the
        // descriptor is heap-allocated and freed below.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }

        let attrs = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };

        // SAFETY: `name` is NUL-terminated and `attrs` is fully initialised.
        let handle = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                // Byte mode: the protocol's own length prefix delimits messages, so there is
                // no need for message mode and no ERROR_MORE_DATA handling.
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                PIPE_BUFFER,
                PIPE_BUFFER,
                0,
                &attrs,
            )
        };

        // SAFETY: releasing exactly what the conversion allocated; CreateNamedPipeW has
        // already copied what it needs.
        unsafe { LocalFree(descriptor.cast()) };

        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle as isize))
    }

    /// Open the client end of an existing named pipe.
    ///
    /// # Errors
    /// [`io::ErrorKind::NotFound`] when no server is listening, or the underlying error.
    pub fn connect_client(name: &str) -> io::Result<Self> {
        let name = wide(name);
        // SAFETY: `name` is a valid NUL-terminated wide string that outlives the call.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0, // not shared: this handle is ours alone
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle as isize))
    }

    /// Wait for a client to connect to this server instance.
    ///
    /// # Errors
    /// Propagates `ConnectNamedPipe` failures.
    pub fn accept(&self) -> io::Result<()> {
        let end = PipeEnd::new(self.0)?;
        let mut ov = end.overlapped();
        // SAFETY: the handle is a live server instance awaiting a client.
        let started = unsafe { ConnectNamedPipe(self.0 as HANDLE, &mut ov) };
        if started != 0 {
            return Ok(());
        }

        // SAFETY: reads thread-local error state.
        let err = unsafe { GetLastError() };
        // A client that connected between creation and this call is success, not failure.
        if err == ERROR_PIPE_CONNECTED {
            return Ok(());
        }
        if err != ERROR_IO_PENDING {
            return Err(io::Error::from_raw_os_error(err as i32));
        }

        // SAFETY: the event belongs to `end` and to this operation.
        if unsafe { WaitForSingleObject(end.event as HANDLE, INFINITE) } != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }
        let mut transferred = 0u32;
        // SAFETY: `ov` describes the connect operation just issued.
        if unsafe { GetOverlappedResult(self.0 as HANDLE, &ov, &mut transferred, 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Create an independent I/O endpoint over this handle.
    ///
    /// Give the reader thread one and the writer thread another. They will not serialize
    /// against each other, which is the entire point of this crate.
    ///
    /// # Errors
    /// If the endpoint's event cannot be created.
    pub fn end(&self) -> io::Result<PipeEnd> {
        PipeEnd::new(self.0)
    }

    /// The process id at the other end, for logging.
    ///
    /// # Errors
    /// If the pipe is not connected.
    pub fn client_process_id(&self) -> io::Result<u32> {
        let mut pid = 0u32;
        // SAFETY: the handle is a connected server instance; `pid` is a valid out-parameter.
        if unsafe { GetNamedPipeClientProcessId(self.0 as HANDLE, &mut pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(pid)
    }
}

/// Where the control channel lives, in words, for the log.
///
/// A pipe is already named by the string the caller passed; the Unix build turns it into a
/// filesystem path, and the callers should not have to know which they are on.
#[must_use]
pub fn endpoint(name: &str) -> String {
    name.to_owned()
}

impl Drop for PipeHandle {
    fn drop(&mut self) {
        // SAFETY: an owned handle. Disconnecting a client handle is a harmless no-op.
        unsafe {
            DisconnectNamedPipe(self.0 as HANDLE);
            CloseHandle(self.0 as HANDLE);
        }
    }
}
