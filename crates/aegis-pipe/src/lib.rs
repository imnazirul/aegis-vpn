//! Named-pipe transport for the UI ↔ service control channel.
//!
//! # Why this crate exists
//!
//! The control channel needs a request/response exchange *and* an event stream pushed the
//! other way, at the same time, over one connection. That means one thread blocked in a read
//! while another writes.
//!
//! On Windows that only works if the handle is **overlapped**. A handle created or opened
//! without `FILE_FLAG_OVERLAPPED` is synchronous, and the kernel serializes every operation on
//! it: a `ReadFile` parked waiting for the peer holds the handle's I/O lock, so a concurrent
//! `WriteFile` from another thread waits behind it — forever, because the read is waiting for
//! data that only that write would prompt. The symptom is a connection that accepts, receives
//! one request, and then never answers.
//!
//! Both ends of the channel need this, which is why it lives in one crate rather than being
//! written twice.
//!
//! # How it works
//!
//! Each [`PipeEnd`] owns its own auto-reset event and issues overlapped operations against it.
//! Operations are still *blocking from the caller's point of view* — the API is plain
//! [`Read`]/[`Write`] — but because each one has its own `OVERLAPPED`, they no longer serialize
//! against each other. A reader thread and a writer thread each hold their own `PipeEnd` over
//! the same underlying handle.

#![deny(missing_docs)]
#![allow(unsafe_code)] // Win32 pipe API

#[cfg(not(windows))]
use std::io::{self, Read, Write};

#[cfg(windows)]
mod imp;

#[cfg(windows)]
pub use imp::{PipeEnd, PipeHandle};

/// Not available off Windows.
#[cfg(not(windows))]
#[derive(Debug)]
pub struct PipeHandle;

/// Nothing to release — but the Windows type closes its handle here, and callers use
/// `drop(pipe)` to mean "disconnect this client".
///
/// Matching that shape is the stub's whole job. Without it, a `drop` that is meaningful on
/// Windows becomes a no-op everywhere else, and the compiler rightly refuses code that reads
/// as if it does something.
#[cfg(not(windows))]
impl Drop for PipeHandle {
    fn drop(&mut self) {}
}

#[cfg(not(windows))]
impl PipeHandle {
    /// Always fails.
    ///
    /// # Errors
    /// Always.
    pub fn create_server_instance(_name: &str, _sddl: &str) -> io::Result<Self> {
        Err(unsupported())
    }

    /// Always fails.
    ///
    /// # Errors
    /// Always.
    pub fn connect_client(_name: &str) -> io::Result<Self> {
        Err(unsupported())
    }

    /// Always fails.
    ///
    /// # Errors
    /// Always.
    pub fn accept(&self) -> io::Result<()> {
        Err(unsupported())
    }

    /// Always fails.
    ///
    /// # Errors
    /// Always.
    pub fn end(&self) -> io::Result<PipeEnd> {
        Err(unsupported())
    }

    /// Always fails.
    ///
    /// # Errors
    /// Always.
    pub fn client_process_id(&self) -> io::Result<u32> {
        Err(unsupported())
    }
}

/// Not available off Windows.
#[cfg(not(windows))]
#[derive(Debug)]
pub struct PipeEnd;

#[cfg(not(windows))]
impl Read for PipeEnd {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(unsupported())
    }
}

#[cfg(not(windows))]
impl Write for PipeEnd {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(unsupported())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(not(windows))]
fn unsupported() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "named pipes are a Windows facility")
}
