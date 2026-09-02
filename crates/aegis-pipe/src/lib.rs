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
//!
//! # macOS
//!
//! A Unix socket carries a blocked read and a concurrent write with no special flag, so the
//! reason this crate exists does not apply there — but the shape it settled on still has to,
//! because everything above is written against it. `imp_unix` provides the same API over a
//! Unix domain socket in `/var/run/aegis`, where the socket's ownership and mode take the place
//! of the Windows DACL.

#![deny(missing_docs)]
#![allow(unsafe_code)] // Win32 pipe API on Windows, raw descriptors on Unix

#[cfg(windows)]
mod imp;

#[cfg(unix)]
mod imp_unix;

#[cfg(windows)]
pub use imp::{endpoint, PipeEnd, PipeHandle};

// The two implementations have nothing in common below the API, but the API is exactly the
// same — `create_server_instance`, `accept`, `end`, `client_process_id`, and a `drop` that
// disconnects. Keeping the public surfaces identical is deliberate: a method that exists on
// one platform only turns every build for the other into a compile error found by CI rather
// than here.
#[cfg(unix)]
pub use imp_unix::{endpoint, PipeEnd, PipeHandle};

