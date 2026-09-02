//! Aegis Windows networking service.
//!
//! Everything privileged lives here: the virtual adapter, routing, DNS, the WFP kill switch,
//! the tunnel state machine, and the port-forwarding agent. The UI process holds none of it
//! and can only make requests over an authenticated named pipe
//! (`docs/03-windows-client.md` §7).
//!
//! Build status: **Phase 3** — tunnel, supervisor and IPC are working; the virtual
//! adapter, routing, DNS and the kill switch are next. See `docs/11-roadmap.md`.

#![deny(missing_docs)]

pub mod account;
pub mod accounts;
pub mod config;
pub mod credentials;
pub mod dataplane;
pub mod forwards;
pub mod ipc;
pub mod supervisor;
pub mod tunnel;

pub mod netcfg;
pub mod relay;

/// Windows Service Control Manager integration.
#[cfg(windows)]
pub mod scm;

/// launchd integration, under the same name.
///
/// The two modules have the same public surface on purpose, so everything above them — the
/// binary's `--install`, `--uninstall` and `--status`, and the service entry point — is written
/// once rather than twice. What differs is entirely inside.
#[cfg(target_os = "macos")]
#[path = "launchd.rs"]
pub mod scm;
