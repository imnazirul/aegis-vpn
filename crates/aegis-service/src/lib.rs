//! Aegis Windows networking service.
//!
//! Everything privileged lives here: the virtual adapter, routing, DNS, the WFP kill switch,
//! the tunnel state machine, and the port-forwarding agent. The UI process holds none of it
//! and can only make requests over an authenticated named pipe
//! (`docs/03-windows-client.md` §7).
//!
//! Build status: **Phase 1 / prototype P1** — datapath only. See `docs/11-roadmap.md`.

#![deny(missing_docs)]

pub mod dataplane;
pub mod tunnel;

#[cfg(windows)]
pub mod netcfg;
