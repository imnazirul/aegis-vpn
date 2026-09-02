//! Network configuration: addresses, routes, DNS — and how to undo all of it.
//!
//! Split by platform because there is nothing shared to abstract: Windows programs the IP
//! Helper API, macOS talks to the routing socket and the SystemConfiguration store, and the
//! two have no common vocabulary below the level of "add a route".
//!
//! What *is* shared, and matters more than the calls themselves, is [`journal`]. Nothing here
//! is applied directly by the rest of the service: every change is recorded together with its
//! inverse and persisted before it takes effect, so a crash cannot leave a machine's routing
//! or DNS permanently altered. That design is platform-independent, and so is the code.

pub mod journal;
pub mod spec;

#[cfg(windows)]
pub mod dns;
#[cfg(windows)]
pub mod routes;

#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use windows::{assign_ipv4, set_interface_metric, set_interface_mtu};

#[cfg(windows)]
pub(crate) use windows::check;
