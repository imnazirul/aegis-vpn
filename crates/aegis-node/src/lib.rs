//! Aegis edge node.
//!
//! ```text
//!   UDP :51820 ──▶ Node::handle_datagram ──▶ DeliverInner ──▶ PacketSink (tun0)
//!                          │                                        │
//!                          └── Reply ──▶ back to the peer           ▼
//!                                                          Linux routing + NAT
//!                                                                   │
//!   UDP ◀── Node::seal_for_client ◀── PacketSink::read ◀────────────┘
//! ```
//!
//! [`node::Node`] is pure logic — bytes in, decision out — so every branch is unit-testable.
//! [`listener`] wraps it in a blocking socket loop, and [`tun`] is the only Linux-specific
//! part.

#![deny(missing_docs)]

pub mod control;
pub mod listener;
pub mod nat;
pub mod node;
pub mod pool;
pub mod portfwd;
pub mod session;
pub mod tun;

pub use node::{DropReason, Node, NodeConfig, NodeStats, Outcome};
pub use pool::{DeviceId, Ipv4Pool, PoolError};
pub use session::{Session, SessionState, SessionTable};
pub use tun::PacketSink;
