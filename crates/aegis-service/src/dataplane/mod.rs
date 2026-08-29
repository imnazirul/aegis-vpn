//! The seam between the Windows TCP/IP stack and everything else.
//!
//! This is the **only** module in the system that knows how packets enter and leave the OS.
//! That is deliberate: the choice of virtual adapter technology is the single largest
//! technical risk in the project (`docs/00-overview.md` §1), and keeping it behind one trait
//! is what makes the decision reversible in days rather than months.
//!
//! Implementations planned:
//!
//! | Impl | Backing | Status |
//! |---|---|---|
//! | [`wintun::WintunDevice`] | Wintun L3 miniport, dynamically loaded | implemented (P1) |
//! | `AegisTunDevice` | our own NDIS 6 miniport | pending the driver decision |
//! | `VpnPlatformDevice` | `Windows.Networking.Vpn`, no driver | pending an MSIX build |
//! | [`utun::UtunDevice`] | macOS `utun`, in-kernel | implemented, not yet compiled on a Mac |
//! | `TunDevice` (Linux) | `/dev/net/tun` | for CI — lets the whole protocol stack be tested without Windows |

use std::fmt;
use std::io;

#[cfg(target_os = "macos")]
pub mod utun;
#[cfg(windows)]
pub mod wintun;

/// A bidirectional source and sink of bare IP packets — no Ethernet framing, no L2.
///
/// Implementations must be safe to share across threads: the datapath runs one reader and one
/// writer concurrently, and later shards sealing across several workers
/// (`docs/03-windows-client.md` §6).
pub trait DataPlaneDevice: Send + Sync + fmt::Debug {
    /// Block until the OS hands us a packet, then copy it into `buf`.
    ///
    /// Returns the packet length. A return of `Ok(0)` is never produced; a shutdown surfaces
    /// as [`io::ErrorKind::BrokenPipe`] so callers cannot mistake it for an empty packet.
    fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize>;

    /// Inject a packet into the Windows stack as though it had arrived on this interface.
    fn write_packet(&self, pkt: &[u8]) -> io::Result<()>;

    /// The kernel's handle for this interface, used to program routes and DNS.
    ///
    /// On Windows this is the interface LUID, which is what every IP Helper call and every WFP
    /// filter condition wants. On macOS there is no such thing and it carries the interface
    /// index instead, which is what the routing socket wants. Both are opaque to callers other
    /// than that platform's `netcfg`.
    fn luid(&self) -> u64;

    /// Set the interface MTU for both address families.
    fn set_mtu(&self, mtu: u32) -> io::Result<()>;

    /// A stable name for logs and diagnostics.
    fn name(&self) -> &str;
}

/// Unblock a reader that is parked in [`DataPlaneDevice::read_packet`].
///
/// Shutdown is a separate capability from the device itself so that the reader can hold a
/// shared reference while another thread signals it to stop.
pub trait DataPlaneShutdown: Send + Sync + fmt::Debug {
    /// Wake the reader; subsequent reads return [`io::ErrorKind::BrokenPipe`].
    fn shutdown(&self);
}
