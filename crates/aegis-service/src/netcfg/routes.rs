//! Installing and querying routes on Windows.
//!
//! The *shape* of what we install — the two `/1` halves and the host route that keeps the
//! tunnel's own packets on the physical NIC — lives in [`super::spec`], because it is the same
//! on every platform. This module is only the IP Helper calls that make it real, plus the
//! query that tells us where the physical gateway currently is.

#![allow(unsafe_code)] // FFI boundary. Every unsafe block carries a SAFETY note.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows_sys::Win32::NetworkManagement::IpHelper::{
    CreateIpForwardEntry2, DeleteIpForwardEntry2, GetBestRoute2, InitializeIpForwardEntry,
    IP_ADDRESS_PREFIX, MIB_IPFORWARD_ROW2,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET};

use super::check;
use super::spec::RouteSpec;

/// The Windows representation of a [`RouteSpec`].
///
/// A separate `impl` block from the portable constructors, in a module that only exists on
/// Windows, so the FFI never leaks into the shape.
impl RouteSpec {
    fn to_row(self) -> MIB_IPFORWARD_ROW2 {
        // SAFETY: a plain C struct that Initialize fills with defaults.
        let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
        // SAFETY: `row` is a valid, writable MIB_IPFORWARD_ROW2.
        unsafe { InitializeIpForwardEntry(&mut row) };

        row.InterfaceLuid = NET_LUID_LH { Value: self.luid };
        row.DestinationPrefix = IP_ADDRESS_PREFIX {
            Prefix: sockaddr(self.destination),
            PrefixLength: self.prefix_len,
        };
        // The next hop must be the same family as the destination, or the row is rejected —
        // an unspecified address of the wrong family is not "on-link", it is malformed.
        row.NextHop = sockaddr(self.next_hop.unwrap_or_else(|| unspecified_like(self.destination)));
        row.Metric = self.metric;
        // A gateway-less route is on-link; Windows infers that from an unspecified next hop.
        row
    }
}

fn sockaddr(addr: IpAddr) -> SOCKADDR_INET {
    // SAFETY: a union that must be zeroed before one arm is written. Only the arm matching
    // `si_family` is read afterwards, which is what the family field is for.
    let mut sa: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    match addr {
        IpAddr::V4(v4) => {
            sa.Ipv4.sin_family = AF_INET;
            sa.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
        }
        IpAddr::V6(v6) => {
            sa.Ipv6.sin6_family = AF_INET6;
            sa.Ipv6.sin6_addr.u.Byte = v6.octets();
        }
    }
    sa
}

/// The all-zeroes address of the same family, which is how Windows spells "on-link".
const fn unspecified_like(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    }
}

/// Add a route.
///
/// Adding a route that already exists is treated as success, so applying the same set twice —
/// which happens on a reconnect — is not an error.
///
/// # Errors
/// The underlying Win32 error if the caller is not elevated or the interface is gone.
pub fn add_route(spec: RouteSpec) -> io::Result<()> {
    use windows_sys::Win32::Foundation::ERROR_OBJECT_ALREADY_EXISTS;

    let row = spec.to_row();
    // SAFETY: `row` is fully initialised and outlives the call.
    let rc = unsafe { CreateIpForwardEntry2(&row) };
    if rc == ERROR_OBJECT_ALREADY_EXISTS {
        return Ok(());
    }
    check(rc, "CreateIpForwardEntry2")
}

/// Delete a route.
///
/// A route that is already gone is treated as success: teardown must be idempotent, because it
/// also runs during crash recovery when the state on disk may be ahead of reality.
///
/// # Errors
/// The underlying Win32 error for anything other than "not found".
pub fn delete_route(spec: RouteSpec) -> io::Result<()> {
    use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;

    let row = spec.to_row();
    // SAFETY: `row` identifies an existing route by interface, prefix and next hop.
    let rc = unsafe { DeleteIpForwardEntry2(&row) };
    if rc == ERROR_NOT_FOUND {
        return Ok(());
    }
    check(rc, "DeleteIpForwardEntry2")
}

/// Where the machine would send a packet for `destination` right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BestRoute {
    /// Interface it would leave by.
    pub luid: u64,
    /// Gateway it would use, or `None` if the destination is on-link.
    pub next_hop: Option<Ipv4Addr>,
}

/// Ask Windows which interface and gateway currently reach `destination`.
///
/// Called before the tunnel's routes are installed, to work out where the host route to the
/// node should point — and again after every network change, because the physical gateway
/// moves when the user does.
///
/// # Errors
/// The underlying Win32 error if there is no route at all.
pub fn best_route_to(destination: Ipv4Addr) -> io::Result<BestRoute> {
    let dest = sockaddr(IpAddr::V4(destination));
    // SAFETY: a plain C struct; the call fills it in.
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    // SAFETY: a union; the call fills it in.
    let mut source: SOCKADDR_INET = unsafe { std::mem::zeroed() };

    // SAFETY: passing null for the interface and zero for its index asks for the system's own
    // choice; every out-parameter is valid.
    let rc = unsafe {
        GetBestRoute2(
            std::ptr::null(),
            0,
            std::ptr::null(),
            &dest,
            0,
            &mut row,
            &mut source,
        )
    };
    check(rc, "GetBestRoute2")?;

    // SAFETY: reading the IPv4 arm, which is the one we asked about.
    let next_hop_raw = unsafe { row.NextHop.Ipv4.sin_addr.S_un.S_addr };
    let next_hop = Ipv4Addr::from(next_hop_raw.to_ne_bytes());

    Ok(BestRoute {
        // SAFETY: NET_LUID_LH is a union of a u64 and a bitfield over the same bytes.
        luid: unsafe { row.InterfaceLuid.Value },
        next_hop: (!next_hop.is_unspecified()).then_some(next_hop),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_route_row_carries_what_we_set() {
        let spec = RouteSpec {
            luid: 0x1234,
            destination: IpAddr::V4(Ipv4Addr::new(10, 99, 0, 0)),
            prefix_len: 16,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1))),
            metric: 5,
        };
        let row = spec.to_row();
        assert_eq!(row.DestinationPrefix.PrefixLength, 16);
        assert_eq!(row.Metric, 5);
        // SAFETY: we wrote the IPv4 arm of both unions in `to_row`.
        unsafe {
            assert_eq!(row.InterfaceLuid.Value, 0x1234);
            assert_eq!(
                Ipv4Addr::from(row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()),
                Ipv4Addr::new(10, 99, 0, 0)
            );
            assert_eq!(
                Ipv4Addr::from(row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()),
                Ipv4Addr::new(10, 99, 0, 1)
            );
        }
    }

    #[test]
    fn an_on_link_route_has_an_unspecified_next_hop() {
        let spec = RouteSpec {
            luid: 1,
            destination: IpAddr::V4(Ipv4Addr::new(10, 99, 0, 0)),
            prefix_len: 16,
            next_hop: None,
            metric: 5,
        };
        let row = spec.to_row();
        // SAFETY: reading the arm we wrote.
        let next = unsafe { row.NextHop.Ipv4.sin_addr.S_un.S_addr };
        assert_eq!(next, 0, "an on-link route must have no gateway");
    }
}
