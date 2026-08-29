//! The Windows routing table.
//!
//! # The default-route hijack
//!
//! We never delete or modify the machine's existing default route. Instead we add two halves
//! of the address space at a lower metric:
//!
//! ```text
//!   0.0.0.0/1      via <tunnel gateway>  dev <tunnel>   metric 5
//!   128.0.0.0/1    via <tunnel gateway>  dev <tunnel>   metric 5
//!   <node ip>/32   via <physical gw>     dev <physical> metric 5
//! ```
//!
//! Two `/1` routes beat `0.0.0.0/0` on longest-prefix match without touching it, so teardown
//! is simply deleting our own routes. Restoring someone else's default route is the operation
//! that goes wrong and leaves a user offline, and this avoids ever having to
//! (`docs/03-windows-client.md` §4).
//!
//! The host route to the node is what stops the tunnel's own packets being routed into the
//! tunnel. It must be recomputed whenever the physical gateway changes — every Wi-Fi switch.

#![allow(unsafe_code)] // FFI boundary. Every unsafe block carries a SAFETY note.

use std::io;
use std::net::{IpAddr, Ipv4Addr};

use windows_sys::Win32::NetworkManagement::IpHelper::{
    CreateIpForwardEntry2, DeleteIpForwardEntry2, GetBestRoute2, InitializeIpForwardEntry,
    IP_ADDRESS_PREFIX, MIB_IPFORWARD_ROW2,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_INET};

use super::check;

/// One route we are responsible for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteSpec {
    /// Interface the route points at.
    pub luid: u64,
    /// Destination network.
    pub destination: Ipv4Addr,
    /// Destination prefix length.
    pub prefix_len: u8,
    /// Gateway, or `None` for an on-link route.
    pub next_hop: Option<Ipv4Addr>,
    /// Route metric. Lower wins.
    pub metric: u32,
}

impl RouteSpec {
    /// The two halves of the IPv4 space that together outrank any default route.
    #[must_use]
    pub fn default_split(luid: u64, gateway: Ipv4Addr, metric: u32) -> [Self; 2] {
        [
            Self {
                luid,
                destination: Ipv4Addr::UNSPECIFIED,
                prefix_len: 1,
                next_hop: Some(gateway),
                metric,
            },
            Self {
                luid,
                destination: Ipv4Addr::new(128, 0, 0, 0),
                prefix_len: 1,
                next_hop: Some(gateway),
                metric,
            },
        ]
    }

    /// A host route pinning one address to a specific interface and gateway.
    ///
    /// Used to keep the tunnel's own traffic on the physical NIC. Without it the tunnel would
    /// try to route its packets through itself.
    #[must_use]
    pub fn host_via(luid: u64, host: Ipv4Addr, gateway: Option<Ipv4Addr>, metric: u32) -> Self {
        Self { luid, destination: host, prefix_len: 32, next_hop: gateway, metric }
    }

    fn to_row(self) -> MIB_IPFORWARD_ROW2 {
        // SAFETY: a plain C struct that Initialize fills with defaults.
        let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
        // SAFETY: `row` is a valid, writable MIB_IPFORWARD_ROW2.
        unsafe { InitializeIpForwardEntry(&mut row) };

        row.InterfaceLuid = NET_LUID_LH { Value: self.luid };
        row.DestinationPrefix = IP_ADDRESS_PREFIX {
            Prefix: sockaddr_v4(self.destination),
            PrefixLength: self.prefix_len,
        };
        row.NextHop = sockaddr_v4(self.next_hop.unwrap_or(Ipv4Addr::UNSPECIFIED));
        row.Metric = self.metric;
        // A gateway-less route is on-link; Windows infers that from an unspecified next hop.
        row
    }
}

fn sockaddr_v4(addr: Ipv4Addr) -> SOCKADDR_INET {
    // SAFETY: a union that must be zeroed before one arm is written.
    let mut sa: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    sa.Ipv4.sin_family = AF_INET;
    sa.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(addr.octets());
    sa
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
    let dest = sockaddr_v4(destination);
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

/// Whether an address is one we should never route into the tunnel.
///
/// Loopback and link-local are handled by the OS and would break if redirected; multicast and
/// broadcast are not meaningful over a point-to-point tunnel.
#[must_use]
pub fn must_stay_local(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(a) => {
            a.is_loopback() || a.is_link_local() || a.is_multicast() || a.is_broadcast()
        }
        IpAddr::V6(a) => a.is_loopback() || a.is_multicast(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_split_default_covers_the_whole_space_without_a_default_route() {
        let routes = RouteSpec::default_split(42, Ipv4Addr::new(10, 99, 0, 1), 5);
        assert_eq!(routes[0].destination, Ipv4Addr::UNSPECIFIED);
        assert_eq!(routes[0].prefix_len, 1);
        assert_eq!(routes[1].destination, Ipv4Addr::new(128, 0, 0, 0));
        assert_eq!(routes[1].prefix_len, 1);

        // Both are longer than a /0, so they win on longest-prefix match without the existing
        // default route being touched.
        assert!(routes.iter().all(|r| r.prefix_len > 0));
        assert!(routes.iter().all(|r| r.next_hop == Some(Ipv4Addr::new(10, 99, 0, 1))));
        assert!(routes.iter().all(|r| r.luid == 42));
    }

    #[test]
    fn a_host_route_is_a_slash_32() {
        let r = RouteSpec::host_via(7, Ipv4Addr::new(198, 51, 100, 7), Some(Ipv4Addr::new(192, 168, 1, 1)), 5);
        assert_eq!(r.prefix_len, 32);
        assert_eq!(r.destination, Ipv4Addr::new(198, 51, 100, 7));
        assert_eq!(r.next_hop, Some(Ipv4Addr::new(192, 168, 1, 1)));
    }

    #[test]
    fn addresses_that_must_never_be_tunnelled() {
        assert!(must_stay_local(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(must_stay_local(IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1))));
        assert!(must_stay_local(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1))));
        assert!(must_stay_local(IpAddr::V4(Ipv4Addr::BROADCAST)));
        assert!(!must_stay_local(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
    }

    #[test]
    fn a_route_row_carries_what_we_set() {
        let spec = RouteSpec {
            luid: 0x1234,
            destination: Ipv4Addr::new(10, 99, 0, 0),
            prefix_len: 16,
            next_hop: Some(Ipv4Addr::new(10, 99, 0, 1)),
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
            destination: Ipv4Addr::new(10, 99, 0, 0),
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
