//! What a route *is*, independent of how any operating system installs one.
//!
//! Separated from the platform code because a route description — where it points, how
//! specific it is, what it costs — is the same idea everywhere, and because two things need it
//! that are not both Windows: the rollback journal, which serialises the routes it must be able
//! to undo, and whichever platform's `netcfg` is doing the installing.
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
//! Two `/1` routes beat `0.0.0.0/0` on longest-prefix match without touching it, so teardown is
//! simply deleting our own routes. Restoring someone else's default route is the operation that
//! goes wrong and leaves a user offline, and this avoids ever having to
//! (`docs/03-windows-client.md` §4).
//!
//! The host route to the node is what stops the tunnel's own packets being routed into the
//! tunnel. It must be recomputed whenever the physical gateway changes — every Wi-Fi switch.

use std::net::{IpAddr, Ipv4Addr};

/// One route we are responsible for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteSpec {
    /// Interface the route points at.
    ///
    /// The interface LUID on Windows, the interface index on macOS — whatever that platform's
    /// routing calls use to name an interface.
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
}

/// Whether an address is one we should never route into the tunnel.
///
/// Loopback and link-local are handled by the OS and would break if redirected; multicast and
/// broadcast are not meaningful over a point-to-point tunnel.
#[must_use]
pub fn must_stay_local(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_link_local() || v4.is_multicast() || v4.is_broadcast()
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_multicast(),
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
        let r = RouteSpec::host_via(
            7,
            Ipv4Addr::new(198, 51, 100, 7),
            Some(Ipv4Addr::new(192, 168, 1, 1)),
            5,
        );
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
}
