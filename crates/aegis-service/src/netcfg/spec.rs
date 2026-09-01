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

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// One route we are responsible for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteSpec {
    /// Interface the route points at.
    ///
    /// The interface LUID on Windows, the interface index on macOS — whatever that platform's
    /// routing calls use to name an interface.
    pub luid: u64,
    /// Destination network.
    pub destination: IpAddr,
    /// Destination prefix length.
    pub prefix_len: u8,
    /// Gateway, or `None` for an on-link route.
    pub next_hop: Option<IpAddr>,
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
                destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                prefix_len: 1,
                next_hop: Some(IpAddr::V4(gateway)),
                metric,
            },
            Self {
                luid,
                destination: IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)),
                prefix_len: 1,
                next_hop: Some(IpAddr::V4(gateway)),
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
        Self {
            luid,
            destination: IpAddr::V4(host),
            prefix_len: 32,
            next_hop: gateway.map(IpAddr::V4),
            metric,
        }
    }

    /// An on-link route, for a prefix reachable directly on that interface.
    #[must_use]
    pub fn on_link(luid: u64, destination: IpAddr, prefix_len: u8, metric: u32) -> Self {
        Self { luid, destination, prefix_len, next_hop: None, metric }
    }

    /// The two halves of the IPv6 space, pointed into the tunnel so nothing escapes over IPv6.
    ///
    /// # Why this exists
    ///
    /// We carry IPv4 only. Windows prefers IPv6 for any host that has both, so without this a
    /// dual-stack machine sends much of its traffic straight out of the physical NIC while the
    /// UI says "connected" — which is exactly the failure a VPN must not have, and is why an IP
    /// checker can still show a real address on a working tunnel.
    ///
    /// Pointed at the tunnel interface, which has no IPv6 address, so the packets are dropped
    /// rather than sent. The same `/1` trick as IPv4: the machine's own default route is never
    /// touched, so teardown is deleting two routes of our own.
    ///
    /// # What this is not
    ///
    /// It is routing, not filtering. An application that binds a source address on the physical
    /// adapter and sends there explicitly is not covered, and neither is anything that runs
    /// before these routes are installed. The WFP kill switch is what closes those; this closes
    /// the ordinary case, which is all of a browser's traffic.
    #[must_use]
    pub fn blackhole_v6(luid: u64, metric: u32) -> [Self; 2] {
        [
            Self::on_link(luid, IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1, metric),
            Self::on_link(
                luid,
                IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)),
                1,
                metric,
            ),
        ]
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
        assert_eq!(routes[0].destination, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(routes[0].prefix_len, 1);
        assert_eq!(routes[1].destination, IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)));
        assert_eq!(routes[1].prefix_len, 1);

        // Both are longer than a /0, so they win on longest-prefix match without the existing
        // default route being touched.
        assert!(routes.iter().all(|r| r.prefix_len > 0));
        assert!(routes.iter().all(|r| r.next_hop == Some(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1)))));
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
        assert_eq!(r.destination, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)));
        assert_eq!(r.next_hop, Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
    }

    #[test]
    fn the_ipv6_blackhole_covers_everything_without_a_default_route() {
        // The same trick as IPv4, for the same reason: never touch the machine's own default
        // route, so teardown is deleting two routes of ours.
        let routes = RouteSpec::blackhole_v6(9, 5);
        assert_eq!(routes[0].destination, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(routes[1].destination, IpAddr::V6("8000::".parse().unwrap()));
        assert!(routes.iter().all(|r| r.prefix_len == 1), "two halves, both beating a /0");
        assert!(
            routes.iter().all(|r| r.next_hop.is_none()),
            "on-link into an interface with no IPv6 address, which is what drops the traffic"
        );
        assert!(routes.iter().all(|r| r.luid == 9));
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
