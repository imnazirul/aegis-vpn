//! Network configuration on macOS.
//!
//! # Why this shells out
//!
//! The Windows side programs the IP Helper API directly, and the equivalent here would be raw
//! `PF_ROUTE` messages and `SystemConfiguration` framework calls. Both are doable and both are
//! considerably more code, most of which would be hand-rolled struct layouts that are wrong in
//! ways a compiler cannot see.
//!
//! `route`, `ifconfig` and `networksetup` are part of the base system, are the documented
//! interface to exactly these settings, and — the part that matters most — are what an
//! administrator would use to inspect or repair the machine afterwards. A change made the same
//! way an operator would make it is a change they can understand and undo.
//!
//! Every one of them is root-only, which the service already is.
//!
//! # DNS is not per-interface here
//!
//! Windows sets resolvers on the tunnel adapter and lets the NRPT force names through it. macOS
//! has no NRPT and does not consult a utun interface's resolvers for general lookups: what it
//! consults is the DNS configured on the *network service* — "Wi-Fi", "Ethernet" — that is
//! carrying traffic. So the tunnel's resolvers are written onto every active service, and the
//! previous values are captured so they can be put back exactly.
//!
//! That is a visible change to the user's system settings while connected, which is why it goes
//! through the journal like everything else: a crash must not leave someone's Wi-Fi permanently
//! pointed at a resolver that no longer exists.

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;

use super::spec::RouteSpec;

/// Run a command, turning a non-zero exit into an error that quotes what it said.
///
/// The stderr text is kept because these tools explain themselves well — "route: writing to
/// routing socket: File exists" says precisely what happened — and losing it in favour of an
/// exit code would make every failure look the same.
fn run(program: &str, args: &[&str]) -> io::Result<String> {
    let output = Command::new(program).args(args).output().map_err(|e| {
        io::Error::new(e.kind(), format!("could not run {program}: {e}"))
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if stderr.trim().is_empty() { stdout } else { stderr };
        return Err(io::Error::other(format!(
            "{program} {}: {}",
            args.join(" "),
            detail.trim()
        )));
    }

    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The interface name for an index, as every one of these tools wants it.
///
/// The dataplane hands out an index because that is what the routing socket uses; the command
/// line tools want `utun3`.
///
/// # Errors
/// If the index does not name a live interface.
pub fn if_name(index: u64) -> io::Result<String> {
    let index = u32::try_from(index)
        .map_err(|_| io::Error::other("interface index out of range"))?;
    let mut buf = [0u8; libc::IF_NAMESIZE];
    // SAFETY: `buf` is `IF_NAMESIZE` bytes, which is the size this call is defined to write.
    let p = unsafe { libc::if_indextoname(index, buf.as_mut_ptr().cast()) };
    if p.is_null() {
        return Err(io::Error::last_os_error());
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8(buf[..end].to_vec())
        .map_err(|_| io::Error::other("interface name is not valid UTF-8"))
}

/// Give the tunnel interface its address.
///
/// utun is point to point, so this sets a local and a peer address rather than a subnet. The
/// peer is the tunnel gateway, which is what makes an on-link route to it possible.
///
/// # Errors
/// If `ifconfig` fails.
pub fn assign_ipv4(luid: u64, addr: Ipv4Addr, peer: Ipv4Addr) -> io::Result<()> {
    let name = if_name(luid)?;
    let local = addr.to_string();
    let remote = peer.to_string();

    // Two spellings of the same thing are in circulation and which one a given macOS accepts
    // has moved around. The explicit netmask is the common form; without it is what some
    // releases want. Trying both is cheaper than being wrong on someone's machine.
    let with_mask =
        run("/sbin/ifconfig", &[&name, "inet", &local, &remote, "netmask", "255.255.255.255", "up"]);
    if with_mask.is_ok() {
        return Ok(());
    }
    run("/sbin/ifconfig", &[&name, "inet", &local, &remote, "up"]).map_err(|second| {
        io::Error::other(format!(
            "could not address {name}.\n  with netmask: {}\n  without: {second}",
            with_mask.expect_err("checked above")
        ))
    })?;
    Ok(())
}

/// Set the interface MTU.
///
/// # Errors
/// If `ifconfig` fails.
pub fn set_interface_mtu(luid: u64, mtu: u32) -> io::Result<()> {
    let name = if_name(luid)?;
    run("/sbin/ifconfig", &[&name, "mtu", &mtu.to_string()])?;
    Ok(())
}

/// The arguments that name a route's destination, shared by add and delete.
fn destination_args(spec: &RouteSpec) -> (String, String) {
    let family = if spec.destination.is_ipv6() { "-inet6" } else { "-inet" };
    // A full-length prefix is a host route. `route` accepts `-net x/32`, but `-host x` is what
    // it prints back and what an operator would type, so the two agree.
    let host = matches!(
        (spec.destination, spec.prefix_len),
        (IpAddr::V4(_), 32) | (IpAddr::V6(_), 128)
    );
    let target = if host {
        spec.destination.to_string()
    } else {
        format!("{}/{}", spec.destination, spec.prefix_len)
    };
    (family.to_owned(), if host { format!("-host {target}") } else { format!("-net {target}") })
}

/// Install a route.
///
/// # Errors
/// If `route` fails. An existing identical route is *not* an error — reconnecting after an
/// unclean shutdown would otherwise fail on the first route and leave the tunnel unusable.
pub fn add_route(spec: RouteSpec) -> io::Result<()> {
    let (family, target) = destination_args(&spec);
    let mut args: Vec<String> = vec!["-n".into(), "add".into(), family];
    args.extend(target.split(' ').map(ToOwned::to_owned));

    match spec.next_hop {
        Some(gw) => args.push(gw.to_string()),
        // No gateway: the destination is reachable directly on our own interface.
        None => {
            args.push("-interface".into());
            args.push(if_name(spec.luid)?);
        }
    }

    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    match run("/sbin/route", &borrowed) {
        Ok(_) => Ok(()),
        // `File exists` means the route is already there, which is the state we wanted.
        Err(e) if e.to_string().contains("File exists") => Ok(()),
        Err(e) => Err(e),
    }
}

/// Withdraw a route.
///
/// # Errors
/// If `route` fails for a reason other than the route already being gone.
pub fn delete_route(spec: RouteSpec) -> io::Result<()> {
    let (family, target) = destination_args(&spec);
    let mut args: Vec<String> = vec!["-n".into(), "delete".into(), family];
    args.extend(target.split(' ').map(ToOwned::to_owned));
    if let Some(gw) = spec.next_hop {
        args.push(gw.to_string());
    }

    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    match run("/sbin/route", &borrowed) {
        Ok(_) => Ok(()),
        // Already gone. Rollback runs after a crash as well as after a clean stop, so the
        // route it is trying to remove may never have been installed.
        Err(e) if e.to_string().contains("not in table") => Ok(()),
        Err(e) => Err(e),
    }
}

/// Where the system would send a packet right now.
///
/// Used for exactly one thing: the host route that keeps the tunnel's own packets off the
/// tunnel. Without it the first route we install sends the encrypted traffic into the tunnel it
/// is carrying, and the session dies on its next keepalive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BestRoute {
    /// The interface index it leaves by. Named to match the Windows type, whose LUID this
    /// stands in for, so the caller reads the same on both.
    pub luid: u64,
    /// The gateway, if the destination is not on-link.
    pub next_hop: Option<Ipv4Addr>,
    /// The interface name, for the log.
    pub interface: String,
}

/// Ask the kernel how it would reach `destination` *now*.
///
/// # Errors
/// If `route get` fails or says nothing useful.
pub fn best_route_to(destination: Ipv4Addr) -> io::Result<BestRoute> {
    let text = run("/sbin/route", &["-n", "get", "-inet", &destination.to_string()])?;

    let mut gateway = None;
    let mut interface = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("gateway:") {
            gateway = rest.trim().parse::<Ipv4Addr>().ok();
        } else if let Some(rest) = line.strip_prefix("interface:") {
            interface = Some(rest.trim().to_owned());
        }
    }

    let interface = interface.ok_or_else(|| {
        io::Error::other(format!("route get {destination} did not name an interface"))
    })?;
    let luid = u64::from(if_index(&interface)?);
    Ok(BestRoute { luid, next_hop: gateway, interface })
}

/// The index for an interface name — the inverse of [`if_name`].
///
/// # Errors
/// If the name does not match a live interface.
pub fn if_index(name: &str) -> io::Result<u32> {
    let c_name = std::ffi::CString::new(name)
        .map_err(|_| io::Error::other("interface name contains a NUL"))?;
    // SAFETY: a NUL-terminated string that outlives the call.
    let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if index == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(index)
}

/// The network services that could be carrying traffic, newest-first as macOS orders them.
///
/// Disabled services are skipped: `networksetup` marks them with a leading asterisk, and
/// setting DNS on one is both pointless and an error.
///
/// # Errors
/// If `networksetup` fails.
pub fn active_services() -> io::Result<Vec<String>> {
    let text = run("/usr/sbin/networksetup", &["-listallnetworkservices"])?;
    // Filtered by content rather than by position. `networksetup` prints an explanatory header
    // first — "An asterisk (*) denotes that a network service is disabled." — but skipping line
    // one on faith would silently drop a real service on any release that stops printing it.
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('*') && !l.contains("asterisk"))
        .map(ToOwned::to_owned)
        .collect())
}

/// What a service's resolvers are set to now.
///
/// Returns an empty list when none are configured, which is the common case — most machines
/// take their resolvers from DHCP, and `networksetup` reports that as a sentence rather than
/// as an empty list.
///
/// # Errors
/// If `networksetup` fails.
pub fn service_dns(service: &str) -> io::Result<Vec<String>> {
    let text = run("/usr/sbin/networksetup", &["-getdnsservers", service])?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| l.parse::<IpAddr>().is_ok())
        .map(ToOwned::to_owned)
        .collect())
}

/// Point a service's resolvers at the tunnel, returning what they were.
///
/// # Errors
/// If `networksetup` fails.
pub fn set_service_dns(service: &str, servers: &[IpAddr]) -> io::Result<Vec<String>> {
    let previous = service_dns(service)?;

    let mut args: Vec<String> = vec!["-setdnsservers".into(), service.to_owned()];
    if servers.is_empty() {
        args.push("Empty".into());
    } else {
        args.extend(servers.iter().map(ToString::to_string));
    }

    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    run("/usr/sbin/networksetup", &borrowed)?;
    Ok(previous)
}

/// Put a service's resolvers back.
///
/// An empty `previous` restores "none configured", which is what returns the machine to DHCP.
///
/// # Errors
/// If `networksetup` fails.
pub fn restore_service_dns(service: &str, previous: &[String]) -> io::Result<()> {
    let mut args: Vec<String> = vec!["-setdnsservers".into(), service.to_owned()];
    if previous.is_empty() {
        args.push("Empty".into());
    } else {
        args.extend(previous.iter().cloned());
    }
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    run("/usr/sbin/networksetup", &borrowed)?;
    Ok(())
}

/// Flush the resolver cache.
///
/// Without this a name looked up before the tunnel came up keeps its old answer for as long as
/// its TTL says, which looks exactly like the tunnel not working.
pub fn flush_dns_cache() {
    // Best effort on purpose. Neither is fatal, and both are absent on some systems.
    let _ = run("/usr/bin/dscacheutil", &["-flushcache"]);
    let _ = run("/usr/bin/killall", &["-HUP", "mDNSResponder"]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    fn spec(destination: IpAddr, prefix_len: u8) -> RouteSpec {
        RouteSpec { luid: 1, destination, prefix_len, next_hop: None, metric: 0 }
    }

    #[test]
    fn a_full_length_prefix_is_written_as_a_host_route() {
        // `route` accepts `-net x/32`, but prints and expects `-host x`. Matching what the tool
        // itself says is what lets an operator compare our routes with `netstat -rn`.
        let (family, target) = destination_args(&spec(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 32));
        assert_eq!(family, "-inet");
        assert_eq!(target, "-host 1.2.3.4");
    }

    #[test]
    fn a_shorter_prefix_is_a_network_route() {
        let (_, target) = destination_args(&spec(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1));
        assert_eq!(target, "-net 0.0.0.0/1");
    }

    #[test]
    fn the_service_list_drops_the_header_and_disabled_entries() {
        // Position-independent: the header is recognised by what it says, so a release that
        // stops printing it does not cost us the first real service.
        let listing = "An asterisk (*) denotes that a network service is disabled.
                       Wi-Fi
                       *Bluetooth PAN
                       Thunderbolt Bridge
";
        let parsed: Vec<String> = listing
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('*') && !l.contains("asterisk"))
            .map(ToOwned::to_owned)
            .collect();
        assert_eq!(parsed, vec!["Wi-Fi".to_owned(), "Thunderbolt Bridge".to_owned()]);
    }

    #[test]
    fn v6_selects_the_v6_family() {
        // The family flag is not cosmetic: `route add -inet ::/1` is an error, and getting it
        // wrong would only show up on a machine with IPv6.
        let (family, target) = destination_args(&spec(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 128));
        assert_eq!(family, "-inet6");
        assert_eq!(target, "-host ::");
    }
}
