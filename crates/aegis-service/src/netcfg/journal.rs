//! Every change this service makes to the machine, recorded so it can be undone.
//!
//! A VPN client edits global state: routes, DNS servers, resolver policy. If it exits without
//! putting that back, the user is left with a machine that cannot resolve names or reach the
//! Internet — and the usual "fix" they find online is to reinstall their network stack.
//!
//! So nothing touches the OS except through [`Journal::apply`], which records the exact
//! inverse operation, and the record is written to disk after every change. At startup the
//! service replays any journal it finds **in reverse before doing anything else**, which is
//! what makes a crash or a hard power loss recoverable rather than permanent
//! (`docs/03-windows-client.md` §4).

use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::spec::RouteSpec;

/// One reversible change to the machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", content = "args", rename_all = "snake_case")]
#[non_exhaustive]
pub enum SysMutation {
    /// A route we added.
    Route {
        /// Interface LUID.
        luid: u64,
        /// Destination network.
        destination: IpAddr,
        /// Prefix length.
        prefix_len: u8,
        /// Gateway, if any.
        next_hop: Option<IpAddr>,
        /// Metric.
        metric: u32,
    },
    /// An address we assigned to our own adapter.
    Address {
        /// Interface LUID.
        luid: u64,
        /// The address.
        addr: Ipv4Addr,
        /// Prefix length.
        prefix_len: u8,
    },
    /// Resolvers we set on an interface.
    InterfaceDns {
        /// Interface LUID.
        luid: u64,
        /// What we set.
        servers: Vec<IpAddr>,
    },
    /// A Name Resolution Policy Table rule we created.
    NrptRule {
        /// The rule's registry key name.
        name: String,
        /// Resolvers the rule points every namespace at.
        servers: Vec<IpAddr>,
    },
    /// A point-to-point address on the tunnel interface (macOS).
    ///
    /// Separate from [`SysMutation::Address`] because utun is point to point: it takes a peer
    /// address rather than a prefix length, and giving it one of the other's shape would only
    /// hide that.
    PointToPoint {
        /// Interface index.
        luid: u64,
        /// Our address inside the tunnel.
        addr: Ipv4Addr,
        /// The tunnel gateway, which is this interface's peer.
        peer: Ipv4Addr,
    },
    /// Resolvers set on a macOS network service, with what was configured before.
    ///
    /// macOS resolves names using the DNS of the *network service* carrying traffic, not of the
    /// tunnel interface, so this is a change to the user's visible system settings. `previous`
    /// is what makes putting it back exact rather than approximate.
    MacosDns {
        /// The service name as `networksetup` knows it, such as "Wi-Fi".
        service: String,
        /// What we set.
        servers: Vec<IpAddr>,
        /// What was there before. Empty means "none configured", which is DHCP's answer.
        previous: Vec<String>,
    },
    /// A policy value we changed, with whatever was there before.
    PolicyDword {
        /// Registry key, under HKLM.
        key: String,
        /// Value name.
        value: String,
        /// What we set it to.
        set_to: u32,
        /// The previous value, or `None` if the value did not exist. Filled in when applied.
        previous: Option<u32>,
    },
}

impl SysMutation {
    /// The route form, from a [`RouteSpec`].
    #[must_use]
    pub fn route(spec: RouteSpec) -> Self {
        Self::Route {
            luid: spec.luid,
            destination: spec.destination,
            prefix_len: spec.prefix_len,
            next_hop: spec.next_hop,
            metric: spec.metric,
        }
    }

    /// This mutation as a route, or `None` if it is not one.
    ///
    /// The inverse of [`SysMutation::route`], and public for the same reason that is: a
    /// platform's `netcfg` has to turn a recorded mutation back into something it can install
    /// or withdraw, and it is the only thing that can.
    #[must_use]
    pub fn as_route(&self) -> Option<RouteSpec> {
        match *self {
            Self::Route { luid, destination, prefix_len, next_hop, metric } => {
                Some(RouteSpec { luid, destination, prefix_len, next_hop, metric })
            }
            _ => None,
        }
    }

    /// A short description for the log.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::Route { destination, prefix_len, next_hop, .. } => match next_hop {
                Some(gw) => format!("route {destination}/{prefix_len} via {gw}"),
                None => format!("route {destination}/{prefix_len} on-link"),
            },
            Self::Address { addr, prefix_len, .. } => format!("address {addr}/{prefix_len}"),
            Self::InterfaceDns { servers, .. } => format!("dns {servers:?}"),
            Self::PointToPoint { addr, peer, .. } => format!("address {addr} peer {peer}"),
            Self::MacosDns { service, servers, .. } => format!("dns {servers:?} on {service}"),
            Self::NrptRule { name, .. } => format!("nrpt rule {name}"),
            Self::PolicyDword { key, value, .. } => format!("policy {key}\\{value}"),
        }
    }
}

/// An ordered record of what we have changed.
#[derive(Debug)]
pub struct Journal {
    path: PathBuf,
    entries: Vec<SysMutation>,
}

impl Journal {
    /// Open a journal backed by `path`.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self { path, entries: Vec::new() }
    }

    /// How many changes are outstanding.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether anything is outstanding.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Apply a change and record how to undo it.
    ///
    /// The record is persisted *before* returning, so a crash immediately after the change has
    /// taken effect still leaves a journal that describes it.
    ///
    /// # Errors
    /// If the change itself fails. Nothing is recorded in that case.
    pub fn apply(&mut self, mutation: SysMutation) -> io::Result<()> {
        // `do_apply` returns the mutation back because some of them only learn what they need
        // for the undo *while* being applied — a policy value's previous contents, say.
        let recorded = do_apply(mutation)?;
        self.entries.push(recorded);
        self.persist();
        Ok(())
    }

    /// Undo everything, newest first.
    ///
    /// Never fails: an individual undo that cannot be performed is logged by the caller and
    /// skipped, because stopping halfway would leave more of the machine changed than
    /// continuing does. Returns the changes that could not be reversed.
    pub fn rollback_all(&mut self) -> Vec<(SysMutation, io::Error)> {
        let mut failures = Vec::new();
        while let Some(mutation) = self.entries.pop() {
            if let Err(e) = do_undo(&mutation) {
                failures.push((mutation, e));
            }
            self.persist();
        }
        let _ = fs::remove_file(&self.path);
        failures
    }

    /// Reverse a journal left behind by a previous run.
    ///
    /// Call this at startup, before touching anything else. Returns how many entries were
    /// found, so the caller can say so in the log — a non-empty journal means the last run did
    /// not shut down cleanly.
    ///
    /// # Errors
    /// Only if the file exists but cannot be read. A malformed journal is reported rather than
    /// ignored: it means changes were made that we can no longer describe.
    pub fn recover(path: &Path) -> io::Result<usize> {
        if !path.exists() {
            return Ok(0);
        }
        let text = fs::read_to_string(path)?;
        let entries: Vec<SysMutation> = serde_json::from_str(&text).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} is not a readable journal: {e}", path.display()),
            )
        })?;

        let found = entries.len();
        let mut journal = Self { path: path.to_path_buf(), entries };
        journal.rollback_all();
        Ok(found)
    }

    fn persist(&self) {
        if self.entries.is_empty() {
            let _ = fs::remove_file(&self.path);
            return;
        }
        if let Some(dir) = self.path.parent() {
            let _ = fs::create_dir_all(dir);
        }
        if let Ok(text) = serde_json::to_string_pretty(&self.entries) {
            // Write-and-rename, so a crash mid-write cannot leave a truncated journal that the
            // next start would refuse to parse.
            let tmp = self.path.with_extension("tmp");
            if fs::write(&tmp, text).is_ok() {
                let _ = fs::rename(&tmp, &self.path);
            }
        }
    }
}

#[cfg(windows)]
fn do_apply(mutation: SysMutation) -> io::Result<SysMutation> {
    use super::routes;

    match &mutation {
        SysMutation::Route { .. } => {
            routes::add_route(mutation.as_route().expect("route variant"))?;
        }
        SysMutation::Address { luid, addr, prefix_len } => {
            super::assign_ipv4(*luid, *addr, *prefix_len)?;
        }
        SysMutation::InterfaceDns { luid, servers } => {
            super::dns::set_interface_dns(*luid, servers)?;
        }
        SysMutation::NrptRule { name, servers } => {
            super::dns::add_nrpt_rule(name, servers)?;
        }
        // Recorded by a macOS run. A journal is only ever replayed by the platform that wrote
        // it, so reaching this means the file was carried between machines — worth saying so
        // rather than silently doing nothing.
        SysMutation::PointToPoint { .. } | SysMutation::MacosDns { .. } => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "this journal entry was written on macOS",
            ))
        }
        SysMutation::PolicyDword { key, value, set_to, .. } => {
            // Read-then-write, keeping what was there: this is machine-wide policy an
            // administrator may have set deliberately, so putting it back exactly is the
            // difference between a clean teardown and a lasting change to their machine.
            let previous = super::dns::set_policy_dword(key, value, *set_to)?;
            return Ok(SysMutation::PolicyDword {
                key: key.clone(),
                value: value.clone(),
                set_to: *set_to,
                previous,
            });
        }
    }
    Ok(mutation)
}

#[cfg(windows)]
fn do_undo(mutation: &SysMutation) -> io::Result<()> {
    use super::routes;

    match mutation {
        SysMutation::Route { .. } => {
            routes::delete_route(mutation.as_route().expect("route variant"))
        }
        // The adapter is destroyed on teardown, which takes its addresses with it, so there is
        // nothing to undo and nothing that could fail.
        SysMutation::Address { .. } => Ok(()),
        SysMutation::InterfaceDns { luid, .. } => super::dns::clear_interface_dns(*luid),
        SysMutation::NrptRule { name, .. } => super::dns::remove_nrpt_rule(name),
        SysMutation::PolicyDword { key, value, previous, .. } => {
            super::dns::restore_policy_dword(key, value, *previous)
        }
        // As above: not ours to undo.
        SysMutation::PointToPoint { .. } | SysMutation::MacosDns { .. } => Ok(()),
    }
}

#[cfg(target_os = "macos")]
fn do_apply(mutation: SysMutation) -> io::Result<SysMutation> {
    use super::macos;

    match &mutation {
        SysMutation::Route { .. } => {
            macos::add_route(mutation.as_route().expect("route variant"))?;
        }
        SysMutation::PointToPoint { luid, addr, peer } => {
            macos::assign_ipv4(*luid, *addr, *peer)?;
        }
        SysMutation::MacosDns { service, servers, .. } => {
            // Like `PolicyDword` on Windows, this only learns what it needs for the undo while
            // being applied: the resolvers that were there a moment ago.
            let previous = macos::set_service_dns(service, servers)?;
            return Ok(SysMutation::MacosDns {
                service: service.clone(),
                servers: servers.clone(),
                previous,
            });
        }
        // Windows shapes. A journal is only replayed by the platform that wrote it.
        SysMutation::Address { .. }
        | SysMutation::InterfaceDns { .. }
        | SysMutation::NrptRule { .. }
        | SysMutation::PolicyDword { .. } => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "this journal entry was written on Windows",
            ))
        }
    }
    Ok(mutation)
}

#[cfg(target_os = "macos")]
fn do_undo(mutation: &SysMutation) -> io::Result<()> {
    use super::macos;

    match mutation {
        SysMutation::Route { .. } => {
            macos::delete_route(mutation.as_route().expect("route variant"))
        }
        // The interface is destroyed on teardown, which takes its addresses with it.
        SysMutation::PointToPoint { .. } => Ok(()),
        SysMutation::MacosDns { service, previous, .. } => {
            macos::restore_service_dns(service, previous)
        }
        SysMutation::Address { .. }
        | SysMutation::InterfaceDns { .. }
        | SysMutation::NrptRule { .. }
        | SysMutation::PolicyDword { .. } => Ok(()),
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn do_apply(_mutation: SysMutation) -> io::Result<SysMutation> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "network configuration is implemented on Windows and macOS",
    ))
}

#[cfg(not(any(windows, target_os = "macos")))]
fn do_undo(_mutation: &SysMutation) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<SysMutation> {
        vec![
            SysMutation::route(RouteSpec::default_split(1, Ipv4Addr::new(10, 99, 0, 1), 5)[0]),
            SysMutation::route(RouteSpec::host_via(
                2,
                Ipv4Addr::new(198, 51, 100, 7),
                Some(Ipv4Addr::new(192, 168, 1, 1)),
                5,
            )),
            SysMutation::Address {
                luid: 1,
                addr: Ipv4Addr::new(10, 99, 4, 23),
                prefix_len: 32,
            },
            SysMutation::InterfaceDns {
                luid: 1,
                servers: vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 53))],
            },
            SysMutation::NrptRule {
                name: "AegisTunnel".into(),
                servers: vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 53))],
            },
            SysMutation::PolicyDword {
                key: r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient".into(),
                value: "DisableSmartNameResolution".into(),
                set_to: 1,
                previous: Some(0),
            },
            SysMutation::PolicyDword {
                key: r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient".into(),
                value: "DisableSmartNameResolution".into(),
                set_to: 1,
                previous: None,
            },
        ]
    }

    #[test]
    fn every_mutation_survives_the_journal_file() {
        // A mutation that cannot be written and read back is one we could not undo after a
        // crash, which is the entire point of the journal.
        let text = serde_json::to_string(&sample()).expect("serialises");
        let back: Vec<SysMutation> = serde_json::from_str(&text).expect("parses");
        assert_eq!(back, sample());
    }

    #[test]
    fn a_route_round_trips_through_its_mutation() {
        let spec = RouteSpec {
            luid: 9,
            destination: IpAddr::V4(Ipv4Addr::new(10, 99, 0, 0)),
            prefix_len: 16,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1))),
            metric: 7,
        };
        assert_eq!(SysMutation::route(spec).as_route(), Some(spec));
    }

    #[test]
    fn non_route_mutations_are_not_routes() {
        let m = SysMutation::NrptRule { name: "x".into(), servers: vec![] };
        assert_eq!(m.as_route(), None);
    }

    #[test]
    fn recovering_an_absent_journal_is_not_an_error() {
        let path = std::env::temp_dir().join("aegis-journal-does-not-exist.json");
        let _ = fs::remove_file(&path);
        assert_eq!(Journal::recover(&path).unwrap(), 0);
    }

    #[test]
    fn a_corrupt_journal_is_reported_rather_than_ignored() {
        // Silently discarding it would mean forgetting changes that are still in effect.
        let path = std::env::temp_dir().join("aegis-journal-corrupt.json");
        fs::write(&path, "{ not json").unwrap();
        let err = Journal::recover(&path).expect_err("must not be treated as empty");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn descriptions_are_readable() {
        let route = SysMutation::route(RouteSpec::host_via(
            1,
            Ipv4Addr::new(198, 51, 100, 7),
            Some(Ipv4Addr::new(192, 168, 1, 1)),
            5,
        ));
        assert_eq!(route.describe(), "route 198.51.100.7/32 via 192.168.1.1");

        let onlink = SysMutation::route(RouteSpec {
            luid: 1,
            destination: IpAddr::V4(Ipv4Addr::new(10, 99, 0, 0)),
            prefix_len: 16,
            next_hop: None,
            metric: 5,
        });
        assert_eq!(onlink.describe(), "route 10.99.0.0/16 on-link");
    }

    #[test]
    fn an_empty_journal_leaves_no_file_behind() {
        let path = std::env::temp_dir().join("aegis-journal-empty.json");
        let mut journal = Journal::new(path.clone());
        assert!(journal.is_empty());
        journal.rollback_all();
        assert!(!path.exists(), "a clean shutdown must not leave a journal for the next start");
    }
}
