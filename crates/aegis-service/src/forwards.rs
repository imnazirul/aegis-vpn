//! The client's view of its forwarded ports.
//!
//! A forward has two halves that live in different places, on purpose
//! (`docs/07-port-forwarding.md` D1):
//!
//! * **The reservation** — port, protocol, IP layer, enabled — belongs to the node. It is
//!   authoritative, arrives in every `Ack`, and is replaced wholesale rather than patched, so
//!   a lost message cannot leave the two ends disagreeing.
//! * **The delivery target** — where the traffic actually goes, plus the user's notes — never
//!   leaves this machine. The node cannot learn the user's LAN, and the user can re-point a
//!   forward without telling the server anything at all.
//!
//! Keeping them apart is why this file exists rather than one struct on the wire.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;

use aegis_control::{ActiveForward, ForwardId, IpLayer, Protocol};
use serde::{Deserialize, Serialize};

use crate::relay::RelaySpec;

/// Where a forward's traffic is delivered once it reaches this machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalTarget {
    /// Free-text label, shown in the UI.
    #[serde(default)]
    pub notes: String,
    /// Host to deliver to, or empty for direct delivery.
    ///
    /// Empty means the service does not get involved: the packet is written to the adapter and
    /// Windows delivers it to whatever is listening on the tunnel address at the public port.
    /// The application then sees the Internet peer's real address, which a relay cannot
    /// preserve — but it only works if the application will listen on the tunnel address (or
    /// `0.0.0.0`) on exactly that port.
    ///
    /// Anything else is relayed (`crate::relay`), which reaches loopback-only applications and
    /// a different port, at the cost of that visible source address.
    #[serde(default = "default_host")]
    pub local_host: String,
    /// Port to deliver to. `0` means "the same as the public port". Ignored for direct
    /// delivery, which cannot translate ports.
    #[serde(default)]
    pub local_port: u16,
}

fn default_host() -> String {
    "127.0.0.1".to_owned()
}

impl Default for LocalTarget {
    fn default() -> Self {
        Self { notes: String::new(), local_host: default_host(), local_port: 0 }
    }
}

impl LocalTarget {
    /// Whether traffic is delivered by the operating system rather than relayed.
    ///
    /// See [`LocalTarget::local_host`] for what this costs and buys.
    #[must_use]
    pub fn is_direct(&self) -> bool {
        self.local_host.trim().is_empty()
    }

    /// The port traffic is actually delivered to.
    ///
    /// Direct delivery cannot translate a port — nothing is rewriting the packet — so the
    /// stored `local_port` is deliberately ignored rather than silently disagreeing with what
    /// actually happens.
    #[must_use]
    pub fn effective_port(&self, public_port: u16) -> u16 {
        if self.is_direct() || self.local_port == 0 {
            public_port
        } else {
            self.local_port
        }
    }

    /// Whether this target is one this client will deliver to.
    ///
    /// Anything that is not this machine or a private address would turn the client into an
    /// open relay, so it is refused here rather than at connection time
    /// (`docs/07-port-forwarding.md` §7).
    #[must_use]
    pub fn is_acceptable(&self) -> bool {
        let host = self.local_host.trim();
        if host.is_empty() {
            return true; // direct delivery: nothing is relayed anywhere
        }
        match host.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(v4)) => {
                v4.is_loopback() || v4.is_private() || v4.is_link_local()
            }
            // fc00::/7 by hand rather than `is_unique_local`, which is newer than this
            // crate's MSRV.
            Ok(std::net::IpAddr::V6(v6)) => {
                v6.is_loopback() || (v6.octets()[0] & 0xfe) == 0xfc
            }
            // A name is resolved and re-checked at delivery time; accepting it here only means
            // it is worth storing.
            Err(_) => host.len() <= 253 && !host.contains(char::is_whitespace),
        }
    }
}

/// What the user should be told about a forward.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardStatus {
    /// The port is reserved and traffic can reach it.
    Active,
    /// The user has switched it off. The reservation is kept.
    Disabled,
    /// Reserved, but the tunnel is down, so nothing can arrive.
    Offline,
    /// Reserved and yours, but the server cannot carry forwarded traffic yet.
    ///
    /// A distinct state rather than "Active" because telling someone a port is open when
    /// nothing would arrive is worse than telling them nothing.
    Reserved,
    /// The local delivery target is not one we will send to.
    BadTarget,
    /// Reserved and carried, but this machine could not open the local listener.
    ///
    /// Almost always because something else already holds that port on the tunnel address. The
    /// reason is written to the log; the state exists so the user is not left staring at a row
    /// that claims to work.
    NotListening,
}

impl ForwardStatus {
    /// A short explanation for the UI.
    #[must_use]
    pub fn explain(self) -> &'static str {
        match self {
            Self::Active => "Reachable from the Internet.",
            Self::Disabled => "Switched off. The port stays reserved for you.",
            Self::Offline => "Reserved, but the tunnel is not connected.",
            Self::Reserved => {
                "The port is reserved for you, but this server cannot carry forwarded traffic yet."
            }
            Self::BadTarget => "The local address is not one this client will deliver to.",
            Self::NotListening => {
                "Traffic reaches this machine, but the local listener could not be opened.                  See the log."
            }
        }
    }
}

/// A forward as the user sees it: the node's reservation plus this machine's target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardView {
    /// Node-assigned identifier.
    pub id: ForwardId,
    /// The reserved public port.
    pub public_port: u16,
    /// Protocols covered.
    pub protocol: Protocol,
    /// Address families covered.
    pub ip_layer: IpLayer,
    /// Whether the user has it switched on.
    pub enabled: bool,
    /// The public address it is published on.
    pub public_ip: Option<String>,
    /// User's label.
    pub notes: String,
    /// Delivery host.
    pub local_host: String,
    /// Delivery port, already resolved from `0` to the public port.
    pub local_port: u16,
    /// Derived state.
    pub status: ForwardStatus,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Persisted {
    #[serde(default)]
    targets: HashMap<String, LocalTarget>,
}

/// The client's forward state.
#[derive(Debug)]
pub struct ForwardStore {
    path: PathBuf,
    targets: HashMap<ForwardId, LocalTarget>,
    reservations: Vec<ActiveForward>,
    generation: u64,
}

impl ForwardStore {
    /// Load the local half from disk. The node's half arrives when the tunnel connects.
    #[must_use]
    pub fn load(path: PathBuf) -> Self {
        let targets = fs::read_to_string(&path)
            .ok()
            .and_then(|text| {
                serde_json::from_str::<Persisted>(crate::config::strip_bom(&text)).ok()
            })
            .map(|p| {
                p.targets
                    .into_iter()
                    .filter_map(|(k, v)| k.parse::<ForwardId>().ok().map(|id| (id, v)))
                    .collect()
            })
            .unwrap_or_default();

        Self { path, targets, reservations: Vec::new(), generation: 0 }
    }

    /// Replace the node's half.
    ///
    /// Wholesale, never merged: the node is authoritative, so anything we hold that it did not
    /// send has been released and must disappear from the UI rather than linger.
    pub fn apply_reservations(&mut self, generation: u64, forwards: Vec<ActiveForward>) {
        // A stale message — one that overtook a newer one — must not undo the newer state.
        if generation < self.generation {
            return;
        }
        self.generation = generation;
        self.reservations = forwards;
        self.prune();
    }

    /// Forget local metadata for reservations the node no longer reports.
    fn prune(&mut self) {
        let live: std::collections::HashSet<ForwardId> =
            self.reservations.iter().map(|f| f.id).collect();
        let before = self.targets.len();
        self.targets.retain(|id, _| live.contains(id));
        if self.targets.len() != before {
            self.save();
        }
    }

    /// Clear the node's half, for when the tunnel goes down.
    ///
    /// The local half is kept: the user's notes and delivery targets are theirs, and a
    /// disconnect is not a reason to lose them.
    pub fn clear_reservations(&mut self) {
        self.reservations.clear();
    }

    /// Set the delivery target for a forward.
    ///
    /// # Errors
    /// If the target is not one this client will deliver to, or it cannot be saved.
    pub fn set_target(&mut self, id: ForwardId, target: LocalTarget) -> io::Result<()> {
        if !target.is_acceptable() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not an address this client will deliver to", target.local_host),
            ));
        }
        self.targets.insert(id, target);
        self.save();
        Ok(())
    }

    /// Every reservation id the node has told us about.
    #[must_use]
    pub fn ids(&self) -> HashSet<ForwardId> {
        self.reservations.iter().map(|r| r.id).collect()
    }

    /// Which local listeners should be running for the address we currently hold.
    ///
    /// Only forwards that are switched on, carried by the node, and not set to direct delivery
    /// produce a listener. Everything else is either delivered by the operating system or must
    /// not be listening at all — a relay left running for a forward the node has released would
    /// be a port open on this machine for no reason.
    #[must_use]
    pub fn relay_specs(&self, tunnel_v4: Ipv4Addr) -> Vec<RelaySpec> {
        self.reservations
            .iter()
            .filter(|r| r.enabled && r.traffic_ready)
            .filter(|r| matches!(r.ip_layer, IpLayer::V4 | IpLayer::Both))
            .flat_map(|r| {
                let target = self.targets.get(&r.id).cloned().unwrap_or_default();
                let relayed = !target.is_direct() && target.is_acceptable();
                let port = target.effective_port(r.public_port);
                r.protocol
                    .wire_protocols()
                    .iter()
                    .filter(move |_| relayed)
                    .map(move |proto| RelaySpec {
                        id: r.id,
                        proto: *proto,
                        bind: SocketAddrV4::new(tunnel_v4, r.public_port),
                        target_host: target.local_host.trim().to_owned(),
                        target_port: port,
                    })
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// The merged view, ordered by port.
    ///
    /// `relay_failures` names forwards whose local listener could not be opened, which is the
    /// one failure this client cannot detect from its own state.
    #[must_use]
    pub fn view(&self, connected: bool, relay_failures: &HashSet<ForwardId>) -> Vec<ForwardView> {
        let mut out: Vec<ForwardView> = self
            .reservations
            .iter()
            .map(|r| {
                let target = self.targets.get(&r.id).cloned().unwrap_or_default();
                let status = if !r.enabled {
                    ForwardStatus::Disabled
                } else if !target.is_acceptable() {
                    ForwardStatus::BadTarget
                } else if !connected {
                    ForwardStatus::Offline
                } else if !r.traffic_ready {
                    ForwardStatus::Reserved
                } else if relay_failures.contains(&r.id) {
                    ForwardStatus::NotListening
                } else {
                    ForwardStatus::Active
                };

                ForwardView {
                    id: r.id,
                    public_port: r.public_port,
                    protocol: r.protocol,
                    ip_layer: r.ip_layer,
                    enabled: r.enabled,
                    public_ip: r.public_ip.clone(),
                    notes: target.notes.clone(),
                    local_host: target.local_host.clone(),
                    local_port: target.effective_port(r.public_port),
                    status,
                }
            })
            .collect();
        out.sort_by_key(|f| f.public_port);
        out
    }

    fn save(&self) {
        if let Some(dir) = self.path.parent() {
            let _ = fs::create_dir_all(dir);
        }
        let persisted = Persisted {
            targets: self.targets.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
        };
        if let Ok(text) = serde_json::to_string_pretty(&persisted) {
            let tmp = self.path.with_extension("tmp");
            if fs::write(&tmp, text).is_ok() {
                let _ = fs::rename(&tmp, &self.path);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reservation(id: ForwardId, port: u16, enabled: bool, ready: bool) -> ActiveForward {
        ActiveForward {
            id,
            public_port: port,
            protocol: Protocol::Tcp,
            ip_layer: IpLayer::V4,
            enabled,
            public_ip: Some("198.51.100.7".into()),
            traffic_ready: ready,
        }
    }

    fn store() -> ForwardStore {
        ForwardStore::load(std::env::temp_dir().join("aegis-forwards-test.json"))
    }

    #[test]
    fn a_local_port_of_zero_means_the_public_port() {
        let t = LocalTarget::default();
        assert_eq!(t.effective_port(20_595), 20_595);
        let t = LocalTarget { local_port: 8080, ..Default::default() };
        assert_eq!(t.effective_port(20_595), 8080);
    }

    #[test]
    fn only_local_delivery_targets_are_accepted() {
        // Anything else would make this client an open relay for the Internet.
        let ok = |host: &str| LocalTarget { local_host: host.into(), ..Default::default() }.is_acceptable();
        assert!(ok("127.0.0.1"));
        assert!(ok("192.168.1.50"));
        assert!(ok("10.0.0.5"));
        assert!(ok("172.16.4.4"));
        assert!(ok("nas.local"));

        assert!(!ok("93.184.216.34"), "a public address must be refused");
        assert!(!ok("8.8.8.8"));
        // Empty means direct delivery: nothing is relayed anywhere, so there is nothing to
        // refuse.
        assert!(ok(""));
        assert!(ok("   "));
        assert!(!ok("has a space"));
    }

    #[test]
    fn status_reflects_every_reason_a_port_might_not_work() {
        let mut s = store();
        s.apply_reservations(
            1,
            vec![
                reservation(1, 10_001, true, true),
                reservation(2, 10_002, false, true),
                reservation(3, 10_003, true, false),
            ],
        );

        let connected = s.view(true, &HashSet::new());
        assert_eq!(connected[0].status, ForwardStatus::Active);
        assert_eq!(connected[1].status, ForwardStatus::Disabled);
        assert_eq!(
            connected[2].status,
            ForwardStatus::Reserved,
            "a port the server cannot carry traffic for must not read as Active"
        );

        let offline = s.view(false, &HashSet::new());
        assert_eq!(offline[0].status, ForwardStatus::Offline);
        // Disabled outranks offline: the user switched it off, and that is the truer answer.
        assert_eq!(offline[1].status, ForwardStatus::Disabled);
    }

    #[test]
    fn an_unusable_target_is_surfaced_rather_than_silently_ignored() {
        let mut s = store();
        s.apply_reservations(1, vec![reservation(1, 10_001, true, true)]);
        // Written directly, as an older or hand-edited file could contain.
        s.targets.insert(
            1,
            LocalTarget { local_host: "93.184.216.34".into(), ..Default::default() },
        );
        assert_eq!(s.view(true, &HashSet::new())[0].status, ForwardStatus::BadTarget);
    }

    #[test]
    fn direct_delivery_needs_no_listener_and_keeps_the_public_port() {
        // Direct delivery is the operating system handing the packet to whatever is listening
        // on the tunnel address. Nothing rewrites it, so a local port that disagreed with the
        // public one would be a promise this client cannot keep.
        let mut s = store();
        s.apply_reservations(1, vec![reservation(1, 10_001, true, true)]);
        s.set_target(
            1,
            LocalTarget { notes: "direct".into(), local_host: String::new(), local_port: 8_080 },
        )
        .unwrap();

        let view = s.view(true, &HashSet::new());
        assert_eq!(view[0].status, ForwardStatus::Active);
        assert_eq!(view[0].local_port, 10_001, "direct delivery cannot translate a port");
        assert!(
            s.relay_specs(Ipv4Addr::new(10, 99, 1, 0)).is_empty(),
            "direct delivery must not open a listener"
        );
    }

    #[test]
    fn a_relayed_forward_produces_one_listener_per_wire_protocol() {
        let mut s = store();
        let mut both = reservation(1, 10_001, true, true);
        both.protocol = Protocol::TcpUdp;
        s.apply_reservations(1, vec![both]);
        s.set_target(
            1,
            LocalTarget {
                notes: String::new(),
                local_host: "127.0.0.1".into(),
                local_port: 25_565,
            },
        )
        .unwrap();

        let specs = s.relay_specs(Ipv4Addr::new(10, 99, 1, 0));
        assert_eq!(specs.len(), 2);
        for spec in &specs {
            assert_eq!(spec.bind.ip(), &Ipv4Addr::new(10, 99, 1, 0), "never the wildcard");
            assert_eq!(spec.bind.port(), 10_001);
            assert_eq!(spec.target_port, 25_565);
        }
    }

    #[test]
    fn nothing_listens_for_a_forward_that_cannot_carry_traffic() {
        // A listener for a switched-off or unreachable forward would be a port open on this
        // machine for no reason, and would block the real one from binding later.
        let mut s = store();
        s.apply_reservations(
            1,
            vec![reservation(1, 10_001, false, true), reservation(2, 10_002, true, false)],
        );
        assert!(s.relay_specs(Ipv4Addr::new(10, 99, 1, 0)).is_empty());
    }

    #[test]
    fn a_listener_that_could_not_be_opened_is_reported() {
        let mut s = store();
        s.apply_reservations(1, vec![reservation(1, 10_001, true, true)]);
        let failed: HashSet<ForwardId> = [1].into_iter().collect();
        assert_eq!(s.view(true, &failed)[0].status, ForwardStatus::NotListening);
    }

    #[test]
    fn setting_an_unacceptable_target_is_refused() {
        let mut s = store();
        let err = s
            .set_target(1, LocalTarget { local_host: "8.8.8.8".into(), ..Default::default() })
            .expect_err("a public address must be refused");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn the_node_is_authoritative_about_which_forwards_exist() {
        let mut s = store();
        s.apply_reservations(1, vec![reservation(1, 10_001, true, true), reservation(2, 10_002, true, true)]);
        assert_eq!(s.view(true, &HashSet::new()).len(), 2);

        // The node released one; it must disappear rather than linger in the UI.
        s.apply_reservations(2, vec![reservation(1, 10_001, true, true)]);
        let view = s.view(true, &HashSet::new());
        assert_eq!(view.len(), 1);
        assert_eq!(view[0].id, 1);
    }

    #[test]
    fn a_stale_message_cannot_undo_newer_state() {
        let mut s = store();
        s.apply_reservations(5, vec![reservation(1, 10_001, true, true)]);
        s.apply_reservations(3, vec![]); // overtaken by the newer one
        assert_eq!(s.view(true, &HashSet::new()).len(), 1, "an out-of-order message must be ignored");

        s.apply_reservations(6, vec![]);
        assert!(s.view(true, &HashSet::new()).is_empty());
    }

    #[test]
    fn local_metadata_survives_a_disconnect() {
        // The user's notes and delivery target are theirs; losing them on a network blip would
        // be indistinguishable from losing the forward.
        let mut s = store();
        s.apply_reservations(1, vec![reservation(1, 10_001, true, true)]);
        s.set_target(
            1,
            LocalTarget {
                notes: "Game server".into(),
                local_host: "192.168.1.50".into(),
                local_port: 25_565,
            },
        )
        .unwrap();

        s.clear_reservations();
        assert!(s.view(false, &HashSet::new()).is_empty(), "nothing to show while disconnected");

        s.apply_reservations(2, vec![reservation(1, 10_001, true, true)]);
        let view = s.view(true, &HashSet::new());
        assert_eq!(view[0].notes, "Game server");
        assert_eq!(view[0].local_host, "192.168.1.50");
        assert_eq!(view[0].local_port, 25_565);
    }

    #[test]
    fn dropped_reservations_take_their_local_metadata_with_them() {
        let mut s = store();
        s.apply_reservations(1, vec![reservation(1, 10_001, true, true)]);
        s.set_target(1, LocalTarget { notes: "gone soon".into(), ..Default::default() }).unwrap();
        assert_eq!(s.targets.len(), 1);

        s.apply_reservations(2, vec![]);
        assert!(s.targets.is_empty(), "orphaned metadata would accumulate forever");
    }
}
