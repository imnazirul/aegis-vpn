//! Kernel destination-NAT for forwarded ports.
//!
//! A forwarded port is a promise that traffic arriving at `<public ip>:<port>` reaches the
//! device that reserved it. [`crate::portfwd`] decides *who* holds a port; this module makes
//! the promise true, by pointing the kernel's NAT engine at the tunnel address that device
//! currently holds.
//!
//! # Why the kernel and not a proxy
//!
//! The node could accept the connection itself and relay it. It deliberately does not:
//!
//! * a relay replaces the Internet peer's address with the node's own, so the user's
//!   application can no longer see, log, rate-limit or ban whoever is talking to it;
//! * it doubles the per-packet cost and adds a userspace round trip to every byte;
//! * it needs a listening socket per forwarded port, a resource the node would have to bound
//!   far below what the port range allows.
//!
//! `dnat` costs one conntrack entry per flow and rewrites in the kernel's fast path. The
//! packet that comes out of the tunnel still carries the real remote address.
//!
//! # What this module does not decide
//!
//! Ownership, quotas, port policy and quarantine all live in [`crate::portfwd`]. Everything
//! here is downstream of a decision already made: `Node::desired_nat` renders the registry
//! plus the live session table into a set of rules, and [`NatSync`] makes the kernel agree
//! with that set. A port whose owner is offline produces no rule, so an unreachable forward is
//! closed rather than pointed at whoever holds that address next.

use std::collections::BTreeSet;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};

use aegis_control::WireProtocol;

/// The nftables table the rules live in.
///
/// Created by `deploy/aegis-node.nft`, never by us: the ruleset is meant to be readable and
/// reviewable as a file, not assembled at runtime by the daemon that also parses hostile
/// packets.
pub const TABLE: &str = "aegis";

/// How many reconciliation passes between full rewrites.
pub const RESYNC_EVERY: u32 = 30;

/// One public port pointed at one client's tunnel address.
///
/// Ordered so reconciliation is a set difference. `client_v4` is part of the identity on
/// purpose: when a device reconnects onto a different address the old rule and the new one are
/// different rules, which is what makes the change surface as a removal plus an addition
/// rather than as silently stale NAT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NatRule {
    /// Which map the rule belongs in.
    pub proto: WireProtocol,
    /// The reserved public port.
    ///
    /// Also the port the client receives on: the node never learns the user's local port
    /// (`docs/07-port-forwarding.md` D1), so it cannot translate it and does not try.
    pub public_port: u16,
    /// The tunnel address the device currently holds.
    pub client_v4: Ipv4Addr,
}

impl NatRule {
    /// The nftables map this rule belongs in.
    #[must_use]
    pub const fn map(&self) -> &'static str {
        match self.proto {
            WireProtocol::Tcp => "fwd4_tcp",
            WireProtocol::Udp => "fwd4_udp",
        }
    }
}

/// Somewhere rules can be applied.
///
/// Exists so the reconciler is testable without root, a kernel, or nftables — which is most of
/// the interesting logic, since the failure and recovery paths are the parts that matter and
/// the parts hardest to provoke on a real box.
pub trait NatBackend: Send + std::fmt::Debug {
    /// Check the backend is usable. Called before the node claims forwarding works.
    ///
    /// # Errors
    /// If the ruleset is missing, or the process lacks the privilege to change it.
    fn probe(&mut self) -> io::Result<()>;

    /// Drop every rule, whoever put it there.
    ///
    /// # Errors
    /// Backend failures.
    fn flush(&mut self) -> io::Result<()>;

    /// Apply removals and then additions, as one change.
    ///
    /// Order matters: a device reconnecting onto a new address yields a removal and an
    /// addition for the *same* port, and inserting before deleting would collide.
    ///
    /// # Errors
    /// Backend failures.
    fn apply(&mut self, remove: &[NatRule], add: &[NatRule]) -> io::Result<()>;
}

impl NatBackend for Box<dyn NatBackend> {
    fn probe(&mut self) -> io::Result<()> {
        (**self).probe()
    }
    fn flush(&mut self) -> io::Result<()> {
        (**self).flush()
    }
    fn apply(&mut self, remove: &[NatRule], add: &[NatRule]) -> io::Result<()> {
        (**self).apply(remove, add)
    }
}

/// The real backend: `nft`.
///
/// # Injection
///
/// The script is assembled by formatting a fixed map name, a `u16` and an [`Ipv4Addr`]. None
/// of those can carry a quote, a newline or a semicolon, and no text a peer sent ever reaches
/// here — by design the node learns no user strings at all
/// (`docs/07-port-forwarding.md` D1). `nft` is executed directly, never through a shell.
#[derive(Debug, Clone)]
pub struct NftBackend {
    table: String,
}

impl Default for NftBackend {
    fn default() -> Self {
        Self::new(TABLE)
    }
}

impl NftBackend {
    /// A backend targeting `table` in the `inet` family.
    #[must_use]
    pub fn new(table: &str) -> Self {
        Self { table: table.to_owned() }
    }

    fn run_script(&self, script: &str) -> io::Result<()> {
        let mut child = Command::new("nft")
            .arg("-f")
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(missing_nft)?;

        child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("nft stdin unavailable"))?
            .write_all(script.as_bytes())?;

        let out = child.wait_with_output()?;
        if out.status.success() {
            return Ok(());
        }
        Err(io::Error::other(format!(
            "nft rejected the update: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

fn missing_nft(e: io::Error) -> io::Error {
    if e.kind() == io::ErrorKind::NotFound {
        io::Error::new(io::ErrorKind::NotFound, "nft is not installed")
    } else {
        e
    }
}

impl NatBackend for NftBackend {
    fn probe(&mut self) -> io::Result<()> {
        // Listing is the cheapest thing that proves the read-side preconditions at once: nft
        // is installed, the ruleset from deploy/aegis-node.nft is loaded, and it has the maps
        // this version expects. The write side is then proved by flushing, which is what we
        // would do on startup anyway.
        let out = Command::new("nft")
            .args(["list", "table", "inet", &self.table])
            .output()
            .map_err(missing_nft)?;
        if !out.status.success() {
            return Err(io::Error::other(format!(
                "table inet {} is not loaded: {}",
                self.table,
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        let text = String::from_utf8_lossy(&out.stdout);
        for map in ["fwd4_tcp", "fwd4_udp"] {
            if !text.contains(map) {
                return Err(io::Error::other(format!(
                    "table inet {} has no map {map}; reload deploy/aegis-node.nft",
                    self.table
                )));
            }
        }
        self.flush()
    }

    fn flush(&mut self) -> io::Result<()> {
        self.run_script(&format!(
            "flush map inet {t} fwd4_tcp\nflush map inet {t} fwd4_udp\n",
            t = self.table
        ))
    }

    fn apply(&mut self, remove: &[NatRule], add: &[NatRule]) -> io::Result<()> {
        if remove.is_empty() && add.is_empty() {
            return Ok(());
        }
        let mut script = String::new();
        for r in remove {
            script.push_str(&format!(
                "delete element inet {} {} {{ {} }}\n",
                self.table,
                r.map(),
                r.public_port
            ));
        }
        for r in add {
            script.push_str(&format!(
                "add element inet {} {} {{ {} : {} }}\n",
                self.table,
                r.map(),
                r.public_port,
                r.client_v4
            ));
        }
        self.run_script(&script)
    }
}

/// A backend that only remembers, for tests and for `--nat none`.
#[derive(Debug, Default)]
pub struct NullBackend {
    /// Rules currently applied.
    pub live: BTreeSet<NatRule>,
    /// Every change performed, oldest first, as `(removed, added)`.
    pub calls: Vec<(Vec<NatRule>, Vec<NatRule>)>,
    /// Set to make the next `apply` fail, so callers' error paths are reachable in tests.
    pub fail_next: Option<String>,
}

impl NatBackend for NullBackend {
    fn probe(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.live.clear();
        Ok(())
    }

    fn apply(&mut self, remove: &[NatRule], add: &[NatRule]) -> io::Result<()> {
        if let Some(msg) = self.fail_next.take() {
            return Err(io::Error::other(msg));
        }
        for r in remove {
            self.live.remove(r);
        }
        for r in add {
            self.live.insert(*r);
        }
        self.calls.push((remove.to_vec(), add.to_vec()));
        Ok(())
    }
}

/// What one reconciliation did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NatChange {
    /// Rules removed from the kernel.
    pub removed: usize,
    /// Rules added to the kernel.
    pub added: usize,
    /// Whether the whole set was rewritten rather than diffed.
    pub resynced: bool,
}

impl NatChange {
    /// Whether anything actually changed.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.removed == 0 && self.added == 0
    }
}

/// Keeps the kernel's NAT state equal to what the node wants it to be.
///
/// Two things make this self-healing, and both matter on a box that is not exclusively ours:
///
/// * **any failure discards the cached state.** After an error we no longer know what the
///   kernel holds, so the next pass rewrites everything rather than diffing against a belief
///   that may be wrong. Diffing against a stale belief is the dangerous failure: it can leave
///   a port pointed at an address that now belongs to a different device.
/// * **periodic full resync.** Reloading `nftables.conf` — something an administrator may do
///   for entirely unrelated reasons — recreates our table empty, and nothing tells us. The
///   diff would then stay empty forever while every forwarded port quietly stayed shut. A full
///   rewrite on a timer bounds how long that can last.
#[derive(Debug)]
pub struct NatSync<B: NatBackend> {
    backend: B,
    applied: Option<BTreeSet<NatRule>>,
    passes_since_resync: u32,
    resync_every: u32,
    healthy: bool,
}

impl<B: NatBackend> NatSync<B> {
    /// A reconciler over `backend`, rewriting everything every `resync_every` passes.
    #[must_use]
    pub fn new(backend: B, resync_every: u32) -> Self {
        Self {
            backend,
            applied: None,
            passes_since_resync: 0,
            resync_every: resync_every.max(1),
            healthy: true,
        }
    }

    /// The backend, for inspection.
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// The backend, mutably.
    pub const fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Whether the last pass succeeded.
    #[must_use]
    pub const fn is_healthy(&self) -> bool {
        self.healthy
    }

    /// How many rules we believe the kernel holds.
    #[must_use]
    pub fn live_count(&self) -> usize {
        self.applied.as_ref().map_or(0, BTreeSet::len)
    }

    /// Check the backend works.
    ///
    /// # Errors
    /// Whatever the backend reports.
    pub fn probe(&mut self) -> io::Result<()> {
        match self.backend.probe() {
            Ok(()) => {
                self.applied = Some(BTreeSet::new());
                self.healthy = true;
                Ok(())
            }
            Err(e) => {
                self.healthy = false;
                Err(e)
            }
        }
    }

    /// Make the kernel hold exactly `desired`.
    ///
    /// # Errors
    /// Whatever the backend reports. The cached state is discarded first, so a later call
    /// rebuilds from nothing rather than trusting a half-applied change.
    pub fn reconcile(&mut self, desired: &BTreeSet<NatRule>) -> io::Result<NatChange> {
        self.passes_since_resync += 1;
        let resyncing = self.applied.is_none() || self.passes_since_resync >= self.resync_every;

        if resyncing {
            self.passes_since_resync = 0;
            // Drop the cache *before* touching the kernel: if either call fails we must not be
            // left believing the kernel still holds the old set.
            self.applied = None;
            if let Err(e) = self.backend.flush() {
                self.healthy = false;
                return Err(e);
            }
            let add: Vec<NatRule> = desired.iter().copied().collect();
            if let Err(e) = self.backend.apply(&[], &add) {
                self.healthy = false;
                return Err(e);
            }
            self.applied = Some(desired.clone());
            self.healthy = true;
            return Ok(NatChange { removed: 0, added: add.len(), resynced: true });
        }

        let current = self.applied.take().unwrap_or_default();
        let remove: Vec<NatRule> = current.difference(desired).copied().collect();
        let add: Vec<NatRule> = desired.difference(&current).copied().collect();
        if remove.is_empty() && add.is_empty() {
            self.applied = Some(current);
            self.healthy = true;
            return Ok(NatChange::default());
        }

        if let Err(e) = self.backend.apply(&remove, &add) {
            self.healthy = false;
            return Err(e);
        }
        self.applied = Some(desired.clone());
        self.healthy = true;
        Ok(NatChange { removed: remove.len(), added: add.len(), resynced: false })
    }

    /// Remove every rule, for shutdown.
    ///
    /// # Errors
    /// Whatever the backend reports.
    pub fn shutdown(&mut self) -> io::Result<()> {
        self.applied = Some(BTreeSet::new());
        self.backend.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(port: u16, last: u8) -> NatRule {
        NatRule {
            proto: WireProtocol::Tcp,
            public_port: port,
            client_v4: Ipv4Addr::new(10, 99, 1, last),
        }
    }

    fn sync() -> NatSync<NullBackend> {
        let mut s = NatSync::new(NullBackend::default(), 1_000);
        s.probe().unwrap();
        s
    }

    fn desired(rules: &[NatRule]) -> BTreeSet<NatRule> {
        rules.iter().copied().collect()
    }

    #[test]
    fn the_first_pass_adds_everything() {
        let mut s = sync();
        let change = s.reconcile(&desired(&[rule(10_001, 5), rule(10_002, 6)])).unwrap();
        assert_eq!((change.removed, change.added), (0, 2));
        assert_eq!(s.live_count(), 2);
    }

    #[test]
    fn an_unchanged_set_touches_nothing() {
        // Reconciliation runs on a timer. A quiet node must not shell out every few seconds
        // for no reason.
        let mut s = sync();
        let d = desired(&[rule(10_001, 5)]);
        s.reconcile(&d).unwrap();
        let before = s.backend().calls.len();
        assert!(s.reconcile(&d).unwrap().is_empty());
        assert_eq!(s.backend().calls.len(), before, "no backend call for an unchanged set");
    }

    #[test]
    fn a_device_moving_address_replaces_the_rule_in_the_right_order() {
        // The map key is the port, so inserting the new rule before deleting the old one would
        // collide. This is the ordinary reconnect case and must not need a restart.
        let mut s = sync();
        s.reconcile(&desired(&[rule(10_001, 5)])).unwrap();
        let change = s.reconcile(&desired(&[rule(10_001, 9)])).unwrap();
        assert_eq!((change.removed, change.added), (1, 1));

        let (removed, added) = s.backend().calls.last().unwrap();
        assert_eq!(removed[0].client_v4, Ipv4Addr::new(10, 99, 1, 5));
        assert_eq!(added[0].client_v4, Ipv4Addr::new(10, 99, 1, 9));
        assert_eq!(s.backend().live.len(), 1, "one rule for the port, not two");
    }

    #[test]
    fn a_released_port_is_removed_from_the_kernel() {
        let mut s = sync();
        s.reconcile(&desired(&[rule(10_001, 5), rule(10_002, 5)])).unwrap();
        let change = s.reconcile(&desired(&[rule(10_002, 5)])).unwrap();
        assert_eq!(change.removed, 1);
        assert_eq!(s.live_count(), 1);
    }

    #[test]
    fn an_offline_owner_leaves_no_rule() {
        // The desired set is rendered from live sessions, so this is what a disconnect looks
        // like here. The port must close, not point at whoever holds that address next.
        let mut s = sync();
        s.reconcile(&desired(&[rule(10_001, 5)])).unwrap();
        s.reconcile(&BTreeSet::new()).unwrap();
        assert!(s.backend().live.is_empty());
    }

    #[test]
    fn a_failed_pass_forces_the_next_one_to_rewrite_everything() {
        let mut s = sync();
        s.reconcile(&desired(&[rule(10_001, 5)])).unwrap();

        s.backend_mut().fail_next = Some("kernel said no".into());
        assert!(s.reconcile(&desired(&[rule(10_002, 5)])).is_err());
        assert!(!s.is_healthy());

        let change = s.reconcile(&desired(&[rule(10_002, 5)])).unwrap();
        assert!(change.resynced, "the pass after a failure must rewrite, not diff");
        assert!(s.is_healthy());
        assert_eq!(s.backend().live, desired(&[rule(10_002, 5)]));
    }

    #[test]
    fn a_periodic_resync_recovers_from_an_external_ruleset_reload() {
        // `nft -f /etc/nftables.conf` recreates our table empty and tells nobody. Without the
        // timed rewrite every forwarded port would stay dead until the node restarted.
        let mut s = NatSync::new(NullBackend::default(), 2);
        s.probe().unwrap();
        let d = desired(&[rule(10_001, 5)]);
        s.reconcile(&d).unwrap();

        s.backend_mut().live.clear(); // an administrator reloaded the ruleset

        let change = s.reconcile(&d).unwrap();
        assert!(change.resynced);
        assert_eq!(s.backend().live.len(), 1, "the rule came back on its own");
    }

    #[test]
    fn tcp_and_udp_are_separate_rules_in_separate_maps() {
        let tcp = rule(10_001, 5);
        let udp = NatRule { proto: WireProtocol::Udp, ..tcp };
        assert_eq!(tcp.map(), "fwd4_tcp");
        assert_eq!(udp.map(), "fwd4_udp");
        assert_ne!(tcp, udp);

        let mut s = sync();
        s.reconcile(&desired(&[tcp, udp])).unwrap();
        assert_eq!(s.live_count(), 2, "one port on both protocols needs both rules");
    }

    #[test]
    fn shutdown_removes_everything() {
        let mut s = sync();
        s.reconcile(&desired(&[rule(10_001, 5), rule(10_002, 5)])).unwrap();
        s.shutdown().unwrap();
        assert_eq!(s.live_count(), 0);
        assert!(s.backend().live.is_empty());
    }
}
