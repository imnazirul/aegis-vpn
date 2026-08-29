//! Public-port reservation and ownership.
//!
//! This is the authority for who holds which port (`docs/07-port-forwarding.md` §3). It knows
//! nothing about moving packets — that is the datapath's job — and nothing about the user's
//! LAN, which by design never crosses the wire (D1).
//!
//! Three properties matter more than anything else here, and each has a test:
//!
//! * **No two devices ever hold the same `(protocol, port)`.** TCP and UDP may share a port
//!   number, because they are separate allocation entries.
//! * **A released port is quarantined**, so the next device to be allocated it does not
//!   inherit a stream of the previous owner's inbound traffic. The previous owner may reclaim
//!   it during that window, which is safe precisely because the residual traffic is theirs.
//! * **A device can only ever see or act on its own forwards.** A request naming another
//!   device's forward is answered `NotFound`, never "forbidden", so ids cannot be probed.

use std::collections::HashMap;
use std::ops::RangeInclusive;
use std::time::{Duration, Instant};

use aegis_control::{ActiveForward, ForwardError, ForwardId, IpLayer, Protocol, WireProtocol};

use crate::pool::DeviceId;

/// Ports that must never be forwarded.
///
/// 25 and 587 in particular: a node that relays mail will be on every RBL within a week and
/// the provider will terminate the VPS. This is a business rule encoded as a default, not a
/// suggestion (`docs/07-port-forwarding.md` §14).
pub const DEFAULT_BLOCKED_PORTS: &[u16] =
    &[22, 25, 53, 80, 110, 143, 443, 445, 465, 587, 993, 995, 3389, 5060];

/// What the administrator allows.
#[derive(Debug, Clone)]
pub struct ForwardPolicy {
    /// Ports a device may ask for by number.
    pub allowed_range: RangeInclusive<u16>,
    /// Ports the node hands out when asked to choose. May be narrower than `allowed_range`.
    pub auto_range: RangeInclusive<u16>,
    /// Ports refused regardless of range.
    pub blocked_ports: Vec<u16>,
    /// How many forwards one device may hold.
    pub max_per_device: u32,
    /// Whether TCP forwarding is offered.
    pub allow_tcp: bool,
    /// Whether UDP forwarding is offered.
    pub allow_udp: bool,
    /// Whether IPv6 forwarding is offered.
    pub allow_ipv6: bool,
    /// How long a released port stays unavailable to other devices.
    pub quarantine: Duration,
}

impl Default for ForwardPolicy {
    fn default() -> Self {
        Self {
            // Deliberately below 32768. The kernel draws masquerade source ports from the
            // local ephemeral range (32768-60999 by default) and Docker publishes containers
            // into it, so handing those numbers out as forwarded ports would put us in a
            // collision with the rest of the host for no benefit.
            allowed_range: 10_000..=32_000,
            auto_range: 10_000..=32_000,
            blocked_ports: DEFAULT_BLOCKED_PORTS.to_vec(),
            max_per_device: 20,
            allow_tcp: true,
            allow_udp: true,
            // Off until the node actually has routed IPv6 to forward to; claiming otherwise
            // would let a user configure something that silently never works.
            allow_ipv6: false,
            quarantine: Duration::from_secs(7 * 24 * 3600),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Allocation {
    device: DeviceId,
    /// Set on release. The port stays blocked to *other* devices until this passes.
    quarantined_until: Option<Instant>,
}

#[derive(Debug, Clone)]
struct Forward {
    id: ForwardId,
    device: DeviceId,
    public_port: u16,
    protocol: Protocol,
    ip_layer: IpLayer,
    enabled: bool,
}

/// The node's forwarding registry.
#[derive(Debug)]
pub struct ForwardRegistry {
    policy: ForwardPolicy,
    allocations: HashMap<(WireProtocol, u16), Allocation>,
    forwards: HashMap<ForwardId, Forward>,
    by_device: HashMap<DeviceId, Vec<ForwardId>>,
    next_id: ForwardId,
    generation: u64,
    public_ip: Option<String>,
    /// Whether the node can currently carry forwarded traffic.
    traffic_ready: bool,
}

impl ForwardRegistry {
    /// A registry with the given policy.
    #[must_use]
    pub fn new(policy: ForwardPolicy, public_ip: Option<String>, traffic_ready: bool) -> Self {
        Self {
            policy,
            allocations: HashMap::new(),
            forwards: HashMap::new(),
            by_device: HashMap::new(),
            next_id: 1,
            generation: 1,
            public_ip,
            traffic_ready,
        }
    }

    /// The policy in force.
    #[must_use]
    pub fn policy(&self) -> &ForwardPolicy {
        &self.policy
    }

    /// Increases on every change, so a client can discard a stale sync.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Total forwards held across all devices.
    #[must_use]
    pub fn len(&self) -> usize {
        self.forwards.len()
    }

    /// Whether any forward exists.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.forwards.is_empty()
    }

    /// Everything this device holds, ordered by port so the UI is stable.
    #[must_use]
    pub fn list(&self, device: &DeviceId) -> Vec<ActiveForward> {
        let mut out: Vec<ActiveForward> = self
            .by_device
            .get(device)
            .into_iter()
            .flatten()
            .filter_map(|id| self.forwards.get(id))
            .map(|f| self.describe(f))
            .collect();
        out.sort_by_key(|f| f.public_port);
        out
    }

    fn describe(&self, f: &Forward) -> ActiveForward {
        ActiveForward {
            id: f.id,
            public_port: f.public_port,
            protocol: f.protocol,
            ip_layer: f.ip_layer,
            enabled: f.enabled,
            public_ip: self.public_ip.clone(),
            traffic_ready: self.traffic_ready,
        }
    }

    /// Reserve a port for a device.
    ///
    /// # Errors
    /// See [`ForwardError`]. Every refusal is deliberate and reportable to the user.
    pub fn create(
        &mut self,
        device: DeviceId,
        public_port: Option<u16>,
        protocol: Protocol,
        ip_layer: IpLayer,
        now: Instant,
    ) -> Result<ActiveForward, ForwardError> {
        self.sweep(now);
        self.check_allowed(protocol, ip_layer)?;

        let held = self.by_device.get(&device).map_or(0, Vec::len) as u32;
        if held >= self.policy.max_per_device {
            return Err(ForwardError::LimitReached { max: self.policy.max_per_device });
        }

        let wire = protocol.wire_protocols();
        let port = match public_port {
            Some(p) => {
                if self.policy.blocked_ports.contains(&p) {
                    return Err(ForwardError::PortBlocked { port: p });
                }
                if !self.policy.allowed_range.contains(&p) {
                    return Err(ForwardError::OutOfRange { port: p });
                }
                if !self.is_free_for(&device, p, wire) {
                    return Err(ForwardError::PortUnavailable { port: p });
                }
                p
            }
            None => self.choose_port(&device, wire)?,
        };

        let id = self.next_id;
        self.next_id += 1;

        for proto in wire {
            self.allocations
                .insert((*proto, port), Allocation { device, quarantined_until: None });
        }
        let forward = Forward { id, device, public_port: port, protocol, ip_layer, enabled: true };
        let described = self.describe(&forward);
        self.forwards.insert(id, forward);
        self.by_device.entry(device).or_default().push(id);
        self.generation += 1;

        Ok(described)
    }

    /// Release a forward this device owns, putting its ports into quarantine.
    ///
    /// # Errors
    /// [`ForwardError::NotFound`] if the device does not own it — the same answer as for an id
    /// that never existed.
    pub fn delete(
        &mut self,
        device: &DeviceId,
        id: ForwardId,
        now: Instant,
    ) -> Result<(), ForwardError> {
        let forward = self.owned(device, id)?.clone();

        for proto in forward.protocol.wire_protocols() {
            if let Some(alloc) = self.allocations.get_mut(&(*proto, forward.public_port)) {
                alloc.quarantined_until = Some(now + self.policy.quarantine);
            }
        }
        self.forwards.remove(&id);
        if let Some(list) = self.by_device.get_mut(device) {
            list.retain(|held| *held != id);
            if list.is_empty() {
                self.by_device.remove(device);
            }
        }
        self.generation += 1;
        Ok(())
    }

    /// Switch a forward on or off without releasing its port.
    ///
    /// # Errors
    /// [`ForwardError::NotFound`] if the device does not own it.
    pub fn set_enabled(
        &mut self,
        device: &DeviceId,
        id: ForwardId,
        enabled: bool,
    ) -> Result<(), ForwardError> {
        let forward = self.forwards.get_mut(&id).filter(|f| f.device == *device);
        let Some(forward) = forward else { return Err(ForwardError::NotFound) };
        if forward.enabled != enabled {
            forward.enabled = enabled;
            self.generation += 1;
        }
        Ok(())
    }

    /// Note whether forwarded traffic can currently flow, so clients stop claiming otherwise.
    pub fn set_traffic_ready(&mut self, ready: bool) {
        if self.traffic_ready != ready {
            self.traffic_ready = ready;
            self.generation += 1;
        }
    }

    /// Every `(device, protocol, port)` that should currently carry IPv4 traffic.
    ///
    /// This is the registry's whole contribution to the datapath: what it means for a port to
    /// be forwarded. Whether the owner is actually reachable is not knowable here — that needs
    /// the session table — so a caller pairs each entry with a live address and drops the ones
    /// it cannot (`Node::desired_nat`).
    ///
    /// Disabled forwards are absent, which is what makes the switch in the UI close the port
    /// in the kernel rather than merely grey out a row.
    #[must_use]
    pub fn active_v4_rules(&self) -> Vec<(DeviceId, WireProtocol, u16)> {
        let mut out: Vec<(DeviceId, WireProtocol, u16)> = self
            .forwards
            .values()
            .filter(|f| f.enabled && matches!(f.ip_layer, IpLayer::V4 | IpLayer::Both))
            .flat_map(|f| {
                f.protocol
                    .wire_protocols()
                    .iter()
                    .map(move |proto| (f.device, *proto, f.public_port))
            })
            .collect();
        out.sort_unstable_by_key(|(_, proto, port)| (*proto, *port));
        out
    }

    /// Return expired quarantined ports to circulation.
    pub fn sweep(&mut self, now: Instant) {
        self.allocations
            .retain(|_, a| a.quarantined_until.is_none_or(|until| until > now));
    }

    fn owned(&self, device: &DeviceId, id: ForwardId) -> Result<&Forward, ForwardError> {
        self.forwards.get(&id).filter(|f| f.device == *device).ok_or(ForwardError::NotFound)
    }

    fn check_allowed(&self, protocol: Protocol, ip_layer: IpLayer) -> Result<(), ForwardError> {
        let needs_tcp = matches!(protocol, Protocol::Tcp | Protocol::TcpUdp);
        let needs_udp = matches!(protocol, Protocol::Udp | Protocol::TcpUdp);
        if (needs_tcp && !self.policy.allow_tcp) || (needs_udp && !self.policy.allow_udp) {
            return Err(ForwardError::ProtocolNotAllowed { protocol });
        }
        if matches!(ip_layer, IpLayer::V6 | IpLayer::Both) && !self.policy.allow_ipv6 {
            return Err(ForwardError::IpLayerNotAvailable { ip_layer });
        }
        Ok(())
    }

    /// Whether `port` can be taken by `device` for every protocol in `wire`.
    ///
    /// Free means one of two things:
    ///
    /// * nothing holds it, or
    /// * this same device holds it *and has released it* — the port is sitting out its
    ///   quarantine, and the residual traffic still arriving for it belongs to this device
    ///   anyway, so letting the owner reclaim it early is safe.
    ///
    /// A port the device holds **live** is deliberately not free. Treating it as free let
    /// automatic allocation hand the same device the same port twice, producing two forwards
    /// over one reservation.
    fn is_free_for(&self, device: &DeviceId, port: u16, wire: &[WireProtocol]) -> bool {
        wire.iter().all(|proto| match self.allocations.get(&(*proto, port)) {
            None => true,
            Some(alloc) => alloc.device == *device && alloc.quarantined_until.is_some(),
        })
    }

    fn choose_port(
        &self,
        device: &DeviceId,
        wire: &[WireProtocol],
    ) -> Result<u16, ForwardError> {
        let lo = u32::from(*self.policy.auto_range.start());
        let hi = u32::from(*self.policy.auto_range.end());
        if hi < lo {
            return Err(ForwardError::PoolExhausted);
        }
        let span = hi - lo + 1;

        let usable = |port: u16| {
            !self.policy.blocked_ports.contains(&port) && self.is_free_for(device, port, wire)
        };

        // Random probes first. Sequential allocation would let anyone holding one port infer
        // the existence and rough age of other users' ports, and make squatting on "the next
        // one" trivial (`docs/07-port-forwarding.md` §3.2).
        for _ in 0..16 {
            let Ok(r) = aegis_crypto::random_u32() else { break };
            let candidate = u16::try_from(lo + (r % span)).unwrap_or(u16::MAX);
            if usable(candidate) {
                return Ok(candidate);
            }
        }

        // Dense pool: scan from a random offset so the fallback is not biased to the low end.
        let start = aegis_crypto::random_u32().map_or(0, |r| r % span);
        for step in 0..span {
            let candidate = u16::try_from(lo + (start + step) % span).unwrap_or(u16::MAX);
            if usable(candidate) {
                return Ok(candidate);
            }
        }
        Err(ForwardError::PoolExhausted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(n: u8) -> DeviceId {
        [n; 32]
    }

    fn registry() -> ForwardRegistry {
        ForwardRegistry::new(
            ForwardPolicy {
                allowed_range: 10_000..=10_010,
                auto_range: 10_000..=10_010,
                quarantine: Duration::from_secs(60),
                ..Default::default()
            },
            Some("198.51.100.7".into()),
            false,
        )
    }

    #[test]
    fn a_requested_port_is_granted_when_free() {
        let mut r = registry();
        let f = r
            .create(dev(1), Some(10_005), Protocol::Udp, IpLayer::V4, Instant::now())
            .expect("free port");
        assert_eq!(f.public_port, 10_005);
        assert_eq!(f.protocol, Protocol::Udp);
        assert!(f.enabled);
        assert_eq!(f.public_ip.as_deref(), Some("198.51.100.7"));
    }

    #[test]
    fn two_devices_can_never_hold_the_same_protocol_and_port() {
        let mut r = registry();
        let now = Instant::now();
        r.create(dev(1), Some(10_005), Protocol::Tcp, IpLayer::V4, now).unwrap();
        assert_eq!(
            r.create(dev(2), Some(10_005), Protocol::Tcp, IpLayer::V4, now),
            Err(ForwardError::PortUnavailable { port: 10_005 })
        );
        // ...and TcpUdp cannot sneak past by only conflicting on one half.
        assert_eq!(
            r.create(dev(2), Some(10_005), Protocol::TcpUdp, IpLayer::V4, now),
            Err(ForwardError::PortUnavailable { port: 10_005 })
        );
    }

    #[test]
    fn tcp_and_udp_may_share_a_port_number_between_devices() {
        // The whole reason allocations are per wire protocol.
        let mut r = registry();
        let now = Instant::now();
        r.create(dev(1), Some(10_005), Protocol::Tcp, IpLayer::V4, now).unwrap();
        let udp = r.create(dev(2), Some(10_005), Protocol::Udp, IpLayer::V4, now).unwrap();
        assert_eq!(udp.public_port, 10_005);
    }

    #[test]
    fn a_released_port_is_quarantined_from_other_devices() {
        let mut r = registry();
        let t0 = Instant::now();
        let f = r.create(dev(1), Some(10_005), Protocol::Tcp, IpLayer::V4, t0).unwrap();
        r.delete(&dev(1), f.id, t0).unwrap();

        assert_eq!(
            r.create(dev(2), Some(10_005), Protocol::Tcp, IpLayer::V4, t0),
            Err(ForwardError::PortUnavailable { port: 10_005 }),
            "another device must not inherit the previous owner's inbound traffic"
        );

        let later = t0 + Duration::from_secs(61);
        assert!(r.create(dev(2), Some(10_005), Protocol::Tcp, IpLayer::V4, later).is_ok());
    }

    #[test]
    fn the_previous_owner_may_reclaim_during_quarantine() {
        let mut r = registry();
        let t0 = Instant::now();
        let f = r.create(dev(1), Some(10_005), Protocol::Tcp, IpLayer::V4, t0).unwrap();
        r.delete(&dev(1), f.id, t0).unwrap();

        let again = r
            .create(dev(1), Some(10_005), Protocol::Tcp, IpLayer::V4, t0)
            .expect("its own residual traffic is not a hazard to itself");
        assert_eq!(again.public_port, 10_005);
    }

    #[test]
    fn a_device_only_sees_its_own_forwards() {
        let mut r = registry();
        let now = Instant::now();
        let mine = r.create(dev(1), Some(10_001), Protocol::Tcp, IpLayer::V4, now).unwrap();
        r.create(dev(2), Some(10_002), Protocol::Tcp, IpLayer::V4, now).unwrap();

        let listed = r.list(&dev(1));
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, mine.id);
    }

    #[test]
    fn acting_on_another_devices_forward_is_indistinguishable_from_nonexistent() {
        // Otherwise a device could probe for valid ids belonging to other people.
        let mut r = registry();
        let now = Instant::now();
        let theirs = r.create(dev(2), Some(10_002), Protocol::Tcp, IpLayer::V4, now).unwrap();

        assert_eq!(r.delete(&dev(1), theirs.id, now), Err(ForwardError::NotFound));
        assert_eq!(r.set_enabled(&dev(1), theirs.id, false), Err(ForwardError::NotFound));
        assert_eq!(r.delete(&dev(1), 999_999, now), Err(ForwardError::NotFound));
    }

    #[test]
    fn blocked_and_out_of_range_ports_are_refused_with_the_reason() {
        let mut r = ForwardRegistry::new(ForwardPolicy::default(), None, false);
        let now = Instant::now();
        assert_eq!(
            r.create(dev(1), Some(25), Protocol::Tcp, IpLayer::V4, now),
            Err(ForwardError::PortBlocked { port: 25 })
        );
        assert_eq!(
            r.create(dev(1), Some(9_000), Protocol::Tcp, IpLayer::V4, now),
            Err(ForwardError::OutOfRange { port: 9_000 })
        );
    }

    #[test]
    fn the_per_device_limit_is_enforced() {
        let mut r = ForwardRegistry::new(
            ForwardPolicy { max_per_device: 2, ..ForwardPolicy::default() },
            None,
            false,
        );
        let now = Instant::now();
        r.create(dev(1), None, Protocol::Tcp, IpLayer::V4, now).unwrap();
        r.create(dev(1), None, Protocol::Tcp, IpLayer::V4, now).unwrap();
        assert_eq!(
            r.create(dev(1), None, Protocol::Tcp, IpLayer::V4, now),
            Err(ForwardError::LimitReached { max: 2 })
        );
        // A different device is unaffected.
        assert!(r.create(dev(2), None, Protocol::Tcp, IpLayer::V4, now).is_ok());
    }

    #[test]
    fn disallowed_protocols_and_layers_are_refused() {
        let mut r = ForwardRegistry::new(
            ForwardPolicy { allow_udp: false, ..ForwardPolicy::default() },
            None,
            false,
        );
        let now = Instant::now();
        assert_eq!(
            r.create(dev(1), None, Protocol::Udp, IpLayer::V4, now),
            Err(ForwardError::ProtocolNotAllowed { protocol: Protocol::Udp })
        );
        assert_eq!(
            r.create(dev(1), None, Protocol::TcpUdp, IpLayer::V4, now),
            Err(ForwardError::ProtocolNotAllowed { protocol: Protocol::TcpUdp })
        );
        assert_eq!(
            r.create(dev(1), None, Protocol::Tcp, IpLayer::Both, now),
            Err(ForwardError::IpLayerNotAvailable { ip_layer: IpLayer::Both })
        );
    }

    #[test]
    fn automatic_allocation_never_hands_out_a_blocked_or_taken_port() {
        let mut r = ForwardRegistry::new(
            ForwardPolicy {
                allowed_range: 10_000..=10_004,
                auto_range: 10_000..=10_004,
                blocked_ports: vec![10_002],
                max_per_device: 10,
                ..ForwardPolicy::default()
            },
            None,
            false,
        );
        let now = Instant::now();

        let mut seen = std::collections::HashSet::new();
        for _ in 0..4 {
            let f = r.create(dev(1), None, Protocol::Tcp, IpLayer::V4, now).unwrap();
            assert_ne!(f.public_port, 10_002, "a blocked port was handed out");
            assert!(seen.insert(f.public_port), "port {} issued twice", f.public_port);
        }
        // Only 10_000, 10_001, 10_003, 10_004 exist, and all are taken.
        assert_eq!(
            r.create(dev(1), None, Protocol::Tcp, IpLayer::V4, now),
            Err(ForwardError::PoolExhausted)
        );
    }

    #[test]
    fn enabling_and_disabling_keeps_the_reservation() {
        let mut r = registry();
        let now = Instant::now();
        let f = r.create(dev(1), Some(10_005), Protocol::Tcp, IpLayer::V4, now).unwrap();

        r.set_enabled(&dev(1), f.id, false).unwrap();
        assert!(!r.list(&dev(1))[0].enabled);
        // The port is still ours while switched off.
        assert_eq!(
            r.create(dev(2), Some(10_005), Protocol::Tcp, IpLayer::V4, now),
            Err(ForwardError::PortUnavailable { port: 10_005 })
        );

        r.set_enabled(&dev(1), f.id, true).unwrap();
        assert!(r.list(&dev(1))[0].enabled);
    }

    #[test]
    fn the_generation_advances_on_every_change() {
        let mut r = registry();
        let now = Instant::now();
        let start = r.generation();

        let f = r.create(dev(1), None, Protocol::Tcp, IpLayer::V4, now).unwrap();
        assert!(r.generation() > start);

        let after_create = r.generation();
        r.set_enabled(&dev(1), f.id, false).unwrap();
        assert!(r.generation() > after_create);

        // A no-op change must not churn the generation.
        let after_disable = r.generation();
        r.set_enabled(&dev(1), f.id, false).unwrap();
        assert_eq!(r.generation(), after_disable);

        r.delete(&dev(1), f.id, now).unwrap();
        assert!(r.generation() > after_disable);
    }

    #[test]
    fn churn_never_double_allocates() {
        let mut r = ForwardRegistry::new(
            ForwardPolicy {
                allowed_range: 10_000..=10_031,
                auto_range: 10_000..=10_031,
                blocked_ports: vec![],
                max_per_device: 32,
                quarantine: Duration::from_secs(0),
                ..ForwardPolicy::default()
            },
            None,
            false,
        );
        let mut t = Instant::now();
        let mut held: HashMap<(WireProtocol, u16), DeviceId> = HashMap::new();
        let mut ids: Vec<(DeviceId, ForwardId, Protocol, u16)> = Vec::new();

        for round in 0..600u32 {
            t += Duration::from_millis(10);
            let device = dev((round % 5) as u8);

            if round % 3 == 0 && !ids.is_empty() {
                let (d, id, protocol, port) = ids.remove(0);
                r.delete(&d, id, t).unwrap();
                for proto in protocol.wire_protocols() {
                    held.remove(&(*proto, port));
                }
                continue;
            }

            let protocol = if round % 2 == 0 { Protocol::Tcp } else { Protocol::TcpUdp };
            if let Ok(f) = r.create(device, None, protocol, IpLayer::V4, t) {
                for proto in protocol.wire_protocols() {
                    if let Some(prev) = held.insert((*proto, f.public_port), device) {
                        assert_eq!(
                            prev, device,
                            "{:?} port {} held by two devices at once",
                            proto, f.public_port
                        );
                    }
                }
                ids.push((device, f.id, protocol, f.public_port));
            }
        }
    }
}
