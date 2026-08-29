//! Tunnel IP address allocation.
//!
//! Two behaviours here are security controls rather than housekeeping
//! (`docs/04-vpn-server.md` §5):
//!
//! * **Sticky assignment** — a returning device gets the same address, so a brief drop does
//!   not renumber the client, break its routes, or require the port-forward rules to be
//!   rebuilt on the node.
//!
//! * **Quarantine on release** — a released address is *not* immediately reusable. Internet
//!   peers, trackers and NAT tables keep sending to a tunnel address well after its owner has
//!   gone. Without a quarantine, the next client to be assigned that address inherits a stream
//!   of someone else's inbound traffic — and, if a port forward was pointed at it, someone
//!   else's inbound *connections*.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

/// The device identity an address is leased to: its authenticated static public key.
pub type DeviceId = [u8; 32];

/// Why an address could not be allocated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolError {
    /// Every address in the pool is leased or quarantined.
    Exhausted,
    /// The requested address is outside this pool.
    OutOfRange(Ipv4Addr),
    /// The requested address is currently leased to a different device.
    InUse(Ipv4Addr),
}

impl fmt::Display for PoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exhausted => f.write_str("address pool exhausted"),
            Self::OutOfRange(a) => write!(f, "{a} is not in this pool"),
            Self::InUse(a) => write!(f, "{a} is leased to another device"),
        }
    }
}

impl std::error::Error for PoolError {}

#[derive(Debug, Clone, Copy)]
struct Lease {
    device: DeviceId,
    /// Set when the lease is released; the address stays unusable by *other* devices until
    /// this instant passes.
    quarantined_until: Option<Instant>,
}

/// A pool of IPv4 tunnel addresses.
#[derive(Debug)]
pub struct Ipv4Pool {
    first: u32,
    last: u32,
    /// Next address to try when nothing is free-listed. Monotonic, so a fresh pool hands out
    /// addresses in order and never revisits one until it has been through the free list.
    cursor: u32,
    free: VecDeque<u32>,
    leases: HashMap<u32, Lease>,
    by_device: HashMap<DeviceId, u32>,
    quarantine: VecDeque<(u32, Instant)>,
    quarantine_for: Duration,
}

impl Ipv4Pool {
    /// Build a pool spanning `first..=last` inclusive.
    ///
    /// The caller is responsible for excluding the gateway and any node-service addresses —
    /// in the reference topology `10.99.0.0/24` is reserved, so a pool starts at `10.99.1.0`
    /// (`docs/01-system-architecture.md` §2).
    ///
    /// # Panics
    /// If `last` is below `first`.
    #[must_use]
    pub fn new(first: Ipv4Addr, last: Ipv4Addr, quarantine_for: Duration) -> Self {
        let (first, last) = (u32::from(first), u32::from(last));
        assert!(first <= last, "pool range is inverted");
        Self {
            first,
            last,
            cursor: first,
            free: VecDeque::new(),
            leases: HashMap::new(),
            by_device: HashMap::new(),
            quarantine: VecDeque::new(),
            quarantine_for,
        }
    }

    /// Total addresses the pool can ever hold.
    #[must_use]
    pub fn capacity(&self) -> u32 {
        self.last - self.first + 1
    }

    /// Addresses currently leased to a live device.
    #[must_use]
    pub fn leased(&self) -> usize {
        self.leases.values().filter(|l| l.quarantined_until.is_none()).count()
    }

    /// Addresses waiting out their quarantine.
    #[must_use]
    pub fn quarantined(&self) -> usize {
        self.quarantine.len()
    }

    fn contains(&self, addr: Ipv4Addr) -> bool {
        let a = u32::from(addr);
        a >= self.first && a <= self.last
    }

    /// Lease an address to `device`.
    ///
    /// If the device already holds one — live or still in quarantine — it gets the same
    /// address back. `requested` is honoured only when it is free or already this device's.
    ///
    /// # Errors
    /// [`PoolError::Exhausted`], [`PoolError::OutOfRange`] or [`PoolError::InUse`].
    pub fn acquire(
        &mut self,
        device: DeviceId,
        requested: Option<Ipv4Addr>,
        now: Instant,
    ) -> Result<Ipv4Addr, PoolError> {
        self.sweep(now);

        // Sticky: the same device reclaims its own address, even mid-quarantine. That is safe
        // precisely because the traffic still arriving for it belongs to this device anyway.
        if let Some(&existing) = self.by_device.get(&device) {
            self.reclaim(existing, device);
            return Ok(Ipv4Addr::from(existing));
        }

        if let Some(want) = requested {
            if !self.contains(want) {
                return Err(PoolError::OutOfRange(want));
            }
            let raw = u32::from(want);
            match self.leases.get(&raw) {
                Some(l) if l.device != device => return Err(PoolError::InUse(want)),
                _ => {
                    self.reclaim(raw, device);
                    return Ok(want);
                }
            }
        }

        // A never-issued address first, then the free list. Preferring untouched addresses
        // keeps recently-released ones out of circulation for as long as possible.
        while self.cursor <= self.last {
            let candidate = self.cursor;
            self.cursor += 1;
            if !self.leases.contains_key(&candidate) {
                self.reclaim(candidate, device);
                return Ok(Ipv4Addr::from(candidate));
            }
        }

        while let Some(candidate) = self.free.pop_front() {
            if !self.leases.contains_key(&candidate) {
                self.reclaim(candidate, device);
                return Ok(Ipv4Addr::from(candidate));
            }
        }

        Err(PoolError::Exhausted)
    }

    fn reclaim(&mut self, raw: u32, device: DeviceId) {
        self.quarantine.retain(|(a, _)| *a != raw);
        self.leases.insert(raw, Lease { device, quarantined_until: None });
        self.by_device.insert(device, raw);
    }

    /// Release a device's address into quarantine.
    ///
    /// The device → address mapping is **kept** until the quarantine expires. That is what
    /// makes the reclaim in [`Ipv4Pool::acquire`] work: a device that reconnects during its own
    /// quarantine gets its address straight back, which is safe precisely because any residual
    /// traffic still arriving for it belongs to that device. Dropping the mapping here would
    /// silently renumber every client that reconnects quickly — the common case.
    ///
    /// Returns the address that was released, if any.
    pub fn release(&mut self, device: &DeviceId, now: Instant) -> Option<Ipv4Addr> {
        let raw = *self.by_device.get(device)?;
        let until = now + self.quarantine_for;
        if let Some(lease) = self.leases.get_mut(&raw) {
            lease.quarantined_until = Some(until);
        }
        self.quarantine.push_back((raw, until));
        Some(Ipv4Addr::from(raw))
    }

    /// Return expired quarantined addresses to the free list.
    ///
    /// Called on every acquire; a node also calls it from its housekeeping tick so a mostly
    /// idle pool does not hold addresses hostage.
    pub fn sweep(&mut self, now: Instant) {
        while let Some(&(raw, until)) = self.quarantine.front() {
            if until > now {
                break;
            }
            self.quarantine.pop_front();

            // Only actually free it if it was not reclaimed in the meantime.
            let expired = self.leases.get(&raw).filter(|l| l.quarantined_until.is_some()).copied();
            if let Some(lease) = expired {
                self.leases.remove(&raw);
                // The owner loses its claim at the same moment, so a later reconnect gets a
                // fresh address rather than one that is now in the free list.
                if self.by_device.get(&lease.device) == Some(&raw) {
                    self.by_device.remove(&lease.device);
                }
                self.free.push_back(raw);
            }
        }
    }

    /// The device currently holding `addr`, if it is live.
    #[must_use]
    pub fn holder(&self, addr: Ipv4Addr) -> Option<DeviceId> {
        self.leases
            .get(&u32::from(addr))
            .filter(|l| l.quarantined_until.is_none())
            .map(|l| l.device)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(n: u8) -> DeviceId {
        [n; 32]
    }

    fn pool() -> Ipv4Pool {
        Ipv4Pool::new(
            Ipv4Addr::new(10, 99, 1, 0),
            Ipv4Addr::new(10, 99, 1, 3),
            Duration::from_secs(300),
        )
    }

    #[test]
    fn hands_out_distinct_addresses() {
        let mut p = pool();
        let now = Instant::now();
        let a = p.acquire(dev(1), None, now).unwrap();
        let b = p.acquire(dev(2), None, now).unwrap();
        assert_ne!(a, b);
        assert_eq!(a, Ipv4Addr::new(10, 99, 1, 0));
        assert_eq!(b, Ipv4Addr::new(10, 99, 1, 1));
        assert_eq!(p.leased(), 2);
    }

    #[test]
    fn the_same_device_gets_the_same_address_back() {
        let mut p = pool();
        let now = Instant::now();
        let first = p.acquire(dev(1), None, now).unwrap();
        let again = p.acquire(dev(1), None, now).unwrap();
        assert_eq!(first, again, "a reconnecting device must not be renumbered");
        assert_eq!(p.leased(), 1);
    }

    #[test]
    fn a_released_address_is_quarantined_not_reused() {
        // The property that stops a new client inheriting the previous one's inbound traffic.
        let mut p = pool();
        let now = Instant::now();
        let released = p.acquire(dev(1), None, now).unwrap();
        p.release(&dev(1), now);

        for n in 2..=4u8 {
            let got = p.acquire(dev(n), None, now).unwrap();
            assert_ne!(got, released, "quarantined address was handed to another device");
        }
        assert_eq!(p.acquire(dev(9), None, now), Err(PoolError::Exhausted));
    }

    #[test]
    fn quarantine_expires_and_the_address_returns() {
        let mut p = pool();
        let t0 = Instant::now();
        let released = p.acquire(dev(1), None, t0).unwrap();
        p.release(&dev(1), t0);
        for n in 2..=4u8 {
            p.acquire(dev(n), None, t0).unwrap();
        }

        let later = t0 + Duration::from_secs(301);
        assert_eq!(p.acquire(dev(9), None, later).unwrap(), released);
    }

    #[test]
    fn a_device_reclaims_its_own_address_during_quarantine() {
        // Sticky reclaim is safe mid-quarantine: the residual traffic belongs to this device.
        let mut p = pool();
        let t0 = Instant::now();
        let addr = p.acquire(dev(1), None, t0).unwrap();
        p.release(&dev(1), t0);
        assert_eq!(p.quarantined(), 1);

        let back = p.acquire(dev(1), None, t0 + Duration::from_secs(5)).unwrap();
        assert_eq!(back, addr);
        assert_eq!(p.quarantined(), 0, "reclaiming must take it out of quarantine");
        assert_eq!(p.holder(addr), Some(dev(1)));
    }

    #[test]
    fn a_specific_address_can_be_requested_when_free() {
        let mut p = pool();
        let now = Instant::now();
        let want = Ipv4Addr::new(10, 99, 1, 2);
        assert_eq!(p.acquire(dev(1), Some(want), now).unwrap(), want);
    }

    #[test]
    fn requesting_another_devices_address_is_refused() {
        let mut p = pool();
        let now = Instant::now();
        let taken = p.acquire(dev(1), None, now).unwrap();
        assert_eq!(p.acquire(dev(2), Some(taken), now), Err(PoolError::InUse(taken)));
    }

    #[test]
    fn requesting_an_address_outside_the_pool_is_refused() {
        let mut p = pool();
        let now = Instant::now();
        let outside = Ipv4Addr::new(192, 168, 1, 1);
        assert_eq!(p.acquire(dev(1), Some(outside), now), Err(PoolError::OutOfRange(outside)));
    }

    #[test]
    fn exhaustion_is_reported_rather_than_overlapping() {
        let mut p = pool();
        let now = Instant::now();
        for n in 1..=4u8 {
            p.acquire(dev(n), None, now).unwrap();
        }
        assert_eq!(p.acquire(dev(5), None, now), Err(PoolError::Exhausted));
        assert_eq!(p.leased(), 4);
    }

    #[test]
    fn holder_tracks_ownership() {
        let mut p = pool();
        let now = Instant::now();
        let a = p.acquire(dev(7), None, now).unwrap();
        assert_eq!(p.holder(a), Some(dev(7)));
        p.release(&dev(7), now);
        assert_eq!(p.holder(a), None, "a quarantined address has no live holder");
    }

    #[test]
    fn churn_never_double_assigns() {
        let mut p = Ipv4Pool::new(
            Ipv4Addr::new(10, 99, 1, 0),
            Ipv4Addr::new(10, 99, 1, 63),
            Duration::from_secs(0), // no quarantine, to maximise reuse pressure
        );
        let mut t = Instant::now();
        let mut live: HashMap<u32, DeviceId> = HashMap::new();

        for round in 0..2000u32 {
            t += Duration::from_millis(10);
            let device = [(round % 251) as u8; 32];

            if round % 3 == 0 && !live.is_empty() {
                let victim = *live.keys().next().unwrap();
                let owner = live.remove(&victim).unwrap();
                p.release(&owner, t);
                continue;
            }
            if let Ok(addr) = p.acquire(device, None, t) {
                let raw = u32::from(addr);
                if let Some(prev) = live.insert(raw, device) {
                    assert_eq!(prev, device, "{addr} was assigned to two live devices at once");
                }
            }
        }
    }
}
