//! The node's session table.
//!
//! Three indexes over the same set of sessions, because the datapath needs all three and each
//! must be O(1):
//!
//! | Index | Used by |
//! |---|---|
//! | `session_id` → session | every inbound datagram (`docs/02-packet-flows.md` §1 step 8) |
//! | tunnel IP → session | every packet coming back off the TUN device |
//! | device key → session | handshakes, so a reconnect supersedes rather than duplicates |
//!
//! Keeping them consistent is the whole job of this module. A stale `by_ip` entry would route
//! a returning packet to the wrong client, which is the most serious failure this component
//! can have — so removal goes through one function and a test asserts all three maps agree.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use aegis_crypto::TransportSession;

use crate::pool::DeviceId;

/// Where a session is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Handshake done; no authenticated data packet has arrived yet.
    ///
    /// The node sends no unsolicited traffic to an unconfirmed session. That is what stops it
    /// being used as a reflector by someone who spoofed a source address through the
    /// handshake (`docs/02-packet-flows.md` §5).
    Pending,
    /// Carrying traffic.
    Active,
    /// Nothing heard recently. State is retained so a roaming client can resume without
    /// renumbering, and so port-forward rules survive a brief drop.
    Idle,
}

/// One client's live session.
#[derive(Debug)]
pub struct Session {
    /// Identifier carried in every header.
    pub id: u32,
    /// The authenticated device public key.
    pub device: DeviceId,
    /// The tunnel address leased to this device.
    pub assigned_v4: Ipv4Addr,
    /// Keys, counters and replay window.
    pub transport: TransportSession,
    /// The address we currently send to. Updated only after an authenticated packet arrives
    /// from a new address (`docs/05-tunnel-protocol.md` §9).
    pub path: SocketAddr,
    /// When we last accepted an authenticated packet.
    pub last_seen: Instant,
    /// Lifecycle state.
    pub state: SessionState,
    /// Bytes accepted from this client since the last usage report.
    ///
    /// A delta, not a running total: it is reset every time it is reported. The control plane
    /// adds what it is given, so a node restart losing these counters costs the unreported
    /// interval rather than corrupting the account's history.
    pub bytes_up: u64,
    /// Bytes sent to this client since the last usage report.
    pub bytes_down: u64,
}

impl Session {
    /// Mark that an authenticated packet arrived.
    pub fn touch(&mut self, now: Instant) {
        self.last_seen = now;
        self.state = SessionState::Active;
    }

    /// Whether the node may send unsolicited traffic to this session.
    #[must_use]
    pub fn is_confirmed(&self) -> bool {
        !matches!(self.state, SessionState::Pending)
    }
}

/// What happened to a session that was displaced by a new one for the same device.
#[derive(Debug)]
pub struct Superseded {
    /// The old session id.
    pub id: u32,
    /// The tunnel address it held — the caller decides whether to keep or release it.
    pub assigned_v4: Ipv4Addr,
}

/// The node's index of live sessions.
#[derive(Debug)]
pub struct SessionTable {
    by_id: HashMap<u32, Session>,
    by_ip: HashMap<Ipv4Addr, u32>,
    by_device: HashMap<DeviceId, u32>,
    next_id: u32,
}

impl SessionTable {
    /// Create a table whose identifiers start from `seed`.
    ///
    /// The seed comes from the system RNG at startup so session ids are not predictable
    /// across node restarts. Predictability is not a break — every packet is authenticated —
    /// but guessable ids make blind-flood targeting cheaper, and randomising costs nothing.
    #[must_use]
    pub fn new(seed: u32) -> Self {
        Self {
            by_id: HashMap::new(),
            by_ip: HashMap::new(),
            by_device: HashMap::new(),
            next_id: seed | 1, // never zero
        }
    }

    /// Every live session, mutably — for collecting usage and resetting counters.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut Session> {
        self.by_id.values_mut()
    }

    /// Number of live sessions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    /// Whether the table is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    /// Reserve an unused session id.
    pub fn allocate_id(&mut self) -> u32 {
        loop {
            // Odd stride over a 32-bit space visits every value before repeating.
            self.next_id = self.next_id.wrapping_add(0x9E37_79B9);
            if self.next_id != 0 && !self.by_id.contains_key(&self.next_id) {
                return self.next_id;
            }
        }
    }

    /// Insert a session, displacing any existing one for the same device.
    ///
    /// A device has at most one session. When it reconnects — after a network change, or
    /// because it moved to another node and came back — the new handshake wins and the old
    /// session is dropped immediately rather than left to time out.
    pub fn insert(&mut self, session: Session) -> Option<Superseded> {
        let displaced = self.by_device.get(&session.device).copied().and_then(|old_id| {
            let old = self.remove(old_id)?;
            Some(Superseded { id: old.id, assigned_v4: old.assigned_v4 })
        });

        self.by_ip.insert(session.assigned_v4, session.id);
        self.by_device.insert(session.device, session.id);
        self.by_id.insert(session.id, session);
        displaced
    }

    /// Look up by session id — the hot path for every inbound datagram.
    pub fn get_mut(&mut self, id: u32) -> Option<&mut Session> {
        self.by_id.get_mut(&id)
    }

    /// Look up by tunnel address — the hot path for every packet off the TUN device.
    pub fn get_mut_by_ip(&mut self, ip: Ipv4Addr) -> Option<&mut Session> {
        let id = *self.by_ip.get(&ip)?;
        self.by_id.get_mut(&id)
    }

    /// Look up by device key, used when a handshake arrives.
    #[must_use]
    pub fn get_by_device(&self, device: &DeviceId) -> Option<&Session> {
        self.by_id.get(self.by_device.get(device)?)
    }

    /// Remove a session and every index entry pointing at it.
    pub fn remove(&mut self, id: u32) -> Option<Session> {
        let session = self.by_id.remove(&id)?;
        // Only clear the secondary indexes if they still point at *this* session: a newer
        // session may already have claimed the address or the device.
        if self.by_ip.get(&session.assigned_v4) == Some(&id) {
            self.by_ip.remove(&session.assigned_v4);
        }
        if self.by_device.get(&session.device) == Some(&id) {
            self.by_device.remove(&session.device);
        }
        Some(session)
    }

    /// Move quiet sessions to `Idle`, and drop those past the grace period.
    ///
    /// Returns the sessions that were dropped so the caller can release their addresses and
    /// tear down their port-forward rules.
    pub fn reap(&mut self, now: Instant, idle_after: Duration, grace: Duration) -> Vec<Session> {
        let mut expired = Vec::new();
        for (id, s) in &mut self.by_id {
            let quiet = now.saturating_duration_since(s.last_seen);
            if quiet >= idle_after + grace {
                expired.push(*id);
            } else if quiet >= idle_after && s.state == SessionState::Active {
                s.state = SessionState::Idle;
            }
        }
        expired.iter().filter_map(|id| self.remove(*id)).collect()
    }

    /// Every live session id. Ordering is unspecified.
    pub fn ids(&self) -> impl Iterator<Item = u32> + '_ {
        self.by_id.keys().copied()
    }

    /// Debug assertion that the three indexes agree. Cheap enough to call from tests and from
    /// a node's housekeeping tick in debug builds.
    #[must_use]
    pub fn is_consistent(&self) -> bool {
        if self.by_ip.len() > self.by_id.len() || self.by_device.len() > self.by_id.len() {
            return false;
        }
        self.by_ip.iter().all(|(ip, id)| {
            self.by_id.get(id).is_some_and(|s| s.assigned_v4 == *ip)
        }) && self.by_device.iter().all(|(dev, id)| {
            self.by_id.get(id).is_some_and(|s| s.device == *dev)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_crypto::aead::AeadAlgorithm;
    use aegis_crypto::handshake::{Initiator, Responder, INIT_OVERHEAD, PROLOGUE, RESP_OVERHEAD};
    use aegis_crypto::identity::StaticKeypair;

    fn transport(id: u32) -> TransportSession {
        let d = StaticKeypair::generate().unwrap();
        let n = StaticKeypair::generate().unwrap();
        let mut i = Initiator::new(&d.secret, &n.public, PROLOGUE).unwrap();
        let mut r = Responder::new(&n.secret, PROLOGUE).unwrap();
        let mut m1 = vec![0u8; INIT_OVERHEAD];
        let x = i.write_init(b"", &mut m1).unwrap();
        r.read_init(&m1[..x], &mut [0u8; 64]).unwrap();
        let mut m2 = vec![0u8; RESP_OVERHEAD];
        let x = r.write_response(b"", &mut m2).unwrap();
        i.read_response(&m2[..x], &mut [0u8; 64]).unwrap();
        TransportSession::new(id, AeadAlgorithm::ChaCha20Poly1305, r.split().unwrap())
    }

    fn session(id: u32, device: u8, last_octet: u8, now: Instant) -> Session {
        Session {
            id,
            device: [device; 32],
            assigned_v4: Ipv4Addr::new(10, 99, 1, last_octet),
            transport: transport(id),
            path: "127.0.0.1:1234".parse().unwrap(),
            last_seen: now,
            state: SessionState::Pending,
            bytes_up: 0,
            bytes_down: 0,
        }
    }

    #[test]
    fn allocated_ids_are_unique_and_nonzero() {
        let mut t = SessionTable::new(12345);
        let mut seen = std::collections::HashSet::new();
        for _ in 0..1000 {
            let id = t.allocate_id();
            assert_ne!(id, 0);
            assert!(seen.insert(id), "id {id} issued twice");
        }
    }

    #[test]
    fn all_three_indexes_find_the_same_session() {
        let mut t = SessionTable::new(1);
        let now = Instant::now();
        t.insert(session(10, 1, 5, now));

        assert_eq!(t.get_mut(10).unwrap().id, 10);
        assert_eq!(t.get_mut_by_ip(Ipv4Addr::new(10, 99, 1, 5)).unwrap().id, 10);
        assert_eq!(t.get_by_device(&[1; 32]).unwrap().id, 10);
        assert!(t.is_consistent());
    }

    #[test]
    fn a_reconnect_supersedes_the_previous_session() {
        let mut t = SessionTable::new(1);
        let now = Instant::now();
        t.insert(session(10, 1, 5, now));

        let displaced = t.insert(session(11, 1, 5, now)).expect("old session displaced");
        assert_eq!(displaced.id, 10);
        assert_eq!(displaced.assigned_v4, Ipv4Addr::new(10, 99, 1, 5));

        assert_eq!(t.len(), 1);
        assert!(t.get_mut(10).is_none(), "the old session must be gone");
        assert_eq!(t.get_mut_by_ip(Ipv4Addr::new(10, 99, 1, 5)).unwrap().id, 11);
        assert!(t.is_consistent());
    }

    #[test]
    fn removal_clears_every_index() {
        // A stale by_ip entry would deliver a returning packet to the wrong client.
        let mut t = SessionTable::new(1);
        let now = Instant::now();
        t.insert(session(10, 1, 5, now));
        t.remove(10).unwrap();

        assert!(t.is_empty());
        assert!(t.get_mut_by_ip(Ipv4Addr::new(10, 99, 1, 5)).is_none());
        assert!(t.get_by_device(&[1; 32]).is_none());
        assert!(t.is_consistent());
    }

    #[test]
    fn removing_a_superseded_id_does_not_disturb_its_replacement() {
        let mut t = SessionTable::new(1);
        let now = Instant::now();
        t.insert(session(10, 1, 5, now));
        t.insert(session(11, 1, 5, now));

        // The caller may still hold the old id and try to clean it up.
        assert!(t.remove(10).is_none());
        assert_eq!(t.get_mut_by_ip(Ipv4Addr::new(10, 99, 1, 5)).unwrap().id, 11);
        assert!(t.is_consistent());
    }

    #[test]
    fn sessions_go_idle_then_expire() {
        let mut t = SessionTable::new(1);
        let t0 = Instant::now();
        let mut s = session(10, 1, 5, t0);
        s.state = SessionState::Active;
        t.insert(s);

        let idle_after = Duration::from_secs(25);
        let grace = Duration::from_secs(180);

        assert!(t.reap(t0 + Duration::from_secs(10), idle_after, grace).is_empty());
        assert_eq!(t.get_mut(10).unwrap().state, SessionState::Active);

        assert!(t.reap(t0 + Duration::from_secs(30), idle_after, grace).is_empty());
        assert_eq!(t.get_mut(10).unwrap().state, SessionState::Idle, "quiet but retained");

        let expired = t.reap(t0 + Duration::from_secs(206), idle_after, grace);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].id, 10);
        assert!(t.is_empty());
        assert!(t.is_consistent());
    }

    #[test]
    fn a_pending_session_is_not_confirmed() {
        let now = Instant::now();
        let mut s = session(10, 1, 5, now);
        assert!(!s.is_confirmed(), "no unsolicited traffic before the first authenticated packet");
        s.touch(now);
        assert!(s.is_confirmed());
        assert_eq!(s.state, SessionState::Active);
    }

    #[test]
    fn many_sessions_stay_consistent_through_churn() {
        let mut t = SessionTable::new(7);
        let now = Instant::now();
        let mut ids = Vec::new();

        for n in 0..64u8 {
            let id = t.allocate_id();
            t.insert(session(id, n, n, now));
            ids.push(id);
        }
        assert_eq!(t.len(), 64);
        assert!(t.is_consistent());

        for (i, id) in ids.iter().enumerate() {
            if i % 3 == 0 {
                t.remove(*id);
            }
        }
        assert!(t.is_consistent());

        // Reconnect every device; each must supersede cleanly.
        for n in 0..64u8 {
            let id = t.allocate_id();
            t.insert(session(id, n, n, now));
        }
        assert_eq!(t.len(), 64, "one session per device, always");
        assert!(t.is_consistent());
    }
}
