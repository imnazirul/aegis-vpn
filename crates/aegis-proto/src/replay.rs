//! Sliding-window anti-replay, per RFC 6479.
//!
//! One window per `(session, key epoch, counter shard)`. The window is deliberately large:
//! UDP reordering across a long path, combined with multi-queue NICs on both ends, routinely
//! reorders by hundreds of packets. A window that is too small does not look like a security
//! control failing — it looks like mysterious packet loss under load.
//!
//! **Contract:** only call [`ReplayWindow::commit`] *after* the AEAD has verified the packet.
//! Committing an unauthenticated counter would let an off-path attacker advance the window and
//! cause genuine packets to be rejected.

/// Window size in packets.
pub const WINDOW_BITS: u64 = 1024;

const WORDS: usize = (WINDOW_BITS / 64) as usize;

/// Why a counter was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayError {
    /// The counter falls before the window; it is either a replay or hopelessly delayed.
    TooOld {
        /// The rejected counter.
        counter: u64,
        /// Highest counter accepted so far.
        highest: u64,
    },
    /// This exact counter has already been accepted.
    Duplicate {
        /// The rejected counter.
        counter: u64,
    },
}

impl core::fmt::Display for ReplayError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooOld { counter, highest } => {
                write!(f, "counter {counter} is behind the window (highest {highest})")
            }
            Self::Duplicate { counter } => write!(f, "counter {counter} already seen"),
        }
    }
}

impl std::error::Error for ReplayError {}

/// A sliding bitmap of recently accepted counters.
#[derive(Debug, Clone)]
pub struct ReplayWindow {
    highest: u64,
    bitmap: [u64; WORDS],
    started: bool,
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    /// A fresh window that has accepted nothing.
    #[must_use]
    pub const fn new() -> Self {
        Self { highest: 0, bitmap: [0; WORDS], started: false }
    }

    /// Highest counter accepted so far, or `None` if nothing has been accepted.
    #[must_use]
    pub const fn highest(&self) -> Option<u64> {
        if self.started {
            Some(self.highest)
        } else {
            None
        }
    }

    /// Cheap rejection before spending CPU on decryption.
    ///
    /// This is an optimisation, not the authoritative check — a counter that passes here may
    /// still be refused by [`ReplayWindow::commit`]. It exists so that an attacker replaying a
    /// flood of very old packets cannot force us to do AEAD work for each one.
    #[must_use]
    pub fn precheck(&self, counter: u64) -> bool {
        if !self.started {
            return true;
        }
        if counter > self.highest {
            return true;
        }
        self.highest - counter < WINDOW_BITS
    }

    /// Record a counter as accepted.
    ///
    /// # Errors
    /// [`ReplayError::Duplicate`] or [`ReplayError::TooOld`]. Either way the caller drops the
    /// packet and increments a metric; nothing is sent back to the peer.
    pub fn commit(&mut self, counter: u64) -> Result<(), ReplayError> {
        if !self.started {
            self.started = true;
            self.highest = counter;
            self.set(counter);
            return Ok(());
        }

        if counter > self.highest {
            let advance = counter - self.highest;
            if advance >= WINDOW_BITS {
                // The window has moved entirely past everything it held.
                self.bitmap = [0; WORDS];
            } else {
                // Clear the slots the window is sliding onto so stale bits from an earlier
                // pass around the ring cannot masquerade as "already seen".
                for c in (self.highest + 1)..=counter {
                    self.clear(c);
                }
            }
            self.highest = counter;
            self.set(counter);
            return Ok(());
        }

        let behind = self.highest - counter;
        if behind >= WINDOW_BITS {
            return Err(ReplayError::TooOld { counter, highest: self.highest });
        }
        if self.get(counter) {
            return Err(ReplayError::Duplicate { counter });
        }
        self.set(counter);
        Ok(())
    }

    #[inline]
    fn slot(counter: u64) -> (usize, u32) {
        let idx = (counter % WINDOW_BITS) as usize;
        (idx / 64, (idx % 64) as u32)
    }

    #[inline]
    fn set(&mut self, counter: u64) {
        let (w, b) = Self::slot(counter);
        self.bitmap[w] |= 1u64 << b;
    }

    #[inline]
    fn clear(&mut self, counter: u64) {
        let (w, b) = Self::slot(counter);
        self.bitmap[w] &= !(1u64 << b);
    }

    #[inline]
    fn get(&self, counter: u64) -> bool {
        let (w, b) = Self::slot(counter);
        self.bitmap[w] & (1u64 << b) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_in_order() {
        let mut w = ReplayWindow::new();
        for c in 0..5000 {
            assert!(w.commit(c).is_ok(), "counter {c} should be accepted");
        }
        assert_eq!(w.highest(), Some(4999));
    }

    #[test]
    fn rejects_exact_duplicates() {
        let mut w = ReplayWindow::new();
        w.commit(10).unwrap();
        assert_eq!(w.commit(10), Err(ReplayError::Duplicate { counter: 10 }));
    }

    #[test]
    fn accepts_reordering_inside_the_window() {
        let mut w = ReplayWindow::new();
        w.commit(1000).unwrap();
        // Everything from 1000-1023 back to 1 is still in range.
        for c in [999u64, 500, 1, 998] {
            assert!(w.commit(c).is_ok(), "delayed counter {c} should be accepted");
        }
        // ...but not twice.
        assert_eq!(w.commit(999), Err(ReplayError::Duplicate { counter: 999 }));
    }

    #[test]
    fn rejects_counters_behind_the_window() {
        let mut w = ReplayWindow::new();
        w.commit(WINDOW_BITS * 4).unwrap();
        let old = WINDOW_BITS * 4 - WINDOW_BITS;
        assert!(matches!(w.commit(old), Err(ReplayError::TooOld { .. })));
    }

    #[test]
    fn sliding_clears_stale_ring_slots() {
        // The bug this guards: counter N and N + WINDOW_BITS map to the same bitmap slot.
        // If sliding does not clear, N + WINDOW_BITS is wrongly rejected as a duplicate.
        let mut w = ReplayWindow::new();
        w.commit(5).unwrap();
        for c in 6..=WINDOW_BITS {
            w.commit(c).unwrap();
        }
        assert!(
            w.commit(WINDOW_BITS + 5).is_ok(),
            "a fresh counter aliasing an old slot must be accepted"
        );
    }

    #[test]
    fn big_jump_forward_resets_cleanly() {
        let mut w = ReplayWindow::new();
        for c in 0..100 {
            w.commit(c).unwrap();
        }
        let far = 10 * WINDOW_BITS;
        assert!(w.commit(far).is_ok());
        assert!(w.commit(far - 1).is_ok(), "just behind the new highest is still in range");
        assert!(matches!(w.commit(50), Err(ReplayError::TooOld { .. })));
    }

    #[test]
    fn precheck_agrees_with_commit_on_clear_cases() {
        let mut w = ReplayWindow::new();
        w.commit(WINDOW_BITS * 3).unwrap();
        assert!(!w.precheck(0), "ancient counters are cheaply rejected");
        assert!(w.precheck(WINDOW_BITS * 3 + 1), "future counters pass the precheck");
        // precheck may pass something commit later refuses (a duplicate) — that is by design.
        assert!(w.precheck(WINDOW_BITS * 3));
        assert!(w.commit(WINDOW_BITS * 3).is_err());
    }

    #[test]
    fn near_u64_max_does_not_overflow() {
        let mut w = ReplayWindow::new();
        let base = u64::MAX - 10;
        for c in base..=u64::MAX {
            assert!(w.commit(c).is_ok());
        }
        assert!(matches!(w.commit(base), Err(ReplayError::Duplicate { .. })));
    }

    #[test]
    fn adversarial_sequence_never_double_accepts() {
        // Deterministic pseudo-random interleaving of fresh, duplicate and stale counters.
        let mut w = ReplayWindow::new();
        let mut accepted = std::collections::HashSet::new();
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut cursor = 0u64;

        for _ in 0..20_000 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let counter = match seed % 4 {
                0 => {
                    cursor += 1;
                    cursor
                }
                1 => cursor.saturating_sub(seed % WINDOW_BITS),
                2 => cursor.saturating_sub(seed % (WINDOW_BITS * 4)),
                _ => {
                    cursor += 1 + seed % 50;
                    cursor
                }
            };
            if w.commit(counter).is_ok() {
                assert!(accepted.insert(counter), "counter {counter} accepted twice");
            }
        }
    }
}
