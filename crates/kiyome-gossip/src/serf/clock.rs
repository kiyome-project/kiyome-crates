//! Lamport clocks (gossip.md §12.3).

const JUMP: u64 = 1 << 32; // ruling: M4b-Q102

/// A Lamport clock: a `u64` counter (gossip.md §12.3). Serf keeps three: members, events and
/// queries.
///
/// ruling: M4b-Q12 — the arithmetic wraps as Go's `uint64`: `witness(u64::MAX)` gives 0.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LamportClock(u64);

impl LamportClock {
    /// A clock at 0.
    #[must_use]
    pub const fn new() -> Self {
        Self(0)
    }

    /// The current value.
    #[must_use]
    pub const fn time(&self) -> u64 {
        self.0
    }

    /// Adds 1 and returns the new value.
    pub fn increment(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(1);
        self.0
    }

    /// Whether a received intent, event or query time `v` may be witnessed: [`Self::in_range`]
    /// and at most 2^32 ahead of the clock.
    ///
    /// ruling: M4b-Q102 — a single forged time cannot wrap the clock (M4b-Q12) or jump it so
    /// far that it freezes statuses; legitimate clocks advance by one per intent, event or
    /// query.
    #[must_use]
    pub fn plausible(&self, v: u64) -> bool {
        Self::in_range(v) && v.saturating_sub(self.0) <= JUMP
    }

    /// Whether `v` is at most `u64::MAX - 2^32`, the only check on the clocks and times of a
    /// push/pull state (gossip.md §12.4), so a fresh node can catch up (ruling M4b-Q102).
    #[must_use]
    pub const fn in_range(v: u64) -> bool {
        v <= u64::MAX - JUMP
    }

    /// Unchanged when `v` is below the counter, otherwise `v + 1`.
    pub fn witness(&mut self, v: u64) {
        if v >= self.0 {
            self.0 = v.wrapping_add(1);
        }
    }
}
