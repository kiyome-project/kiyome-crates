//! Lamport clocks (gossip.md §12.3).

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

    /// Unchanged when `v` is below the counter, otherwise `v + 1`.
    pub fn witness(&mut self, v: u64) {
        if v >= self.0 {
            self.0 = v.wrapping_add(1);
        }
    }
}
