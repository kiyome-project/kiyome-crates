//! Health awareness (unsu `docs/protocol/gossip.md` §10.4).

use std::time::Duration;

/// A score from 0 to `max_mult - 1` that multiplies the probe deadline, not the probe timer.
#[derive(Debug, Clone)]
pub struct Awareness {
    max: u32,
    score: u32,
}

impl Awareness {
    /// `max_mult` is the awareness maximum multiplier; the score tops out at `max_mult - 1`
    /// (gossip.md §10.4). A `max_mult` of 0 is treated as 1.
    #[must_use]
    pub fn new(max_mult: u32) -> Self {
        // ruling: M4b-Q66 — max_mult 0 would leave no valid score; pin it to 0; no protocol
        // fact involved
        Self {
            max: max_mult.saturating_sub(1),
            score: 0,
        }
    }

    /// Adds `delta` (gossip.md §10.4 event table), clamped to the range.
    pub fn apply(&mut self, delta: i32) {
        let s = (i64::from(self.score) + i64::from(delta)).clamp(0, i64::from(self.max));
        self.score = u32::try_from(s).unwrap_or(self.max);
    }

    /// The current score.
    #[must_use]
    pub fn score(&self) -> u32 {
        self.score
    }

    /// `d x (score + 1)`, saturating (gossip.md §10.4).
    #[must_use]
    pub fn scale(&self, d: Duration) -> Duration {
        d.checked_mul(self.score + 1).unwrap_or(Duration::MAX)
    }
}
