//! Suspicion timeout (unsu `docs/protocol/gossip.md` §10.5). Pure: time is a `Duration` from
//! the caller's epoch; nothing reads a clock.

use std::collections::HashSet;
use std::time::Duration;

/// Inputs of §10.5, all product values.
#[derive(Debug, Clone, Copy)]
pub struct SuspicionParams {
    /// Number of members.
    pub n: usize,
    /// Suspicion multiplier.
    pub suspicion_mult: u32,
    /// Suspicion max multiplier.
    pub suspicion_max_mult: u32,
    /// Probe interval.
    pub probe_interval: Duration,
}

/// Rounds down to a millisecond (gossip.md §10.5).
fn floor_ms(d: Duration) -> Duration {
    Duration::from_secs(d.as_secs()) + Duration::from_millis(u64::from(d.subsec_millis()))
}

/// `(min, max, k)` of gossip.md §10.5. Total: saturates instead of overflowing.
#[must_use]
pub fn bounds(p: &SuspicionParams) -> (Duration, Duration, u32) {
    // gossip.md §10.5 "Minimum timeout": scale is log10 n floored at 1, truncated to whole
    // thousandths; min = mult x scale_milli x interval / 1000 in integer nanoseconds.
    // log10 is non-negative here (n = 0 gives -inf, floored to 1000), so the cast truncates toward zero.
    #[allow(clippy::cast_precision_loss)] // log10 of a member count; 52 bits is ample
    let log = (p.n as f64).log10() * 1000.0;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let scale_milli = (log as u128).max(1000);
    let nanos = u128::from(p.suspicion_mult)
        .saturating_mul(scale_milli)
        .saturating_mul(p.probe_interval.as_nanos())
        / 1000;
    // ruling: M4b-Q67 — a product too large for Duration saturates to Duration::MAX; no
    // protocol fact involved
    let min = u64::try_from(nanos / 1_000_000_000).map_or(Duration::MAX, |s| {
        Duration::new(s, (nanos % 1_000_000_000) as u32)
    });
    // ruling: M4b-Q67 — a max multiplier of 0 would put max below min; treat it as 1; no
    // protocol fact involved
    let max = min
        .checked_mul(p.suspicion_max_mult.max(1))
        .unwrap_or(Duration::MAX);
    // k = mult - 2, and 0 when n - 2 < k (signed: n of 0 or 1 gives a negative).
    let k = p.suspicion_mult.saturating_sub(2);
    let k = if (p.n as i128) - 2 < i128::from(k) {
        0
    } else {
        k
    };
    (min, max, k)
}

/// One running suspicion timer (gossip.md §10.5).
#[derive(Debug, Clone)]
pub struct Suspicion {
    start: Duration,
    min: Duration,
    max: Duration,
    k: u32,
    confirmers: HashSet<String>,
    c: u32,
}

impl Suspicion {
    /// `from` of the first suspect is recorded and does not count toward `k`.
    #[must_use]
    pub fn new(from: &str, start: Duration, p: &SuspicionParams) -> Self {
        let (min, max, k) = bounds(p);
        Self {
            start,
            min,
            max,
            k,
            confirmers: HashSet::from([from.to_owned()]),
            c: 0,
        }
    }

    /// When the timer started, as given to [`Self::new`].
    #[must_use]
    pub fn start(&self) -> Duration {
        self.start
    }

    /// True when `from` is new and counts, so the message is re-broadcast (§10.5). Once `c = k`
    /// further confirmations are ignored.
    pub fn confirm(&mut self, from: &str) -> bool {
        if self.c >= self.k || !self.confirmers.insert(from.to_owned()) {
            return false;
        }
        self.c += 1;
        true
    }

    /// The timeout counted from [`Self::start`]: `max(min, max - ln(c+1)/ln(k+1) x (max-min))`
    /// rounded down to a millisecond; `max` before any confirmation when `k >= 1`, else `min`.
    #[must_use]
    pub fn deadline(&self) -> Duration {
        if self.k == 0 || self.c >= self.k {
            return floor_ms(self.min);
        }
        let frac = (f64::from(self.c) + 1.0).ln() / (f64::from(self.k) + 1.0).ln();
        let span = self.max.saturating_sub(self.min);
        let drop = span.mul_f64(frac.clamp(0.0, 1.0));
        floor_ms(self.max.saturating_sub(drop).max(self.min))
    }
}
