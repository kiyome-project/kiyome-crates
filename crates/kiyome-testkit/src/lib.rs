//! Test-only helpers for deterministic tests (ARC-7, spec 08 §2).
//!
//! - [`FakeClock`]: time moves only when the test calls [`FakeClock::advance`].
//! - [`SeededRng`]: reproducible randomness.
//! - [`SeqIdGen`]: sequential, predictable UUIDs.
//! - [`wire`]: the recorded Nomad wire corpus (`fixtures/wire/rpc`).

pub mod wire;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use kiyome_core::{Clock, Rng, Sleep, SystemRng};
use tokio::sync::oneshot;
use uuid::Uuid;

/// A manually driven clock.
///
/// Wall-clock and monotonic time advance together. Sleeps complete when
/// [`advance`](Self::advance) moves monotonic time to or past their deadline.
#[derive(Debug, Clone)]
pub struct FakeClock {
    state: Arc<Mutex<State>>,
}

#[derive(Debug)]
struct State {
    now: jiff::Timestamp,
    monotonic: Duration,
    next_sleeper: u64,
    sleepers: BTreeMap<(Duration, u64), oneshot::Sender<()>>,
}

impl FakeClock {
    /// Creates a clock that starts at `start` with monotonic time zero.
    #[must_use]
    pub fn new(start: jiff::Timestamp) -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                now: start,
                monotonic: Duration::ZERO,
                next_sleeper: 0,
                sleepers: BTreeMap::new(),
            })),
        }
    }

    /// Moves time forward and wakes every sleeper whose deadline has passed.
    pub fn advance(&self, by: Duration) {
        let due = {
            let mut state = self.lock();
            state.monotonic = state.monotonic.saturating_add(by);
            state.now = state.now.checked_add(by).unwrap_or(jiff::Timestamp::MAX);
            let first_not_due = (state.monotonic.saturating_add(Duration::from_nanos(1)), 0);
            let not_due = state.sleepers.split_off(&first_not_due);
            std::mem::replace(&mut state.sleepers, not_due)
        };
        for (_, waker) in due {
            // A dropped sleep future is not an error.
            let _ = waker.send(());
        }
    }

    /// Number of sleeps that have not completed yet.
    #[must_use]
    pub fn pending_sleepers(&self) -> usize {
        self.lock().sleepers.len()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Default for FakeClock {
    /// Starts at 2026-01-01T00:00:00Z.
    fn default() -> Self {
        Self::new(jiff::Timestamp::constant(1_767_225_600, 0))
    }
}

impl Clock for FakeClock {
    fn now(&self) -> jiff::Timestamp {
        self.lock().now
    }

    fn monotonic(&self) -> Duration {
        self.lock().monotonic
    }

    fn sleep(&self, duration: Duration) -> Sleep {
        if duration.is_zero() {
            return Box::pin(std::future::ready(()));
        }
        let (tx, rx) = oneshot::channel();
        {
            let mut state = self.lock();
            let deadline = state.monotonic.saturating_add(duration);
            let id = state.next_sleeper;
            state.next_sleeper += 1;
            state.sleepers.insert((deadline, id), tx);
        }
        Box::pin(async move {
            let _ = rx.await;
        })
    }
}

/// A deterministic RNG for tests.
#[derive(Debug)]
pub struct SeededRng(SystemRng);

impl SeededRng {
    /// Creates a generator from `seed`.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self(SystemRng::with_seed(seed))
    }
}

impl Rng for SeededRng {
    fn next_u64(&self) -> u64 {
        self.0.next_u64()
    }
}

/// Generates UUIDs 1, 2, 3, … as `Uuid::from_u128(n)`.
#[derive(Debug, Default)]
pub struct SeqIdGen {
    last: AtomicU64,
}

impl kiyome_core::IdGen for SeqIdGen {
    fn generate(&self) -> Uuid {
        Uuid::from_u128(u128::from(self.last.fetch_add(1, Ordering::Relaxed) + 1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kiyome_core::IdGen;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    fn poll_once(fut: &mut Sleep) -> Poll<()> {
        let mut cx = Context::from_waker(Waker::noop());
        fut.as_mut().poll(&mut cx)
    }

    // req: ARC-7
    #[test]
    fn advance_moves_both_clocks() {
        let clock = FakeClock::default();
        let start = clock.now();
        clock.advance(Duration::from_secs(90));
        assert_eq!(clock.monotonic(), Duration::from_secs(90));
        assert_eq!(clock.now().duration_since(start).as_secs(), 90);
    }

    #[test]
    fn advance_saturates_at_max_timestamp() {
        let clock = FakeClock::new(jiff::Timestamp::MAX);
        clock.advance(Duration::from_secs(1));
        assert_eq!(clock.now(), jiff::Timestamp::MAX);
    }

    #[test]
    fn sleep_completes_only_at_deadline() {
        let clock = FakeClock::default();
        let mut short = clock.sleep(Duration::from_secs(5));
        let mut long = clock.sleep(Duration::from_secs(10));
        assert_eq!(clock.pending_sleepers(), 2);
        assert!(poll_once(&mut short).is_pending());

        clock.advance(Duration::from_secs(4));
        assert!(poll_once(&mut short).is_pending());

        clock.advance(Duration::from_secs(1));
        assert!(poll_once(&mut short).is_ready());
        assert!(poll_once(&mut long).is_pending());
        assert_eq!(clock.pending_sleepers(), 1);

        clock.advance(Duration::from_secs(5));
        assert!(poll_once(&mut long).is_ready());
        assert_eq!(clock.pending_sleepers(), 0);
    }

    #[test]
    fn zero_sleep_is_immediately_ready() {
        let clock = FakeClock::default();
        let mut sleep = clock.sleep(Duration::ZERO);
        assert!(poll_once(&mut sleep).is_ready());
        assert_eq!(clock.pending_sleepers(), 0);
    }

    #[test]
    fn dropped_sleep_does_not_break_advance() {
        let clock = FakeClock::default();
        drop(clock.sleep(Duration::from_secs(1)));
        clock.advance(Duration::from_secs(2));
        assert_eq!(clock.pending_sleepers(), 0);
    }

    #[test]
    fn poisoned_clock_still_works() {
        let clock = FakeClock::default();
        let c2 = clock.clone();
        let _ = std::thread::spawn(move || {
            let _guard = c2.state.lock().unwrap();
            panic!("poison");
        })
        .join();
        clock.advance(Duration::from_secs(1));
        assert_eq!(clock.monotonic(), Duration::from_secs(1));
    }

    #[test]
    fn seeded_rng_is_reproducible() {
        let a = SeededRng::new(5);
        let b = SeededRng::new(5);
        assert_eq!(
            (0..8).map(|_| a.next_u64()).collect::<Vec<_>>(),
            (0..8).map(|_| b.next_u64()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn seq_ids_count_up() {
        let ids = SeqIdGen::default();
        assert_eq!(ids.generate(), Uuid::from_u128(1));
        assert_eq!(ids.generate(), Uuid::from_u128(2));
    }

    #[test]
    fn sleeps_work_inside_tokio() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let clock = FakeClock::default();
        let sleep = clock.sleep(Duration::from_millis(1));
        clock.advance(Duration::from_millis(1));
        rt.block_on(async {
            let sleep = pin!(sleep);
            sleep.await;
        });
    }
}
