//! Injected time source (ARC-7).

use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;
#[cfg(feature = "tokio")]
use tokio::time::Instant;

/// A boxed sleep future returned by [`Clock::sleep`].
pub type Sleep = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// Source of wall-clock time, monotonic time and timers.
pub trait Clock: Send + Sync + Debug {
    /// Current wall-clock time.
    fn now(&self) -> jiff::Timestamp;

    /// Monotonic time elapsed since the clock was created.
    fn monotonic(&self) -> Duration;

    /// A future that completes after `duration` of monotonic time.
    fn sleep(&self, duration: Duration) -> Sleep;
}

/// The real clock, backed by the OS and the tokio timer.
///
/// Monotonic time is tokio's, so it follows paused time and simulated time (turmoil) like
/// [`Clock::sleep`] does; outside those it is the OS monotonic clock (unsu ruling M4b-Q8).
#[cfg(feature = "tokio")]
#[derive(Debug, Clone, Copy)]
pub struct SystemClock {
    start: Instant,
}

#[cfg(feature = "tokio")]
impl SystemClock {
    /// Creates a clock whose monotonic time starts now.
    #[must_use]
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

#[cfg(feature = "tokio")]
impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "tokio")]
impl Clock for SystemClock {
    fn now(&self) -> jiff::Timestamp {
        jiff::Timestamp::now()
    }

    fn monotonic(&self) -> Duration {
        self.start.elapsed()
    }

    fn sleep(&self, duration: Duration) -> Sleep {
        Box::pin(tokio::time::sleep(duration))
    }
}

#[cfg(all(test, feature = "tokio"))]
mod tests {
    use super::*;

    // req: ARC-7
    #[tokio::test(start_paused = true)]
    async fn system_clock_sleeps_on_tokio_timer() {
        let clock = SystemClock::default();
        let before = tokio::time::Instant::now();
        clock.sleep(Duration::from_secs(30)).await;
        assert!(before.elapsed() >= Duration::from_secs(30));
    }

    // req: ARC-7
    #[tokio::test(start_paused = true)]
    async fn system_clock_monotonic_follows_paused_time() {
        let clock = SystemClock::new();
        let before = clock.monotonic();
        tokio::time::advance(Duration::from_secs(10)).await;
        let moved = clock.monotonic().saturating_sub(before);
        assert!(moved.abs_diff(Duration::from_secs(10)) <= Duration::from_millis(1));
    }

    #[test]
    fn system_clock_is_monotonic_and_current() {
        let clock = SystemClock::new();
        let a = clock.monotonic();
        std::thread::sleep(Duration::from_millis(2));
        let b = clock.monotonic();
        assert!(b >= a + Duration::from_millis(2));
        let wall = clock.now();
        assert!(wall > jiff::Timestamp::UNIX_EPOCH);
    }
}
