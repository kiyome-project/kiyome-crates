//! Injected time source (ARC-7).

use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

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
#[derive(Debug, Clone, Copy)]
pub struct SystemClock {
    start: Instant,
}

impl SystemClock {
    /// Creates a clock whose monotonic time starts now.
    #[must_use]
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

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

#[cfg(test)]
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
