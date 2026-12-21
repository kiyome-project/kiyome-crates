//! Generic runtime foundations shared by every crate.
//!
//! Implements ARC-7 (`docs/spec/03-architecture.md`): time, randomness and IDs
//! are reached only through the [`Clock`], [`Rng`] and [`IdGen`] traits so that
//! tests and simulations are deterministic, and the [`Supervisor`] provides
//! structured, ordered shutdown of long-running tasks (spec 03 §3).

#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

pub mod clock;
pub mod ids;
pub mod rng;
#[cfg(feature = "tokio")]
pub mod supervisor;

use std::sync::Arc;

#[cfg(feature = "tokio")]
pub use clock::SystemClock;
pub use clock::{Clock, Sleep};
pub use ids::{IdGen, RandomIdGen};
pub use rng::{Rng, SystemRng, Xoshiro256PlusPlus};
#[cfg(feature = "tokio")]
pub use supervisor::{ShutdownError, Supervisor};

/// The injected environment handed to every subsystem.
#[derive(Debug, Clone)]
pub struct Env {
    clock: Arc<dyn Clock>,
    rng: Arc<dyn Rng>,
    ids: Arc<dyn IdGen>,
}

impl Env {
    /// Builds an environment from explicit implementations (used by tests).
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, rng: Arc<dyn Rng>, ids: Arc<dyn IdGen>) -> Self {
        Self { clock, rng, ids }
    }

    #[cfg(feature = "tokio")]
    /// The production environment: wall clock, OS-seeded RNG and random UUIDs.
    ///
    /// # Errors
    /// Fails if the operating system cannot provide entropy to seed the RNG.
    pub fn system() -> Result<Self, getrandom::Error> {
        Ok(Self::new(
            Arc::new(SystemClock::new()),
            Arc::new(SystemRng::from_entropy()?),
            Arc::new(RandomIdGen),
        ))
    }

    /// The clock.
    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// The random number generator.
    #[must_use]
    pub fn rng(&self) -> &Arc<dyn Rng> {
        &self.rng
    }

    /// The ID generator.
    #[must_use]
    pub fn ids(&self) -> &Arc<dyn IdGen> {
        &self.ids
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "tokio")]
    #[test]
    fn system_env_works() {
        let env = Env::system().unwrap();
        assert_ne!(env.ids().generate(), env.ids().generate());
        let _ = env.rng().next_u64();
        assert!(env.clock().now() > jiff::Timestamp::UNIX_EPOCH);
    }
}
