//! `Env` wiring with test doubles.

#![allow(clippy::unwrap_used)] // test-only crate

use std::sync::Arc;

use kiyome_core::{Clock, Env, Rng};
use kiyome_testkit::{FakeClock, SeededRng, SeqIdGen};

// req: ARC-7
#[test]
fn env_exposes_injected_parts() {
    let clock = FakeClock::default();
    let env = Env::new(
        Arc::new(clock.clone()),
        Arc::new(SeededRng::new(7)),
        Arc::new(SeqIdGen::default()),
    );
    assert_eq!(env.clock().now(), clock.now());
    assert_eq!(env.rng().next_u64(), SeededRng::new(7).next_u64());
    assert_eq!(env.ids().generate(), uuid::Uuid::from_u128(1));
}
