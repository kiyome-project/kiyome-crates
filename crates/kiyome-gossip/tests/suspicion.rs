//! Suspicion timeout and health awareness (unsu `docs/protocol/gossip.md` §10.4–§10.5).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only crate

use std::time::Duration;

use kiyome_gossip::internals::awareness::Awareness;
use kiyome_gossip::internals::suspicion::{Suspicion, SuspicionParams, bounds};
use proptest::prelude::*;

const S: Duration = Duration::from_secs(1);

/// The LAN profile of gossip.md §9 (settings table): suspicion multiplier 4, suspicion max
/// multiplier 6, probe interval 1 s.
fn lan(n: usize) -> SuspicionParams {
    SuspicionParams {
        n,
        suspicion_mult: 4,
        suspicion_max_mult: 6,
        probe_interval: S,
    }
}

// req: WIRE-002
#[test]
fn three_members_fix_the_timeout_at_four_seconds() {
    let p = lan(3);
    assert_eq!(bounds(&p), (4 * S, 24 * S, 0));
    let mut s = Suspicion::new("a", Duration::ZERO, &p);
    assert_eq!(s.deadline(), 4 * S);
    assert!(!s.confirm("b"), "k = 0: nothing counts");
    assert_eq!(s.deadline(), 4 * S);
}

// req: WIRE-002
#[test]
fn hundred_members_give_8_and_48_seconds() {
    let (min, max, k) = bounds(&lan(100));
    assert_eq!((min, max, k), (8 * S, 48 * S, 2));
    let s = Suspicion::new("a", Duration::ZERO, &lan(100));
    assert_eq!(s.deadline(), max);
    // c = 1, k = 2: 48 s - ln2/ln3 x 40 s = 22.7628 s, floored to the millisecond.
    let mut s = s;
    assert!(s.confirm("b"));
    assert_eq!(s.deadline(), Duration::from_millis(22_762));
}

// req: WIRE-002
#[test]
fn fractional_log_is_truncated_to_thousandths() {
    // gossip.md §10.5 worked values, mult 4, interval 1 s.
    let ms = Duration::from_millis;
    assert_eq!(bounds(&lan(11)).0, ms(4_164));
    assert_eq!(bounds(&lan(50)).0, ms(6_792));
    assert_eq!(bounds(&lan(999)).0, ms(11_996));
}

// req: WIRE-002
#[test]
fn thousand_members_give_12_seconds() {
    // log10 1000 = 3 exactly: pins log10 at a power of 10.
    assert_eq!(bounds(&lan(1000)), (12 * S, 72 * S, 2));
}

// req: WIRE-002
#[test]
fn first_from_does_not_count() {
    let mut s = Suspicion::new("a", S, &lan(100));
    assert!(!s.confirm("a"));
    assert_eq!(s.deadline(), 48 * S);
    assert_eq!(s.start(), S);
}

// req: WIRE-002
#[test]
fn repeated_from_does_not_count() {
    let mut s = Suspicion::new("a", Duration::ZERO, &lan(100));
    assert!(s.confirm("b"));
    let d = s.deadline();
    assert!(d < 48 * S);
    assert!(!s.confirm("b"));
    assert_eq!(s.deadline(), d);
    // k = 2 reached by "c"; "d" is ignored and not re-broadcast.
    assert!(s.confirm("c"));
    assert_eq!(s.deadline(), 8 * S);
    assert!(!s.confirm("d"));
}

// req: WIRE-002
#[test]
fn edge_cases_are_total() {
    // n of 0, 1, 2: scale is 1, k is 0.
    for n in [0, 1, 2] {
        assert_eq!(bounds(&lan(n)), (4 * S, 24 * S, 0));
    }
    // With mult 4, k = 2 needs n >= 4.
    assert_eq!(bounds(&lan(4)).2, 2);
    // log10 under 10 members is below 1: scale stays 1.
    assert_eq!(bounds(&lan(9)).0, 4 * S);
    // multiplier below 2: k = 0, no underflow.
    for m in [0, 1] {
        let p = SuspicionParams {
            suspicion_mult: m,
            ..lan(100)
        };
        assert_eq!(bounds(&p).2, 0);
    }
    // huge values saturate instead of panicking.
    let p = SuspicionParams {
        n: usize::MAX,
        suspicion_mult: u32::MAX,
        suspicion_max_mult: u32::MAX,
        probe_interval: Duration::MAX,
    };
    let (min, max, k) = bounds(&p);
    assert_eq!((min, max), (Duration::MAX, Duration::MAX));
    assert!(k > 0);
    let mut s = Suspicion::new("a", Duration::ZERO, &p);
    assert!(s.confirm("b"));
    let _ = s.deadline();
    // zero interval.
    let p = SuspicionParams {
        probe_interval: Duration::ZERO,
        ..lan(100)
    };
    assert_eq!(
        Suspicion::new("a", Duration::ZERO, &p).deadline(),
        Duration::ZERO
    );
}

fn params() -> impl Strategy<Value = SuspicionParams> {
    (
        0usize..100_000,
        0u32..16,
        0u32..16,
        1u64..10_000, // whole milliseconds
    )
        .prop_map(|(n, m, mm, ms)| SuspicionParams {
            n,
            suspicion_mult: m,
            suspicion_max_mult: mm,
            probe_interval: Duration::from_millis(ms),
        })
}

fn floor_ms(d: Duration) -> Duration {
    Duration::from_millis(u64::try_from(d.as_millis()).unwrap())
}

proptest! {
    // req: WIRE-002
    #[test]
    fn timeout_stays_between_min_and_max(p in params(), confirms in 0usize..12) {
        let (min, max, _) = bounds(&p);
        let mut s = Suspicion::new("first", Duration::ZERO, &p);
        let d = s.deadline();
        prop_assert!(d >= floor_ms(min) && d <= max, "{d:?} not in {min:?}..{max:?}");
        for i in 0..confirms {
            s.confirm(&format!("n{i}"));
            let d = s.deadline();
            prop_assert!(d >= floor_ms(min) && d <= max, "{d:?} not in {min:?}..{max:?}");
        }
    }

    // req: WIRE-002
    #[test]
    fn timeout_never_grows_with_confirmations(p in params(), confirms in 1usize..12) {
        let mut s = Suspicion::new("first", Duration::ZERO, &p);
        let mut prev = s.deadline();
        for i in 0..confirms {
            s.confirm(&format!("n{i}"));
            let d = s.deadline();
            prop_assert!(d <= prev);
            prev = d;
        }
    }

    // req: WIRE-002
    #[test]
    fn k_confirmations_reach_min(p in params()) {
        let (min, _, k) = bounds(&p);
        let mut s = Suspicion::new("first", Duration::ZERO, &p);
        for i in 0..k.min(50) {
            let new = s.confirm(&format!("n{i}"));
            prop_assert!(new);
        }
        if k <= 50 {
            prop_assert_eq!(s.deadline(), floor_ms(min));
        }
    }

    // req: WIRE-002
    #[test]
    fn awareness_stays_in_range(max_mult in 0u32..20, deltas in prop::collection::vec(any::<i32>(), 0..64)) {
        let mut a = Awareness::new(max_mult);
        for d in deltas {
            a.apply(d);
            prop_assert!(a.score() < max_mult.max(1));
        }
    }
}

// req: WIRE-002
#[test]
fn awareness_scales_the_probe_deadline_not_the_timer() {
    let mut a = Awareness::new(8);
    assert_eq!(a.scale(S), S);
    a.apply(3);
    assert_eq!(a.scale(500 * Duration::from_millis(1)), 2 * S);
    a.apply(100);
    assert_eq!(a.score(), 7);
    a.apply(-100);
    assert_eq!(a.score(), 0);
    a.apply(i32::MIN);
    a.apply(i32::MAX);
    assert_eq!(a.score(), 7);
    assert_eq!(a.scale(Duration::MAX), Duration::MAX);
    // The suspicion timeout is a timer: awareness has no input to it.
    let p = lan(100);
    assert_eq!(bounds(&p), (8 * S, 48 * S, 2));
}
