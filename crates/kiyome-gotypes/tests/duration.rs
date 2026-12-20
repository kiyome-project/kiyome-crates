//! Go durations: parsing and Go's `Duration.String` form (jobs HTTP API plan
//! H14, Q92; the lock `TTL` and `LockDelay` of `variables.toml`).

#![allow(clippy::unwrap_used)] // test-only

use std::time::Duration;

use kiyome_gotypes::duration::{format_go, parse_go};
use proptest::prelude::*;

// req: VAR-001 (lock durations answer in Go's form: `1h` comes back as
// `1h0m0s`, recorded step `lock-long-ttl`)
#[test]
fn go_durations_format_as_go() {
    for (d, want) in [
        (Duration::ZERO, "0s"),
        (Duration::from_secs(15), "15s"),
        (Duration::from_secs(90), "1m30s"),
        (Duration::from_millis(1500), "1.5s"),
        (Duration::from_millis(500), "500ms"),
        (Duration::from_hours(2), "2h0m0s"),
        (Duration::from_hours(1), "1h0m0s"),
        (Duration::from_secs(3661), "1h1m1s"),
        (Duration::from_nanos(7), "7ns"),
        (Duration::from_nanos(1500), "1.5µs"),
        (Duration::from_micros(2500), "2.5ms"),
        (Duration::from_nanos(60_000_000_001), "1m0.000000001s"),
        (Duration::from_hours(24), "24h0m0s"),
        (Duration::from_nanos(999), "999ns"),
        (Duration::from_micros(1), "1µs"),
        (Duration::from_millis(1), "1ms"),
        (Duration::from_secs(1), "1s"),
    ] {
        assert_eq!(format_go(d), want, "{d:?}");
    }
}

// req: VAR-001 (lock durations are Go durations)
#[test]
fn go_durations_parse() {
    for (s, want) in [
        ("10s", Duration::from_secs(10)),
        ("1h", Duration::from_hours(1)),
        ("1.5s", Duration::from_millis(1500)),
        ("0", Duration::ZERO),
        ("2µs", Duration::from_micros(2)),
        ("7ns", Duration::from_nanos(7)),
        ("1h2m30.5s", Duration::from_millis(3_750_500)),
        ("1.5ms3us", Duration::from_micros(1503)),
    ] {
        assert_eq!(parse_go(s), Some(want), "{s}");
    }
    for s in ["", "abc", "5", "-1s", "1x", "1..5s", ".s", "1.5.5s"] {
        assert_eq!(parse_go(s), None, "{s}");
    }
}

proptest! {
    // req: VAR-001 (a written duration reads back as itself)
    #[test]
    fn go_durations_round_trip(nanos in 0u64..=200_000_000_000_000) {
        let d = Duration::from_nanos(nanos);
        prop_assert_eq!(parse_go(&format_go(d)), Some(d));
    }
}
