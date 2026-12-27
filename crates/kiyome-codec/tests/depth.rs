//! `Options::max_depth`: a bound on levels inside each other below `MAX_DEPTH` (ARC-6).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test-only

use std::fmt::Debug;

use kiyome_codec::{
    Budget, Error, MAX_DEPTH, Options, Value, from_slice_partial_budget, from_slice_partial_with,
    from_slice_with,
};
use serde::Deserialize;
use serde::de::IgnoredAny;

fn limit(n: usize) -> Options {
    let mut opts = Options::default();
    opts.max_depth = Some(n);
    opts
}

/// Asserts that `input` has `levels` for a `T`: it decodes with that limit and not with one less.
fn has<T: for<'de> Deserialize<'de> + Debug>(input: &[u8], levels: usize) {
    from_slice_with::<T>(input, limit(levels)).unwrap();
    let error = Error::TooDeep(levels - 1);
    let less = limit(levels - 1);
    assert_eq!(from_slice_with::<T>(input, less).unwrap_err(), error);
    assert_eq!(
        from_slice_partial_with::<T>(input, less).unwrap_err(),
        error
    );
    let mut budget = Budget::with_options(less);
    let shared = from_slice_partial_budget::<T>(input, &mut budget);
    assert_eq!(shared.unwrap_err(), error);
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
#[allow(dead_code, reason = "decoded only")]
struct Node {
    child: Option<Box<Node>>,
    list: Vec<Choice>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code, reason = "decoded only")]
enum Choice {
    One(Vec<u8>),
}

// req: ARC-6
#[test]
fn levels_of_every_kind_count() {
    for n in [1, 2, 9, MAX_DEPTH] {
        let lists = [vec![0x91; n - 1], vec![0x90]].concat();
        let maps = [[0x81, 0x01].repeat(n - 1), vec![0x80]].concat();
        for input in [lists, maps] {
            has::<Value>(&input, n);
            has::<IgnoredAny>(&input, n);
        }
    }
    let child = b"\x81\xa5child";
    has::<Node>(&[&child.repeat(3)[..], b"\x80"].concat(), 4);
    // The struct, the list, the enum and its list.
    has::<Node>(b"\x81\xa4list\x91\x81\xa3One\x91\x01", 4);
    // A field that the type does not have.
    has::<Node>(b"\x81\xa4what\x91\x81\x01\x90", 4);
}

// req: ARC-6
#[test]
fn siblings_do_not_add_up_and_scalars_have_no_level() {
    has::<Value>(&[0x93, 0x91, 0x01, 0x91, 0x02, 0x90], 2);
    from_slice_with::<Value>(&[0x01], limit(0)).unwrap();
    // The limit holds for each call alone.
    let mut budget = Budget::with_options(limit(1));
    for _ in 0..3 {
        from_slice_partial_budget::<Value>(&[0x90], &mut budget).unwrap();
    }
}

// req: ARC-6
#[test]
fn the_limit_only_lowers_the_fixed_one() {
    let over = vec![0x91; MAX_DEPTH + 1];
    for opts in [
        Options::default(),
        Options::consul(),
        limit(MAX_DEPTH + 1),
        limit(usize::MAX),
    ] {
        let error = from_slice_with::<Value>(&over, opts).unwrap_err();
        assert_eq!(error, Error::TooDeep(MAX_DEPTH));
    }
}
