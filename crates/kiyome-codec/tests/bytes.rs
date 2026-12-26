//! What a decode is charged under `Options::max_bytes` (ARC-6).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test-only

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::mem::size_of;

use kiyome_codec::{
    Budget, Error, Options, Value, from_slice_partial_budget, from_slice_partial_with,
    from_slice_with, to_vec,
};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};

fn bytes(n: u64) -> Options {
    let mut opts = Options::default();
    opts.max_bytes = Some(n);
    opts
}

/// Asserts that decoding `value` into a `T` takes `want` bytes of a budget: it passes with them,
/// and not with one less.
fn takes<T: for<'de> Deserialize<'de> + Debug>(value: &impl Serialize, want: usize) {
    let input = to_vec(value).unwrap();
    let want = u64::try_from(want).unwrap();
    let mut budget = Budget::with_options(bytes(want));
    from_slice_partial_budget::<T>(&input, &mut budget).unwrap();
    assert_eq!(budget.remaining_bytes(), 0);
    from_slice_with::<T>(&input, bytes(want)).unwrap();
    if let Some(limit) = want.checked_sub(1) {
        let error = Error::ByteBudget { limit };
        assert_eq!(
            from_slice_with::<T>(&input, bytes(limit)).unwrap_err(),
            error
        );
        assert_eq!(
            from_slice_partial_with::<T>(&input, bytes(limit)).unwrap_err(),
            error
        );
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Outer {
    inline: Inner,
    pointer: Option<Box<Inner>>,
    name: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Inner {
    numbers: [u64; 8],
    flag: bool,
}

const LIST: usize = size_of::<Vec<u8>>();
const TEXT: usize = size_of::<String>();
const VALUE: usize = size_of::<Value>();

// req: ARC-6
#[test]
fn elements_are_charged_by_their_size() {
    takes::<u64>(&1_u64, 0);
    takes::<(u8, u64)>(&(1_u8, 2_u64), 16 + 1 + 8);
    takes::<Vec<u64>>(&[1_u64, 2, 3], LIST + 3 * 8);
    takes::<Vec<(u8, u64)>>(&[(1_u8, 2_u64)], LIST + 16 + 1 + 8);
    takes::<Vec<String>>(&["", "abc"], LIST + 2 * TEXT + 3);
    takes::<Vec<Vec<u8>>>(&[[1_u8, 2]], 2 * LIST + 2);
    takes::<serde_bytes::ByteBuf>(&"abc", LIST + 3);
    takes::<Value>(&(1, "abc"), VALUE + 2 * VALUE + 3);
}

// req: ARC-6 (the first entry six times, the others twice)
#[test]
fn entries_of_maps_are_charged_more() {
    let map = |n: u64| (0..n).map(|k| (k, true)).collect::<BTreeMap<_, _>>();
    let size = size_of::<BTreeMap<u64, bool>>();
    for (n, times) in [(0, 0), (1, 6), (2, 8), (10, 24)] {
        takes::<BTreeMap<u64, bool>>(&map(n), size + times * (8 + 8));
    }
}

// req: ARC-6 (a struct inside another value once, one behind a pointer by its own size)
#[test]
fn structs_are_charged_where_their_memory_is() {
    let empty: BTreeMap<String, u64> = BTreeMap::new();
    let (outer, inner) = (size_of::<Outer>(), size_of::<Inner>());
    takes::<Outer>(&empty, outer);
    takes::<Vec<Outer>>(&[&empty, &empty], LIST + 2 * outer);
    takes::<Vec<Option<Outer>>>(&[Some(&empty), None], LIST + 2 * size_of::<Option<Outer>>());
    takes::<Option<Box<Outer>>>(&empty, outer);
    takes::<Vec<Option<Box<Outer>>>>(&[Some(&empty), None], LIST + 2 * 8 + outer);
    let field = |name| BTreeMap::from([(name, &empty)]);
    takes::<Outer>(&field("inline"), outer);
    takes::<Outer>(&field("pointer"), outer + inner);
    // What is ignored costs nothing, and neither do names.
    takes::<Outer>(&BTreeMap::from([("unknown", ["text"; 9])]), outer);
    takes::<Outer>(&BTreeMap::from([("name", "abc")]), outer + 3);
    takes::<IgnoredAny>(&[["text"; 9]; 9], 0);
}

// req: ARC-6 (an enum by its size, and what is in it by its own)
#[test]
fn enums_are_charged() {
    #[derive(Debug, Serialize, Deserialize)]
    enum Choice {
        Boxed(Box<Inner>),
        Fields { flag: bool, count: u64 },
    }
    let size = size_of::<Choice>();
    let boxed = Choice::Boxed(Box::default());
    // The numbers are a tuple, whose elements count too.
    let numbers = 8 * 8;
    takes::<Choice>(&boxed, size + size_of::<Inner>() + numbers);
    let fields = Choice::Fields {
        flag: true,
        count: 1,
    };
    takes::<Choice>(&fields, size + size);
}

// req: ARC-6 (one budget over many calls, with the limits of the options)
#[test]
fn one_budget_spans_calls() {
    let input = to_vec(&["abc"]).unwrap();
    let one = u64::try_from(LIST + TEXT + 3).unwrap();
    let mut opts = bytes(2 * one + 1);
    opts.max_elements = Some(5);
    opts.max_struct_depth = Some(0);
    let mut budget = Budget::with_options(opts);
    let decode = |budget: &mut _| from_slice_partial_budget::<Vec<String>>(&input, budget);
    for left in [one + 1, 1] {
        decode(&mut budget).unwrap();
        assert_eq!(budget.remaining_bytes(), left);
    }
    assert_eq!(budget.remaining(), 1);
    // The limit is that of the whole budget, and nothing is left for a smaller value.
    let error = Error::ByteBudget { limit: 2 * one + 1 };
    assert_eq!(decode(&mut budget).unwrap_err(), error);
    assert_eq!(budget.remaining_bytes(), 0);
    assert_eq!(
        from_slice_partial_budget::<String>(&[0xa0], &mut budget).unwrap_err(),
        error
    );
    assert_eq!(
        from_slice_partial_budget::<Inner>(&[0x80], &mut budget).unwrap_err(),
        Error::StructDepth(0)
    );
    assert_eq!(
        error.to_string(),
        format!(
            "input decodes to more than the budget of {} bytes",
            2 * one + 1
        )
    );

    // Without a limit nothing changes.
    let mut budget = Budget::new(2);
    decode(&mut budget).unwrap();
    assert!(budget.remaining_bytes() > u64::MAX / 2);
    assert_eq!(
        Budget::with_options(Options::default()),
        Budget::new(u64::MAX)
    );
}
