//! The decode budget (`Options::max_elements`, `Budget`): a bound on what decoding
//! may build, for input from untrusted peers and snapshots.
//!
//! One unit is counted per map, array or enum map entered and per map entry
//! or array element read.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test-only

use kiyome_codec::{
    Budget, Deserializer, Error, Options, Value, from_slice_partial_budget,
    from_slice_partial_with, from_slice_with, to_vec,
};
use proptest::prelude::*;
use serde::Deserialize;

fn budget(n: u64) -> Options {
    let mut opts = Options::default();
    opts.max_elements = Some(n);
    opts
}

/// Many fields a `{}` on the wire fills from their defaults.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
#[allow(dead_code, reason = "decoded only to measure what decoding builds")]
struct Wide {
    a: Vec<u64>,
    b: String,
    c: Option<Box<Wide>>,
    d: [u64; 16],
}

/// `n` empty maps in an array: 1 + 2n units, about 1 byte per `{}`.
fn empty_maps(n: u16) -> Vec<u8> {
    let mut bytes = vec![0xdc];
    bytes.extend(n.to_be_bytes());
    bytes.resize(bytes.len() + usize::from(n), 0x80);
    bytes
}

#[test]
fn empty_maps_expanding_into_default_structs_hit_the_budget() {
    let bytes = empty_maps(1000);
    assert_eq!(
        from_slice_with::<Vec<Wide>>(&bytes, budget(100)).unwrap_err(),
        Error::Budget { limit: 100 }
    );
    let unlimited = from_slice_with::<Vec<Wide>>(&bytes, Options::default()).unwrap();
    assert_eq!(unlimited.len(), 1000);
    // The array plus 1000 elements plus 1000 maps entered.
    assert_eq!(
        from_slice_with::<Vec<Wide>>(&bytes, budget(2001))
            .unwrap()
            .len(),
        1000
    );
    assert!(matches!(
        from_slice_with::<Vec<Wide>>(&bytes, budget(2000)),
        Err(Error::Budget { limit: 2000 })
    ));
}

#[test]
fn nested_collections_count() {
    // [[1, 2], {"k": [3]}]: outer 1 + 2 elements; [1, 2] 1 + 2; the map
    // 1 + 1 entry; [3] 1 + 1. Total 10.
    let v = Value::Array(vec![
        Value::Array(vec![Value::Uint(1), Value::Uint(2)]),
        Value::Map(vec![(Value::str("k"), Value::Array(vec![Value::Uint(3)]))]),
    ]);
    let bytes = to_vec(&v).unwrap();
    assert_eq!(from_slice_with::<Value>(&bytes, budget(10)).unwrap(), v);
    assert_eq!(
        from_slice_with::<Value>(&bytes, budget(9)).unwrap_err(),
        Error::Budget { limit: 9 }
    );
}

#[test]
fn ignored_fields_and_enum_maps_count() {
    #[derive(Debug, Deserialize, PartialEq)]
    enum E {
        V(u64),
    }
    #[derive(Debug, Deserialize, PartialEq)]
    struct S {
        e: E,
    }
    // {"e": {"V": 1}, "x": [1, 2, 3]}: map 1 + 2 entries; enum map 1;
    // ignored array 1 + 3. Total 8.
    let v = Value::Map(vec![
        (
            Value::str("e"),
            Value::Map(vec![(Value::str("V"), Value::Uint(1))]),
        ),
        (
            Value::str("x"),
            Value::Array(vec![Value::Uint(1), Value::Uint(2), Value::Uint(3)]),
        ),
    ]);
    let bytes = to_vec(&v).unwrap();
    assert_eq!(
        from_slice_with::<S>(&bytes, budget(8)).unwrap(),
        S { e: E::V(1) }
    );
    assert_eq!(
        from_slice_with::<S>(&bytes, budget(7)).unwrap_err(),
        Error::Budget { limit: 7 }
    );
}

#[test]
fn scalars_cost_nothing() {
    let bytes = to_vec(&"a string").unwrap();
    assert_eq!(
        from_slice_with::<String>(&bytes, budget(0)).unwrap(),
        "a string"
    );
    let bytes = to_vec(&[1u8]).unwrap();
    assert_eq!(
        from_slice_with::<Vec<u8>>(&bytes, budget(0)).unwrap_err(),
        Error::Budget { limit: 0 }
    );
}

#[test]
fn the_budget_is_per_call() {
    let one = to_vec(&[1u64, 2, 3]).unwrap(); // 4 units
    let opts = budget(4);
    for _ in 0..3 {
        assert_eq!(from_slice_with::<Vec<u64>>(&one, opts).unwrap(), [1, 2, 3]);
    }
    // Two values back to back: each partial decode has the whole budget.
    let two = [one.clone(), one].concat();
    let (first, used) = from_slice_partial_with::<Vec<u64>>(&two, opts).unwrap();
    let (second, rest) = from_slice_partial_with::<Vec<u64>>(&two[used..], opts).unwrap();
    assert_eq!((first.len(), second.len(), used + rest), (3, 3, two.len()));
}

/// The units decoding `bytes` into `T` uses, measured with a shared budget.
fn used<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> u64 {
    let mut b = Budget::new(u64::MAX);
    from_slice_partial_budget::<T>(bytes, &mut b).unwrap();
    u64::MAX - b.remaining()
}

#[test]
fn shared_budget_spans_calls() {
    let one = to_vec(&[1u64, 2, 3]).unwrap();
    let u = used::<Vec<u64>>(&one);
    assert_eq!(u, 4);
    let two = [one.clone(), one].concat();

    let mut b = Budget::new(2 * u - 1);
    let (_, n) = from_slice_partial_budget::<Vec<u64>>(&two, &mut b).unwrap();
    assert_eq!(b.remaining(), u - 1);
    assert_eq!(
        from_slice_partial_budget::<Vec<u64>>(&two[n..], &mut b).unwrap_err(),
        Error::Budget { limit: 2 * u - 1 }
    );
    assert_eq!(b.remaining(), 0);

    let mut b = Budget::new(2 * u);
    let (first, n) = from_slice_partial_budget::<Vec<u64>>(&two, &mut b).unwrap();
    let (second, m) = from_slice_partial_budget::<Vec<u64>>(&two[n..], &mut b).unwrap();
    assert_eq!(
        (first, second, n + m),
        (vec![1, 2, 3], vec![1, 2, 3], two.len())
    );
    assert_eq!(b.remaining(), 0);
}

#[test]
fn a_zero_budget_decodes_only_scalars() {
    let mut b = Budget::new(0);
    let s = to_vec(&"x").unwrap();
    assert_eq!(
        from_slice_partial_budget::<String>(&s, &mut b).unwrap(),
        ("x".to_owned(), s.len())
    );
    assert_eq!(
        from_slice_partial_budget::<Vec<u64>>(&[0x90], &mut b).unwrap_err(),
        Error::Budget { limit: 0 }
    );
    assert_eq!(b.remaining(), 0);
}

#[test]
fn a_truncated_decode_keeps_its_charge() {
    // [1, 2, 3] cut after its first element: the array, the first element and the second,
    // which is charged before it is read, cost 3 units.
    let bytes = to_vec(&[1u64, 2, 3]).unwrap();
    let mut b = Budget::new(10);
    let saved = b.clone();
    assert_eq!(
        from_slice_partial_budget::<Vec<u64>>(&bytes[..2], &mut b).unwrap_err(),
        Error::Truncated
    );
    assert_eq!(b.remaining(), 7);
    // A clone is an independent snapshot: restoring it undoes the failed attempt.
    assert_eq!(saved.remaining(), 10);
    let mut b = saved;
    from_slice_partial_budget::<Vec<u64>>(&bytes, &mut b).unwrap();
    assert_eq!(b.remaining(), 6);
}

#[test]
fn nested_single_arrays_cost_almost_two_units_a_byte() {
    // n `0x91` (an array of one) and a closing `0x90`: n + 1 bytes, 2n + 1 units.
    let n = 200;
    let mut bytes = vec![0x91; n];
    bytes.push(0x90);
    assert_eq!(used::<Value>(&bytes), 2 * n as u64 + 1);
    // So a budget of `len` rejects it, and so does `[[],[],[]]`: 4 bytes, 7 units.
    let opts = budget(bytes.len() as u64);
    assert!(matches!(
        from_slice_with::<Value>(&bytes, opts),
        Err(Error::Budget { .. })
    ));
    assert_eq!(used::<Value>(&[0x93, 0x90, 0x90, 0x90]), 7);
}

#[test]
fn the_deserializer_takes_the_budget_from_its_options() {
    let bytes = to_vec(&[1u64, 2, 3]).unwrap(); // 4 units
    let mut d = Deserializer::with_options(&bytes, budget(3));
    assert_eq!(
        Vec::<u64>::deserialize(&mut d).unwrap_err(),
        Error::Budget { limit: 3 }
    );
    let mut d = Deserializer::from_slice(&bytes);
    assert_eq!(Vec::<u64>::deserialize(&mut d).unwrap(), [1, 2, 3]);
    assert_eq!(d.position(), bytes.len());
}

/// The `size_hint` a collection reports to its visitor.
#[derive(Debug)]
struct Hint;

impl<'de> Deserialize<'de> for Hint {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Option<usize>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a collection")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                a: A,
            ) -> Result<Self::Value, A::Error> {
                Ok(a.size_hint())
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                a: A,
            ) -> Result<Self::Value, A::Error> {
                Ok(a.size_hint())
            }
        }
        // Report the hint through an error, so the unread elements do not
        // turn into trailing bytes.
        let hint = d.deserialize_any(V)?;
        Err(serde::de::Error::custom(format!("{hint:?}")))
    }
}

#[test]
fn pre_allocation_is_capped_by_the_budget() {
    let hint = |bytes: &[u8], opts| match from_slice_with::<Hint>(bytes, opts) {
        Err(Error::Message(m)) => m,
        other => panic!("{other:?}"),
    };
    let array = to_vec(&[0u8; 10]).unwrap();
    let map = to_vec(&Value::Map(vec![(Value::Nil, Value::Nil); 10])).unwrap();
    assert_eq!(hint(&array, Options::default()), "Some(10)");
    assert_eq!(hint(&array, budget(4)), "Some(3)"); // one unit to enter
    assert_eq!(hint(&map, Options::default()), "Some(10)");
    assert_eq!(hint(&map, budget(4)), "Some(3)");
}

#[test]
fn the_with_functions_keep_the_plain_rules() {
    let bytes = to_vec(&1u64).unwrap();
    assert_eq!(
        from_slice_with::<u64>(&[bytes.clone(), vec![0]].concat(), Options::default()).unwrap_err(),
        Error::TrailingBytes(1)
    );
    assert_eq!(
        from_slice_with::<Vec<u64>>(&[0x92, 0x01], budget(10)).unwrap_err(),
        Error::Truncated
    );
}

/// The units a decode of `v` into [`Value`] counts.
fn units(v: &Value) -> u64 {
    match v {
        Value::Array(items) => 1 + items.iter().map(|i| 1 + units(i)).sum::<u64>(),
        Value::Map(entries) => {
            1 + entries
                .iter()
                .map(|(k, v)| 1 + units(k) + units(v))
                .sum::<u64>()
        }
        _ => 0,
    }
}

fn value_strategy() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Nil),
        any::<u64>().prop_map(Value::Uint),
        "[a-z]{0,4}".prop_map(|s| Value::str(&s)),
    ];
    leaf.prop_recursive(4, 64, 8, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..8).prop_map(Value::Array),
            proptest::collection::vec((inner.clone(), inner), 0..8).prop_map(Value::Map),
        ]
    })
}

/// Values made mostly of empty collections, the densest input per unit.
fn dense_strategy() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Nil),
        Just(Value::Array(vec![])),
        Just(Value::Map(vec![])),
    ];
    leaf.prop_recursive(6, 128, 8, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..8).prop_map(Value::Array),
            proptest::collection::vec((inner.clone(), inner), 0..8).prop_map(Value::Map),
        ]
    })
}

proptest! {
    #[test]
    fn decoding_never_succeeds_over_the_budget(v in value_strategy(), limit in 0u64..80) {
        let bytes = to_vec(&v).unwrap();
        let counted = units(&v);
        // Every well-formed input costs at most 2 units per byte.
        prop_assert!(counted <= 2 * bytes.len() as u64);
        match from_slice_with::<Value>(&bytes, budget(limit)) {
            Ok(decoded) => {
                prop_assert!(counted <= limit, "{counted} units decoded under {limit}");
                prop_assert_eq!(decoded, v);
            }
            Err(e) => {
                prop_assert!(counted > limit, "{e} at {counted} units under {limit}");
                prop_assert_eq!(e, Error::Budget { limit });
            }
        }
        // Ignoring the value counts the same.
        let ignored = from_slice_with::<serde::de::IgnoredAny>(&bytes, budget(limit));
        prop_assert_eq!(ignored.is_ok(), counted <= limit);
    }
}

proptest! {
    #[test]
    fn units_never_exceed_two_per_byte(v in prop_oneof![value_strategy(), dense_strategy()]) {
        let bytes = to_vec(&v).unwrap();
        let u = used::<Value>(&bytes);
        prop_assert_eq!(u, units(&v));
        prop_assert!(u <= 2 * bytes.len() as u64, "{u} units from {} bytes", bytes.len());
    }
}
