//! `?pretty`.

#![allow(clippy::unwrap_used)] // test-only

use kiyome_http::indent;
use proptest::prelude::*;
use serde_json::Value;

/// `json` indented; a megabyte is enough for every test here.
fn pretty(json: &[u8]) -> Vec<u8> {
    indent(json, 1 << 20).unwrap()
}

// req: API-004 (the indent keeps strings with escapes, key order and
// empty containers; whitespace between tokens is dropped)
#[test]
fn indent_keeps_strings_and_order() {
    let got = pretty(br#"{"b":[1,{"a":"x\"],{"}],"c":{},"d":[] ,"e":"\\"}"#);
    let want = "{\n    \"b\": [\n        1,\n        {\n            \"a\": \"x\\\"],{\"\n        }\n    ],\n    \"c\": {},\n    \"d\": [],\n    \"e\": \"\\\\\"\n}\n";
    assert_eq!(String::from_utf8(got).unwrap(), want);
}

// req: API-004
#[test]
fn a_scalar_and_an_empty_list_only_get_a_newline() {
    assert_eq!(pretty(br#""10.0.0.1:1""#), b"\"10.0.0.1:1\"\n");
    assert_eq!(pretty(b"[]"), b"[]\n");
}

// req: API-004, ARC-6
#[test]
fn the_limit_counts_the_whole_output() {
    let json = br#"{"b":[1,{"a":"x"}],"c":{}}"#;
    let whole = pretty(json);
    assert_eq!(indent(json, whole.len()).as_ref(), Some(&whole));
    for max in 0..whole.len() {
        assert_eq!(indent(json, max), None, "{max}");
    }
}

/// Any JSON value a few levels deep.
fn json() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::from),
        any::<i64>().prop_map(Value::from),
        any::<String>().prop_map(Value::from),
    ];
    leaf.prop_recursive(4, 32, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::from),
            prop::collection::vec((any::<String>(), inner), 0..4)
                .prop_map(|members| Value::Object(members.into_iter().collect())),
        ]
    })
}

proptest! {
    // req: API-004, ARC-6
    #[test]
    fn indent_never_panics(
        bytes in prop::collection::vec(any::<u8>(), 0..200),
        near in r#"[\[\]{}",:\\ a1]{0,60}"#,
    ) {
        let _ = indent(&bytes, 1 << 20);
        let _ = indent(near.as_bytes(), 1 << 20);
    }

    // req: API-004 (minimized or not, the value stays the same)
    #[test]
    fn indented_json_is_the_same_value(value in json()) {
        for text in [
            serde_json::to_vec(&value).unwrap(),
            serde_json::to_vec_pretty(&value).unwrap(),
        ] {
            let back: Value = serde_json::from_slice(&pretty(&text)).unwrap();
            prop_assert_eq!(&back, &value);
        }
    }
}
