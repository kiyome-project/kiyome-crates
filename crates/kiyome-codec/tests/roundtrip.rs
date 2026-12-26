//! Encoding rules, typed round trips and decode errors.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only

use std::collections::BTreeMap;

use kiyome_codec::{Error, Value, from_slice, from_slice_partial, to_vec};
use proptest::prelude::*;
use serde::{Deserialize, Serialize};

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

// req: WIRE-007
#[test]
fn struct_fields_are_sorted_by_name_and_skips_are_dropped() {
    #[derive(Serialize)]
    struct S {
        #[serde(rename = "Seq")]
        seq: u64,
        #[serde(rename = "Error")]
        error: &'static str,
        #[serde(rename = "Absent", skip_serializing_if = "Option::is_none")]
        absent: Option<u8>,
        #[serde(rename = "ServiceMethod")]
        method: &'static str,
    }
    let bytes = to_vec(&S {
        seq: 1,
        error: "",
        absent: None,
        method: "Status.Ping",
    })
    .unwrap();
    // {Error: "", Seq: 1, ServiceMethod: "Status.Ping"} — as captured from Nomad.
    assert_eq!(
        hex(&bytes),
        "83a54572726f72a0a353657101ad536572766963654d6574686f64ab5374617475732e50696e67"
    );
}

#[test]
fn integers_follow_go_signedness() {
    assert_eq!(to_vec(&300i64).unwrap(), [0xd1, 0x01, 0x2c]);
    assert_eq!(to_vec(&300u64).unwrap(), [0xcd, 0x01, 0x2c]);
    assert_eq!(to_vec(&-1i8).unwrap(), [0xff]);
    assert_eq!(to_vec(&5i128).unwrap(), [5]);
    assert_eq!(to_vec(&5u128).unwrap(), [5]);
    assert_eq!(to_vec(&i128::MAX).unwrap_err(), Error::OutOfRange("i128"));
    assert_eq!(to_vec(&u128::MAX).unwrap_err(), Error::OutOfRange("u128"));
    assert_eq!(to_vec(&1.5f32).unwrap()[0], 0xca);
    assert_eq!(to_vec(&1.5f64).unwrap()[0], 0xcb);
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
enum E {
    Unit,
    New(u8),
    Tuple(u8, i8),
    Struct { b: bool, a: String },
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Unit;

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Newtype(u32);

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct TupleStruct(u8, String);

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Everything {
    b: bool,
    i8: i8,
    i16: i16,
    i32: i32,
    i64: i64,
    u8: u8,
    u16: u16,
    u32: u32,
    u64: u64,
    f32: f32,
    f64: f64,
    c: char,
    s: String,
    #[serde(with = "serde_bytes")]
    bytes: Vec<u8>,
    none: Option<String>,
    some: Option<Vec<u16>>,
    unit: (),
    unit_struct: Unit,
    newtype: Newtype,
    tuple: (u8, String),
    tuple_struct: TupleStruct,
    map: BTreeMap<String, i32>,
    enums: Vec<E>,
    nested: Vec<Vec<Option<bool>>>,
}

fn everything() -> Everything {
    Everything {
        b: true,
        i8: -100,
        i16: -30_000,
        i32: 100_000,
        i64: i64::MIN,
        u8: 200,
        u16: 60_000,
        u32: 4_000_000_000,
        u64: u64::MAX,
        f32: -2.5,
        f64: 1e300,
        c: 'ä',
        s: "x".repeat(40),
        bytes: vec![0, 159, 146, 150],
        none: None,
        some: Some(vec![1, 2, 300]),
        unit: (),
        unit_struct: Unit,
        newtype: Newtype(7),
        tuple: (1, "t".into()),
        tuple_struct: TupleStruct(2, "ts".into()),
        map: BTreeMap::from([("a".into(), -1), ("b".into(), 1000)]),
        enums: vec![
            E::Unit,
            E::New(3),
            E::Tuple(1, -1),
            E::Struct {
                b: false,
                a: "z".into(),
            },
        ],
        nested: vec![vec![Some(true), None], vec![]],
    }
}

#[test]
fn every_serde_shape_round_trips() {
    let value = everything();
    let bytes = to_vec(&value).unwrap();
    assert_eq!(from_slice::<Everything>(&bytes).unwrap(), value);
    // Through the generic value as well, byte-identically.
    let generic: Value = from_slice(&bytes).unwrap();
    assert_eq!(to_vec(&generic).unwrap(), bytes);
}

#[test]
fn enums_are_externally_tagged() {
    assert_eq!(to_vec(&E::Unit).unwrap(), [0xa4, b'U', b'n', b'i', b't']);
    assert_eq!(hex(&to_vec(&E::New(3)).unwrap()), "81a34e657703");
    assert_eq!(
        hex(&to_vec(&E::Struct {
            b: true,
            a: String::new()
        })
        .unwrap()),
        "81a6537472756374".to_owned() + "82a161a0a162c3"
    );
    // A unit variant may also arrive in map form.
    assert_eq!(
        from_slice::<E>(&[0x81, 0xa4, b'U', b'n', b'i', b't', 0xc0]).unwrap(),
        E::Unit
    );
    assert!(from_slice::<E>(&[0xa4, b'N', b'o', b'p', b'e']).is_err());
}

#[test]
fn decoding_accepts_the_new_spec_and_converts_integers() {
    // str8 and bin8 (new spec) decode too.
    assert_eq!(from_slice::<String>(&[0xd9, 1, b'a']).unwrap(), "a");
    let bin: serde_bytes::ByteBuf = from_slice(&[0xc4, 2, 1, 2]).unwrap();
    assert_eq!(bin.as_ref(), [1, 2]);
    let bin16: serde_bytes::ByteBuf = from_slice(&[0xc5, 0, 1, 9]).unwrap();
    assert_eq!(bin16.as_ref(), [9]);
    let bin32: serde_bytes::ByteBuf = from_slice(&[0xc6, 0, 0, 0, 1, 8]).unwrap();
    assert_eq!(bin32.as_ref(), [8]);
    assert_eq!(
        from_slice::<Value>(&[0xc4, 1, 0xff]).unwrap(),
        Value::Raw(vec![0xff])
    );
    // Bytes requested from non-raw data fall back to the generic path.
    assert!(from_slice::<serde_bytes::ByteBuf>(&[0x01]).is_err());
    // Integers of any width into any Rust type that holds them.
    assert_eq!(from_slice::<u8>(&[0xd1, 0, 200]).unwrap(), 200);
    assert_eq!(
        from_slice::<i64>(&[0xcf, 0, 0, 0, 0, 0, 0, 0, 9]).unwrap(),
        9
    );
    assert!(from_slice::<u8>(&[0xd1, 1, 0]).is_err());
    assert!(from_slice::<u64>(&[0xff]).is_err());
    assert_eq!(from_slice::<f64>(&[0x05]).unwrap(), 5.0);
    assert_eq!(from_slice::<f64>(&[0xca, 0x3f, 0xc0, 0, 0]).unwrap(), 1.5);
    // Map sizes in every width.
    assert_eq!(
        from_slice::<Value>(&[0xde, 0, 0]).unwrap(),
        Value::Map(vec![])
    );
    assert_eq!(
        from_slice::<Value>(&[0xdf, 0, 0, 0, 0]).unwrap(),
        Value::Map(vec![])
    );
    assert_eq!(
        from_slice::<Value>(&[0xdc, 0, 0]).unwrap(),
        Value::Array(vec![])
    );
    assert_eq!(
        from_slice::<Value>(&[0xdd, 0, 0, 0, 0]).unwrap(),
        Value::Array(vec![])
    );
    assert_eq!(
        from_slice::<Value>(&[0xd0, 0x80]).unwrap(),
        Value::Int(-128)
    );
    assert_eq!(
        from_slice::<Value>(&[0xd2, 0xff, 0xff, 0xff, 0xff]).unwrap(),
        Value::Int(-1)
    );
    assert_eq!(
        from_slice::<Value>(&[0xce, 0, 0, 1, 0]).unwrap(),
        Value::Uint(256)
    );
    assert_eq!(
        from_slice::<Value>(&[0xcc, 0xff]).unwrap(),
        Value::Uint(255)
    );
    assert_eq!(from_slice::<Value>(&[0xc2]).unwrap(), Value::Bool(false));
    // Non-UTF-8 raw is bytes for the generic value, an error for a String.
    assert_eq!(
        from_slice::<Value>(&[0xa1, 0xff]).unwrap(),
        Value::Raw(vec![0xff])
    );
    assert!(from_slice::<String>(&[0xa1, 0xff]).is_err());
}

#[test]
fn structs_ignore_unknown_fields_and_take_any_order() {
    #[derive(Debug, PartialEq, Deserialize)]
    struct S {
        a: u8,
        b: Option<u8>,
    }
    // {z: [1, {x: nil}], b: 2, a: 1}
    let bytes = [
        0x83, 0xa1, b'z', 0x92, 1, 0x81, 0xa1, b'x', 0xc0, 0xa1, b'b', 2, 0xa1, b'a', 1,
    ];
    assert_eq!(from_slice::<S>(&bytes).unwrap(), S { a: 1, b: Some(2) });
}

#[test]
fn decode_errors() {
    assert_eq!(from_slice::<Value>(&[]).unwrap_err(), Error::Truncated);
    assert_eq!(
        from_slice::<Value>(&[0xda, 0]).unwrap_err(),
        Error::Truncated
    );
    assert_eq!(
        from_slice::<Value>(&[0x92, 1]).unwrap_err(),
        Error::Truncated
    );
    assert_eq!(
        from_slice::<Value>(&[0xc1]).unwrap_err(),
        Error::InvalidTag(0xc1)
    );
    assert_eq!(
        from_slice::<Value>(&[0xd4, 0xff, 0]).unwrap_err(),
        Error::UnsupportedExt(-1)
    );
    assert_eq!(
        from_slice::<Value>(&[0xc7, 1, 5, 0]).unwrap_err(),
        Error::UnsupportedExt(5)
    );
    assert_eq!(
        from_slice::<Value>(&[0xc8, 0, 1, 5, 0]).unwrap_err(),
        Error::UnsupportedExt(5)
    );
    assert_eq!(
        from_slice::<Value>(&[0xc9, 0, 0, 0, 1, 5, 0]).unwrap_err(),
        Error::UnsupportedExt(5)
    );
    assert_eq!(
        from_slice::<Value>(&[1, 2]).unwrap_err(),
        Error::TrailingBytes(1)
    );
    assert_eq!(from_slice::<Option<u8>>(&[]).unwrap_err(), Error::Truncated);
    let deep = vec![0x91; kiyome_codec::MAX_DEPTH + 1];
    assert_eq!(
        from_slice::<Value>(&deep).unwrap_err(),
        Error::TooDeep(kiyome_codec::MAX_DEPTH)
    );
    let deep_enum = vec![0x81; kiyome_codec::MAX_DEPTH + 1];
    assert!(from_slice::<E>(&deep_enum).is_err());
    assert_eq!(
        from_slice::<String>(&[0x01]).unwrap_err().to_string(),
        "invalid type: integer `1`, expected a string"
    );
    assert_eq!(
        Error::InvalidTag(0xc1).to_string(),
        "invalid msgpack tag 0xc1"
    );
    assert_eq!(from_slice_partial::<u8>(&[1, 2]).unwrap(), (1, 1));
}

#[test]
fn ignored_values_are_skipped() {
    #[derive(Deserialize)]
    struct OnlyA {
        a: u8,
    }
    // {skip: {x: [1, "y"]}, a: 3}
    let bytes = [
        0x82, 0xa4, b's', b'k', b'i', b'p', 0x81, 0xa1, b'x', 0x92, 1, 0xa1, b'y', 0xa1, b'a', 3,
    ];
    assert_eq!(from_slice::<OnlyA>(&bytes).unwrap().a, 3);
}

#[test]
fn value_accessors() {
    let v: Value = from_slice(&to_vec(&BTreeMap::from([("Seq", 5u8)])).unwrap()).unwrap();
    assert_eq!(v.get("Seq").and_then(Value::as_u64), Some(5));
    assert_eq!(v.get("Nope"), None);
    assert_eq!(Value::Nil.get("Seq"), None);
    assert_eq!(Value::Int(-1).as_u64(), None);
    assert_eq!(Value::Nil.as_u64(), None);
    assert_eq!(Value::Int(3).as_u64(), Some(3));
    assert_eq!(Value::str("a").as_str(), Some("a"));
    assert_eq!(Value::Bool(true).as_str(), None);
    assert_eq!(Value::Raw(vec![0xff]).as_str(), None);
    // Value's own Deserialize through another format (exercises visit_none/visit_some).
    let none: Option<Value> = from_slice(&[0xc0]).unwrap();
    assert_eq!(none, None);
}

fn value_strategy() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Nil),
        any::<bool>().prop_map(Value::Bool),
        any::<u64>().prop_map(Value::Uint),
        any::<i64>().prop_map(Value::Int),
        any::<f32>().prop_map(Value::F32),
        any::<f64>().prop_map(Value::F64),
        proptest::collection::vec(any::<u8>(), 0..80).prop_map(Value::Raw),
        "[a-zA-Z0-9.]{0,40}".prop_map(|s| Value::str(&s)),
    ];
    leaf.prop_recursive(4, 64, 8, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..20).prop_map(Value::Array),
            proptest::collection::vec((inner.clone(), inner), 0..20).prop_map(Value::Map),
        ]
    })
}

proptest! {
    // req: WIRE-007
    #[test]
    fn encode_decode_encode_is_byte_stable(v in value_strategy()) {
        let bytes = to_vec(&v).unwrap();
        let decoded: Value = from_slice(&bytes).unwrap();
        prop_assert_eq!(to_vec(&decoded).unwrap(), bytes);
    }

    #[test]
    fn arbitrary_input_never_panics(input in proptest::collection::vec(any::<u8>(), 0..256)) {
        let _ = from_slice::<Value>(&input);
        let _ = from_slice::<Everything>(&input);
    }
}

// req: WIRE-007
#[test]
fn types_with_a_text_form_use_their_binary_form() {
    let addr = std::net::Ipv4Addr::new(10, 0, 0, 1);
    let bytes = to_vec(&addr).unwrap();
    assert_eq!(hex(&bytes), "940a000001");
    assert_eq!(from_slice::<std::net::Ipv4Addr>(&bytes).unwrap(), addr);
}

// req: WIRE-007
#[test]
fn serialize_errors_raised_by_impls_become_messages() {
    struct Bad;
    impl Serialize for Bad {
        fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("nope"))
        }
    }
    assert!(matches!(to_vec(&Bad), Err(Error::Message(m)) if m == "nope"));
}

// req: WIRE-007
#[test]
fn value_accessors_and_foreign_deserializers() {
    use serde::de::IntoDeserializer;
    use serde::de::value::Error as DeError;

    // A foreign self-describing format that reports options.
    struct Opt(Option<u8>);
    impl<'de> serde::Deserializer<'de> for Opt {
        type Error = DeError;
        fn deserialize_any<V: serde::de::Visitor<'de>>(self, v: V) -> Result<V::Value, DeError> {
            match self.0 {
                Some(n) => v.visit_some(n.into_deserializer()),
                None => v.visit_none(),
            }
        }
        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes
            byte_buf option unit unit_struct newtype_struct seq tuple tuple_struct map
            struct enum identifier ignored_any
        }
    }
    assert_eq!(Value::Int(5).as_u64(), Some(5));
    assert_eq!(Value::Int(-1).as_u64(), None);
    assert_eq!(Value::Nil.as_u64(), None);
    assert_eq!(Value::deserialize(Opt(Some(7))).unwrap(), Value::Uint(7));
    assert_eq!(Value::deserialize(Opt(None)).unwrap(), Value::Nil);
    // i128 has no msgpack form: the visitor reports what it expects.
    let err =
        Value::deserialize(IntoDeserializer::<DeError>::into_deserializer(1i128)).unwrap_err();
    assert!(err.to_string().contains("any msgpack value"));
}

// req: WIRE-007
#[test]
fn declared_lengths_do_not_drive_preallocation() {
    // A huge declared length with a few bytes of input is an error, not an allocation.
    let mut huge = vec![0xdd, 0xff, 0xff, 0xff, 0xff];
    huge.extend([0xc0; 8]);
    assert!(from_slice::<Value>(&huge).is_err());

    // The declared length is honest here, but the up-front reservation is capped
    // (1 MiB of elements), so the vector grew by doubling and has spare capacity.
    let n: u32 = 100_000;
    let mut honest = vec![0xdd];
    honest.extend(n.to_be_bytes());
    honest.extend(std::iter::repeat_n(0xc0, n as usize));
    let Value::Array(items) = from_slice::<Value>(&honest).unwrap() else {
        panic!("expected an array");
    };
    assert_eq!(items.len(), n as usize);
    assert!(items.capacity() > items.len());

    let mut map = vec![0xdf];
    map.extend(n.to_be_bytes());
    map.extend(std::iter::repeat_n(0xc0, 2 * n as usize));
    let Value::Map(entries) = from_slice::<Value>(&map).unwrap() else {
        panic!("expected a map");
    };
    assert_eq!(entries.len(), n as usize);
    assert!(entries.capacity() > entries.len());
}

#[test]
fn the_text_of_an_error_is_cut_at_1_kib() {
    let text = |n: usize, end: &str| "x".repeat(n) + end;
    for (long, want) in [
        (text(1024, ""), text(1024, "")),
        (text(1022, "\u{fc}"), text(1022, "\u{fc}")),
        (text(1025, ""), text(1024, "\u{2026}")),
        // Not within a character.
        (text(1023, "\u{fc}"), text(1023, "\u{2026}")),
    ] {
        let want = Error::Message(want);
        assert_eq!(<Error as serde::de::Error>::custom(&long), want);
        assert_eq!(<Error as serde::ser::Error>::custom(&long), want);
    }
}
