//! The Consul encoder option: non-negative signed integers in unsigned forms.

#![allow(clippy::unwrap_used)] // test-only

use kiyome_codec::{Options, to_vec, to_vec_with};
use serde::Serialize;

const CONSUL: Options = Options {
    positive_signed_as_unsigned: true,
};

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct Port {
    port: i64,
}

#[test]
fn port_8080_takes_the_unsigned_form_with_the_option() {
    let value = Port { port: 8080 };
    assert_eq!(
        to_vec_with(&value, CONSUL).unwrap(),
        [0x81, 0xa4, b'P', b'o', b'r', b't', 0xcd, 0x1f, 0x90]
    );
    // Default: the signed form (ronin, ADR-0013).
    assert_eq!(to_vec(&value).unwrap()[6..], [0xd1, 0x1f, 0x90]);
    assert_eq!(
        to_vec_with(&value, Options::default()).unwrap(),
        to_vec(&value).unwrap()
    );
}

#[test]
fn boundaries_and_negatives() {
    let cases: [(i64, &[u8], &[u8]); 8] = [
        (127, &[0x7f], &[0x7f]),
        (128, &[0xcc, 0x80], &[0xd1, 0x00, 0x80]),
        (255, &[0xcc, 0xff], &[0xd1, 0x00, 0xff]),
        (256, &[0xcd, 0x01, 0x00], &[0xd1, 0x01, 0x00]),
        (65535, &[0xcd, 0xff, 0xff], &[0xd2, 0x00, 0x00, 0xff, 0xff]),
        (65536, &[0xce, 0, 1, 0, 0], &[0xd2, 0x00, 0x01, 0x00, 0x00]),
        (
            i64::MAX,
            &[0xcf, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            &[0xd3, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
        (-1, &[0xff], &[0xff]),
    ];
    for (v, unsigned, signed) in cases {
        assert_eq!(to_vec_with(&v, CONSUL).unwrap(), unsigned, "{v} option");
        assert_eq!(to_vec(&v).unwrap(), signed, "{v} default");
    }
    for v in [-32_i64, -33, -128, -129, i64::MIN] {
        assert_eq!(to_vec_with(&v, CONSUL).unwrap(), to_vec(&v).unwrap(), "{v}");
    }
}

#[test]
fn the_option_reaches_nested_values_and_narrow_ints() {
    #[derive(Serialize)]
    struct Inner {
        a: Vec<i32>,
    }
    #[derive(Serialize)]
    struct Outer {
        i: Inner,
        s: i16,
        w: i128,
    }
    let v = Outer {
        i: Inner { a: vec![300] },
        s: 300,
        w: 300,
    };
    let bytes = to_vec_with(&v, CONSUL).unwrap();
    let unsigned = [0xcd, 0x01, 0x2c];
    let mut expected = vec![0x83, 0xa1, b'i', 0x81, 0xa1, b'a', 0x91];
    expected.extend(unsigned);
    for name in *b"sw" {
        expected.extend([0xa1, name]);
        expected.extend(unsigned);
    }
    assert_eq!(bytes, expected);
}

#[test]
fn serializer_new_uses_the_default_options() {
    let mut s = kiyome_codec::Serializer::new();
    300_i64.serialize(&mut s).unwrap();
    assert_eq!(s.into_inner(), [0xd1, 0x01, 0x2c]);
}
