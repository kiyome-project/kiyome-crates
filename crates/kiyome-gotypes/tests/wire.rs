//! Go wire semantics through the public API: quoting, signed durations,
//! zero values, time and IP forms.

#![allow(clippy::unwrap_used)] // test-only

use kiyome_gotypes::duration::{format_go_signed, parse_go, parse_go_signed};
use kiyome_gotypes::{Bytes, GoTime, GoZero, IpBytes, is_go_zero, quote};

// req: WIRE-007 (Go's %q quoting)
#[test]
fn quote_follows_strconv() {
    assert_eq!(quote("a\"b\\c"), r#""a\"b\\c""#);
    assert_eq!(quote("\u{7}\u{8}\u{c}\n\r\t\u{b}"), r#""\a\b\f\n\r\t\v""#);
    assert_eq!(quote("a\0b\u{7f}"), r#""a\x00b\x7f""#);
    assert_eq!(quote("\u{a0}\u{2028}é ü"), "\"\\u00a0\\u2028é ü\"");
}

// req: WIRE-007 (signed Go durations and their error texts)
#[test]
fn signed_durations() {
    for (s, n) in [
        ("0", 0),
        ("-0", 0),
        ("+1.5s", 1_500_000_000),
        ("-1h30m", -5_400_000_000_000),
        ("1µs", 1000),
        ("-9223372036854775808ns", i64::MIN),
        ("9223372036854775807ns", i64::MAX),
        (".5s", 500_000_000),
        ("5.s", 5_000_000_000),
    ] {
        assert_eq!(parse_go_signed(s), Ok(n), "{s}");
    }
    for s in [
        "",
        "-",
        ".",
        "x",
        "1s.",
        "9223372036854775808ns",
        "-9223372036854775809ns",
        "99999999999999999999999h",
    ] {
        assert_eq!(
            parse_go_signed(s),
            Err(format!("time: invalid duration {}", quote(s))),
            "{s}"
        );
    }
    assert_eq!(
        parse_go_signed("5"),
        Err("time: missing unit in duration \"5\"".to_owned())
    );
    assert_eq!(
        parse_go_signed("5x"),
        Err("time: unknown unit \"x\" in duration \"5x\"".to_owned())
    );
    assert_eq!(format_go_signed(-1500), "-1.5µs");
    assert_eq!(format_go_signed(i64::MIN), "-2562047h47m16.854775808s");
    assert_eq!(format_go_signed(61_000_000_000), "1m1s");
}

// req: WIRE-007 (unsigned parse refusals)
#[test]
fn unsigned_refusals() {
    for s in [
        "",
        "-1s",
        "1..5s",
        ".",
        "1",
        "1x",
        "99999999999999999999999h",
        "+",
    ] {
        assert_eq!(parse_go(s), None, "{s}");
    }
    assert_eq!(parse_go("+0"), Some(std::time::Duration::ZERO));
    assert_eq!(parse_go("0"), Some(std::time::Duration::ZERO));
    assert_eq!(parse_go("18446744073709551616ns"), None);
}

// req: WIRE-007 (Go zero values decide omitempty)
#[test]
fn zero_values() {
    assert!(0i8.is_go_zero() && 0u64.is_go_zero() && 0.0f32.is_go_zero() && 0.0f64.is_go_zero());
    assert!(!1i32.is_go_zero() && !0.5f64.is_go_zero() && !0.5f32.is_go_zero());
    assert!(!true.is_go_zero() && false.is_go_zero());
    assert!(String::new().is_go_zero() && !"x".to_owned().is_go_zero());
    assert!(kiyome_gotypes::Opaque::Nil.is_go_zero());
    assert!(!kiyome_gotypes::Opaque::Bool(true).is_go_zero());
    assert!(Vec::<u8>::new().is_go_zero() && !vec![1u8].is_go_zero());
    let mut m = indexmap::IndexMap::<String, u8>::new();
    assert!(m.is_go_zero() && m.is_empty_collection());
    m.insert("a".into(), 1);
    assert!(!m.is_go_zero());
    assert!(!1u8.is_empty_collection());
    // nil is zero; a non-nil pointer is not; an empty slice is.
    assert!(None::<u8>.is_go_zero());
    assert!(!Some(0u8).is_go_zero());
    assert!(Some(Vec::<u8>::new()).is_go_zero());
    assert!(is_go_zero(&Box::new(Vec::<u8>::new())));
    assert!(!is_go_zero(&Box::new(vec![1u8])));
    assert!(Box::new(Vec::<u8>::new()).is_empty_collection());
    assert!(GoTime::default().is_go_zero() && !GoTime::from_unix(1, 0).is_go_zero());
    assert!(Bytes::default().is_go_zero() && Bytes::default().is_empty_collection());
    assert!(IpBytes::default().is_go_zero() && IpBytes::default().is_empty_collection());
}

// req: WIRE-007 (time.Time forms)
#[test]
fn time_forms() {
    let t = GoTime::from_unix(1_700_000_000, 5_000_000);
    assert_eq!(t.unix_secs(), 1_700_000_000);
    assert_eq!(GoTime::from_binary(&t.to_binary()), Ok(t));
    assert_eq!(t.to_rfc3339().unwrap(), "2023-11-14T22:13:20.005Z");
    assert_eq!(GoTime::from_rfc3339("2023-11-14T22:13:20.005Z"), Ok(t));
    let plus = GoTime::from_rfc3339("2023-11-14T23:43:20+01:30").unwrap();
    assert_eq!((plus.offset_min, plus.unix_secs()), (90, 1_700_000_000));
    assert_eq!(plus.to_rfc3339().unwrap(), "2023-11-14T23:43:20+01:30");
    let minus = GoTime::from_rfc3339("2023-11-14T15:13:20-07:00").unwrap();
    assert_eq!(minus.offset_min, -420);
    assert_eq!(minus.to_rfc3339().unwrap(), "2023-11-14T15:13:20-07:00");
    assert!(GoTime::from_rfc3339("nope").is_err());
    assert!(
        GoTime::from_binary(&[1; 3])
            .unwrap_err()
            .contains("want 15")
    );
    let mut bad = t.to_binary();
    bad[0] = 2;
    assert!(GoTime::from_binary(&bad).unwrap_err().contains("version 2"));
    assert!(
        GoTime {
            sec: i64::MAX,
            nsec: 0,
            offset_min: -1
        }
        .to_rfc3339()
        .is_err()
    );
    assert!(
        GoTime {
            sec: 62_135_596_800,
            nsec: 0,
            offset_min: 9999
        }
        .to_rfc3339()
        .is_err()
    );
    assert!(
        GoTime {
            sec: 62_135_596_800,
            nsec: u32::MAX,
            offset_min: -1
        }
        .to_rfc3339()
        .is_err()
    );
    // JSON: zero is null, else RFC 3339; msgpack-like binary is bytes.
    assert_eq!(serde_json::to_string(&GoTime::default()).unwrap(), "null");
    assert_eq!(
        serde_json::to_string(&t).unwrap(),
        "\"2023-11-14T22:13:20.005Z\""
    );
    assert_eq!(
        serde_json::from_str::<GoTime>("null").unwrap(),
        GoTime::default()
    );
    assert_eq!(
        serde_json::from_str::<GoTime>("\"2023-11-14T22:13:20.005Z\"").unwrap(),
        t
    );
    assert!(serde_json::from_str::<GoTime>("\"x\"").is_err());
    assert!(
        serde_json::to_string(&GoTime {
            sec: i64::MAX,
            nsec: 1,
            offset_min: -1
        })
        .is_err()
    );
}

// req: WIRE-007 ([]byte and net.IP forms)
#[test]
fn bytes_and_ip_forms() {
    let b = Bytes(vec![1, 2, 3]);
    assert_eq!(serde_json::to_string(&b).unwrap(), "\"AQID\"");
    assert_eq!(serde_json::from_str::<Bytes>("\"AQID\"").unwrap(), b);
    assert!(serde_json::from_str::<Bytes>("\"!!\"").is_err());
    let v4 = IpBytes(vec![127, 0, 0, 1]);
    assert_eq!(serde_json::to_string(&v4).unwrap(), "\"127.0.0.1\"");
    let mapped = serde_json::from_str::<IpBytes>("\"127.0.0.1\"").unwrap();
    assert_eq!(mapped.0.len(), 16);
    assert_eq!(mapped.addr(), v4.addr());
    let v6 = serde_json::from_str::<IpBytes>("\"::1\"").unwrap();
    assert_eq!(serde_json::to_string(&v6).unwrap(), "\"::1\"");
    assert_eq!(
        serde_json::from_str::<IpBytes>("\"\"").unwrap(),
        IpBytes::default()
    );
    assert_eq!(serde_json::to_string(&IpBytes::default()).unwrap(), "\"\"");
    assert!(serde_json::from_str::<IpBytes>("\"nope\"").is_err());
    assert!(serde_json::to_string(&IpBytes(vec![1, 2, 3])).is_err());
    assert_eq!(IpBytes(vec![1, 2, 3]).addr(), None);
}
