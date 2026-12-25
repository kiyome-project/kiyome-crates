//! Bodies read as Go's `json.Decoder` reads them.

#![allow(clippy::unwrap_used)] // test-only

use kiyome_http::gojson::{
    ERR_DEPTH, ERR_EMPTY, ERR_EOF, ERR_VALUES, MAX_DEPTH, Node, check_scalar, decode,
    decode_limited, fold_eq, older, parse_uint, string_array, value_unmarshal,
};
use proptest::prelude::*;

fn s(text: &str) -> Node {
    Node::String(text.to_owned())
}

// req: API-003 (values, escapes and the first value only)
#[test]
fn bodies_decode_as_go_reads_them() {
    assert_eq!(decode(b" null x").unwrap(), Node::Null);
    assert_eq!(decode(b"[]").unwrap(), Node::Array(vec![]));
    assert_eq!(
        decode(br#"[{}, {"a": {}}, [], 1]"#).unwrap(),
        Node::Array(vec![
            Node::Object(vec![]),
            Node::Object(vec![("a".into(), Node::Object(vec![]))]),
            Node::Array(vec![]),
            Node::Number("1".into()),
        ])
    );
    assert_eq!(
        decode(br#"[true, false, -0.5e+2, 1E-3, {"a": [1]}]"#).unwrap(),
        Node::Array(vec![
            Node::Bool(true),
            Node::Bool(false),
            Node::Number("-0.5e+2".into()),
            Node::Number("1E-3".into()),
            Node::Object(vec![(
                "a".into(),
                Node::Array(vec![Node::Number("1".into())])
            )]),
        ])
    );
    assert_eq!(
        decode(r#""\" \\ \/ \b \f \n \r \t A 😀 \ud800 ä""#.as_bytes()).unwrap(),
        s("\" \\ / \u{8} \u{c} \n \r \t A 😀 \u{fffd} ä")
    );
    assert_eq!(decode(b"\"a\xffb\"").unwrap(), s("a\u{fffd}b"));
    assert_eq!(
        decode(br#"{"a": 1, "a": 2}"#).unwrap(),
        Node::Object(vec![
            ("a".into(), Node::Number("1".into())),
            ("a".into(), Node::Number("2".into())),
        ])
    );
}

// req: API-003 (each JSON kind as Go names it in a type error)
#[test]
fn kinds_as_go_names_them() {
    for (body, kind) in [
        ("null", "null"),
        ("true", "bool"),
        ("1", "number"),
        ("\"x\"", "string"),
        ("[]", "array"),
        ("{}", "object"),
    ] {
        assert_eq!(decode(body.as_bytes()).unwrap().kind(), kind, "{body}");
    }
}

// req: API-003 (characters quoted as Go's scanner quotes them)
#[test]
fn characters_are_quoted_as_go_quotes_them() {
    for (body, want) in [
        (
            "'",
            r"invalid character '\'' looking for beginning of value",
        ),
        ("\"", "unexpected EOF"),
        (
            "\\",
            r"invalid character '\\' looking for beginning of value",
        ),
        (
            "\u{7}",
            r"invalid character '\a' looking for beginning of value",
        ),
        (
            "\u{8}",
            r"invalid character '\b' looking for beginning of value",
        ),
        (
            "\u{c}",
            r"invalid character '\f' looking for beginning of value",
        ),
        (
            "\u{b}",
            r"invalid character '\v' looking for beginning of value",
        ),
        (
            "\u{7f}",
            r"invalid character '\x7f' looking for beginning of value",
        ),
        ("[1\n2]", "invalid character '2' after array element"),
        (
            "nul l",
            "invalid character ' ' in literal null (expecting 'l')",
        ),
        ("\"\n\"", r"invalid character '\n' in string literal"),
        ("\"\r\"", r"invalid character '\r' in string literal"),
        ("\"\t\"", r"invalid character '\t' in string literal"),
        (
            "{\"a\":1,}",
            "invalid character '}' looking for beginning of object key string",
        ),
        ("{\"a\"\"", "invalid character '\"' after object key"),
        ("-", "unexpected EOF"),
        ("1.", "unexpected EOF"),
        ("1e", "unexpected EOF"),
        ("1e+", "unexpected EOF"),
        ("\"\\u12", "unexpected EOF"),
        ("\"\\", "unexpected EOF"),
    ] {
        assert_eq!(decode(body.as_bytes()).unwrap_err(), want, "{body:?}");
    }
}

// req: ARC-6 (a body nested deeper than the limit is refused, not a
// crash)
#[test]
fn deep_nesting_is_refused() {
    let at_limit = format!("{}{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
    assert!(decode(at_limit.as_bytes()).is_ok());
    let over = "[".repeat(MAX_DEPTH + 1);
    assert_eq!(decode(over.as_bytes()).unwrap_err(), ERR_DEPTH);
    let objects = r#"{"a":"#.repeat(100_000);
    assert_eq!(decode(objects.as_bytes()).unwrap_err(), ERR_DEPTH);
}

// req: API-003 (a server that answers `EOF` for an empty or blank body and
// `unexpected EOF` for a cut one tells them apart; what follows the value is
// left alone: unsu docs/protocol/http-api.md §9.14)
#[test]
fn empty_and_cut_bodies_differ_and_the_rest_is_ignored() {
    for read in [decode, |body: &[u8]| decode_limited(body, 1)] {
        for body in ["", " ", " \t\r\n"] {
            assert_eq!(read(body.as_bytes()), Err(ERR_EMPTY.to_owned()), "{body:?}");
        }
        for body in ["{", " [", "\"a", "nul"] {
            assert_eq!(read(body.as_bytes()), Err(ERR_EOF.to_owned()), "{body:?}");
        }
        for body in ["{} x", "{}{}", "{},", "{}\n[1", "{}\u{feff}"] {
            assert_eq!(read(body.as_bytes()), Ok(Node::Object(vec![])), "{body:?}");
        }
    }
    let over = "[".repeat(MAX_DEPTH + 1);
    assert_eq!(
        decode_limited(over.as_bytes(), usize::MAX),
        Err(ERR_DEPTH.to_owned())
    );
}

// req: ARC-6 (every value counts, at any depth; the one over the limit is
// refused, whatever follows it)
#[test]
fn values_over_the_limit_are_refused() {
    for (body, values) in [
        ("null x", 1),
        ("[]", 1),
        ("[1, 2]", 3),
        (r#"{"a": 1, "a": 2}"#, 3),
        (r#"[[[0], {"a": {"b": []}}], "x"]"#, 8),
    ] {
        let body = body.as_bytes();
        assert_eq!(decode_limited(body, values), decode(body));
        assert_eq!(
            decode_limited(body, values - 1),
            Err(ERR_VALUES.to_owned()),
            "{values}"
        );
    }
    // The third value is refused at its first byte: its text is not read.
    for body in ["[0, \"open", r#"{"a": 0, "open"#] {
        assert_eq!(
            decode_limited(body.as_bytes(), 2),
            Err(ERR_VALUES.to_owned())
        );
    }
}

// req: SEC-004 (a decoded body prints kinds and counts through `Debug`,
// neither its values nor its keys)
#[test]
fn a_node_debug_hides_values_and_keys() {
    let printed = |body: &str| format!("{:?}", decode(body.as_bytes()).unwrap());
    assert_eq!(printed(r#"{"pass": "hunter2", "n": [1]}"#), "object(2)");
    assert_eq!(printed(r#"["hunter2", 5, {"a": 1}]"#), "array(3)");
    for (body, kind) in [
        ("5", "number"),
        ("\"x\"", "string"),
        ("true", "bool"),
        ("null", "null"),
    ] {
        assert_eq!(printed(body), kind);
    }
}

// req: API-003 (field names fold as Go's decoder folds them:
// ASCII case, the long s and the Kelvin sign)
#[test]
fn field_names_fold_as_go_folds_them() {
    assert!(fold_eq("schedulerALGORITHM", "SchedulerAlgorithm"));
    let long_s = format!("{}{}", '\u{17f}', &"SchedulerAlgorithm"[1..]);
    assert!(fold_eq(&long_s, "SchedulerAlgorithm"));
    assert!(fold_eq("\u{212a}ey", "Key"));
    assert!(!fold_eq("Items2", "Items"));
    assert!(!fold_eq("ítems", "Items"));
}

// req: API-003 (a list of strings; `null` is empty, in the list too)
#[test]
fn a_string_list_reads_as_go_reads_it() {
    let read = |body: &str| string_array(decode(body.as_bytes()).unwrap(), "Items");
    assert_eq!(read("null"), Ok(vec![]));
    assert_eq!(read(r#"["a", null]"#), Ok(vec!["a".into(), String::new()]));
    assert_eq!(
        read("7"),
        Err("json: cannot unmarshal number into Go struct field .Items of type []string".into())
    );
    assert_eq!(
        read(r#"["a", {}]"#),
        Err("json: cannot unmarshal object into .Items.1 of type string".into())
    );
}

// req: API-003 (a number must fit its type, and the error names it)
#[test]
fn scalars_fit_their_go_type() {
    for (body, go_type, error) in [
        ("null", "uint64", None),
        ("\"x\"", "string", None),
        ("true", "bool", None),
        ("18446744073709551615", "uint64", None),
        ("-1", "int64", None),
        ("-1", "uint", Some("number -1")),
        ("1.0", "uint", Some("number 1.0")),
        (
            "9223372036854775808",
            "int64",
            Some("number 9223372036854775808"),
        ),
        ("1", "string", Some("number")),
        ("\"1\"", "uint64", Some("string")),
        ("[]", "bool", Some("array")),
    ] {
        let want = error.map_or(Ok(()), |kind| {
            Err(format!(
                "json: cannot unmarshal {kind} into Go struct field .N of type {go_type}"
            ))
        });
        let node = decode(body.as_bytes()).unwrap();
        assert_eq!(check_scalar(&node, "N", go_type), want, "{body}");
    }
    assert_eq!(
        value_unmarshal("array", "api.Request"),
        "json: cannot unmarshal array into Go value of type api.Request"
    );
}

// req: API-003 (the older decoder names the struct that has the field; texts
// recorded, unsu docs/protocol/http-api.md §9.14 [f9] and
// fixtures/api/recorded/coordinate.json)
#[test]
fn the_older_decoder_names_the_struct() {
    for (body, field, go_type, kind) in [
        ("\"80\"", "NodeService.Service.Port", "int", "string"),
        ("80.0", "NodeService.Service.Port", "int", "number 80.0"),
        ("8e1", "NodeService.Service.Port", "int", "number 8e1"),
        (
            "99999999999999999999",
            "NodeService.Service.Port",
            "int",
            "number 99999999999999999999",
        ),
        (
            "1",
            "NodeService.Service.EnableTagOverride",
            "bool",
            "number",
        ),
        ("5", "RegisterRequest.Node", "string", "number"),
        // An anonymous struct with an embedded one.
        ("[1]", ".Alias.Node", "string", "array"),
        ("-5", "KVTxnOp.KV.Flags", "uint64", "number -5"),
        (
            "\"1\"",
            "QueryFailoverOptions.Service.Failover.NearestN",
            "int",
            "string",
        ),
        (
            "-1",
            "AutopilotConfiguration.MinQuorum",
            "uint",
            "number -1",
        ),
    ] {
        let node = decode(body.as_bytes()).unwrap();
        let want =
            format!("json: cannot unmarshal {kind} into Go struct field {field} of type {go_type}");
        let (struct_name, path) = field.split_once('.').unwrap();
        assert_eq!(
            older::check_scalar(&node, struct_name, path, go_type),
            Err(want)
        );
    }
    for body in ["-1", "70000", "null"] {
        let node = decode(body.as_bytes()).unwrap();
        let port = older::check_scalar(&node, "NodeService", "Service.Port", "int");
        assert_eq!(port, Ok(()), "{body}");
    }
}

// req: API-003 (lists and maps under the older decoder: neither index nor key,
// at any depth; recorded, unsu docs/protocol/http-api.md §9.19 [w2])
#[test]
fn the_older_decoder_leaves_out_indexes_and_keys() {
    for (kind, struct_name, path, go_type, want) in [
        (
            "number",
            "RegisterRequest",
            "NodeMeta",
            "string",
            "number into Go struct field RegisterRequest.NodeMeta of type string",
        ),
        (
            "string",
            "",
            "Alias.ServiceChecks",
            "structs.ServiceCheck",
            "string into Go struct field .Alias.ServiceChecks of type structs.ServiceCheck",
        ),
        // `lan.Port` of a map of structs, then `lan` itself.
        (
            "string",
            "ServiceAddress",
            "Service.TaggedAddresses.Port",
            "int",
            "string into Go struct field ServiceAddress.Service.TaggedAddresses.Port of type int",
        ),
        (
            "number",
            "NodeService",
            "Service.TaggedAddresses",
            "structs.ServiceAddress",
            "number into Go struct field NodeService.Service.TaggedAddresses of type structs.ServiceAddress",
        ),
        // A list in a map, then an element of it.
        (
            "string",
            "HealthCheck",
            "Check.Definition.Alias.Header",
            "[]string",
            "string into Go struct field HealthCheck.Check.Definition.Alias.Header of type []string",
        ),
        (
            "number",
            "HealthCheck",
            "Check.Definition.Alias.Header",
            "string",
            "number into Go struct field HealthCheck.Check.Definition.Alias.Header of type string",
        ),
    ] {
        assert_eq!(
            older::unmarshal(kind, struct_name, path, go_type),
            format!("json: cannot unmarshal {want}")
        );
    }
}

// req: API-003 (floats, as unsu docs/protocol/http-api.md §9.14 and §9.22
// record them; types that `check_scalar` does not know)
#[test]
fn floats_and_other_types() {
    let check = |body: &str, struct_name: &str, path: &str, go_type: &str| {
        older::check_scalar(
            &decode(body.as_bytes()).unwrap(),
            struct_name,
            path,
            go_type,
        )
    };
    let error = |kind: &str| {
        Err(format!(
            "json: cannot unmarshal {kind} into Go struct field Coordinate.Coord.Error of type float64"
        ))
    };
    let float = |body| check(body, "Coordinate", "Coord.Error", "float64");
    for body in ["1", "-0.5e-3", "1e-999", "99999999999999999999", "null"] {
        assert_eq!(float(body), Ok(()), "{body}");
    }
    assert_eq!(float("\"1\""), error("string"));
    assert_eq!(float("-1e999"), error("number -1e999"));
    assert_eq!(
        check("1e400", "NodeService", "Service.Proxy.Alias.Config", "float64"),
        Err("json: cannot unmarshal number 1e400 into Go struct field NodeService.Service.Proxy.Alias.Config of type float64".into())
    );

    // A duration is no scalar type: the caller has its rule.
    for body in ["5", "\"1s\""] {
        assert!(check(body, "", "Interval", "time.Duration").is_err());
    }
    // One that is a string only: any string fits, a number does not.
    assert_eq!(check("\"15\"", "", "Alias.TTL", "string"), Ok(()));
    assert_eq!(
        check("15", "", "Alias.TTL", "string"),
        Err("json: cannot unmarshal number into Go struct field .Alias.TTL of type string".into())
    );
}

// req: API-003 (a list of strings under the older decoder; recorded,
// unsu docs/protocol/http-api.md §9.14 and §9.19)
#[test]
fn a_string_list_under_the_older_decoder() {
    let read = |body: &str| {
        older::string_array(
            decode(body.as_bytes()).unwrap(),
            "NodeService",
            "Service.Tags",
        )
    };
    let error = |kind: &str, go_type: &str| {
        Err(format!(
            "json: cannot unmarshal {kind} into Go struct field NodeService.Service.Tags of type {go_type}"
        ))
    };
    assert_eq!(read(r#"["a", null]"#), Ok(vec!["a".into(), String::new()]));
    assert_eq!(read("\"a\""), error("string", "[]string"));
    assert_eq!(read(r#"["a", 1]"#), error("number", "string"));
}

// req: API-003 (digits only, with the texts of Go's strconv)
#[test]
fn unsigned_numbers_parse_as_go_parses_them() {
    assert_eq!(parse_uint("18446744073709551615"), Ok(u64::MAX));
    for (text, reason) in [
        ("abc", "invalid syntax"),
        ("-1", "invalid syntax"),
        ("+5", "invalid syntax"),
        ("", "invalid syntax"),
        ("99999999999999999999", "value out of range"),
    ] {
        let want = format!("strconv.ParseUint: parsing \"{text}\": {reason}");
        assert_eq!(parse_uint(text), Err(want));
    }
}

proptest! {
    // req: ARC-6, API-003
    #[test]
    fn decode_never_panics(
        bytes in prop::collection::vec(any::<u8>(), 0..200),
        near in r#"([\[\]{}",: ]|\\["u0-9a-f]|-|[0-9.eE+]|true|null|"a":){0,40}"#,
    ) {
        for body in [&bytes, near.as_bytes()] {
            let whole = decode(body);
            prop_assert_eq!(&decode_limited(body, usize::MAX), &whole);
            let limited = decode_limited(body, 5);
            prop_assert!(limited == whole || limited == Err(ERR_VALUES.to_owned()));
        }
    }
}
