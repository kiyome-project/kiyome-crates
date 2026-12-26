//! Filter expressions (API-005; go-bexpr README and the Nomad "Filtering"
//! docs; jobs HTTP API plan Q32, Q33).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only

use kiyome_bexpr::{Expr, FilterError, Op, parse};

fn m(selector: &[&str], op: Op, value: Option<&str>) -> Expr {
    Expr::Match {
        selector: selector.iter().map(|s| (*s).to_owned()).collect(),
        op,
        value: value.map(str::to_owned),
    }
}

fn expr(src: &str) -> Expr {
    parse(src)
        .unwrap_or_else(|e| panic!("{src}: {e}"))
        .expr()
        .clone()
}

// req: API-005 (the ten match forms)
#[test]
fn every_match_form_parses() {
    for (src, want) in [
        ("Name == \"web\"", m(&["Name"], Op::Equal, Some("web"))),
        ("Name != \"web\"", m(&["Name"], Op::NotEqual, Some("web"))),
        ("Meta is empty", m(&["Meta"], Op::IsEmpty, None)),
        ("Meta is not empty", m(&["Meta"], Op::IsNotEmpty, None)),
        ("\"a\" in Tags", m(&["Tags"], Op::In, Some("a"))),
        ("\"a\" not in Tags", m(&["Tags"], Op::NotIn, Some("a"))),
        ("Tags contains \"a\"", m(&["Tags"], Op::Contains, Some("a"))),
        (
            "Tags not contains \"a\"",
            m(&["Tags"], Op::NotContains, Some("a")),
        ),
        ("Name matches \"^w\"", m(&["Name"], Op::Matches, Some("^w"))),
        (
            "Name not matches \"^w\"",
            m(&["Name"], Op::NotMatches, Some("^w")),
        ),
    ] {
        assert_eq!(expr(src), want, "{src}");
    }
}

// req: API-005 (selectors and the three kinds of value)
#[test]
fn selectors_and_values() {
    let team = m(&["Meta", "team"], Op::Equal, Some("x"));
    assert_eq!(expr("Meta[\"team\"] == x"), team);
    assert_eq!(expr("Meta.team == x"), team);
    assert_eq!(
        expr("Meta[\"a b\"].c == x"),
        m(&["Meta", "a b", "c"], Op::Equal, Some("x"))
    );
    assert_eq!(
        expr("x == Meta[\"k\"]"),
        m(&["x"], Op::Equal, Some("Meta[\"k\"]")),
        "a bracketed word as a value keeps its text"
    );
    assert_eq!(
        expr("Name == `raw \"q\"`"),
        m(&["Name"], Op::Equal, Some("raw \"q\""))
    );
    assert_eq!(
        expr(r#"Name == "a\"b\\c""#),
        m(&["Name"], Op::Equal, Some("a\"b\\c"))
    );
    assert_eq!(
        expr("Name == `a\\b`"),
        m(&["Name"], Op::Equal, Some("a\\b")),
        "no escapes in a raw string"
    );
    assert_eq!(
        expr("Priority == 50"),
        m(&["Priority"], Op::Equal, Some("50"))
    );
    assert_eq!(
        expr("  Job_ID2 == true  "),
        m(&["Job_ID2"], Op::Equal, Some("true"))
    );
}

// req: API-005 (a bare value may hold `[`; a field may be named like a
// keyword; identifiers may be non-ASCII)
#[test]
fn grammar_edges() {
    assert_eq!(expr("Name == a[b"), m(&["Name"], Op::Equal, Some("a[b")));
    assert_eq!(expr("Name == [x]"), m(&["Name"], Op::Equal, Some("[x]")));
    assert_eq!(expr("not == x"), m(&["not"], Op::Equal, Some("x")));
    assert_eq!(expr("not != x"), m(&["not"], Op::NotEqual, Some("x")));
    assert_eq!(expr("not is empty"), m(&["not"], Op::IsEmpty, None));
    assert_eq!(expr("not is not empty"), m(&["not"], Op::IsNotEmpty, None));
    assert_eq!(
        expr("not not == x"),
        Expr::Not(Box::new(m(&["not"], Op::Equal, Some("x"))))
    );
    assert_eq!(expr("not in Tags"), m(&["Tags"], Op::In, Some("not")));
    assert_eq!(
        expr("not not in Tags"),
        m(&["Tags"], Op::NotIn, Some("not"))
    );
    assert_eq!(expr("in == x"), m(&["in"], Op::Equal, Some("x")));
    assert_eq!(
        expr("and == x and or == y"),
        Expr::And(
            Box::new(m(&["and"], Op::Equal, Some("x"))),
            Box::new(m(&["or"], Op::Equal, Some("y")))
        )
    );
    assert_eq!(
        expr("Meta.größe == x"),
        m(&["Meta", "größe"], Op::Equal, Some("x"))
    );
    assert_eq!(expr("Größe == x"), m(&["Größe"], Op::Equal, Some("x")));
    assert_eq!(
        expr("not is not contains x"),
        Expr::Not(Box::new(m(&["is"], Op::NotContains, Some("x"))))
    );
    let Err(FilterError::Parse { at, .. }) = parse("Meta[\"open == x") else {
        panic!("parsed");
    };
    assert_eq!(at, 5, "an open key points at its quote");
    assert_eq!(
        expr("not is == x"),
        Expr::Not(Box::new(m(&["is"], Op::Equal, Some("x"))))
    );
    assert!(parse("Meta[team] == x").is_err());
}

// req: API-005 (not binds tighter than and, and tighter than or)
#[test]
fn precedence_and_grouping() {
    let a = || m(&["a"], Op::Equal, Some("1"));
    let b = || m(&["b"], Op::Equal, Some("2"));
    let c = || m(&["c"], Op::Equal, Some("3"));
    assert_eq!(
        expr("a == 1 or b == 2 and not c == 3"),
        Expr::Or(
            Box::new(a()),
            Box::new(Expr::And(Box::new(b()), Box::new(Expr::Not(Box::new(c())))))
        )
    );
    assert_eq!(
        expr("(a == 1 or b == 2) and c == 3"),
        Expr::And(
            Box::new(Expr::Or(Box::new(a()), Box::new(b()))),
            Box::new(c())
        )
    );
    assert_eq!(
        expr("a == 1 and b == 2 and c == 3"),
        Expr::And(
            Box::new(Expr::And(Box::new(a()), Box::new(b()))),
            Box::new(c())
        )
    );
    assert_eq!(
        expr("not not a == 1"),
        Expr::Not(Box::new(Expr::Not(Box::new(a()))))
    );
}

// req: API-005 (what does not parse)
#[test]
fn malformed_filters_are_parse_errors() {
    for src in [
        "",
        "   ",
        "Name ==",
        "== \"x\"",
        "(Name == \"a\"",
        "Name == \"a\")",
        "Name === \"a\"",
        "Name == \"a\" and",
        "Name matches \"(\"",
        "Name is full",
        "Name is not",
        "\"unterminated",
        "Name == `open",
        "Meta[\"team\" == x",
        "Meta[team] == x",
        "Meta[\"a\"]x == 1",
        "Meta.2x == 1",
        "Name",
        "not",
        "(",
        "== in Tags",
        "Meta[\"open == x",
        "2x.a == 1",
        "Name \"x\"",
        "Name (",
        "Meta[\"a\"",
        "Meta. == x",
        "Name not equals x",
        "x in",
        "Name == \"bad \\q escape\"",
    ] {
        assert!(
            matches!(parse(src), Err(FilterError::Parse { .. })),
            "{src:?} parsed"
        );
    }
    let Err(FilterError::Parse { at, .. }) = parse("Name == \"a\" or") else {
        panic!("parsed");
    };
    assert_eq!(at, 14, "the error points at the end");
    assert!(parse("Name ==").unwrap_err().to_string().contains("at 7"));
}

// req: API-005 (a regular expression used twice is compiled once; errors
// say what and where)
#[test]
fn reused_regexes_and_error_texts() {
    assert!(parse("Name matches \"a\" or Name not matches \"a\"").is_ok());
    let eval = FilterError::Eval {
        selector: "Meta.team".into(),
        message: "not a string".into(),
    };
    assert_eq!(eval.to_string(), "Meta.team: not a string");
}

mod evaluation {
    use super::*;
    use proptest::prelude::*;
    use serde_json::{Value, json};

    fn item() -> Value {
        json!({
            "Name": "web",
            "Priority": 50,
            "Stop": false,
            "Meta": {"team": "a"},
            "Tags": ["x", "y"],
            "Gone": null,
            "EmptyS": "",
            "EmptyL": [],
            "EmptyM": {},
            "Ratio": 0.5
        })
    }

    fn eval(src: &str) -> Result<bool, FilterError> {
        parse(src)
            .unwrap_or_else(|e| panic!("{src}: {e}"))
            .matches(&item())
    }

    fn check(holds: &[&str], fails: &[&str], errors: &[&str]) {
        for src in holds {
            assert_eq!(eval(src), Ok(true), "{src}");
        }
        for src in fails {
            assert_eq!(eval(src), Ok(false), "{src}");
        }
        for src in errors {
            assert!(
                matches!(eval(src), Err(FilterError::Eval { .. })),
                "{src}: {:?}",
                eval(src)
            );
        }
    }

    // req: API-005 (integers compare exactly, also beyond 2^53)
    #[test]
    fn integers_compare_exactly() {
        let big = json!({
            "Big": 9_007_199_254_740_993_u64,
            "Neg": -9_007_199_254_740_993_i64,
            "Max": u64::MAX,
            "Priority": 50
        });
        let on = |src: &str| parse(src).unwrap().matches(&big).unwrap();
        for src in [
            "Big == 9007199254740993",
            "Neg == -9007199254740993",
            "Max == 18446744073709551615",
            "Big != 9007199254740992",
            "Priority == 50.0",
            "Priority == 5e1",
        ] {
            assert!(on(src), "{src}");
        }
        for src in [
            "Big == 9007199254740992",
            "Neg == -9007199254740992",
            "Max == 18446744073709551614",
            "Neg == 18446744073709551615",
        ] {
            assert!(!on(src), "{src}");
        }
    }

    // req: API-005 (== and != by the field's type; no value is not equal)
    #[test]
    fn equality_by_type() {
        check(
            &[
                "Name == \"web\"",
                "Name == web",
                "Priority == 50",
                "Ratio == 0.5",
                "Stop == false",
                "Meta.team == a",
                "Meta[\"team\"] == \"a\"",
                "Gone != x",
                "Missing != x",
                "Meta.other != x",
                "Name != api",
                "Priority != 51",
            ],
            &[
                "Missing == x",
                "Name == api",
                "Priority == 51",
                "Stop == true",
                "Name.x == y",
            ],
            &[
                "Priority == fifty",
                "Stop == maybe",
                "Tags == x",
                "Meta == a",
                "Tags != x",
            ],
        );
    }

    // req: API-005 (emptiness)
    #[test]
    fn emptiness() {
        check(
            &[
                "Gone is empty",
                "Missing is empty",
                "EmptyS is empty",
                "EmptyL is empty",
                "EmptyM is empty",
                "Name is not empty",
                "Priority is not empty",
                "Stop is not empty",
            ],
            &[
                "Name is empty",
                "Priority is empty",
                "Tags is empty",
                "Meta is empty",
                "Gone is not empty",
            ],
            &[],
        );
    }

    // req: API-005 (in and contains on lists, maps and strings)
    #[test]
    fn membership() {
        check(
            &[
                "x in Tags",
                "\"y\" in Tags",
                "Tags contains y",
                "team in Meta",
                "Meta contains team",
                "Name contains we",
                "we in Name",
                "z not in Tags",
                "Tags not contains z",
                "x not in Missing",
            ],
            &[
                "z in Tags",
                "x in Missing",
                "other in Meta",
                "Name contains api",
                "x not in Tags",
            ],
            &["x in Priority", "Stop contains x", "5 not in Priority"],
        );
    }

    // req: API-005 (regular expressions search strings)
    #[test]
    fn regex_search() {
        check(
            &[
                "Name matches \"^w\"",
                "Name matches e",
                "Name not matches \"^a\"",
                "Missing not matches \".\"",
            ],
            &[
                "Missing matches \".\"",
                "Name matches \"^e\"",
                "Name not matches \"b$\"",
            ],
            &["Priority matches \"5\"", "Tags not matches x"],
        );
    }

    // req: API-005 (negations invert; an error stays an error; and/or
    // combine)
    #[test]
    fn negations_and_combinations() {
        check(
            &[
                "not Name == api",
                "Name == web and Priority == 50",
                "Name == api or Priority == 50",
                "not (Name == api or Stop == true)",
            ],
            &[
                "not Name == web",
                "Name == web and Priority == 51",
                "Name == api or Priority == 51",
            ],
            &[
                "not Priority == fifty",
                "Name == web and Priority == fifty",
                "Name == api or Tags == x",
            ],
        );
    }

    // req: API-005 (a term that repeats has one result, equal in selector,
    // operator and value; an error in any term stays an error)
    #[test]
    fn repeated_terms() {
        check(
            &[
                "Name == web and Name == web",
                "Name == api or Name != api or Name == api",
                "not (Name == api or not Name == web) and Name == web",
                "ID == web or Name == web",
            ],
            &[
                "Name == api or Name == api",
                "Name == web and Name == api and Name == web",
                "Name == web and Name not contains web and Name == web",
            ],
            &[
                "Name == web or Name == web or Priority == fifty",
                "Priority == fifty or Name == web or Priority == fifty",
            ],
        );
    }

    // req: API-005 (the recorded filter keeps the recorded items)
    #[test]
    fn the_recorded_filter() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/evaluations.json");
        let recorded: Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let step = |name: &str| {
            recorded["steps"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["name"] == name)
                .unwrap()["response"]["body"]
                .clone()
        };
        let filter = parse("TriggeredBy == \"job-register\"").unwrap();
        let kept: Vec<Value> = step("list")
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| filter.matches(e).unwrap())
            .cloned()
            .collect();
        assert_eq!(Value::Array(kept), step("list-filtered"));
        let none = parse("TriggeredBy == \"node-update\"").unwrap();
        assert!(
            step("list")
                .as_array()
                .unwrap()
                .iter()
                .all(|e| !none.matches(e).unwrap())
        );
    }

    const ATOMS: [&str; 6] = [
        "Name == web",
        "Name == api",
        "x in Tags",
        "Missing is empty",
        "Priority == fifty",
        "Meta.team != a",
    ];

    fn tree() -> impl Strategy<Value = String> {
        let leaf = (0..ATOMS.len()).prop_map(|i| ATOMS[i].to_owned());
        leaf.prop_recursive(4, 24, 2, |inner| {
            prop_oneof![
                inner.clone().prop_map(|e| format!("not ({e})")),
                (inner.clone(), inner.clone()).prop_map(|(a, b)| format!("({a}) and ({b})")),
                (inner.clone(), inner).prop_map(|(a, b)| format!("({a}) or ({b})")),
            ]
        })
    }

    proptest! {
        // req: API-005 (not, and, or follow boolean algebra whenever their
        // sides evaluate)
        #[test]
        fn boolean_algebra(a in tree(), b in tree()) {
            let v = |src: &str| parse(src).unwrap().matches(&item());
            if let Ok(x) = v(&a) {
                prop_assert_eq!(v(&format!("not ({a})")), Ok(!x));
                if let Ok(y) = v(&b) {
                    prop_assert_eq!(v(&format!("({a}) and ({b})")), Ok(x && y));
                    prop_assert_eq!(v(&format!("({a}) or ({b})")), Ok(x || y));
                }
            }
        }
    }
}

mod limits {
    use super::*;
    use kiyome_bexpr::{
        Filter, MAX_DEPTH, MAX_REGEXES, MAX_TERMS, SMALL_REGEX, compile, parse_limited,
    };
    use serde_json::json;

    /// Runs `f` on a thread with a tokio worker's 2 MiB stack.
    fn on_small_stack(f: impl FnOnce() + Send + 'static) {
        std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(f)
            .unwrap()
            .join()
            .expect("no stack overflow");
    }

    // req: API-005 (a filter nested deeper than MAX_DEPTH is a parse error,
    // not a stack overflow; the deepest allowed one evaluates)
    #[test]
    fn deep_nesting_is_refused() {
        on_small_stack(|| {
            let deepest = format!(
                "{}Name == web{}",
                "(".repeat(MAX_DEPTH),
                ")".repeat(MAX_DEPTH)
            );
            assert_eq!(
                parse(&deepest).unwrap().matches(&json!({"Name": "web"})),
                Ok(true)
            );
            let nots = format!("{}Name == web", "not ".repeat(MAX_DEPTH));
            assert!(parse(&nots).is_ok());
            let siblings = vec!["(not Name == api)"; MAX_DEPTH + 1].join(" and ");
            assert!(
                parse(&siblings).is_ok(),
                "depth is per nesting, not per group"
            );
            for src in [
                format!(
                    "{}Name == web{}",
                    "(".repeat(MAX_DEPTH + 1),
                    ")".repeat(MAX_DEPTH + 1)
                ),
                format!("{}Name == web", "not ".repeat(MAX_DEPTH + 1)),
                format!("{}x", "(".repeat(100_000)),
            ] {
                assert!(
                    matches!(parse(&src), Err(FilterError::Parse { .. })),
                    "{} bytes parsed",
                    src.len()
                );
            }
        });
    }

    fn regex_filter(n: usize) -> String {
        (0..n)
            .map(|i| format!("Name matches \"a{i}\""))
            .collect::<Vec<_>>()
            .join(" or ")
    }

    // req: API-005 (a pattern whose compiled program exceeds 256 KiB is a
    // parse error)
    #[test]
    fn oversized_regex_is_a_parse_error() {
        // Both compile under the regex crate's default 10 MB limit; only
        // the second exceeds 256 KiB.
        assert!(parse("Name matches \"[a-z]{1000}\"").is_ok());
        assert!(matches!(
            parse("Name matches \"[a-z]{5000}\""),
            Err(FilterError::Parse { .. })
        ));
    }

    // req: API-005, ARC-6 (patterns as operators write them pass the small
    // limit, the slow one of a security review does not)
    #[test]
    fn ordinary_regexes_pass_the_small_limit() {
        let names = "billing|checkout|inventory|payments|shipping|search|catalog|frontend|\
                     gateway|identity|session|metrics|logging|scheduler|notifier|recommender|\
                     warehouse|reporting|analytics|support";
        for pattern in [
            r"^web-[0-9]+$",
            r"^(api|web|db)-(prod|staging|dev)-[a-z0-9-]+$",
            r"^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$",
            r"^1\.(2[0-9]|3[0-5])\.\d+$",
            r"^10\.(1[6-9]|2[0-9]|3[01])\.\d{1,3}\.\d{1,3}$",
            r"\b((25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})\.){3}(25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})\b",
            &format!("^({names})$"),
            &format!("(?i)^({names})-(prod|staging)$"),
            "(?i)error|timeout|refused|unreachable|critical",
            "^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$",
            r"^\w+-\d+$",
            r"^\w+-\w+$",
            r"^\w+\.\w+\.\w+\.\w+\.\w+$",
            r"(?i)^[\w-]+\.[\w-]+\.example\.com$",
            r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?(\.[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)*$",
        ] {
            let parsed = limited(pattern);
            assert!(parsed.is_ok(), "{pattern}: {parsed:?}");
        }
        let slow = "[ -~][ -~]{1000}[\x01-\x05]";
        assert!(matches!(limited(slow), Err(FilterError::Parse { .. })));
        assert!(parse(&format!("Name matches `{slow}`")).is_ok());
    }

    /// `Output matches` with `pattern` under [`SMALL_REGEX`]; [`compile`] says the same of it.
    fn limited(pattern: &str) -> Result<Filter, FilterError> {
        let filter = parse_limited(&format!("Output matches `{pattern}`"), SMALL_REGEX);
        match (&filter, compile(pattern, SMALL_REGEX)) {
            (Ok(filter), Ok(regex)) => {
                for text in ["", "a", "é", "55", "a.b-c", "AÉ x\n"] {
                    let matched = filter.matches(&json!({"Output": text}));
                    assert_eq!(matched, Ok(regex.is_match(text.as_bytes())), "{pattern}");
                }
            }
            (
                Err(FilterError::Parse { message, .. }),
                Err(FilterError::Parse { at, message: alone }),
            ) => assert_eq!((0, message), (at, &alone), "{pattern}"),
            (filter, alone) => panic!("{pattern}: {filter:?}, but {alone:?}"),
        }
        filter
    }

    /// Which of the outputs of unsu docs/protocol/http-api.md §9.25 match.
    fn matched(pattern: &str, limited: bool) -> Result<Vec<&'static str>, FilterError> {
        let filter = if limited {
            self::limited(pattern)?
        } else {
            parse(&format!("Output matches `{pattern}`"))?
        };
        let outputs = [
            "a", "_", "5", "é", "\u{663}", " ", "\u{a0}", "\u{b}", "\u{212a}", "k", "éa",
        ];
        Ok(outputs
            .into_iter()
            .filter(|o| filter.matches(&json!({"Output": o})).unwrap())
            .collect())
    }

    // req: API-005 (the table of unsu docs/protocol/http-api.md §9.25 [w13])
    #[test]
    fn limited_expressions_match_as_recorded() {
        let one = [
            "a", "_", "5", "é", "\u{663}", " ", "\u{a0}", "\u{b}", "\u{212a}", "k",
        ];
        let without = |c: &str| -> Vec<_> { one.into_iter().filter(|o| *o != c).collect() };
        let all: Vec<_> = one.into_iter().chain(["éa"]).collect();
        let word = vec!["a", "_", "5", "k"];
        let not_word = vec!["é", "\u{663}", " ", "\u{a0}", "\u{b}", "\u{212a}"];
        for (pattern, want) in [
            (r"^\w$", word.clone()),
            (r"^\W$", not_word.clone()),
            (r"^\d$", vec!["5"]),
            (r"^\D$", without("5")),
            (r"^\s$", vec![" "]),
            (r"^\S$", without(" ")),
            (r"^[\w]$", word),
            (r"^[^\w]$", not_word),
            (r"^[\d_]$", vec!["_", "5"]),
            (r"\ba", vec!["a", "éa"]),
            (r"\Ba", vec![]),
            (r"(?i)^k$", vec!["\u{212a}", "k"]),
            (r"^[[:alpha:]]$", vec!["a", "k"]),
            (r"^\pL$", vec!["a", "é", "\u{212a}", "k"]),
            (r"^.$", one.to_vec()),
            (r"^.{1,64}$", all.clone()),
            (r"^[[]$", vec![]),
            (r"^[a[]$", vec!["a"]),
            (r"\Qa.b\E", vec![]),
            (r"(?P<x>a)", vec!["a", "éa"]),
            (r"(?<x>a)", vec!["a", "éa"]),
            (r"\z", all),
        ] {
            assert_eq!(matched(pattern, true), Ok(want), "{pattern}");
        }
        for pattern in [r"\C", r"\Z", "a("] {
            assert!(matched(pattern, true).is_err(), "{pattern}");
        }
        // `parse` reads them as Unicode still.
        assert_eq!(
            matched(r"^\w$", false),
            Ok(vec!["a", "_", "5", "é", "\u{663}", "\u{212a}", "k"])
        );
        assert!(matched(r"^[a[]$", false).is_err());
    }

    // req: API-005 (the same rules where they meet: by the tables of
    // https://pkg.go.dev/regexp/syntax)
    #[test]
    fn limited_expressions_translate_only_what_they_must() {
        for (pattern, yes, no) in [
            // Negated classes, in negated brackets, and with others.
            (r"^[\W]$", "é", "a"),
            (r"^[^\W]$", "a", "é"),
            (r"^[^\W\d]$", "a", "5"),
            (r"^[\D5]$", "5", ""),
            (r"^[\S ]$", " ", ""),
            (r"^\s$", "\t", "\u{b}"),
            // An escaped backslash is no class, in brackets neither.
            (r"^\\w$", r"\w", "a"),
            (r"^\\\w$", r"\a", r"\w\"),
            (r"^[\\w]$", r"\", "a"),
            (r"^[\\\d]$", "5", "d"),
            // Brackets in brackets, escaped or first.
            (r"^[]\d]$", "]", "a"),
            (r"^[^]\d]$", "a", "]"),
            (r"^[\]\d]$", "]", "a"),
            (r"^\[\d\]$", "[5]", "5"),
            (r"^[[:digit:]_[]$", "[", ":"),
            (r"^[[:^alpha:]]$", "5", "a"),
            (r"^[a[:]$", ":", "b"),
            (r"^[[:]$", "[", "a"),
            (r"^[--[:^digit:][:~]$", "A:", "A"),
            // Dashes, and what other languages have as set operations.
            (r"^[\w-]$", "-", "+"),
            (r"^[\w-.]$", "-", ","),
            (r"^[\d-a]$", "-", "_"),
            (r"^[\d--/]$", ".", ","),
            (r"^[a-z--/]$", ".", ","),
            (r"^[[:alpha:]--/]$", ".", ","),
            (r"^[^\pL--/]$", ",", "."),
            (r"^[+--]$", ",", "."),
            (r"^[--/]$", ".", ","),
            (r"^[a&&b]$", "&", "c"),
            (r"^[a~~b]$", "~", "c"),
            (r"^[!-&]$", "%", "~"),
            (r"^[A-\]]$", "Z", "a"),
            (r"^a&~b$", "a&~b", "a"),
            // Escapes, and what is punctuation in one language only.
            (r"^[\x41-\x{43}\t]$", "B", "x"),
            (r"^\x41\_\ $", "A_ ", "A_"),
            (r"^[\p{Lu}\PL]$", "A", "a"),
            (r"^[\<\#]$", "<", r"\"),
            (r"(?i)^\w$", "\u{17f}", "é"),
            (r"(?i-s:^k)$", "K", "a"),
            // A `{` that begins no repeat.
            (r#"^{"a": \d{2}}$"#, r#"{"a": 55}"#, r#"{"a": 5}"#),
            (r"^a{,2}b{c}$", "a{,2}b{c}", "aab{c}"),
            (r"^a{2$", "a{2", "aa"),
            (r"^a{02}{$", "a{02}{", "aa{"),
            (r"^a{2,}b{1,2}$", "aaab", "ab"),
            (r"^a{1001}$", &"a".repeat(1001), "a"),
            // Literal text, to its end or that of the expression.
            (r"^\Q\d[\E\d$", r"\d[5", "55"),
            (r"^a\Q.b", "a.b", "axb"),
            // Boundaries, and punctuation that is only escaped.
            (r"^é\bk", "ék", "kk"),
            (r"^é\B.$", "éé", "ék"),
            (r"\B|é", "aéb", "a"),
            (r"\B|\W", "aéb", "a"),
            (r"^\<\w\>$", "<a>", "a"),
            // Octal codes, of up to three digits.
            (r"^\1011\0$", "A1\0", "A1"),
            (r"^\12\08$", "\n\08", "\n8"),
            (r"^[\101-\103\0]$", "B", "1"),
            (r"^\351$", "é", "\u{e8}"),
            // A `^` in the name of a property.
            (r"^\p{^L}$", "5", "a"),
            (r"^\P{^Lu}$", "A", "a"),
            (r"^[\p{^L}a]$", "a", "b"),
            (r"^[^\p{^L}]$", "b", "5"),
            // A repeat after flags is one of what is before them.
            (r"^a(?i)*b$", "aaB", "Ab"),
            (r"^(a(?i)+b)$", "aaB", "b"),
            (r"^ab(?i)(?s)*?.$", "a\n", "b"),
            (r"^ab+(?i)?$", "a", "aB"),
            (r"^ab{2}(?i){2,3}c$", "abbbbC", "abbC"),
            (r"^a(?i){2$", "a{2", "aa"),
            (r"^\Qa.\E(?i)*b$", "a..B", "axb"),
            // A flag that comes twice: the last one counts.
            (r"^(?ii)a$", "A", "b"),
            (r"^(?i-i)a$", "a", "A"),
            (r"^(?si-si:a)$", "a", "A"),
            // Two groups of one name, and names that are numbers.
            (r"^(?P<x>a)(?<x>b)(?P<1>c)$", "abc", "ab"),
            (r"^(?P<x>a)*(?P<x>b)?$", "aab", "bb"),
        ] {
            let filter = limited(pattern).unwrap_or_else(|e| panic!("{pattern}: {e}"));
            assert_eq!(
                filter.matches(&json!({"Output": yes})),
                Ok(true),
                "{pattern}"
            );
            assert_eq!(
                filter.matches(&json!({"Output": no})),
                Ok(false),
                "{pattern}"
            );
        }
    }

    // req: API-005 (what Go refuses, or what the translation cannot say)
    #[test]
    fn limited_expressions_refuse_what_is_not_of_go() {
        for pattern in [
            r"[\w",
            r"a\",
            r"[a\",
            "[",
            "[]",
            "[a-",
            r"[z-a\d]",
            r"[\b]",
            r"[\Qa\E]",
            // For the crate a repeat that is not greedy, for Go an optional one.
            r"^\w{2}\Q\E?$",
            r"a+\Q\E\Q\E?",
            // Parentheses that would fit together with those around a `\B`.
            r"a)|(?:\Bb",
            r"\B(a",
            // Flags out of literal text, with which a `#` would begin a comment.
            "(?\\Qx\\E)z#((\n)|(?:\\B",
            "(?i\\Qx\\E)z#((\n)|(?:\\B",
            r"(?\:a)",
            r"(?i<x>a)",
            r"[+-\d]",
            r"[.-\pL]",
            "[[:foo:]]",
            "[[: a:]]",
            "[[:^^alpha:]]",
            "(?x)a b",
            "(?i-u:a)",
            "(?R)a",
            r"\u0041",
            r"\é",
            r"\x{41",
            r"[\x4]",
            r"\x4",
            r"\p{L",
            r"\E",
            // One digit but 0 is no octal code.
            r"\1",
            r"\18",
            r"\8",
            r"[\1]",
            r"\p{^^L}",
            r"\p{^}",
            r"\p{a{^L}",
            r"\p^L",
            // Flags with nothing before them to repeat, and a repeat of a repeat.
            "(?i)*",
            "a|(?i)*",
            "((?i)*)",
            "a(?i)**",
            "(?i-)a",
            "(?i--i)a",
            "(?-i-i)a",
            "(?P<x>*)",
            "(?P<>a)",
            "(?P<x",
            "(?P<x>a",
            // The `?` after a name begins no other group, and what is no name for Go is none.
            "(?P<x>?:a)",
            "(?<x>?x)a",
            "(?P<x>?P<n>a)",
            "(?P<x>(?i)?:a)",
            r"(?P<x>\Q\E?:a)",
            "(?P<a.b>x)",
            "(?P<a[>b])",
            // Go takes these (`parse_limited`).
            "(?)a",
            r"a(?i)\Q\E*",
            "a(?i)*(?i)*",
        ] {
            assert!(matched(pattern, true).is_err(), "{pattern}");
        }
    }

    // req: API-005 (every class of one to five of these parts; Go's answers
    // are from data/go_classes.go)
    #[test]
    fn limited_classes_match_as_in_go() {
        const PARTS: [&str; 9] = ["a", "z", "-", "[", "]", "^", "&", r"\d", "+"];
        const PROBES: &str = r"&'+,-.5[\]^_abz";
        let mut answers = include_bytes!("data/go_classes.bin").chunks_exact(2);
        let probes: Vec<_> = PROBES
            .chars()
            .map(|c| json!({"Output": c.to_string()}))
            .collect();
        let mut wrong = Vec::new();
        let mut bodies = vec![String::new()];
        for _ in 0..5 {
            bodies = bodies
                .iter()
                .flat_map(|body| PARTS.map(|part| format!("{body}{part}")))
                .collect();
            for body in &bodies {
                let answer = answers.next().unwrap();
                let bits = u16::from_le_bytes([answer[0], answer[1]]);
                let go: Option<String> = (bits != 0).then(|| {
                    let probe = PROBES.chars().enumerate();
                    probe
                        .filter(|(i, _)| bits & (1 << i) != 0)
                        .map(|(_, c)| c)
                        .collect()
                });
                let filter = parse_limited(&format!("Output matches `[{body}]`"), SMALL_REGEX);
                let here: Option<String> = filter.ok().map(|filter| {
                    let probe = PROBES.chars().zip(&probes);
                    probe
                        .filter(|(_, item)| filter.matches(item).unwrap())
                        .map(|(c, _)| c)
                        .collect()
                });
                // `[a]++` is a known difference.
                if here != go && !(go.is_none() && body.contains("++")) {
                    wrong.push(format!("[{body}] matches {here:?}, in Go {go:?}"));
                }
            }
        }
        assert!(answers.next().is_none());
        assert!(
            wrong.is_empty(),
            "{} wrong: {:#?}",
            wrong.len(),
            &wrong[..wrong.len().min(20)]
        );
    }

    // req: API-005 (`\B` in every place of a pattern: `is_match` of the crate alone can miss a
    // match in text that is not ASCII, its `find` does not)
    #[test]
    fn a_non_boundary_matches_as_find_says() {
        let texts = [
            "", "a", "é", "aé", "éa", "aéb", "éé", "a b", " é ", "a\né", "aa", "AÉ", "€x", "x€",
        ];
        for pattern in [
            r"\B",
            r"\B|é",
            r"é|\B",
            r"\B|[^\w]",
            r"a|b\B",
            r"\Ba|x",
            r"(?i)é\B",
            r"(?i)a|\Bé",
            r"(?s)a.é\B|b",
            r"\B$",
            r"\Aé\B|b",
            r"(?m)^\B|a$",
            r"a\B\z",
            r"(?P<x>\B)(?P<y>é)(b)",
            r"(?:\B|a)*é",
            r"[^x]*x|\B",
            r"\B{2}",
        ] {
            let filter = limited(pattern).unwrap_or_else(|e| panic!("{pattern}: {e}"));
            let re = regex::Regex::new(
                &pattern
                    .replace(r"\B", r"(?-u:\B)")
                    .replace(r"[^\w]", "[^0-9A-Za-z_]"),
            )
            .unwrap();
            for text in texts {
                assert_eq!(
                    filter.matches(&json!({"Output": text})),
                    Ok(re.find(text).is_some()),
                    "{pattern} on {text:?}"
                );
            }
        }
    }

    // req: API-005, ARC-6 (16 times the text takes some 16 times as long, not 256 times, also when
    // the first empty match inside a character is at the end)
    #[test]
    fn a_search_takes_linear_time() {
        let limited = |pattern: &str| limited(pattern).unwrap();
        let unlimited = |pattern: &str| parse(&format!("Output matches `{pattern}`")).unwrap();
        for (pattern, filter) in [
            (r"\B", limited(r"\B")),
            (r"[^x]*x|\B", limited(r"[^x]*x|\B")),
            (r"[^x]*x|\B", unlimited(r"[^x]*x|\B")),
            (r"[^x]*x|(?-u:\B)", unlimited(r"[^x]*x|(?-u:\B)")),
            (r"(?-u:\B)", unlimited(r"(?-u:\B)")),
            (
                r"(?-u:\b{start-half}\b{end-half})",
                unlimited(r"(?-u:\b{start-half}\b{end-half})"),
            ),
        ] {
            for (unit, end) in [("aé", ""), ("a ", "aé"), ("a", "é")] {
                let time = |bytes: usize| {
                    let text = unit.repeat(bytes / unit.len()) + end;
                    let item = json!({"Output": text});
                    (0..25)
                        .map(|_| {
                            let start = std::time::Instant::now();
                            filter.matches(&item).unwrap();
                            start.elapsed()
                        })
                        .min()
                        .unwrap()
                };
                let (short, long) = (time(1 << 10), time(16 << 10));
                assert!(
                    long < 64 * short,
                    "{pattern} on {unit}…{end}: {short:?}, {long:?}"
                );
            }
        }
    }

    // req: API-005, ARC-6 (what takes the crate seconds before it knows a size is refused first,
    // counted over the whole filter)
    #[test]
    fn regexes_that_take_long_to_compile_are_refused() {
        // Each unit, and how many of it a filter may have; `{0}` keeps the compiled size small.
        for (unit, most) in [
            (r"\p{Any}", 15),
            (r"\PL", 15),
            // For `\p` and for the brackets.
            (r"[a\p{Any}]", 7),
            (r"\p{^L}", 15),
            (r"[a\P{^Any}]", 7),
            (r"\PL(?i)+", 15),
            (r"[\D]", 15),
            ("[[:^alpha:]]", 15),
            ("[!-\u{10ffff}]", 15),
            (r"[!-\x{ffff}]", 60),
            ("[ -\u{fff}]", 700),
            // No set, but many bytes.
            ("(?:a?b)", 2300),
        ] {
            let parsed = |n| limited(&format!("(?i)(?:{}){{0}}", unit.repeat(n)));
            assert!(parsed(most).is_ok(), "{unit}: {:?}", parsed(most));
            let err = parsed(most * 5 / 4 + 1).unwrap_err().to_string();
            assert!(err.contains("too many wide classes"), "{unit}: {err}");
        }
        // With the flag `x` the crate would read one range over all, from the blank on.
        let hidden = "[! - \u{10ffff}]".repeat(1500);
        assert!(limited(&format!("(?P<a>?xi)(?:{hidden}){{0}}")).is_err());
        // Once for equal patterns, and together for others.
        let terms = |f: fn(usize) -> String| {
            let terms: Vec<_> = (0..16)
                .map(|i| format!("Name matches `(?i){}`", f(i)))
                .collect();
            parse_limited(&terms.join(" or "), SMALL_REGEX)
        };
        assert!(terms(|_| r"[\pL-]".into()).is_ok());
        assert!(terms(|i| format!(r"{i}[\pL-]")).is_err());
        assert!(terms(|i| format!(r"^{i}[^.]+[а-яё][a-zà-ÿ]web")).is_ok());
        assert!(terms(|i| format!(r"^\pL{{{i}}}$")).is_err());
        assert!(
            parse_limited(
                r"Name matches `(?i)web` or Name matches `^\pL+$` or Name matches `^[\pL\d-]+$`",
                SMALL_REGEX
            )
            .is_ok()
        );
        // `parse` has no such limit.
        assert!(
            parse(&format!(
                "Name matches `(?:{}){{0}}`",
                r"\p{Any}".repeat(20)
            ))
            .is_ok()
        );
    }

    // req: API-005 (at most MAX_REGEXES distinct patterns per filter)
    #[test]
    fn distinct_regex_count_is_capped() {
        assert!(parse(&regex_filter(MAX_REGEXES)).is_ok());
        let err = parse(&regex_filter(MAX_REGEXES + 1)).unwrap_err();
        assert!(matches!(err, FilterError::Parse { .. }));
        assert!(err.to_string().contains(&MAX_REGEXES.to_string()), "{err}");
    }

    // req: API-005 (a repeated pattern does not count again)
    #[test]
    fn repeated_regex_does_not_count_twice() {
        let src = vec!["Name matches \"a\""; 20].join(" or ");
        assert!(parse(&src).is_ok());
    }

    // req: API-005, ARC-6 (the caller can end the evaluation of one item
    // before each term; what is wrong with a term before that is still told)
    #[test]
    fn an_evaluation_ends_when_the_caller_says_so() {
        // What comes of it when `terms` distinct matches may start, and how
        // often the caller was asked.
        let run = |src: &str, terms: usize| {
            let item = json!({"Name": "web", "Priority": 5});
            let mut asked = 0;
            let matched = parse(src).unwrap().matches_while(&item, || {
                asked += 1;
                asked <= terms
            });
            (matched, asked)
        };
        let src = "Name == web or (Name == a and Name == web) or Name matches b";
        assert_eq!(run(src, 0), (Ok(None), 1));
        assert_eq!(run(src, 2), (Ok(None), 3));
        assert_eq!(run(src, 3), (Ok(Some(true)), 3));
        let wrong = "Name == web and Priority == a";
        assert_eq!(run(wrong, 1), (Ok(None), 2));
        assert!(matches!(run(wrong, 2), (Err(FilterError::Eval { .. }), 2)));
    }

    // req: API-005 (a filter of more than MAX_TERMS matches is a parse
    // error; the longest allowed chain evaluates and drops on a small stack)
    #[test]
    fn long_chains_are_refused() {
        on_small_stack(|| {
            let chain = |n: usize, op: &str| vec!["Name == web"; n].join(&format!(" {op} "));
            let item = json!({"Name": "web"});
            assert_eq!(
                parse(&chain(MAX_TERMS, "and")).unwrap().matches(&item),
                Ok(true)
            );
            assert_eq!(
                parse(&chain(MAX_TERMS, "or")).unwrap().matches(&item),
                Ok(true)
            );
            for src in [chain(MAX_TERMS + 1, "and"), chain(20_000, "or")] {
                assert!(matches!(parse(&src), Err(FilterError::Parse { .. })));
            }
        });
    }
}

mod known_fields {
    use kiyome_bexpr::{FilterError, fields_of, parse};
    use serde_json::json;

    #[derive(serde::Deserialize)]
    #[allow(dead_code)]
    struct Sample {
        #[serde(rename = "ID")]
        id: String,
        #[serde(rename = "NextEval")]
        next: Option<String>,
    }

    // req: API-005 (a type's known fields are its wire keys, omitempty
    // ones included)
    #[test]
    fn fields_of_names_every_wire_key() {
        let f = fields_of::<Sample>();
        assert!(f.contains(&"ID") && f.contains(&"NextEval"));
        assert!(!f.contains(&"id"), "wire keys, not field names");
        assert!(fields_of::<String>().is_empty(), "no struct, no fields");
    }

    // req: API-003 (a selector whose first part the type does not know is
    // FilterError::UnknownField with the selector; a known one left out of
    // the item has no value; nested parts are not checked; plan Q132)
    #[test]
    fn an_unknown_first_part_is_an_error() {
        let fields: &'static [&'static str] = &["Name", "Meta", "Gone"];
        let item = json!({"Name": "web", "Meta": {"a": "b"}});
        let known = |src: &str| parse(src).unwrap().with_fields(fields).matches(&item);
        assert_eq!(
            known("Bogus == 1"),
            Err(FilterError::UnknownField(vec!["Bogus".to_owned()]))
        );
        assert_eq!(
            known("Bogus.x is empty"),
            Err(FilterError::UnknownField(vec![
                "Bogus".to_owned(),
                "x".to_owned()
            ]))
        );
        assert_eq!(
            known("Name == web or not (Nope == 1)"),
            Err(FilterError::UnknownField(vec!["Nope".to_owned()])),
            "both sides are evaluated"
        );
        assert_eq!(known("Gone == \"\""), Ok(false), "known, left out");
        assert_eq!(known("Gone is empty"), Ok(true));
        assert_eq!(known("Meta.zz is empty"), Ok(true), "nested: no value");
        assert_eq!(known("Name == web"), Ok(true));
        // Without fields every selector is known.
        assert_eq!(parse("Bogus == 1").unwrap().matches(&item), Ok(false));
        assert_eq!(
            FilterError::UnknownField(vec!["A".to_owned(), "b".to_owned()]).to_string(),
            "A/b: unknown field A"
        );
    }
}
