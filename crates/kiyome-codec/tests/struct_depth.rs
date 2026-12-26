//! `Options::max_struct_depth`: a bound on structs inside each other, for requests that nest a
//! type which contains itself (ARC-6).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test-only

use std::collections::BTreeMap;

use kiyome_codec::{Error, Options, Value, from_slice_partial_with, from_slice_with, to_vec};
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Node {
    child: Option<Box<Node>>,
    list: Vec<Node>,
    map: BTreeMap<String, Vec<Option<Node>>>,
    free: Option<Value>,
}

fn limit(n: usize) -> Options {
    let mut opts = Options::default();
    opts.max_struct_depth = Some(n);
    opts
}

/// `n` nodes inside each other, by way of each of the fields in turn.
fn nested(n: usize) -> Node {
    (1..n).fold(Node::default(), |inner, i| match i % 3 {
        0 => Node {
            child: Some(Box::new(inner)),
            ..Node::default()
        },
        1 => Node {
            list: vec![inner],
            ..Node::default()
        },
        _ => Node {
            map: BTreeMap::from([("k".to_owned(), vec![None, Some(inner)])]),
            ..Node::default()
        },
    })
}

// req: ARC-6 (maps, lists and options between two structs neither count nor reset the count)
#[test]
fn structs_nest_up_to_the_limit() {
    for n in 1..12 {
        let node = nested(n);
        let bytes = to_vec(&node).unwrap();
        assert_eq!(from_slice_with::<Node>(&bytes, limit(n)).unwrap(), node);
        assert_eq!(
            from_slice_with::<Node>(&bytes, limit(n - 1)).unwrap_err(),
            Error::StructDepth(n - 1)
        );
        assert_eq!(
            from_slice_partial_with::<Node>(&bytes, limit(n - 1)).unwrap_err(),
            Error::StructDepth(n - 1)
        );
        // No limit is the default, also of Consul's rules.
        for opts in [Options::default(), Options::consul()] {
            assert_eq!(from_slice_with::<Node>(&bytes, opts).unwrap(), node);
        }
    }
}

// req: ARC-6
#[test]
fn siblings_do_not_add_up() {
    let node = Node {
        list: (0..1000).map(|_| nested(2)).collect(),
        child: Some(Box::new(nested(2))),
        ..Node::default()
    };
    let bytes = to_vec(&node).unwrap();
    assert_eq!(from_slice_with::<Node>(&bytes, limit(3)).unwrap(), node);
}

// req: ARC-6 (free values may still nest deeper)
#[test]
fn values_that_are_no_structs_do_not_count() {
    // 200 levels.
    let free = (0..100).fold(Value::Uint(1), |inner, _| {
        Value::Map(vec![(Value::str("k"), Value::Array(vec![inner]))])
    });
    let node = Node {
        free: Some(free),
        ..Node::default()
    };
    let bytes = to_vec(&node).unwrap();
    assert_eq!(from_slice_with::<Node>(&bytes, limit(1)).unwrap(), node);
}

// req: ARC-6 (nothing of the struct that is one too many is read)
#[test]
fn the_error_comes_before_the_inner_struct() {
    // An inner struct that is cut, and one that is none.
    for (inner, own) in [
        (&[0x81][..], Error::Truncated),
        (&[0xc1][..], Error::InvalidTag(0xc1)),
    ] {
        let bytes = [&[0x81, 0xa5][..], b"child", inner].concat();
        let error = |n| from_slice_with::<Node>(&bytes, limit(n)).unwrap_err();
        assert_eq!(error(1), Error::StructDepth(1));
        assert_eq!(error(2), own);
    }
    assert_eq!(
        from_slice_with::<Node>(&[], limit(0)).unwrap_err(),
        Error::StructDepth(0)
    );
    assert_eq!(
        Error::StructDepth(3).to_string(),
        "more than 3 structs inside each other"
    );
}
