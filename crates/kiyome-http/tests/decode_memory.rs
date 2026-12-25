//! What a decoded body holds in memory (ARC-6). Its own test binary, so `dhat` can be the global
//! allocator.

#![allow(clippy::unwrap_used)] // test-only

use kiyome_http::gojson::{MAX_DEPTH, decode_limited};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// The most memory held while `body` is decoded under a limit of `values`.
fn peak(body: &[u8], values: usize) -> usize {
    let _profiler = dhat::Profiler::builder().testing().build();
    let _ = decode_limited(body, values);
    dhat::HeapStats::get().max_bytes
}

// req: ARC-6 (the figures in the docs of `decode` and `decode_limited`)
#[test]
fn memory_is_bounded_by_the_body_and_by_the_values() {
    const VALUES: usize = 10_000;
    let nested = |open: &str, close: &str| {
        let levels = MAX_DEPTH - 1;
        format!("{}0{}", open.repeat(levels), close.repeat(levels))
    };
    let (mut by_body, mut by_value) = (0, 0);
    for unit in [
        "0".to_owned(),
        "[]".to_owned(),
        "[0]".to_owned(),
        r#"{"":0}"#.to_owned(),
        nested("[", "]"),
        nested(r#"{"":"#, "}"),
        format!("\"{}\"", "x".repeat(1000)),
        format!("\"{}\"", r"\u0800".repeat(1000)),
        format!("\"{}\"", "x".repeat((1 << 16) + 1)),
    ] {
        // One more than a power of two: the outer list has just doubled.
        let count = (1 << 16 >> unit.len().ilog2()) + 1;
        let body = format!("[{}]", vec![unit.as_str(); count].join(","));
        let body = body.as_bytes();
        let whole = peak(body, usize::MAX);
        assert!(whole <= 64 * body.len(), "{unit:.9}: {whole}");
        by_body = by_body.max(whole / body.len());
        let limited = peak(body, VALUES);
        assert!(
            limited <= 224 * VALUES + 9 * body.len(),
            "{unit:.9}: {limited}"
        );
        by_value = by_value.max(limited / VALUES);
    }
    assert!(by_body >= 60 && by_value >= 200, "{by_body} {by_value}");

    // The share of the texts: one that is not UTF-8 is the worst. `dhat` does
    // not count the copy while a buffer grows. In the same test, since all
    // tests of a process share it.
    let mut most = 0;
    for len in [1 << 16, (1 << 16) + 1, 100_000] {
        for byte in [b'x', 0xff] {
            let mut body = vec![byte; len + 2];
            body[0] = b'"';
            body[len + 1] = b'"';
            let whole = peak(&body, 1);
            assert!(whole <= 9 * body.len(), "{len} {byte}: {whole}");
            most = most.max(whole / body.len());
        }
    }
    assert!(most >= 7, "{most}");
}
