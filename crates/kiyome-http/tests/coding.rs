//! `Accept-Encoding` and the encoded bodies.

#![allow(clippy::unwrap_used)] // test-only

use std::io::Read as _;

use kiyome_http::{Coding, negotiate};

// req: API-008 (a tie prefers gzip; parameters with spaces; a malformed q refuses the coding;
// `*`, upper case and unknown codings are ignored)
#[test]
fn accept_encoding_forms() {
    for (accept, want) in [
        ("gzip", Some("gzip")),
        ("deflate", Some("deflate")),
        ("deflate, gzip;q=0.5", Some("deflate")),
        ("gzip;q=0", None),
        ("*", None),
        ("GZIP", None),
        ("gzip, deflate", Some("gzip")),
        ("deflate, gzip", Some("gzip")),
        ("gzip ; q=0.5, deflate;q=0.4", Some("gzip")),
        ("gzip;q=x", None),
        ("gzip;q=0.0", None),
        ("br, zstd", None),
        ("", None),
        ("deflate;q=1.0, gzip;q=0.9", Some("deflate")),
        ("gzip;q=1.000", Some("gzip")),
        ("gzip;q=1.5", None),
        ("gzip;q=0.0001", None),
        ("gzip;q=10", None),
        ("gzip;q=.5", None),
        ("gzip;q=0.a", None),
        ("gzip;level=1", Some("gzip")),
        ("gzip;Q=0", None),
        ("gzip;q=+.5", None),
        ("gzip;Q=0.1, deflate", Some("deflate")),
        ("br,deflate", Some("deflate")),
    ] {
        assert_eq!(negotiate(accept).map(Coding::name), want, "{accept:?}");
    }
}

fn gunzip(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut d = flate2::read::GzDecoder::new(bytes);
    d.read_to_end(&mut out).unwrap();
    out
}

fn inflate_raw(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut d = flate2::read::DeflateDecoder::new(bytes);
    d.read_to_end(&mut out).unwrap();
    out
}

// req: API-008
#[test]
fn encoded_bodies_decode_to_themselves() {
    let body = vec![b'x'; 10_000];
    let gz = Coding::Gzip.encode(&body).unwrap();
    assert_eq!(gunzip(&gz), body);
    let raw = Coding::Deflate.encode(&body).unwrap(); // RFC 1951, no zlib header
    assert_eq!(inflate_raw(&raw), body);
    assert!(gz.len() < 100 && raw.len() < 100);
}
