//! Golden corpus: every msgpack message captured from Nomad 2.0.7
//! (`fixtures/wire/rpc`) decodes and re-encodes byte-identically.
//!
//! The yamux and RPC stream splitting here is test scaffolding following
//! `docs/protocol/rpc.md` §1–§2; the production framing lives in the product's RPC crate.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use kiyome_codec::{Error, Value, from_slice_partial, to_vec};

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/wire/rpc")
}

/// Splits one direction of a yamux session into per-stream payload bytes.
fn yamux(
    mut buf: &[u8],
    streams: &mut BTreeMap<(u32, bool), Vec<u8>>,
    opener: &mut BTreeMap<u32, bool>,
    c2s: bool,
) {
    while !buf.is_empty() {
        let (header, rest) = buf.split_at(12);
        assert_eq!(header[0], 0, "yamux version");
        let kind = header[1];
        let flags = u16::from_be_bytes([header[2], header[3]]);
        let id = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        let len = u32::from_be_bytes([header[8], header[9], header[10], header[11]]) as usize;
        if flags & 1 != 0 && id != 0 {
            opener.entry(id).or_insert(c2s);
        }
        buf = rest;
        if kind == 0 {
            let (payload, rest) = buf.split_at(len);
            streams
                .entry((id, c2s))
                .or_default()
                .extend_from_slice(payload);
            buf = rest;
        }
    }
}

/// Every msgpack message in the corpus, with a label.
fn messages() -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for version in std::fs::read_dir(corpus_dir()).unwrap() {
        let dir = version.unwrap().path();
        // Consul has no stream-type byte, so this Nomad splitter does not apply;
        // its capture is round-tripped in kiyome-testkit's wire tests.
        if dir
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("consul-")
        {
            continue;
        }
        for entry in std::fs::read_dir(dir.join("conns")).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|e| e != "c2s") {
                continue;
            }
            let c2s = std::fs::read(&path).unwrap();
            let s2c = std::fs::read(path.with_extension("s2c")).unwrap();
            let (streams, opener) = {
                let mut streams = BTreeMap::new();
                let mut opener = BTreeMap::new();
                // The client's first byte is the connection preamble.
                yamux(&c2s[1..], &mut streams, &mut opener, true);
                yamux(&s2c, &mut streams, &mut opener, false);
                (streams, opener)
            };
            for ((id, c2s), data) in streams {
                // The stream opener's first byte is the stream RPC type.
                let mut body = if opener.get(&id) == Some(&c2s) {
                    &data[1..]
                } else {
                    &data[..]
                };
                let mut index = 0;
                while !body.is_empty() {
                    let (_, used) = from_slice_partial::<Value>(body)
                        .unwrap_or_else(|e| panic!("{} stream {id} #{index}: {e}", path.display()));
                    out.push((
                        format!("{} stream {id} c2s={c2s} #{index}", path.display()),
                        body[..used].to_vec(),
                    ));
                    body = &body[used..];
                    index += 1;
                }
            }
        }
        // Snapshot: gzip'd tar; state.bin is a header value then [type][value] records.
        let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(
            std::fs::File::open(dir.join("snapshot.snap")).unwrap(),
        ));
        for entry in tar.entries().unwrap() {
            let mut entry = entry.unwrap();
            if entry.path().unwrap().to_str() != Some("state.bin") {
                continue;
            }
            let mut state = Vec::new();
            entry.read_to_end(&mut state).unwrap();
            let (_, used) = from_slice_partial::<Value>(&state).unwrap();
            out.push(("snapshot header".into(), state[..used].to_vec()));
            let mut rest = &state[used..];
            while let Some((&kind, record)) = rest.split_first() {
                let (_, used) = from_slice_partial::<Value>(record).unwrap();
                out.push((
                    format!("snapshot record type {kind}"),
                    record[..used].to_vec(),
                ));
                rest = &record[used..];
            }
        }
    }
    out
}

// req: WIRE-007, SNAP-001
#[test]
fn every_captured_message_round_trips_byte_identically() {
    let messages = messages();
    assert!(messages.len() >= 161, "corpus shrank: {}", messages.len());
    let failures: Vec<&String> = messages
        .iter()
        .filter(|(_, bytes)| {
            let value: Value = kiyome_codec::from_slice(bytes).unwrap();
            to_vec(&value).unwrap() != *bytes
        })
        .map(|(label, _)| label)
        .collect();
    assert!(
        failures.is_empty(),
        "{} of {} differ: {failures:#?}",
        failures.len(),
        messages.len()
    );
}

#[test]
fn truncated_messages_report_truncation() {
    for (label, bytes) in messages().iter().take(40) {
        for cut in [1, bytes.len() / 2, bytes.len() - 1] {
            if cut == 0 || cut >= bytes.len() {
                continue;
            }
            assert_eq!(
                from_slice_partial::<Value>(&bytes[..cut]).unwrap_err(),
                Error::Truncated,
                "{label} cut at {cut}"
            );
        }
    }
}
