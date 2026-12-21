//! `state.bin` framing against the Consul 2.1.1 capture (SNAP-001).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only

use std::collections::BTreeMap;

use kiyome_snapshot::{Records, StateBin, StateBinError, read_archive};

fn fixture_state() -> Vec<u8> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/snapshot.snap");
    read_archive(std::fs::read(path).unwrap().as_slice())
        .unwrap()
        .state_bin
}

/// `Stats` of `consul snapshot inspect`: label to count.
fn inspect_counts() -> BTreeMap<String, u64> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/inspect.json");
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    v["Stats"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["Name"].as_str().unwrap().to_owned(),
                s["Count"].as_u64().unwrap(),
            )
        })
        .collect()
}

/// The label `inspect` prints per type ID seen in the capture (unsu
/// `docs/protocol/snapshot.md` §5).
fn label(kind: u8) -> &'static str {
    match kind {
        0 => "Register",
        2 => "KVS",
        3 => "Session",
        5 => "Tombstone",
        6 => "CoordinateBatchUpdate",
        7 => "PreparedQuery",
        9 => "Autopilot",
        13 => "ConnectCA",
        14 => "ConnectCAProviderState",
        15 => "ConnectCAConfig",
        16 => "Index",
        29 => "ChunkingState",
        30 => "FederationState",
        31 => "SystemMetadata",
        k => panic!("unexpected type {k}"),
    }
}

// req: SNAP-001
#[test]
fn state_bin_splits_consul_records() {
    let state = fixture_state();
    let (last_index, records) = StateBin::parse(&state).unwrap();
    assert_eq!(last_index, 55);

    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut total = 0_u64;
    let mut rebuilt = Vec::new();
    StateBin::write_header(&mut rebuilt, last_index).unwrap();
    for r in records {
        let r = r.unwrap();
        *counts.entry(label(r.kind).to_owned()).or_default() += 1;
        total += 1;
        StateBin::write_record(&mut rebuilt, r.kind, r.raw);
    }
    assert_eq!(total, inspect_counts().values().sum::<u64>());
    assert_eq!(counts, inspect_counts());
    // Header and records re-frame to the same bytes.
    assert_eq!(rebuilt, state);
}

// req: SNAP-001
#[test]
fn header_and_record_errors() {
    // Not a map.
    assert!(matches!(
        StateBin::parse(&[0x01]).err().unwrap(),
        StateBinError::Header(_)
    ));
    assert!(StateBin::parse(&[]).is_err());
    // Nomad's empty-map header is not Consul's.
    assert!(StateBin::parse(&[0x80]).is_err());

    // A record whose value is cut: reported with its offset, then the end.
    let mut bytes = Vec::new();
    StateBin::write_header(&mut bytes, 1).unwrap();
    let at = bytes.len();
    StateBin::write_record(&mut bytes, 2, &[0xa5, b'a']);
    let (_, mut records) = StateBin::parse(&bytes).unwrap();
    let e = records.next().unwrap().unwrap_err();
    assert!(matches!(e, StateBinError::Record { offset, .. } if offset == at));
    assert!(e.to_string().contains("record at offset"));
    assert!(records.next().is_none());

    // A header alone has no records.
    let mut bytes = Vec::new();
    StateBin::write_header(&mut bytes, 9).unwrap();
    let (last, mut records) = StateBin::parse(&bytes).unwrap();
    assert_eq!(last, 9);
    assert!(records.next().is_none());
}

// req: SNAP-001
#[test]
fn partial_trailing_records_error_at_their_offset() {
    let mut bytes = Vec::new();
    StateBin::write_header(&mut bytes, 1).unwrap();
    // A lone kind byte with no value.
    let lone = bytes.len();
    bytes.push(2);
    let (_, mut records) = StateBin::parse(&bytes).unwrap();
    let e = records.next().unwrap().unwrap_err();
    assert!(matches!(e, StateBinError::Record { offset, .. } if offset == lone));
    assert!(records.next().is_none());

    // A whole record, then a cut one.
    let mut bytes = Vec::new();
    StateBin::write_header(&mut bytes, 1).unwrap();
    StateBin::write_record(&mut bytes, 2, &[0x01]);
    let cut = bytes.len();
    StateBin::write_record(&mut bytes, 3, &[0xa5, b'a']);
    let (_, mut records) = StateBin::parse(&bytes).unwrap();
    assert_eq!(records.next().unwrap().unwrap().kind, 2);
    let e = records.next().unwrap().unwrap_err();
    assert!(matches!(e, StateBinError::Record { offset, .. } if offset == cut));
    assert!(records.next().is_none());
}

// req: SNAP-001
#[test]
fn deep_nesting_is_an_error_not_a_stack_overflow() {
    let mut bytes = Vec::new();
    StateBin::write_header(&mut bytes, 1).unwrap();
    bytes.push(2);
    bytes.extend(std::iter::repeat_n(0x91, 300)); // 300 nested one-element arrays
    bytes.push(0x01);
    let (_, mut records) = StateBin::parse(&bytes).unwrap();
    let e = records.next().unwrap().unwrap_err();
    assert!(matches!(
        e,
        StateBinError::Record {
            source: kiyome_codec::Error::TooDeep(256),
            ..
        }
    ));
}

// req: SNAP-001
#[test]
fn start_past_the_end_is_empty() {
    assert!(Records::new(&[1, 2], 9).next().is_none());
}
