//! The Serf wire against the Consul 2.1.1 captures (unsu `docs/protocol/gossip.md` §4, §12;
//! `tests/data/consul-2.1.1/README.md`): Lamport clocks, messages, filters and tags. Expected
//! field values are those of the capture's `serf-summary.txt` and gossip.md §12.4–§12.5.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only crate

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use kiyome_gossip::Limits;
use kiyome_gossip::internals::decode_push_pull;
use kiyome_gossip::internals::frame::Framing;
use kiyome_gossip::internals::serf::{
    EventEntry, EventSlot, Filter, JoinIntent, LamportClock, LeaveIntent, MemberRecord, Query,
    QueryResponse, RelayAddr, RelayHeader, SerfLimits, SerfMsg, SerfPushPull, SerfWireError,
    TagsError, UserEvent, decode_filter, decode_serf, decode_state, decode_tags, encode_filter,
    encode_serf, encode_tags,
};
use kiyome_gossip::internals::wire::{Msg, decode};
use proptest::prelude::*;

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn data(name: &str) -> String {
    let path = format!(
        "{}/tests/data/consul-2.1.1/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(path).unwrap()
}

/// The leaf messages of every datagram the probe received (serf-datagrams.jsonl, opened hex),
/// in capture order. Each must open and decode.
static RX: LazyLock<Vec<Msg>> = LazyLock::new(|| {
    let framing = Framing::new();
    let mut out = Vec::new();
    for line in data("serf-datagrams.jsonl").lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        if v["dir"] != "rx" {
            continue;
        }
        let packet = unhex(v["plain"].as_str().unwrap());
        for leaf in framing.open_packet(&packet).unwrap() {
            out.push(decode(&leaf).unwrap());
        }
    }
    out
});

/// The Serf message bytes (`[type][body]`) of every received `user` message.
fn serf_rx() -> impl Iterator<Item = &'static [u8]> {
    RX.iter().filter_map(|m| match m {
        Msg::User(b) => Some(b.as_slice()),
        _ => None,
    })
}

/// The first received Serf message that `pick` accepts, with its bytes.
fn first(pick: impl Fn(&SerfMsg) -> bool) -> (SerfMsg, Vec<u8>) {
    serf_rx()
        .map(|b| (decode_serf(b).unwrap(), b.to_vec()))
        .find(|(m, _)| pick(m))
        .unwrap()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// `a<len> <key>` of a fixstr key.
fn key(k: &str) -> Vec<u8> {
    let mut out = vec![0xa0 | u8::try_from(k.len()).unwrap()];
    out.extend_from_slice(k.as_bytes());
    out
}

fn clock_at(t: u64) -> LamportClock {
    let mut c = LamportClock::new();
    if t > 0 {
        c.witness(t - 1);
    }
    assert_eq!(c.time(), t);
    c
}

// req: WIRE-002
#[test]
fn witness_follows_section_12_3() {
    let mut c = clock_at(5);
    c.witness(3);
    assert_eq!(c.time(), 5);
    c.witness(5);
    assert_eq!(c.time(), 6);
    c.witness(9);
    assert_eq!(c.time(), 10);
    assert_eq!(c.increment(), 11);
    assert_eq!(c.time(), 11);
}

// req: WIRE-002
#[test]
fn three_clocks_are_independent() {
    // gossip.md §12.3: members, events and queries, each from 0.
    let (mut members, mut events, queries) = (
        LamportClock::new(),
        LamportClock::new(),
        LamportClock::new(),
    );
    assert_eq!(members.increment(), 1);
    events.witness(41);
    assert_eq!((members.time(), events.time(), queries.time()), (1, 42, 0));
}

proptest! {
    // req: WIRE-002
    #[test]
    fn witness_never_lowers_the_clock(start in 0..u64::MAX - 1, v in 0..u64::MAX - 1) {
        // Below u64::MAX - 1: the witness of u64::MAX wraps (ruling M4b-Q12).
        let mut c = clock_at(start);
        c.witness(v);
        prop_assert!(c.time() >= start);
        prop_assert!(c.time() > v);
    }

    // req: WIRE-002
    #[test]
    fn increment_after_witness_exceeds_the_witnessed_value(v in 0..u64::MAX - 1) {
        let mut c = LamportClock::new();
        c.witness(v);
        prop_assert!(c.increment() > v);
    }

    // req: WIRE-002
    #[test]
    fn witness_near_u64_max_never_panics(start in u64::MAX - 4..=u64::MAX, v in u64::MAX - 4..=u64::MAX) {
        // ruling: M4b-Q12 — wraps as Go's uint64; only the absence of a panic is asserted.
        let mut c = clock_at(start);
        c.witness(v);
        c.increment();
        c.witness(u64::MAX);
        c.increment();
    }

    // req: ARC-6
    #[test]
    fn arbitrary_bytes_never_panic_in_decode_serf(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = decode_serf(&bytes);
        let _ = decode_state(&[&[2][..], &bytes].concat(), &SerfLimits::default());
        let _ = decode_filter(&bytes);
        let _ = decode_tags(&bytes);
    }

    // req: ARC-6
    #[test]
    fn mutated_captures_never_panic_in_decode_serf(i in any::<prop::sample::Index>(), at in any::<prop::sample::Index>(), b in any::<u8>()) {
        let all: Vec<&[u8]> = serf_rx().collect();
        let mut bytes = i.get(&all).to_vec();
        let at = at.index(bytes.len());
        bytes[at] = b;
        if let Ok(m) = decode_serf(&bytes) {
            let _ = decode_serf(&encode_serf(&m));
        }
    }
}

// req: WIRE-002
#[test]
fn decodes_captured_user_event() {
    // gossip.md §12.5: `consul event -name=probe-ev hi`.
    let (msg, raw) = first(|m| matches!(m, SerfMsg::UserEvent(_)));
    let SerfMsg::UserEvent(e) = &msg else {
        unreachable!()
    };
    assert_eq!(e.ltime, 2);
    assert_eq!(e.name, "consul:event:probe-ev");
    assert_eq!(e.payload.len(), 62);
    assert!(!e.cc);
    assert_eq!(raw[0], 3);
    assert!(contains(
        &raw,
        &[&key("Payload")[..], &[0xda, 0x00, 0x3e]].concat()
    ));
    assert_eq!(encode_serf(&msg), raw);
}

// req: WIRE-002
#[test]
fn decodes_captured_query() {
    // gossip.md §12.5: `consul keyring -list`.
    let (msg, raw) = first(|m| matches!(m, SerfMsg::Query(q) if q.name == "_serf_list-keys"));
    let SerfMsg::Query(q) = &msg else {
        unreachable!()
    };
    assert_eq!(
        *q,
        Query {
            ltime: 1,
            id: 1_339_684_735,
            addr: vec![10, 89, 248, 10],
            port: 8301,
            source_node: "server1".into(),
            filters: Vec::new(),
            flags: 0,
            relay_factor: 0,
            timeout: 3_200_000_000,
            name: "_serf_list-keys".into(),
            payload: vec![7, 0x81, 0xa3, b'K', b'e', b'y', 0xa0],
        }
    );
    assert_eq!(raw.len(), 143 - 6); // 143 opened bytes minus `[12][crc]` and `[8]`
    let timeout = [0xd3, 0, 0, 0, 0, 0xbe, 0xbc, 0x20, 0x00];
    assert!(contains(&raw, &[&key("Timeout")[..], &timeout].concat()));
    assert!(contains(&raw, &[&key("Filters")[..], &[0xc0]].concat()));
    assert!(contains(
        &raw,
        &[&key("Addr")[..], &[0xa4, 10, 89, 248, 10]].concat()
    ));
    assert_eq!(encode_serf(&msg), raw);
}

// req: WIRE-002
#[test]
fn decodes_captured_query_ack() {
    // gossip.md §12.5: the ack of the probe's `_serf_ping`, 45 bytes with `[8]`.
    let (msg, raw) = first(|m| matches!(m, SerfMsg::QueryResponse(r) if r.id == 7000));
    assert_eq!(
        msg,
        SerfMsg::QueryResponse(QueryResponse {
            ltime: 2,
            id: 7000,
            from: "server1".into(),
            flags: 1,
            payload: Vec::new(),
        })
    );
    assert_eq!(raw.len(), 44);
    assert!(contains(
        &raw,
        &[&key("ID")[..], &[0xcd, 0x1b, 0x58]].concat()
    ));
    assert!(contains(&raw, &[&key("Payload")[..], &[0xc0]].concat()));
    assert_eq!(encode_serf(&msg), raw);
}

// req: WIRE-002
#[test]
fn decodes_captured_relay() {
    // gossip.md §12.5: a relay of `RelayFactor` 2, 94 bytes with `[8]`.
    let (msg, raw) = first(|m| matches!(m, SerfMsg::Relay(..)));
    let SerfMsg::Relay(header, inner) = &msg else {
        unreachable!()
    };
    assert_eq!(
        *header,
        RelayHeader {
            dest_addr: RelayAddr {
                ip: vec![10, 89, 248, 20],
                port: 8301,
                zone: String::new(),
            },
            dest_name: "probe".into(),
        }
    );
    assert_eq!(raw.len(), 93);
    assert!(contains(
        &raw,
        &[&key("Port")[..], &[0xd1, 0x20, 0x6d]].concat()
    ));
    assert_eq!(
        decode_serf(inner).unwrap(),
        SerfMsg::QueryResponse(QueryResponse {
            ltime: 3,
            id: 7001,
            from: "server1".into(),
            flags: 1,
            payload: Vec::new(),
        })
    );
    assert_eq!(encode_serf(&msg), raw);
}

// req: WIRE-002
#[test]
fn decodes_captured_push_pull_state() {
    // gossip.md §12.4: the 656-byte state of a server's push/pull reply.
    let pp = decode_push_pull(
        &unhex(&data("pushpull-response.plain.hex")),
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(pp.user_state.len(), 656);
    let s = &decode_state(&pp.user_state, &SerfLimits::default()).unwrap();
    let msg = SerfMsg::PushPull(s.clone());
    assert_eq!((s.event_ltime, s.ltime, s.query_ltime), (2, 3, 1));
    let status: BTreeMap<String, u64> = [("gobs1", 0), ("gobs2", 1), ("gobs3", 2)]
        .map(|(n, t)| (n.to_owned(), t))
        .into();
    assert_eq!(s.status_ltimes, status);
    assert_eq!(s.left_members, Vec::<String>::new());
    assert_eq!(s.events.len(), 512);
    assert_eq!(
        s.events[1],
        Some(EventSlot {
            ltime: 1,
            events: vec![EventEntry {
                name: "consul:new-leader".into(),
                payload: b"gobs1".to_vec(),
            }],
        })
    );
    assert_eq!(s.events.iter().filter(|e| e.is_some()).count(), 1);
    // Byte-exact up to `StatusLTimes`, the last key, whose map Go writes in random order.
    let again = encode_serf(&msg);
    let status_key = key("StatusLTimes");
    let at = pp
        .user_state
        .windows(status_key.len())
        .position(|w| w == status_key)
        .unwrap()
        + status_key.len();
    assert_eq!(again[..at], pp.user_state[..at]);
    assert_eq!(again.len(), pp.user_state.len());
    assert_eq!(
        decode_state(&again, &SerfLimits::default()).unwrap(),
        s.clone()
    );
}

// req: WIRE-002
#[test]
fn decodes_captured_encrypted_join_state() {
    // gossip.md §12.4: every alive node entry has a `StatusLTimes` key, and nothing else does.
    let pp = decode_push_pull(
        &unhex(&data("serf-encrypted-pushpull-join-response.plain.hex")),
        &Limits::default(),
    )
    .unwrap();
    let s = decode_state(&pp.user_state, &SerfLimits::default()).unwrap();
    assert_eq!(s.events.len(), 512);
    let alive: BTreeSet<&str> = pp
        .nodes
        .iter()
        .filter(|n| n.state == 0)
        .map(|n| n.name.as_str())
        .collect();
    assert!(!alive.is_empty());
    assert_eq!(
        s.status_ltimes
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        alive
    );
}

fn string_map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

/// Consul writes its tag map in random order (Go map), so a re-encoding has the captured
/// length and the same tags, not the same bytes.
fn assert_tags_re_encode(meta: &[u8], want: &BTreeMap<String, String>) {
    let tags = decode_tags(meta);
    assert_eq!(&tags, want);
    let again = encode_tags(&tags, 512).unwrap();
    assert_eq!(again.len(), meta.len());
    assert_eq!(decode_tags(&again), tags);
}

// req: WIRE-002
#[test]
fn captured_client_tags_round_trip() {
    // gossip.md §4: a client carries only role, dc, segment, id, vsn, vsn_min, vsn_max, build.
    // client4's own alive, as Consul encoded it.
    let meta = RX
        .iter()
        .find_map(|m| match m {
            Msg::Alive(a) if a.node == "client4" => Some(a.meta.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!((meta.len(), &meta[..2]), (117, &[0xff, 0x88][..]));
    let want = string_map(&[
        ("build", "2.1.1:294ca169"),
        ("dc", "dc1"),
        ("id", "1a7edda5-527f-04d0-5c23-b70dd9188d9b"),
        ("role", "node"),
        ("segment", ""),
        ("vsn", "2"),
        ("vsn_max", "3"),
        ("vsn_min", "2"),
    ]);
    assert_tags_re_encode(&meta, &want);
}

// req: WIRE-002
#[test]
fn captured_server_tags_round_trip() {
    // gossip.md §4: the 16 LAN server tags, from server1's node entry of the join reply.
    let pp = decode_push_pull(
        &unhex(&data("serf-encrypted-pushpull-join-response.plain.hex")),
        &Limits::default(),
    )
    .unwrap();
    let meta = &pp.nodes.iter().find(|n| n.name == "server1").unwrap().meta;
    assert_eq!(
        (meta.len(), &meta[..4]),
        (215, &[0xff, 0xde, 0x00, 0x10][..])
    );
    let want = string_map(&[
        ("acls", "0"),
        ("bootstrap", "1"),
        ("build", "2.1.1:294ca169"),
        ("dc", "dc1"),
        ("ft_fs", "1"),
        ("ft_si", "1"),
        ("grpc_tls_port", "8503"),
        ("id", "7d38d5e6-ad15-132f-a847-de94c474e685"),
        ("port", "8300"),
        ("raft_vsn", "3"),
        ("role", "consul"),
        ("segment", ""),
        ("vsn", "2"),
        ("vsn_max", "3"),
        ("vsn_min", "2"),
        ("wan_join_port", "8302"),
    ]);
    assert_tags_re_encode(meta, &want);
}

// req: WIRE-002
#[test]
fn probe_tags_re_encode_byte_exact() {
    // The probe's own alive (relayed by server1), whose tags it wrote in key order.
    let meta = RX
        .iter()
        .find_map(|m| match m {
            Msg::Alive(a) if a.node == "probe" => Some(a.meta.clone()),
            _ => None,
        })
        .unwrap();
    let want = string_map(&[
        ("build", "2.1.1:294ca169"),
        ("dc", "dc1"),
        ("id", "00000000-0000-4000-8000-000000000020"),
        ("role", "node"),
        ("segment", ""),
        ("vsn", "2"),
        ("vsn_max", "3"),
        ("vsn_min", "2"),
    ]);
    assert_eq!(decode_tags(&meta), want);
    assert_eq!(encode_tags(&want, 512).unwrap(), meta);
}

// req: WIRE-002
#[test]
fn decodes_captured_intents_and_key_response() {
    // gossip.md §12.2, §12.5: client4's join and leave intents (28 and 35 bytes opened, so 22
    // and 29 after `[12][crc]` and `[8]`) and the 177-byte `_serf_list-keys` response.
    let (join, raw) = first(|m| matches!(m, SerfMsg::Join(_)));
    assert_eq!(
        join,
        SerfMsg::Join(JoinIntent {
            ltime: 3,
            node: "client4".into(),
        })
    );
    assert_eq!(raw.len(), 22);
    assert_eq!(encode_serf(&join), raw);

    let (leave, raw) = first(|m| matches!(m, SerfMsg::Leave(_)));
    assert_eq!(
        leave,
        SerfMsg::Leave(LeaveIntent {
            ltime: 4,
            node: "client4".into(),
            prune: false,
        })
    );
    assert_eq!(raw.len(), 29);
    assert!(contains(&raw, &[&key("Prune")[..], &[0xc2]].concat()));
    assert_eq!(encode_serf(&leave), raw);

    let (resp, raw) =
        first(|m| matches!(m, SerfMsg::QueryResponse(r) if r.id == 7004 && r.flags == 0));
    let SerfMsg::QueryResponse(r) = &resp else {
        unreachable!()
    };
    assert_eq!((r.ltime, r.from.as_str(), r.flags), (6, "server1", 0));
    assert_eq!((r.payload.len(), r.payload[0]), (130, 8));
    assert_eq!(raw.len(), 176);
    assert!(contains(
        &raw,
        &[&key("Payload")[..], &[0xda, 0x00, 0x82]].concat()
    ));
    assert_eq!(encode_serf(&resp), raw);
}

// req: WIRE-002
#[test]
fn nil_lists_and_maps_decode_as_empty() {
    // ruling: M4b-Q97 — nil in a list or map field is empty; the crate writes `90`/`80`.
    let nil_at = |k: &str| [&[0x81][..], &key(k), &[0xc0]].concat();
    for k in ["StatusLTimes", "LeftMembers", "Events"] {
        let bytes = [&[2][..], &nil_at(k)].concat();
        assert_eq!(
            decode_state(&bytes, &SerfLimits::default()).unwrap(),
            SerfPushPull::default(),
            "{k}"
        );
    }
    let slot = [&[2, 0x81][..], &key("Events"), &[0x91], &nil_at("Events")].concat();
    let s = decode_state(&slot, &SerfLimits::default()).unwrap();
    assert_eq!(s.events, vec![Some(EventSlot::default())]);
    let record: MemberRecord = kiyome_codec::from_slice(&nil_at("Tags")).unwrap();
    assert_eq!(record, MemberRecord::default());

    let empty = encode_serf(&SerfMsg::PushPull(SerfPushPull::default()));
    assert!(contains(
        &empty,
        &[&key("LeftMembers")[..], &[0x90]].concat()
    ));
    assert!(contains(&empty, &[&key("Events")[..], &[0x90]].concat()));
    assert!(contains(
        &empty,
        &[&key("StatusLTimes")[..], &[0x80]].concat()
    ));
}

// req: WIRE-002
#[test]
fn tags_over_512_bytes_are_refused() {
    // gossip.md §4: 512-byte limit. `[ff] 81 a1 k da <len16> <value>` is 7 bytes + the value.
    let tags = |n: usize| BTreeMap::from([("k".to_owned(), "x".repeat(n))]);
    assert_eq!(encode_tags(&tags(505), 512).unwrap().len(), 512);
    assert_eq!(
        encode_tags(&tags(506), 512),
        Err(TagsError::TooLong { len: 513, max: 512 })
    );
}

// req: WIRE-002
#[test]
fn meta_without_the_prefix_is_the_role_tag() {
    // gossip.md §12.2; ruling M4b-Q72 for the rest.
    let role = |v: &str| BTreeMap::from([("role".to_owned(), v.to_owned())]);
    assert_eq!(decode_tags(b"consul"), role("consul"));
    assert_eq!(decode_tags(b""), BTreeMap::new());
    assert_eq!(decode_tags(&[b'n', 0x80]), role("n\u{fffd}"));
    assert_eq!(decode_tags(&[0xff, 0x81]), BTreeMap::new());
    assert_eq!(decode_tags(&[0xff]), BTreeMap::new());
}

// req: WIRE-002
#[test]
fn filters_round_trip() {
    // gossip.md §12.2; ruling M4b-Q91 for the key order.
    let nodes = Filter::Nodes(vec!["a".into(), "b".into()]);
    let bytes = encode_filter(&nodes);
    assert_eq!(bytes, [0, 0x92, 0xa1, b'a', 0xa1, b'b']);
    assert_eq!(decode_filter(&bytes), Some(nodes));

    let tag = Filter::Tag {
        tag: "role".into(),
        expr: "^n".into(),
    };
    let bytes = encode_filter(&tag);
    let want = [
        &[1, 0x82][..],
        &key("Expr"),
        &key("^n"),
        &key("Tag"),
        &key("role"),
    ]
    .concat();
    assert_eq!(bytes, want);
    assert_eq!(decode_filter(&bytes), Some(tag));

    // An unknown type, no bytes or a body that does not decode: not a filter (§13.5).
    assert_eq!(decode_filter(&[2, 0x90]), None);
    assert_eq!(decode_filter(&[]), None);
    assert_eq!(decode_filter(&[0, 0x81]), None);
}

// req: WIRE-002
#[test]
fn every_message_type_round_trips() {
    let query = Query {
        ltime: 4,
        id: 9,
        addr: vec![127, 0, 0, 1],
        port: 8301,
        source_node: "n1".into(),
        filters: vec![encode_filter(&Filter::Nodes(vec!["n2".into()]))],
        flags: 3,
        relay_factor: 2,
        timeout: 5_000_000_000,
        name: "q".into(),
        payload: b"p".to_vec(),
    };
    let msgs = [
        (
            0,
            SerfMsg::Leave(LeaveIntent {
                ltime: 7,
                node: "n1".into(),
                prune: true,
            }),
        ),
        (
            1,
            SerfMsg::Join(JoinIntent {
                ltime: 8,
                node: "n1".into(),
            }),
        ),
        (
            2,
            SerfMsg::PushPull(SerfPushPull {
                ltime: 1,
                status_ltimes: BTreeMap::from([("n1".into(), 1)]),
                left_members: vec!["n2".into()],
                event_ltime: 2,
                events: vec![None],
                query_ltime: 3,
            }),
        ),
        (
            3,
            SerfMsg::UserEvent(UserEvent {
                ltime: 1,
                name: "e".into(),
                payload: Vec::new(),
                cc: true,
            }),
        ),
        (4, SerfMsg::Query(query)),
        (
            9,
            SerfMsg::Relay(
                RelayHeader::default(),
                encode_serf(&SerfMsg::QueryResponse(QueryResponse::default())),
            ),
        ),
    ];
    for (kind, msg) in msgs {
        let bytes = encode_serf(&msg);
        assert_eq!(bytes[0], kind);
        // ruling: M4b-Q98 — only the state decoder reads type 2.
        match msg {
            SerfMsg::PushPull(s) => {
                assert_eq!(decode_state(&bytes, &SerfLimits::default()).unwrap(), s);
                assert_eq!(decode_serf(&bytes), Err(SerfWireError::UnknownType(2)));
            }
            msg => assert_eq!(decode_serf(&bytes).unwrap(), msg),
        }
    }
    // ruling: M4b-Q61 — an empty `Payload` is nil.
    let empty = encode_serf(&SerfMsg::UserEvent(UserEvent::default()));
    assert!(contains(&empty, &[&key("Payload")[..], &[0xc0]].concat()));
}

// req: WIRE-002
#[test]
fn member_record_widths_follow_m4b_q90() {
    // gossip.md §13.7; ruling M4b-Q90: `Port` u16, the six protocol bytes u8, `Status` i64.
    let r = MemberRecord {
        name: "n1".into(),
        addr: vec![10, 0, 0, 1],
        port: 8301,
        tags: BTreeMap::from([("role".into(), "node".into())]),
        status: 1,
        protocol_min: 1,
        protocol_max: 5,
        protocol_cur: 2,
        delegate_min: 2,
        delegate_max: 5,
        delegate_cur: 4,
    };
    let bytes = kiyome_codec::to_vec(&r).unwrap();
    assert!(contains(
        &bytes,
        &[&key("Port")[..], &[0xcd, 0x20, 0x6d]].concat()
    ));
    assert!(contains(&bytes, &[&key("Status")[..], &[0x01]].concat()));
    assert!(contains(
        &bytes,
        &[&key("Addr")[..], &[0xa4, 10, 0, 0, 1]].concat()
    ));
    assert_eq!(kiyome_codec::from_slice::<MemberRecord>(&bytes).unwrap(), r);
}

// req: ARC-6
#[test]
fn decode_serf_refuses_what_it_cannot_read() {
    assert_eq!(decode_serf(&[]), Err(SerfWireError::Empty));
    // gossip.md §12.2: 6, 7 and 8 are payloads, not gossip messages.
    for t in [6, 7, 8, 10, 255] {
        assert_eq!(decode_serf(&[t, 0x80]), Err(SerfWireError::UnknownType(t)));
    }
    assert!(matches!(
        decode_serf(&[3, 0x81]),
        Err(SerfWireError::Decode(_))
    ));
    assert!(matches!(decode_serf(&[9]), Err(SerfWireError::Decode(_))));
}

// req: WIRE-002
#[test]
fn a_dense_valid_state_fits_the_decode_budget() {
    // ruling: M4b-Q93 — 512 empty slots (`80`) cost two units per byte: a `len` budget would
    // reject this valid state, the Serf budget of `2 · len` does not.
    let mut bytes = vec![2, 0x81];
    bytes.extend(key("Events"));
    bytes.extend([0xdc, 0x02, 0x00]);
    bytes.extend([0x80; 512]);
    let s = decode_state(&bytes, &SerfLimits::default()).unwrap();
    assert_eq!(s.events, vec![Some(EventSlot::default()); 512]);
}
