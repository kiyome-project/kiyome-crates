//! Push/pull exchange, merge rules, join addresses and stream requests (unsu
//! `docs/protocol/gossip.md` §8.6, §8.7, §8.8, §10.6, §10.10), against the Consul 2.1.1 capture
//! (`tests/data/consul-2.1.1/README.md`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only crate

mod support;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use kiyome_gossip::Limits;
use kiyome_gossip::internals::frame::{Framing, StreamError};
use kiyome_gossip::internals::members::{Member, MemberState};
use kiyome_gossip::internals::wire::{
    self, Ack, Msg, Ping, PushNodeState, UserMsgHeader, Vsn, encode,
};
use kiyome_gossip::internals::{
    Core, MergeError, ProtocolKind, PushPull, PushPullError, StreamRequest, decode_push_pull,
    decode_push_pull_reply, decode_stream_request, encode_push_pull, parse_join_addr,
    stream_reply_for_error, verify_push_pull,
};
use kiyome_gossip::{Keyring, KeyringHandle, SecretKey};
use kiyome_testkit::SeededRng;
use support::{PORT, Recorder, S, VSN, addr, config, ip_bytes, plain};

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/data/consul-2.1.1/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    unhex(&std::fs::read_to_string(path).unwrap())
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

/// Node `n0` at `addr(1)` with the §9.1 LAN timings, its `Vsn` set to `vsn`.
fn core_with(vsn: Vsn) -> Core {
    let mut cfg = config("n0", addr(1), plain());
    cfg.vsn = vsn;
    Core::new(cfg, Arc::new(SeededRng::new(7)), S).unwrap()
}

fn core() -> Core {
    core_with(VSN)
}

/// A node entry for `name` at `a` (gossip.md §10.10).
fn node(name: &str, a: SocketAddr, state: MemberState, incarnation: u32) -> PushNodeState {
    PushNodeState {
        addr: ip_bytes(a),
        incarnation,
        meta: b"m".to_vec(),
        name: name.into(),
        port: a.port(),
        state: state as i64,
        vsn: VSN,
    }
}

/// `n` alive entries `m0`, `m1`, ... at distinct addresses.
fn many(n: u32) -> Vec<PushNodeState> {
    (0..n)
        .map(|i| {
            let [_, a, b, c] = i.to_be_bytes();
            let a = SocketAddr::from(([10, a, b, c], PORT));
            node(&format!("m{i}"), a, MemberState::Alive, 1)
        })
        .collect()
}

fn push_pull(join: bool, nodes: Vec<PushNodeState>) -> PushPull {
    PushPull {
        join,
        nodes,
        user_state: b"serf".to_vec(),
    }
}

/// A whole merge as the listener runs it: the request's own `Join` (gossip.md §10.10).
fn merge(c: &mut Core, d: &Recorder, pp: PushPull) -> Result<(), MergeError> {
    let join = pp.join;
    c.merge_push_pull(d, pp, join, S)
}

fn state(c: &Core, name: &str) -> Option<MemberState> {
    c.members().find(|m| m.name == name).map(|m| m.state)
}

// req: WIRE-002
#[test]
fn push_pull_round_trips() {
    let pp = push_pull(
        true,
        vec![
            node("a", addr(2), MemberState::Alive, 3),
            node("b", addr(3), MemberState::Left, 9),
        ],
    );
    let bytes = encode_push_pull(&pp);
    // gossip.md §10.10: `[6]`, the header map, the nodes, then the raw user state.
    assert_eq!(bytes[0], wire::PUSH_PULL);
    assert!(bytes.ends_with(b"serf"));
    assert_eq!(decode_push_pull(&bytes, &Limits::default()).unwrap(), pp);

    // The local state: every member, the local one included, and the delegate's state.
    let c = core();
    let d = Recorder {
        local_state: b"state".to_vec(),
        ..Recorder::default()
    };
    let local = c.local_push_pull(&d, true);
    assert!(local.join);
    assert_eq!(local.user_state, b"state");
    assert_eq!(local.nodes.len(), 1);
    let me = &local.nodes[0];
    assert_eq!((me.name.as_str(), me.state, me.incarnation), ("n0", 0, 1));
    assert_eq!(
        (me.addr.clone(), me.port, me.vsn),
        (vec![10, 0, 0, 1], PORT, VSN)
    );
    let bytes = encode_push_pull(&local);
    assert_eq!(decode_push_pull(&bytes, &Limits::default()).unwrap(), local);
}

// req: WIRE-002
#[test]
fn captured_consul_reply_merges_three_alive_members() {
    let bytes = fixture("pushpull-response.plain.hex");
    let pp = decode_push_pull(&bytes, &Limits::default()).unwrap();
    let mut c = core();
    let d = Recorder::default();
    merge(&mut c, &d, pp).unwrap();
    let others: Vec<_> = c.members().filter(|m| m.name != "n0").collect();
    // gossip.md §10.10 (obs): three node entries, `State` 0, `Incarnation` 1.
    assert_eq!(others.len(), 3);
    for m in others {
        assert_eq!(
            (m.state, m.incarnation, m.vsn),
            (MemberState::Alive, 1, VSN)
        );
        // gossip.md §8.1 (obs): `Meta` starts with the 0xff Serf tag magic (§12.2).
        assert_eq!(m.meta[0], 0xff);
        assert!(m.meta.windows(4).any(|w| w == b"role"));
    }
    // gossip.md §10.10 (obs): 656 bytes of Serf user state, `Join` false.
    let merges = d.merges.lock().unwrap();
    assert_eq!(merges.len(), 1);
    assert_eq!((merges[0].0.len(), merges[0].1), (656, false));
    assert!(d.merge_checks.lock().unwrap().is_empty());
}

fn header(nodes: i64, user_state_len: i64) -> Vec<u8> {
    let h = wire::PushPullHeader {
        join: false,
        nodes,
        user_state_len,
    };
    [&[wire::PUSH_PULL][..], &kiyome_codec::to_vec(&h).unwrap()].concat()
}

// req: ARC-6
#[test]
fn push_pull_header_over_limits_is_refused_before_reading_nodes() {
    let limits = Limits::default();
    // gossip.md §8.7: at most 1 048 576 node entries and 20 MiB of state. No node follows the
    // header, so anything but `TooLarge` would mean the nodes were read first.
    for bytes in [header(1_048_577, 0), header(0, (20 << 20) + 1)] {
        assert_eq!(
            decode_push_pull(&bytes, &limits),
            Err(PushPullError::TooLarge)
        );
    }
    // At the limits the header passes and the missing nodes are what fails: they cannot fit
    // the message's decode budget, nor, with the budget passed, be read.
    assert_eq!(
        decode_push_pull(&header(1_048_576, 20 << 20), &limits),
        Err(PushPullError::Budget)
    );
    assert_eq!(
        decode_push_pull(&[header(2, 0), vec![0x80]].concat(), &limits),
        Err(PushPullError::Malformed)
    );
    // Negative Go ints, a short user state and a wrong type are malformed.
    for bytes in [header(-1, 0), header(0, -1), header(0, 4)] {
        assert_eq!(
            decode_push_pull(&bytes, &limits),
            Err(PushPullError::Malformed)
        );
    }
    assert_eq!(
        decode_push_pull(&encode(&Msg::Ack(Ack::default())), &limits),
        Err(PushPullError::NotPushPull(wire::ACK_RESP))
    );
    assert_eq!(
        decode_push_pull(&[], &limits),
        Err(PushPullError::Malformed)
    );
}

// req: WIRE-002
#[test]
fn protocol_out_of_range_fails_naming_the_member() {
    // gossip.md §10.10: the remote alive member's protocol max 1 makes the memberlist range
    // 1 to 1, and our current protocol 2 lies outside it.
    let mut c = core();
    let d = Recorder::default();
    let mut remote = node("r1", addr(2), MemberState::Alive, 1);
    remote.vsn = Vsn([1, 1, 1, 2, 5, 4]);
    let err = merge(&mut c, &d, push_pull(false, vec![remote])).unwrap_err();
    assert_eq!(
        err,
        MergeError::Protocol {
            member: "n0".into(),
            kind: ProtocolKind::Memberlist,
            version: 2,
            min: 1,
            max: 1,
        }
    );
    let text = err.to_string();
    assert!(text.contains("n0") && text.contains("memberlist") && text.contains("1 to 1"));
    assert_eq!(state(&c, "r1"), None, "nothing is merged");
    assert!(d.merges.lock().unwrap().is_empty());

    // The delegate range separately: remote delegate max 3, ours current 4.
    let mut remote = node("r1", addr(2), MemberState::Alive, 1);
    remote.vsn = Vsn([1, 5, 2, 2, 3, 3]);
    let err = merge(&mut c, &d, push_pull(false, vec![remote])).unwrap_err();
    assert_eq!(
        err,
        MergeError::Protocol {
            member: "n0".into(),
            kind: ProtocolKind::Delegate,
            version: 4,
            min: 2,
            max: 3,
        }
    );
    assert!(err.to_string().contains("delegate"));
}

/// The local members as the shell copies them: page by page from cursor 0 (ruling M4b-Q84).
fn pages(c: &Core) -> Vec<Member> {
    let (mut all, mut cursor) = (Vec::new(), Some(0));
    while let Some(at) = cursor {
        let (page, next) = c.member_page(at);
        assert!(page.len() <= 4096);
        all.extend(page);
        cursor = next;
    }
    all
}

// req: ARC-6
#[test]
fn paged_verification_names_the_member() {
    // ruling: M4b-Q84 — the shell verifies outside the core lock, against members copied in
    // pages of at most 4096. The out-of-range case of
    // `protocol_out_of_range_fails_naming_the_member` gives the same error.
    let mut c = core();
    merge(&mut c, &Recorder::default(), push_pull(false, many(5_000))).unwrap();
    let (first, next) = c.member_page(0);
    assert_eq!((first.len(), next), (4096, Some(4096)));
    assert_eq!(first[0].name, "n0", "the local member leads");
    assert_eq!(c.member_page(4096).1, None);
    let local = pages(&c);
    assert_eq!(local, c.members().cloned().collect::<Vec<_>>());
    let mut remote = node("r1", addr(2), MemberState::Alive, 1);
    remote.vsn = Vsn([1, 1, 1, 2, 5, 4]);
    assert_eq!(
        verify_push_pull(&local, &[remote]),
        Err(MergeError::Protocol {
            member: "n0".into(),
            kind: ProtocolKind::Memberlist,
            version: 2,
            min: 1,
            max: 1,
        })
    );
}

// req: ARC-6
#[test]
fn push_pull_node_entries_share_one_decode_budget() {
    // Task 16: the header and every node entry draw on one budget of the message length.
    // An empty map `80` costs 2 units for its 1 byte: one as a node entry, one for the map.
    let bytes = [header(10_000, 0), vec![0x80; 10_000]].concat();
    assert_eq!(
        decode_push_pull(&bytes, &Limits::default()),
        Err(PushPullError::Budget)
    );
    // A captured reply fits it.
    let bytes = fixture("pushpull-response.plain.hex");
    let pp = decode_push_pull(&bytes, &Limits::default()).unwrap();
    assert_eq!(pp.nodes.len(), 3);
}

// req: WIRE-002
#[test]
fn merge_delegate_rejects_a_join_and_nothing_is_merged() {
    let mut c = core();
    let d = Recorder {
        reject: Some("wrong datacenter".into()),
        ..Recorder::default()
    };
    let pp = push_pull(true, vec![node("r1", addr(2), MemberState::Alive, 1)]);
    let err = merge(&mut c, &d, pp).unwrap_err();
    assert_eq!(err, MergeError::Rejected("wrong datacenter".into()));
    assert!(err.to_string().contains("wrong datacenter"));
    // gossip.md §10.10 step 2: the delegate saw the remote members, then nothing was merged.
    let checks = d.merge_checks.lock().unwrap();
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].len(), 1);
    assert_eq!(
        (checks[0][0].name.as_str(), checks[0][0].addr),
        ("r1", addr(2))
    );
    assert_eq!(state(&c, "r1"), None);
    assert!(d.merges.lock().unwrap().is_empty());
}

// req: WIRE-002
#[test]
fn merge_delegate_is_skipped_when_join_is_false() {
    let mut c = core();
    let d = Recorder {
        reject: Some("would reject".into()),
        ..Recorder::default()
    };
    let pp = push_pull(false, vec![node("r1", addr(2), MemberState::Alive, 1)]);
    merge(&mut c, &d, pp).unwrap();
    // gossip.md §10.10: a node with `Join` false skips step 2.
    assert!(d.merge_checks.lock().unwrap().is_empty());
    assert_eq!(state(&c, "r1"), Some(MemberState::Alive));
    assert_eq!(*d.merges.lock().unwrap(), vec![(b"serf".to_vec(), false)]);
}

// req: WIRE-002
#[test]
fn remote_dead_is_only_a_suspicion() {
    let mut c = core();
    let d = Recorder::default();
    let alive = push_pull(false, vec![node("r1", addr(2), MemberState::Alive, 1)]);
    merge(&mut c, &d, alive).unwrap();
    // gossip.md §10.6: dead and suspect entries are a suspect from the local node.
    for st in [MemberState::Dead, MemberState::Suspect] {
        let pp = push_pull(false, vec![node("r1", addr(2), st, 1)]);
        merge(&mut c, &d, pp).unwrap();
        assert_eq!(state(&c, "r1"), Some(MemberState::Suspect));
    }
    // An unknown member is not created by a dead entry.
    let pp = push_pull(false, vec![node("r2", addr(3), MemberState::Dead, 1)]);
    merge(&mut c, &d, pp).unwrap();
    assert_eq!(state(&c, "r2"), None);
}

// req: WIRE-002
#[test]
fn remote_left_is_applied_as_left() {
    let mut c = core();
    let d = Recorder::default();
    let alive = push_pull(false, vec![node("r1", addr(2), MemberState::Alive, 1)]);
    merge(&mut c, &d, alive).unwrap();
    // gossip.md §10.6: left is a dead with `From` = the node, at an equal incarnation too.
    let left = push_pull(false, vec![node("r1", addr(2), MemberState::Left, 1)]);
    merge(&mut c, &d, left).unwrap();
    assert_eq!(state(&c, "r1"), Some(MemberState::Left));
}

// req: ARC-6
#[test]
fn push_pull_node_with_short_vsn_is_dropped() {
    let good = node("a", addr(2), MemberState::Alive, 1);
    let enc = |n: &PushNodeState| kiyome_codec::to_vec(n).unwrap();
    // gossip.md §8.8: a `Vsn` under six bytes; `a6 01 05 02 02 05 04` becomes `a3 01 05 02`.
    let full = enc(&node("b", addr(3), MemberState::Alive, 1));
    let at = full
        .windows(7)
        .position(|w| w == [0xa6, 1, 5, 2, 2, 5, 4])
        .unwrap();
    let short_vsn = [&full[..at], &[0xa3, 1, 5, 2][..], &full[at + 7..]].concat();
    // gossip.md §8.8: an `Addr` that is not 4 or 16 bytes.
    let mut five = node("c", addr(4), MemberState::Alive, 1);
    five.addr = vec![10, 0, 0, 4, 0];
    // ruling: a `State` other than 0 to 3 (gossip.md §8.1) drops the entry.
    let mut odd = node("e", addr(5), MemberState::Alive, 1);
    odd.state = 7;
    // A seven-byte `Vsn` is accepted (§8.8, M4b-Q20); bytes past six are ignored.
    let seven = enc(&node("f", addr(6), MemberState::Alive, 1));
    let at = seven
        .windows(7)
        .position(|w| w == [0xa6, 1, 5, 2, 2, 5, 4])
        .unwrap();
    let seven = [
        &seven[..at],
        &[0xa7, 1, 5, 2, 2, 5, 4, 9][..],
        &seven[at + 7..],
    ]
    .concat();
    let h = wire::PushPullHeader {
        join: false,
        nodes: 5,
        user_state_len: 0,
    };
    let bytes = [
        &[wire::PUSH_PULL][..],
        &kiyome_codec::to_vec(&h).unwrap(),
        &enc(&good),
        &short_vsn,
        &enc(&five),
        &enc(&odd),
        &seven,
    ]
    .concat();
    let pp = decode_push_pull(&bytes, &Limits::default()).unwrap();
    let names: Vec<&str> = pp.nodes.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, ["a", "f"]);

    let mut c = core();
    merge(&mut c, &Recorder::default(), pp).unwrap();
    assert_eq!(state(&c, "a"), Some(MemberState::Alive));
    assert_eq!(state(&c, "b"), None);
}

// req: ARC-6
#[test]
fn push_pull_ipv4_mapped_addr_is_canonical() {
    let mut n = node("a", addr(2), MemberState::Alive, 1);
    n.addr = Ipv4Addr::new(10, 0, 0, 2)
        .to_ipv6_mapped()
        .octets()
        .to_vec();
    let mut c = core();
    merge(&mut c, &Recorder::default(), push_pull(false, vec![n])).unwrap();
    let m = c.members().find(|m| m.name == "a").unwrap();
    assert_eq!(m.addr, addr(2));
    assert!(matches!(m.addr.ip(), IpAddr::V4(_)));
}

// req: WIRE-002
#[test]
fn join_addr_forms_parse() {
    // gossip.md §10.10: `[name/]host[:port]`, the default port being the local bind port.
    let p = |s| parse_join_addr(s, PORT).unwrap();
    let owned = |name: Option<&str>, host: &str, port| (name.map(String::from), host.into(), port);
    assert_eq!(p("10.0.0.1"), owned(None, "10.0.0.1", PORT));
    assert_eq!(p("10.0.0.1:8302"), owned(None, "10.0.0.1", 8302));
    assert_eq!(p("n1/10.0.0.1"), owned(Some("n1"), "10.0.0.1", PORT));
    assert_eq!(p("[::1]:8301"), owned(None, "::1", 8301));
    assert_eq!(p("n1/[::1]"), owned(Some("n1"), "::1", PORT));
    assert_eq!(p("db.example"), owned(None, "db.example", PORT));
    for bad in [
        "n1/a/b",
        "10.0.0.1:0",
        "[::1]:0",
        "",
        "n1/",
        "/10.0.0.1",
        "10.0.0.1:",
        "10.0.0.1:x",
        "10.0.0.1:70000",
        "::1",
        "[::1",
        "[::1]x",
        ":7000",
    ] {
        assert!(parse_join_addr(bad, PORT).is_err(), "{bad:?}");
    }
}

/// Runs one request through both ends of a stream as the shell does (gossip.md §8.6): the
/// initiator seals it, the responder reads, decodes and answers, the initiator reads the reply.
fn exchange(
    f: &Framing,
    c: &mut Core,
    d: &Recorder,
    request: &[u8],
) -> Result<Option<Vec<u8>>, StreamError> {
    let sealed = f.seal_stream(request).unwrap();
    let msg = block_on(f.read_stream(&mut &sealed[..]))?;
    let req = decode_stream_request(&msg, &f.limits)?;
    let Some(reply) = c.stream_reply(d, &req) else {
        return Ok(None);
    };
    let sealed = f.seal_stream_reply(&reply).unwrap();
    Ok(Some(
        block_on(f.read_stream_reply(&mut &sealed[..])).unwrap(),
    ))
}

fn stream_ping(seq_no: u32, node: &str) -> Vec<u8> {
    encode(&Msg::Ping(Ping {
        seq_no,
        node: node.into(),
        ..Ping::default()
    }))
}

fn compressing() -> Framing {
    plain().with_compression(true)
}

// req: WIRE-002
#[test]
fn stream_ping_ack_has_empty_payload() {
    let mut c = core();
    // The delegate offers a coordinate, which a TCP ack never carries (gossip.md §8.6).
    let d = Recorder {
        payload: b"coordinate".to_vec(),
        ..Recorder::default()
    };
    for name in ["n0", ""] {
        let reply = exchange(&compressing(), &mut c, &d, &stream_ping(77, name))
            .unwrap()
            .unwrap();
        assert_eq!(
            wire::decode(&reply).unwrap(),
            Msg::Ack(Ack {
                seq_no: 77,
                payload: Vec::new()
            })
        );
    }
}

// req: WIRE-002
#[test]
fn stream_ping_for_another_name_is_dropped() {
    let mut c = core();
    let d = Recorder::default();
    // gossip.md §8.6: a non-empty `Node` other than ours gets no reply.
    assert_eq!(
        exchange(&compressing(), &mut c, &d, &stream_ping(1, "n9")).unwrap(),
        None
    );
}

// req: ARC-6
#[test]
fn unknown_stream_type_closes() {
    let alive = support::alive_msg("x", addr(2), VSN, b"");
    for msg in [encode(&alive), vec![wire::COMPOUND, 0], vec![200]] {
        let err = decode_stream_request(&msg, &Limits::default()).unwrap_err();
        assert!(matches!(err, StreamError::UnknownType(t) if t == msg[0]));
        // gossip.md §8.6: logged and closed, with no `err` reply.
        assert!(!err.answered());
    }
    // A request that does not decode is answered with `err` (§8.6).
    let err = decode_stream_request(&[wire::PING, 0xc1], &Limits::default()).unwrap_err();
    assert!(matches!(err, StreamError::Malformed));
    assert!(err.answered());
    assert!(!StreamError::Closed.answered());
    assert!(!StreamError::BadLabel.answered());
}

fn key() -> SecretKey {
    SecretKey::try_from(vec![7u8; 32]).unwrap()
}

fn keyed() -> Framing {
    plain().with_keyring(KeyringHandle::new(Keyring::new(vec![], key())))
}

// req: WIRE-006
#[test]
fn err_reply_becomes_remote_error() {
    let f = keyed();
    // gossip.md §8.5, §8.6: the listener cannot read a plaintext request and answers `err`.
    let request = plain()
        .seal_stream(&encode_push_pull(&push_pull(false, vec![])))
        .unwrap();
    let err = block_on(f.read_stream(&mut &request[..])).unwrap_err();
    assert!(err.answered());
    let reply = f
        .seal_stream_reply(&stream_reply_for_error(&err.to_string()))
        .unwrap();
    let msg = block_on(f.read_stream_reply(&mut &reply[..])).unwrap();
    let got = decode_push_pull_reply(&msg, &f.limits).unwrap_err();
    assert_eq!(
        got.to_string(),
        "remote error: encryption is configured but remote state is not encrypted"
    );
}

// req: WIRE-002
#[test]
fn non_push_pull_reply_aborts_the_initiator() {
    let ack = encode(&Msg::Ack(Ack::default()));
    assert_eq!(
        decode_push_pull_reply(&ack, &Limits::default()),
        Err(PushPullError::NotPushPull(wire::ACK_RESP))
    );
    // A push/pull reply goes through, `Join` copied from the request (§10.10 obs).
    let mut c = core();
    let d = Recorder::default();
    let request = encode_push_pull(&push_pull(true, vec![]));
    let reply = exchange(&compressing(), &mut c, &d, &request)
        .unwrap()
        .unwrap();
    let pp = decode_push_pull_reply(&reply, &Limits::default()).unwrap();
    assert!(pp.join);
    assert_eq!(pp.nodes.len(), 1);
}

// req: ARC-6
#[test]
fn oversized_encrypted_stream_is_refused_before_reading() {
    let f = keyed();
    // gossip.md §8.5, §8.7: an encrypted length above 20 MiB is refused after the five header
    // bytes, before the body is read.
    let mut bytes = vec![wire::ENCRYPT];
    bytes.extend_from_slice(&u32::try_from((20 << 20) + 1).unwrap().to_be_bytes());
    bytes.extend_from_slice(&[0; 64]);
    let mut r = &bytes[..];
    let err = block_on(f.read_stream(&mut r)).unwrap_err();
    assert!(matches!(err, StreamError::TooLarge));
    assert_eq!(r.len(), 64);
}

// req: WIRE-002
#[test]
fn stream_user_message_reaches_the_delegate() {
    let user = |len: i64, body: &[u8]| {
        let h = kiyome_codec::to_vec(&UserMsgHeader { user_msg_len: len }).unwrap();
        [&[wire::USER][..], &h, body].concat()
    };
    let mut c = core();
    let d = Recorder::default();
    // gossip.md §8.6: `[8]{UserMsgLen}` then that many raw bytes; no reply.
    let reply = exchange(&compressing(), &mut c, &d, &user(4, b"abcd")).unwrap();
    assert_eq!(reply, None);
    assert_eq!(*d.msgs.lock().unwrap(), vec![b"abcd".to_vec()]);
    // At most 20 MiB (§8.6, §8.7), checked on the header before the body.
    let limits = Limits::default();
    let err = decode_stream_request(&user((20 << 20) + 1, b""), &limits).unwrap_err();
    assert!(matches!(err, StreamError::TooLarge));
    for bad in [user(5, b"abcd"), user(-1, b"")] {
        let err = decode_stream_request(&bad, &limits).unwrap_err();
        assert!(matches!(err, StreamError::Malformed));
    }
    // A push/pull request decodes as one.
    let pp = push_pull(false, vec![]);
    assert_eq!(
        decode_stream_request(&encode_push_pull(&pp), &limits).unwrap(),
        StreamRequest::PushPull(pp)
    );
}

// req: ARC-6
#[test]
fn large_push_pull_merges_in_linear_time() {
    // gossip.md §8.7 allows 1 048 576 entries. Each new member queues its `alive` (§10.6), so
    // the merge must not cost a queue scan per entry: a quadratic merge of this size takes
    // minutes, a linear one seconds. No wall-clock bound is asserted, so coverage runs cannot
    // flake; a quadratic merge shows as a test that runs for minutes.
    let mut c = core();
    merge(
        &mut c,
        &Recorder::default(),
        push_pull(false, many(100_000)),
    )
    .unwrap();
    assert_eq!(c.members().count(), 100_001);
}

// req: ARC-6
#[test]
fn merge_applies_entries_in_batches() {
    // ruling: M4b-Q52 — verified atomically, then applied at most 4096 entries per step, so
    // the shell can release the core lock between steps.
    let mut c = core();
    let d = Recorder::default();
    let mut m = c.begin_merge(push_pull(false, many(10_000)), false);
    assert!(!c.merge_step(&d, &mut m, S));
    assert_eq!(c.members().count(), 1 + 4096);
    assert!(d.merges.lock().unwrap().is_empty(), "user state comes last");
    assert!(!c.merge_step(&d, &mut m, S));
    assert!(c.merge_step(&d, &mut m, S));
    assert_eq!(c.members().count(), 10_001);
    assert_eq!(*d.merges.lock().unwrap(), vec![(b"serf".to_vec(), false)]);
}

// req: WIRE-002
#[test]
fn initiator_merges_with_its_own_join_flag() {
    // ruling: M4b-Q54 — a reply that echoes `Join` false cannot skip the initiator's check.
    let mut c = core();
    let d = Recorder {
        reject: Some("no".into()),
        ..Recorder::default()
    };
    let reply = push_pull(false, vec![node("r1", addr(2), MemberState::Alive, 1)]);
    let err = c.merge_push_pull(&d, reply, true, S).unwrap_err();
    assert_eq!(err, MergeError::Rejected("no".into()));
    assert_eq!(d.merge_checks.lock().unwrap().len(), 1);
    // The user state goes to the delegate with the initiator's flag too.
    let d = Recorder::default();
    c.merge_push_pull(&d, push_pull(false, vec![]), true, S)
        .unwrap();
    assert_eq!(*d.merges.lock().unwrap(), vec![(b"serf".to_vec(), true)]);
}

// req: WIRE-002
#[test]
fn one_merge_reports_one_conflict_per_name() {
    let mut c = core();
    let d = Recorder::default();
    merge(
        &mut c,
        &d,
        push_pull(false, vec![node("x", addr(2), MemberState::Alive, 1)]),
    )
    .unwrap();
    // ruling: M4b-Q53 — two entries claim `x` from other addresses: one conflict (§10.11).
    let claims = vec![
        node("x", addr(3), MemberState::Alive, 2),
        node("x", addr(4), MemberState::Alive, 3),
    ];
    merge(&mut c, &d, push_pull(false, claims)).unwrap();
    assert_eq!(d.conflicts.lock().unwrap().len(), 1);
    // The next merge reports again.
    merge(
        &mut c,
        &d,
        push_pull(false, vec![node("x", addr(3), MemberState::Alive, 4)]),
    )
    .unwrap();
    assert_eq!(d.conflicts.lock().unwrap().len(), 2);
}

// req: ARC-6
#[test]
fn mapped_advertise_address_is_not_a_conflict_with_itself() {
    let mapped = SocketAddr::new(
        IpAddr::V6(Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped()),
        PORT,
    );
    let mut c = Core::new(
        config("n0", mapped, plain()),
        Arc::new(SeededRng::new(7)),
        S,
    )
    .unwrap();
    assert_eq!(c.local().addr, addr(1), "canonicalised once in Core::new");
    let d = Recorder::default();
    // Our own alive echoed back, in the 16-byte and the 4-byte form: no conflict, no refute.
    for bytes in [mapped_bytes(), vec![10, 0, 0, 1]] {
        let mut me = node("n0", addr(1), MemberState::Alive, 1);
        me.addr = bytes;
        me.meta = Vec::new();
        merge(&mut c, &d, push_pull(false, vec![me])).unwrap();
    }
    assert!(d.conflicts.lock().unwrap().is_empty());
    assert_eq!(c.local().incarnation, 1);
}

fn mapped_bytes() -> Vec<u8> {
    Ipv4Addr::new(10, 0, 0, 1)
        .to_ipv6_mapped()
        .octets()
        .to_vec()
}

// req: WIRE-002, ARC-6
#[test]
fn entries_that_could_not_be_gossiped_are_ignored() {
    // ruling M4b-Q63: Meta over `Limits::meta` (512, §8.7); ruling M4b-Q62: an alive that does
    // not fit one datagram. Neither is merged; the other entries are.
    let mut big_meta = node("meta", addr(2), MemberState::Alive, 1);
    big_meta.meta = vec![b'm'; 513];
    let long = "l".repeat(1400);
    let nodes = vec![
        big_meta,
        node(&long, addr(3), MemberState::Alive, 1),
        node("ok", addr(4), MemberState::Alive, 1),
    ];
    let mut c = core();
    merge(&mut c, &Recorder::default(), push_pull(false, nodes)).unwrap();
    assert_eq!(state(&c, "meta"), None);
    assert_eq!(state(&c, &long), None);
    assert_eq!(state(&c, "ok"), Some(MemberState::Alive));
}

// req: WIRE-002
#[test]
fn pushpull_entry_refused_by_hook_is_skipped_rest_applied() {
    // gossip.md §10.10 step 3: each alive entry passes the alive hook, also with `Join` false.
    let mut c = core();
    let d = Recorder {
        refuse_alive: Some("r2".into()),
        ..Recorder::default()
    };
    let pp = push_pull(
        false,
        vec![
            node("r1", addr(2), MemberState::Alive, 1),
            node("r2", addr(3), MemberState::Alive, 1),
        ],
    );
    merge(&mut c, &d, pp).unwrap();
    assert_eq!(state(&c, "r1"), Some(MemberState::Alive));
    assert_eq!(state(&c, "r2"), None);
    assert_eq!(*d.merges.lock().unwrap(), vec![(b"serf".to_vec(), false)]);
}
