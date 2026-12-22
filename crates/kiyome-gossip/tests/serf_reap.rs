//! Serf name conflicts, reap and reconnect (unsu `docs/protocol/gossip.md` §9.2, §13.6,
//! §13.7; rulings M4b-Q15, M4b-Q81, M4b-Q83, M4b-Q88, M4b-Q103).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only crate

mod support;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use kiyome_gossip::internals::members::{Member, MemberState};
use kiyome_gossip::internals::serf::{
    CONFLICT_RESPONSE, LeaveIntent, MemberRecord, QUERY, QUERY_FLAG_ACK, Query, QueryResponse,
    Serf, SerfAction, SerfConfig, SerfDelegate, SerfEvent, SerfMsg, decode_conflict_response,
    decode_serf, encode_conflict_response, encode_serf, encode_tags,
};
use kiyome_gossip::{Delegate, MemberEvent};
use kiyome_testkit::{FakeClock, SeededRng};
use support::{PORT, S, VSN, addr, ip_bytes, test_lan, test_serf};

const LOCAL: &str = "n0";
/// The address of a node claiming a known name.
const CLAIMANT: u8 = 7;
const ORIGIN: u8 = 9;
const HOUR: Duration = Duration::from_secs(3600);
/// gossip.md §9.2: reap every 15 s, reconnect every 30 s.
const REAP: Duration = Duration::from_secs(15);
const RECONNECT: Duration = Duration::from_secs(30);
/// gossip.md §13.7.
const CONFLICT_QUERY: &str = "_serf_conflict";

fn serf_cfg(tweak: impl FnOnce(&mut SerfConfig)) -> Serf {
    let mut cfg = SerfConfig::new(BTreeMap::new(), test_serf()).unwrap();
    tweak(&mut cfg);
    cfg.validate().unwrap();
    let mut s = Serf::new(
        LOCAL.into(),
        cfg,
        &test_lan(),
        Arc::new(SeededRng::new(7)),
        Duration::ZERO,
    );
    join(&mut s, LOCAL, 1, &[]);
    s
}

/// `n0` at `addr(1)`, with the §9.2 timings.
fn serf() -> Serf {
    serf_cfg(|_| {})
}

fn member(name: &str, last: u8, tags: &[(&str, &str)], state: MemberState) -> Member {
    let tags: BTreeMap<String, String> = tags
        .iter()
        .map(|(k, v)| ((*k).into(), (*v).into()))
        .collect();
    let meta = if tags.is_empty() {
        Vec::new()
    } else {
        encode_tags(&tags, 512).unwrap()
    };
    Member::new(name.into(), addr(last), meta, VSN, 1, state, Duration::ZERO)
}

fn join(s: &mut Serf, name: &str, last: u8, tags: &[(&str, &str)]) {
    let m = member(name, last, tags, MemberState::Alive);
    s.on_member_event(&MemberEvent::Join(m), Duration::ZERO);
    events(s);
}

/// memberlist reports `name` dead at `at`: alive becomes failed, leaving becomes left
/// (gossip.md §13.2).
fn gone(s: &mut Serf, name: &str, at: Duration) {
    let m = member(name, 0, &[], MemberState::Dead);
    s.on_member_event(&MemberEvent::Leave(m), at);
}

/// `n1` to `n{n}`, alive, at `addr(2)` and up.
fn peers(s: &mut Serf, n: u8) {
    for i in 1..=n {
        join(s, &format!("n{i}"), i + 1, &[]);
    }
}

fn events(s: &mut Serf) -> Vec<SerfEvent> {
    std::iter::from_fn(|| s.poll_event()).collect()
}

fn actions(s: &mut Serf) -> Vec<SerfAction> {
    std::iter::from_fn(|| s.poll_action()).collect()
}

/// Runs every timer of `s` due up to `until`.
fn run(s: &mut Serf, until: Duration) {
    while let Some(at) = s.poll_deadline().filter(|at| *at <= until) {
        s.handle_timeout(at);
    }
}

fn reaped(s: &mut Serf) -> Vec<String> {
    events(s)
        .into_iter()
        .filter_map(|e| match e {
            SerfEvent::MemberReap(m) => Some(m.name),
            _ => None,
        })
        .collect()
}

/// The queries queued for gossip, the queues then drained.
fn queued_queries(s: &mut Serf) -> Vec<Query> {
    let first = s.broadcasts(2, usize::MAX);
    while !s.broadcasts(2, usize::MAX).is_empty() {}
    first
        .iter()
        .filter(|m| m[0] == QUERY)
        .map(|m| match decode_serf(m).unwrap() {
            SerfMsg::Query(q) => q,
            other => panic!("not a query: {other:?}"),
        })
        .collect()
}

fn conflict(s: &mut Serf, name: &str, existing: u8) {
    let existing = member(name, existing, &[], MemberState::Alive);
    let other = member(name, CLAIMANT, &[], MemberState::Alive);
    s.on_conflict(&existing, &other, Duration::ZERO);
}

/// A conflict response from `from` naming the local node at `addr(last)`, or nil.
fn conflict_reply(q: &Query, from: &str, last: Option<u8>) -> Vec<u8> {
    let ip = last.map(|last| ip_bytes(addr(last)));
    reply_payload(q, from, conflict_payload(ip))
}

fn conflict_payload(ip: Option<Vec<u8>>) -> Vec<u8> {
    let record = ip.map(|addr| MemberRecord {
        name: LOCAL.into(),
        addr,
        port: PORT,
        status: 1,
        ..MemberRecord::default()
    });
    encode_conflict_response(record.as_ref())
}

fn reply_payload(q: &Query, from: &str, payload: Vec<u8>) -> Vec<u8> {
    encode_serf(&SerfMsg::QueryResponse(QueryResponse {
        ltime: q.ltime,
        id: q.id,
        from: from.into(),
        flags: 0,
        payload,
    }))
}

/// `n0` with `n1` to `n{n}` in a conflict about itself; the conflict query it sent.
fn resolving(n: u8) -> (Serf, Query) {
    resolving_with(n, |_| {})
}

fn resolving_with(n: u8, tweak: impl FnOnce(&mut SerfConfig)) -> (Serf, Query) {
    let mut s = serf_cfg(tweak);
    peers(&mut s, n);
    conflict(&mut s, LOCAL, 1);
    let q = queued_queries(&mut s).pop().unwrap();
    (s, q)
}

// req: WIRE-002
#[test]
fn conflict_about_another_node_is_only_logged() {
    // gossip.md §13.7: Serf acts only when the existing entry is the local node.
    let mut s = serf();
    peers(&mut s, 2);
    conflict(&mut s, "n1", 2);
    assert_eq!(queued_queries(&mut s), []);
    assert_eq!(actions(&mut s), []);
    assert_eq!(s.take_sends(), []);
    assert_eq!(events(&mut s), []);
}

// req: WIRE-002
#[test]
fn conflict_about_self_starts_a_conflict_query() {
    // gossip.md §13.7: a `_serf_conflict` query whose payload is the local name.
    let mut s = serf();
    peers(&mut s, 2);
    conflict(&mut s, LOCAL, 1);
    let q = queued_queries(&mut s);
    assert_eq!(q.len(), 1);
    assert_eq!(q[0].name, CONFLICT_QUERY);
    assert_eq!(q[0].payload, LOCAL.as_bytes());
    assert_eq!(q[0].source_node, LOCAL);
    // ruling: M4b-Q83 — the default timeout (gossip.md §13.5: 3 alive, 3.2 s).
    assert_eq!(q[0].timeout, 3_200_000_000);
    // Internal: not shown (§13.5), and the local node does not answer its own name.
    assert_eq!(events(&mut s), []);
    assert_eq!(s.take_sends(), []);
}

// req: WIRE-002
#[test]
fn conflict_resolution_off_does_nothing() {
    // gossip.md §13.7: the query runs only with name conflict resolution on.
    let mut s = serf_cfg(|c| c.name_conflict_resolution = false);
    peers(&mut s, 2);
    conflict(&mut s, LOCAL, 1);
    assert_eq!(queued_queries(&mut s), []);
    run(&mut s, 10 * S);
    assert_eq!(actions(&mut s), []);
}

// req: WIRE-002
#[test]
fn minority_node_shuts_down_on_conflict() {
    // gossip.md §13.7: 0 of 2 matching is below 2 / 2 + 1.
    let (mut s, q) = resolving(2);
    s.on_message(&conflict_reply(&q, "n1", Some(CLAIMANT)), S);
    s.on_message(&conflict_reply(&q, "n2", None), S);
    // Internal replies are not shown to the caller.
    assert!(s.poll_reply().is_none());
    assert_eq!(actions(&mut s), [], "decided only at the timeout");
    run(&mut s, 10 * S);
    assert_eq!(actions(&mut s), vec![SerfAction::Shutdown]);
}

// req: WIRE-002
#[test]
fn majority_node_stays() {
    // gossip.md §13.7: 2 of 3 matching is at least 3 / 2 + 1.
    let (mut s, q) = resolving(3);
    s.on_message(&conflict_reply(&q, "n1", Some(1)), S);
    s.on_message(&conflict_reply(&q, "n2", Some(1)), S);
    s.on_message(&conflict_reply(&q, "n3", Some(CLAIMANT)), S);
    run(&mut s, 10 * S);
    assert_eq!(actions(&mut s), []);
}

// req: WIRE-002
#[test]
fn zero_conflict_responses_keep_the_node() {
    // ruling: M4b-Q111 — below `conflict_min_responses` (1) counted, the node stays.
    let (mut s, _) = resolving(1);
    run(&mut s, 10 * S);
    assert_eq!(actions(&mut s), []);
}

// req: WIRE-002
#[test]
fn one_non_matching_response_from_the_only_peer_shuts_down() {
    // gossip.md §13.7: 0 of 1 matching; one response can decide (ruling M4b-Q83: a forged
    // one too, in a plaintext pool).
    let (mut s, q) = resolving(1);
    s.on_message(&conflict_reply(&q, "n1", Some(CLAIMANT)), S);
    run(&mut s, 10 * S);
    assert_eq!(actions(&mut s), vec![SerfAction::Shutdown]);
}

// req: WIRE-002
#[test]
fn tie_shuts_down() {
    // gossip.md §13.7: 1 of 2 matching is below 2 / 2 + 1.
    let (mut s, q) = resolving(2);
    s.on_message(&conflict_reply(&q, "n1", Some(1)), S);
    s.on_message(&conflict_reply(&q, "n2", Some(CLAIMANT)), S);
    run(&mut s, 10 * S);
    assert_eq!(actions(&mut s), vec![SerfAction::Shutdown]);
}

// req: WIRE-002
#[test]
fn ipv4_mapped_record_matches() {
    // ruling: M4b-Q111 — `Addr` is compared in canonical form (M4b-Q47).
    let (mut s, q) = resolving(1);
    let mapped = std::net::Ipv4Addr::new(10, 0, 0, 1)
        .to_ipv6_mapped()
        .octets();
    s.on_message(
        &reply_payload(&q, "n1", conflict_payload(Some(mapped.to_vec()))),
        S,
    );
    run(&mut s, 10 * S);
    assert_eq!(actions(&mut s), [], "1 of 1 matching");
}

// req: WIRE-002
#[test]
fn uncounted_conflict_replies_take_no_slot() {
    // ruling: M4b-Q111 — replies from unknown, local or failed names, acks and payloads
    // that are not `[6]` + a record or nil are dropped before they take a
    // `query_responses` slot, so a genuine reply afterwards still counts.
    let (mut s, q) = resolving_with(3, |c| c.limits.query_responses = 1);
    gone(&mut s, "n3", Duration::ZERO);
    for from in ["x1", LOCAL, "n3"] {
        s.on_message(&conflict_reply(&q, from, Some(CLAIMANT)), S);
    }
    s.on_message(&reply_payload(&q, "n2", vec![0xff]), S);
    s.on_message(&reply_payload(&q, "n2", vec![CONFLICT_RESPONSE, 0xc1]), S);
    let mut ack = decode_serf(&conflict_reply(&q, "n2", Some(CLAIMANT))).unwrap();
    if let SerfMsg::QueryResponse(r) = &mut ack {
        r.flags = QUERY_FLAG_ACK;
    }
    s.on_message(&encode_serf(&ack), S);
    // The genuine reply counts; a second one under the same name does not.
    s.on_message(&conflict_reply(&q, "n2", Some(CLAIMANT)), S);
    s.on_message(&conflict_reply(&q, "n2", Some(1)), S);
    s.on_message(&conflict_reply(&q, "n1", Some(1)), S);
    run(&mut s, 10 * S);
    assert_eq!(
        actions(&mut s),
        vec![SerfAction::Shutdown],
        "0 of 1 matching"
    );
}

// req: WIRE-002
#[test]
fn conflict_response_carries_the_member_record() {
    // gossip.md §13.7: `[6]` + the receiver's record for the name, nil when unknown, and
    // no answer from the node with that name.
    let mut s = serf();
    join(&mut s, "n1", 2, &[("role", "node")]);
    let ask = |ltime: u64, name: &str| {
        encode_serf(&SerfMsg::Query(Query {
            ltime,
            id: 1,
            addr: ip_bytes(addr(ORIGIN)),
            port: PORT,
            source_node: "origin".into(),
            filters: Vec::new(),
            flags: 0,
            relay_factor: 0,
            timeout: 1_000_000_000,
            name: CONFLICT_QUERY.into(),
            payload: name.as_bytes().to_vec(),
        }))
    };
    let answer = |s: &mut Serf| {
        let sends = s.take_sends();
        assert_eq!(sends.len(), 1);
        assert_eq!(sends[0].0, addr(ORIGIN));
        let SerfMsg::QueryResponse(r) = decode_serf(&sends[0].1).unwrap() else {
            panic!("not a response")
        };
        assert_eq!((r.from.as_str(), r.flags), (LOCAL, 0));
        assert_eq!(r.payload[0], CONFLICT_RESPONSE);
        decode_conflict_response(&r.payload).unwrap()
    };
    s.on_message(&ask(5, "n1"), S);
    let record = answer(&mut s).unwrap();
    assert_eq!(
        record,
        MemberRecord {
            name: "n1".into(),
            addr: vec![10, 0, 0, 2],
            port: PORT,
            tags: BTreeMap::from([("role".into(), "node".into())]),
            status: 1, // gossip.md §13.1: alive
            protocol_min: VSN.0[0],
            protocol_max: VSN.0[1],
            protocol_cur: VSN.0[2],
            delegate_min: VSN.0[3],
            delegate_max: VSN.0[4],
            delegate_cur: VSN.0[5],
        }
    );
    s.on_message(&ask(6, "nobody"), S);
    assert_eq!(answer(&mut s), None);
    assert_eq!(
        encode_conflict_response(None),
        vec![CONFLICT_RESPONSE, 0xc0]
    );
    s.on_message(&ask(7, LOCAL), S);
    assert_eq!(s.take_sends(), []);
    assert_eq!(events(&mut s), [], "internal queries are not shown");
}

// req: WIRE-002
#[test]
fn delegate_routes_conflicts_to_serf() {
    // ruling: M4b-Q83 — `notify_conflict` reaches `on_conflict`.
    let mut s = serf();
    peers(&mut s, 2);
    let d = SerfDelegate::new(s, Arc::new(FakeClock::default()), 1);
    let existing = member(LOCAL, 1, &[], MemberState::Alive);
    let other = member(LOCAL, CLAIMANT, &[], MemberState::Alive);
    d.notify_conflict(&existing, &other);
    assert_eq!(d.with(queued_queries)[0].name, CONFLICT_QUERY);
}

// req: WIRE-002
#[test]
fn second_conflict_waits_for_the_first() {
    // ruling: M4b-Q83 — one resolution at a time; conflicts during it are only logged.
    let (mut s, _) = resolving(2);
    conflict(&mut s, LOCAL, 1);
    assert_eq!(queued_queries(&mut s), []);
    // Once the first is decided, a new conflict starts a new resolution.
    run(&mut s, 10 * S);
    conflict(&mut s, LOCAL, 1);
    assert_eq!(queued_queries(&mut s).len(), 1);
}

// req: WIRE-002
#[test]
fn failed_member_is_reaped_after_the_reconnect_timeout() {
    // gossip.md §13.6: reap every 15 s; failed members older than 72 h (§9.2) are erased.
    let mut s = serf();
    peers(&mut s, 1);
    gone(&mut s, "n1", Duration::ZERO);
    events(&mut s);
    run(&mut s, 72 * HOUR);
    assert_eq!(reaped(&mut s), Vec::<String>::new());
    assert!(s.member("n1").is_some());
    run(&mut s, 72 * HOUR + REAP);
    assert_eq!(reaped(&mut s), ["n1"]);
    assert!(s.member("n1").is_none());
}

// req: WIRE-002
#[test]
fn left_member_is_reaped_after_the_tombstone_timeout() {
    // gossip.md §13.6: left members older than 24 h (§9.2) are erased.
    let mut s = serf();
    peers(&mut s, 1);
    let leave = LeaveIntent {
        ltime: 10,
        node: "n1".into(),
        prune: false,
    };
    s.on_message(&encode_serf(&SerfMsg::Leave(leave)), Duration::ZERO);
    gone(&mut s, "n1", Duration::ZERO);
    assert!(matches!(&events(&mut s)[..], [SerfEvent::MemberLeave(_)]));
    run(&mut s, 24 * HOUR);
    assert_eq!(reaped(&mut s), Vec::<String>::new());
    run(&mut s, 24 * HOUR + REAP);
    assert_eq!(reaped(&mut s), ["n1"]);
}

// req: WIRE-002
#[test]
fn force_leave_restarts_the_reap_clock() {
    // gossip.md §13.1: the time of the last leave or failure; failed at 0, force-left at
    // 10 h, so kept for the tombstone timeout (24 h) from 10 h.
    let mut s = serf();
    peers(&mut s, 1);
    gone(&mut s, "n1", Duration::ZERO);
    run(&mut s, 10 * HOUR);
    s.force_leave("n1", false, 10 * HOUR).unwrap();
    events(&mut s);
    run(&mut s, 34 * HOUR);
    assert_eq!(reaped(&mut s), Vec::<String>::new());
    run(&mut s, 34 * HOUR + REAP);
    assert_eq!(reaped(&mut s), ["n1"]);
}

// req: WIRE-002
#[test]
fn timeout_tag_overrides() {
    // gossip.md §13.6: the tag holds a Go duration; 0 or text that does not parse means no
    // override, and it applies to failed and left members alike.
    let mut s = serf_cfg(|c| c.reconnect_timeout_tag = Some("rc_tm".into()));
    join(&mut s, "n1", 2, &[("rc_tm", "1h")]);
    join(&mut s, "n2", 3, &[("rc_tm", "0")]);
    join(&mut s, "n3", 4, &[("rc_tm", "junk")]);
    join(&mut s, "n4", 5, &[("rc_tm", "1h")]);
    for n in ["n1", "n2", "n3"] {
        gone(&mut s, n, Duration::ZERO);
    }
    let leave = LeaveIntent {
        ltime: 10,
        node: "n4".into(),
        prune: false,
    };
    s.on_message(&encode_serf(&SerfMsg::Leave(leave)), Duration::ZERO);
    gone(&mut s, "n4", Duration::ZERO);
    events(&mut s);
    run(&mut s, HOUR);
    assert_eq!(reaped(&mut s), Vec::<String>::new());
    run(&mut s, HOUR + REAP);
    assert_eq!(reaped(&mut s), ["n1", "n4"]);
    run(&mut s, 72 * HOUR + REAP);
    assert_eq!(reaped(&mut s), ["n2", "n3"]);

    // ruling: M4b-Q112 — an override is capped at max(72 h, 24 h).
    let mut s = serf_cfg(|c| c.reconnect_timeout_tag = Some("rc_tm".into()));
    join(&mut s, "n1", 2, &[("rc_tm", "100000h")]);
    gone(&mut s, "n1", Duration::ZERO);
    run(&mut s, 72 * HOUR);
    assert!(s.member("n1").is_some());
    run(&mut s, 72 * HOUR + REAP);
    assert!(s.member("n1").is_none());

    // Without `reconnect_timeout_tag`, no tag overrides.
    let mut s = serf();
    join(&mut s, "n1", 2, &[("rc_tm", "1h")]);
    gone(&mut s, "n1", Duration::ZERO);
    run(&mut s, HOUR + REAP);
    assert!(s.member("n1").is_some());
}

// req: WIRE-002
#[test]
fn local_node_is_never_reaped_or_reconnected() {
    // ruling: M4b-Q103 — no network input erases the local node.
    let mut s = serf_cfg(|c| c.reconnect_timeout_tag = Some("rc_tm".into()));
    gone(&mut s, LOCAL, Duration::ZERO);
    run(&mut s, 72 * HOUR + REAP);
    assert!(s.member(LOCAL).is_some());
    assert_eq!(actions(&mut s), []);
}

// req: WIRE-002
#[test]
fn reconnect_attempts_follow_the_failed_ratio() {
    // gossip.md §13.6: 1 failed of 3 gives p = 1 / (3 - 1), about half of the ticks (obs).
    let mut s = serf();
    peers(&mut s, 2);
    gone(&mut s, "n2", Duration::ZERO);
    run(&mut s, 1000 * RECONNECT);
    let joins = actions(&mut s);
    assert!(
        (450..=550).contains(&joins.len()),
        "{} attempts in 1000 ticks",
        joins.len()
    );
    for a in joins {
        assert_eq!(
            a,
            SerfAction::Join {
                addr: "n2/10.0.0.3:7000".into(),
                ignore_old: false
            }
        );
    }
    // Nothing failed, nothing attempted.
    let mut s = serf();
    peers(&mut s, 2);
    run(&mut s, 100 * RECONNECT);
    assert_eq!(actions(&mut s), []);
}

// req: WIRE-002
#[test]
fn reconnect_uses_the_ignore_old_option() {
    // ruling: M4b-Q15, M4b-Q81 — reconnect joins carry `ignore_old_events_on_reconnect`.
    let mut s = serf_cfg(|c| c.ignore_old_events_on_reconnect = true);
    peers(&mut s, 1);
    gone(&mut s, "n1", Duration::ZERO);
    // gossip.md §13.6: 1 failed of 2, so p = 1 / 1.
    run(&mut s, RECONNECT);
    assert_eq!(
        actions(&mut s),
        vec![SerfAction::Join {
            addr: "n1/10.0.0.2:7000".into(),
            ignore_old: true
        }]
    );
}
