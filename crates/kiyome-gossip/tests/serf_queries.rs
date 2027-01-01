//! Serf queries, filters and relays (unsu `docs/protocol/gossip.md` §11.2, §12.2, §12.5,
//! §13.5; rulings M4b-Q47, M4b-Q74, M4b-Q75, M4b-Q76, M4b-Q77, M4b-Q78, M4b-Q86, M4b-Q102).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only crate

mod support;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kiyome_gossip::internals::members::{Member, MemberState};
use kiyome_gossip::internals::serf::{
    Filter, JOIN, QUERY, QUERY_FLAG_ACK, QUERY_FLAG_NO_BROADCAST, QUERY_RESPONSE, Query,
    QueryParams, QueryReply, QueryRequest, QueryResponse, RelayAddr, RelayHeader, Serf, SerfConfig,
    SerfDelegate, SerfError, SerfEvent, SerfLimits, SerfMsg, USER_EVENT, UserEvent, decode_serf,
    decode_state, default_query_timeout, encode_filter, encode_serf,
};
use kiyome_gossip::{Delegate, MemberEvent, Vsn};
use kiyome_testkit::{FakeClock, SeededRng};
use support::{MS, PORT, S, VSN, addr, ip_bytes, test_lan, test_serf};

const LOCAL: &str = "n0";
/// The querying node's address is `addr(ORIGIN)`.
const ORIGIN: u8 = 9;

fn serf_with(cfg: SerfConfig, vsn: Vsn) -> Serf {
    let mut s = Serf::new(
        LOCAL.into(),
        cfg,
        &test_lan(),
        Arc::new(SeededRng::new(1)),
        Duration::ZERO,
    );
    join(&mut s, LOCAL, 1, vsn);
    s.poll_event();
    s
}

/// A Serf for `n0` at `addr(1)` that has seen its own memberlist join.
fn serf() -> Serf {
    serf_with(SerfConfig::new(BTreeMap::new(), test_serf()).unwrap(), VSN)
}

fn serf_limits(tweak: impl FnOnce(&mut SerfLimits)) -> Serf {
    let mut cfg = SerfConfig::new(BTreeMap::new(), test_serf()).unwrap();
    tweak(&mut cfg.limits);
    cfg.validate().unwrap();
    serf_with(cfg, VSN)
}

fn join(s: &mut Serf, name: &str, last: u8, vsn: Vsn) {
    let m = Member::new(
        name.into(),
        addr(last),
        Vec::new(),
        vsn,
        1,
        MemberState::Alive,
        Duration::ZERO,
    );
    s.on_member_event(&MemberEvent::Join(m), Duration::ZERO);
}

/// `n1` to `n{n}`, alive, at `addr(2)` and up.
fn peers(s: &mut Serf, n: u8) {
    for i in 1..=n {
        join(s, &format!("n{i}"), i + 1, VSN);
    }
    events(s);
}

/// A query from `origin` at `addr(ORIGIN)`, asking for an ack, with a 1 s timeout (arbitrary).
fn query(ltime: u64, id: u32) -> Query {
    Query {
        ltime,
        id,
        addr: ip_bytes(addr(ORIGIN)),
        port: PORT,
        source_node: "origin".into(),
        filters: Vec::new(),
        flags: QUERY_FLAG_ACK,
        relay_factor: 0,
        timeout: 1_000_000_000,
        name: "q".into(),
        payload: b"p".to_vec(),
    }
}

fn enc(q: &Query) -> Vec<u8> {
    encode_serf(&SerfMsg::Query(q.clone()))
}

fn response(ltime: u64, id: u32, from: &str, flags: u32, payload: &[u8]) -> Vec<u8> {
    encode_serf(&SerfMsg::QueryResponse(QueryResponse {
        ltime,
        id,
        from: from.into(),
        flags,
        payload: payload.to_vec(),
    }))
}

fn relay_to(dest: SocketAddr, name: &str, inner: &[u8]) -> Vec<u8> {
    let h = RelayHeader {
        dest_addr: RelayAddr {
            ip: ip_bytes(dest),
            port: i64::from(dest.port()),
            zone: String::new(),
        },
        dest_name: name.into(),
    };
    encode_serf(&SerfMsg::Relay(h, inner.to_vec()))
}

fn events(s: &mut Serf) -> Vec<SerfEvent> {
    std::iter::from_fn(|| s.poll_event()).collect()
}

fn requests(s: &mut Serf) -> Vec<QueryRequest> {
    events(s)
        .into_iter()
        .map(|e| match e {
            SerfEvent::Query(q) => q,
            other => panic!("not a query: {other:?}"),
        })
        .collect()
}

fn replies(s: &mut Serf) -> Vec<(kiyome_gossip::internals::serf::QueryId, QueryReply)> {
    std::iter::from_fn(|| s.poll_reply()).collect()
}

// req: SEC-002, SEC-004
#[test]
fn an_own_key_query_ends_with_its_time_and_shows_no_key() {
    const KEY: &[u8] = b"unsu-test-key";
    let mut s = serf();
    peers(&mut s, 2);
    s.answer_key_queries();
    let (now, params) = (Duration::ZERO, QueryParams::default());
    let id = s.query("_serf_use-key", KEY, params, now).unwrap();
    let q = s.poll_key_request().unwrap();
    assert!(s.query_waits(&q));
    s.answer_key(&q, KEY, now).unwrap();
    let got = replies(&mut s);
    let from = LOCAL.to_owned();
    let payload = KEY.to_vec();
    assert_eq!(got, [(id, QueryReply::Response { from, payload })]);
    let sent = kiyome_gossip::internals::wire::Msg::User(KEY.to_vec());
    let text = format!("{s:?} {q:?} {got:?} {sent:?}");
    assert!(text.contains("_serf_use-key"), "{text}");
    for key in ["unsu-test", "117, 110, 115, 117"] {
        assert!(!text.contains(key), "{text}");
    }
    // As any late answer.
    s.handle_timeout(q.deadline);
    assert!(!s.query_waits(&q));
    let late = s.answer_key(&q, KEY, q.deadline);
    assert!(matches!(late, Err(SerfError::DeadlinePassed)), "{late:?}");
}

/// Collects the fields of every event.
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<String>>>);

impl tracing::Subscriber for Logs {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let logs = Arc::clone(&self.0);
        event.record(
            &mut move |f: &tracing::field::Field, v: &dyn std::fmt::Debug| {
                logs.lock().unwrap().push(format!("{f}={v:?}"));
            },
        );
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

// req: SEC-002, SEC-004
#[test]
fn a_key_answer_too_long_for_a_relay_is_logged() {
    let mut s = serf();
    peers(&mut s, 1);
    s.answer_key_queries();
    let logs = Logs::default();
    // 940 bytes fit the answer and not the relay; without a relay there is nothing to tell.
    for (id, name, len, relay_factor, told) in [
        (1, "_serf_list-keys", 940, 1, true),
        (2, "_serf_list-keys", 10, 1, false),
        (3, "_serf_list-keys", 940, 0, false),
        (4, "q", 940, 1, false),
    ] {
        let mut q = query(5, id);
        (q.flags, q.relay_factor) = (0, relay_factor);
        name.clone_into(&mut q.name);
        s.on_message(&enc(&q), S);
        let q = s
            .poll_key_request()
            .unwrap_or_else(|| requests(&mut s).remove(0));
        let answer = || s.respond(&q, &vec![b'k'; len], S).unwrap();
        tracing::subscriber::with_default(logs.clone(), answer);
        let direct = s.take_sends();
        assert_eq!(direct.len(), if len == 10 { 2 } else { 1 });
        let lines = std::mem::take(&mut *logs.0.lock().unwrap());
        assert_eq!(!lines.is_empty(), told, "{id}: {lines:?}");
        assert!(!lines.concat().contains("107, 107"), "{lines:?}");
    }
}

/// Everything queued, then the queues drained (each message is retransmitted, §11.1).
fn queued(s: &mut Serf) -> Vec<Vec<u8>> {
    let first = s.broadcasts(2, usize::MAX);
    while !s.broadcasts(2, usize::MAX).is_empty() {}
    first
}

fn query_clock(s: &Serf) -> u64 {
    decode_state(&s.local_state(), &SerfLimits::default())
        .unwrap()
        .query_ltime
}

fn sent_query(s: &mut Serf) -> Query {
    match decode_serf(&queued(s)[0]).unwrap() {
        SerfMsg::Query(q) => q,
        other => panic!("not a query: {other:?}"),
    }
}

// req: WIRE-002
#[test]
fn default_timeout_is_3_2_s_for_3_members() {
    // gossip.md §13.5: gossip interval x 16 x ceil(log10(alive + 1)); LAN 200 ms (§9.1).
    let gi = test_lan().gossip_interval;
    assert_eq!(default_query_timeout(gi, 16, 3), 3200 * MS);
    assert_eq!(default_query_timeout(gi, 16, 9), 3200 * MS);
    assert_eq!(default_query_timeout(gi, 16, 10), 6400 * MS);
    // A query without a timeout carries it; only alive members count.
    let mut s = serf();
    peers(&mut s, 2);
    join(&mut s, "gone", 5, VSN);
    let gone = s.member("gone").unwrap().clone();
    let m = Member::new(
        gone.name,
        gone.addr,
        Vec::new(),
        VSN,
        1,
        MemberState::Dead,
        Duration::ZERO,
    );
    s.on_member_event(&MemberEvent::Leave(m), Duration::ZERO);
    s.query("q", b"", QueryParams::default(), S).unwrap();
    assert_eq!(sent_query(&mut s).timeout, 3_200_000_000);
}

// req: WIRE-002
#[test]
fn query_ltime_is_read_before_local_handling() {
    let mut s = serf();
    let mut params = QueryParams::default();
    params.relay_factor = 2;
    params.timeout = Some(S);
    let id = s.query("q", b"x", params, S).unwrap();
    // gossip.md §12.3: the query clock starts at 1; the local handling witnesses it.
    assert_eq!(id.ltime, 1);
    assert_eq!(query_clock(&s), 2);
    // gossip.md §13.5: a random non-negative 31-bit ID.
    assert!(id.id < 1 << 31);
    let q = sent_query(&mut s);
    assert_eq!(
        q,
        Query {
            ltime: 1,
            id: id.id,
            addr: ip_bytes(addr(1)),
            port: PORT,
            source_node: LOCAL.into(),
            filters: Vec::new(),
            flags: 0,
            relay_factor: 2,
            timeout: 1_000_000_000,
            name: "q".into(),
            payload: b"x".to_vec(),
        }
    );
    // The local node is a recipient too.
    let local = requests(&mut s);
    assert_eq!(local.len(), 1);
    assert_eq!((local[0].ltime, local[0].id), (1, id.id));
    let next = s.query("q", b"x", QueryParams::default(), S).unwrap();
    assert_eq!(next.ltime, 2);
}

// req: WIRE-002
#[test]
fn query_over_1024_bytes_is_refused() {
    let mut s = serf();
    let err = s
        .query("q", &[0; 1024], QueryParams::default(), S)
        .unwrap_err();
    assert!(matches!(err, SerfError::QueryTooLarge { len, max: 1024 } if len > 1024));
    let mut filtered = QueryParams::default();
    filtered.filters = vec![Filter::Nodes(vec!["x".repeat(1020)])];
    assert!(matches!(
        s.query("q", b"", filtered, S),
        Err(SerfError::QueryTooLarge { .. })
    ));
    // Nothing changed.
    assert_eq!(query_clock(&s), 1);
    assert_eq!(queued(&mut s), Vec::<Vec<u8>>::new());
    assert_eq!(events(&mut s), []);
}

// req: WIRE-002
#[test]
fn query_needs_serf_protocol_4() {
    // gossip.md §13.5: Serf protocol 4 or more; `Vsn[5]` is the Serf current (§8.1).
    let cfg = SerfConfig::new(BTreeMap::new(), test_serf()).unwrap();
    let mut old = serf_with(cfg, Vsn([1, 5, 2, 2, 5, 3]));
    assert_eq!(
        old.query("q", b"", QueryParams::default(), S),
        Err(SerfError::ProtocolTooOld(3))
    );
    assert_eq!(query_clock(&old), 1);
    assert!(serf().query("q", b"", QueryParams::default(), S).is_ok());
}

// req: WIRE-002
#[test]
fn ack_goes_to_addr_port_and_is_relayed() {
    let mut s = serf();
    peers(&mut s, 2);
    // Serf protocol max 4: never a relay target (gossip.md §13.5).
    join(&mut s, "old", 4, Vsn([1, 5, 2, 2, 4, 4]));
    events(&mut s);
    let mut q = query(5, 7000);
    q.relay_factor = 2;
    s.on_message(&enc(&q), S);
    let ack = response(5, 7000, LOCAL, QUERY_FLAG_ACK, b"");
    // gossip.md §12.5 obs: an ack's empty Payload is nil.
    assert!(ack.ends_with(b"\xa7Payload\xc0"));
    let sends = s.take_sends();
    assert_eq!(sends.len(), 3);
    assert_eq!(sends[0], (addr(ORIGIN), ack.clone()));
    let relay = relay_to(addr(ORIGIN), "origin", &ack);
    let mut to: Vec<SocketAddr> = sends[1..]
        .iter()
        .map(|(a, m)| {
            assert_eq!(*m, relay);
            *a
        })
        .collect();
    to.sort();
    assert_eq!(to, vec![addr(2), addr(3)]);
}

// req: WIRE-002
#[test]
fn relay_needs_relay_factor_plus_one_members() {
    let mut s = serf();
    peers(&mut s, 1);
    // Two members known: a factor of 2 needs three.
    let mut q = query(5, 1);
    q.relay_factor = 2;
    s.on_message(&enc(&q), S);
    assert_eq!(s.take_sends().len(), 1);
    q.id = 2;
    q.relay_factor = 1;
    s.on_message(&enc(&q), S);
    let sends = s.take_sends();
    assert_eq!(sends.len(), 2);
    assert_eq!(sends[1].0, addr(2));
    // A failed member counts as known, but is not a target.
    join(&mut s, "n2", 3, VSN);
    let m = Member::new(
        "n2".into(),
        addr(3),
        Vec::new(),
        VSN,
        1,
        MemberState::Dead,
        Duration::ZERO,
    );
    s.on_member_event(&MemberEvent::Leave(m), Duration::ZERO);
    q.id = 3;
    q.relay_factor = 2;
    s.on_message(&enc(&q), S);
    let sends = s.take_sends();
    assert_eq!(sends.len(), 2);
    assert_eq!(sends[1].0, addr(2));
}

// req: WIRE-002
#[test]
fn response_is_answered_once_before_the_deadline() {
    let mut s = serf();
    peers(&mut s, 1);
    let mut q = query(5, 1);
    q.flags = 0;
    q.relay_factor = 1;
    s.on_message(&enc(&q), S);
    // No ack asked.
    assert_eq!(s.take_sends(), []);
    let [req] = requests(&mut s).try_into().unwrap();
    // Equality ignores whether it was answered.
    assert_eq!(req.clone(), req);
    assert_eq!(
        (
            req.ltime,
            req.id,
            req.name.as_str(),
            req.payload.as_slice(),
            req.source_node.as_str(),
            req.deadline
        ),
        (5, 1, "q", &b"p"[..], "origin", 2 * S)
    );
    s.respond(&req, b"answer", 1999 * MS).unwrap();
    let resp = response(5, 1, LOCAL, 0, b"answer");
    assert_eq!(
        s.take_sends(),
        vec![
            (addr(ORIGIN), resp.clone()),
            (addr(2), relay_to(addr(ORIGIN), "origin", &resp)),
        ]
    );
    assert_eq!(
        s.respond(&req, b"again", 1999 * MS),
        Err(SerfError::AlreadyResponded)
    );
    q.id = 2;
    s.on_message(&enc(&q), S);
    let [late] = requests(&mut s).try_into().unwrap();
    assert_eq!(
        s.respond(&late, b"late", 2 * S),
        Err(SerfError::DeadlinePassed)
    );
    assert!(matches!(
        s.respond(&late, &[0; 1024], S),
        Err(SerfError::ResponseTooLarge { len, max: 1024 }) if len > 1024
    ));
    // A refused response is not the answer.
    s.respond(&late, b"ok", S).unwrap();
    assert_eq!(s.take_sends().len(), 2);
}

// req: WIRE-002
#[test]
fn filtered_query_is_rebroadcast_but_not_answered() {
    let mut s = serf();
    let mut q = query(5, 1);
    q.filters = vec![encode_filter(&Filter::Nodes(vec!["other".into()]))];
    let msg = enc(&q);
    s.on_message(&msg, S);
    assert_eq!(events(&mut s), []);
    assert_eq!(s.take_sends(), []);
    assert_eq!(queued(&mut s), vec![msg]);
}

// req: WIRE-002
#[test]
fn no_broadcast_flag_suppresses_the_rebroadcast() {
    let mut s = serf();
    let mut q = query(5, 1);
    q.flags = QUERY_FLAG_ACK | QUERY_FLAG_NO_BROADCAST;
    s.on_message(&enc(&q), S);
    assert_eq!(requests(&mut s).len(), 1);
    assert_eq!(s.take_sends().len(), 1);
    assert_eq!(queued(&mut s), Vec::<Vec<u8>>::new());
}

// req: WIRE-002
#[test]
fn filters_match_as_section_13_5() {
    let tags = BTreeMap::from([("role".to_owned(), "node".to_owned())]);
    let mut s = serf_with(SerfConfig::new(tags, test_serf()).unwrap(), VSN);
    let tag = |t: &str, e: &str| {
        encode_filter(&Filter::Tag {
            tag: t.into(),
            expr: e.into(),
        })
    };
    let nodes = |n: &[&str]| encode_filter(&Filter::Nodes(n.iter().map(|&x| x.into()).collect()));
    let cases = [
        (vec![tag("role", "od")], true), // unanchored
        (vec![tag("role", "^od")], false),
        (vec![tag("dc", "^$")], true), // a missing tag is ""
        (vec![tag("dc", ".")], false),
        (vec![nodes(&["x", LOCAL])], true),
        (vec![nodes(&["x"])], false),
        (vec![nodes(&[LOCAL]), tag("role", "^no")], true), // all must match
        (vec![nodes(&[LOCAL]), tag("role", "x")], false),
        (vec![vec![7, 0x90]], false),    // unknown type
        (vec![vec![0, 0xc1]], false),    // does not decode
        (vec![tag("role", "(")], false), // does not compile
    ];
    for (i, (filters, applies)) in cases.into_iter().enumerate() {
        let mut q = query(5, u32::try_from(i).unwrap());
        q.filters = filters;
        s.on_message(&enc(&q), S);
        assert_eq!(requests(&mut s).len(), usize::from(applies), "case {i}");
    }
    // ruling: M4b-Q86 — over `regex_size` compiled, the expression does not compile.
    let big = tag("dc", "^$|a{200}");
    let mut q = query(5, 1);
    q.filters = vec![big];
    let mut roomy = serf();
    roomy.on_message(&enc(&q), S);
    assert_eq!(requests(&mut roomy).len(), 1);
    let mut tight = serf_limits(|l| l.regex_size = 1024);
    tight.on_message(&enc(&q), S);
    assert_eq!(requests(&mut tight), []);
}

// req: WIRE-002
#[test]
fn query_with_more_than_16_filters_is_rebroadcast_but_not_answered() {
    // ruling: M4b-Q110 — at most `query_filters` filters apply here.
    let mut s = serf();
    let all = encode_filter(&Filter::Nodes(vec![LOCAL.into()]));
    let mut q = query(5, 1);
    q.filters = vec![all.clone(); 16];
    s.on_message(&enc(&q), S);
    assert_eq!(requests(&mut s).len(), 1);
    assert_eq!(s.take_sends().len(), 1);
    queued(&mut s);
    q.id = 2;
    q.filters = vec![all; 17];
    let msg = enc(&q);
    s.on_message(&msg, S);
    assert_eq!(events(&mut s), []);
    assert_eq!(s.take_sends(), []);
    assert_eq!(queued(&mut s), vec![msg.clone()]);
    // Recorded: a copy is a duplicate.
    s.on_message(&msg, S);
    assert_eq!(queued(&mut s), Vec::<Vec<u8>>::new());
}

// req: WIRE-002
#[test]
fn query_with_an_unusable_addr_sends_nothing() {
    // ruling: M4b-Q106 — no reply address: delivered and rebroadcast, nothing sent.
    let mut s = serf();
    peers(&mut s, 2);
    let mut odd = query(5, 0);
    odd.addr = vec![10, 0, 0];
    let mut filtered = query(5, 1);
    filtered.addr = vec![224, 0, 0, 1];
    let mut loopback = query(5, 2);
    loopback.addr = vec![127, 0, 0, 1]; // the local address is not loopback (M4b-Q47)
    let mut port0 = query(5, 3);
    port0.port = 0;
    for mut q in [odd, filtered, loopback, port0] {
        q.relay_factor = 2;
        let msg = enc(&q);
        s.on_message(&msg, S);
        let [req] = requests(&mut s).try_into().unwrap();
        assert_eq!(queued(&mut s), vec![msg]);
        assert_eq!(s.respond(&req, b"r", S), Ok(()));
        assert_eq!(s.take_sends(), [], "query {}", q.id);
    }
}

// req: WIRE-002
#[test]
fn timeout_of_zero_or_below_ends_at_receipt() {
    // ruling: M4b-Q107 — the deadline is the time of receipt, and it is exclusive.
    let mut s = serf();
    for (id, timeout) in [(1, 0), (2, -5)] {
        let mut q = query(5, id);
        q.flags = 0;
        q.timeout = timeout;
        s.on_message(&enc(&q), S);
        let [req] = requests(&mut s).try_into().unwrap();
        assert_eq!(req.deadline, S);
        assert_eq!(s.respond(&req, b"r", S), Err(SerfError::DeadlinePassed));
    }
}

// req: WIRE-002
#[test]
fn duplicate_query_is_dropped() {
    let mut s = serf();
    let msg = enc(&query(5, 1));
    s.on_message(&msg, S);
    s.on_message(&msg, S);
    assert_eq!(requests(&mut s).len(), 1);
    assert_eq!(s.take_sends().len(), 1);
    assert_eq!(queued(&mut s), vec![msg]);
    // Another ID at the same time is new.
    s.on_message(&enc(&query(5, 2)), S);
    assert_eq!(requests(&mut s).len(), 1);
    // ruling: M4b-Q75 — at most `slot_entries` IDs per slot.
    let mut tight = serf_limits(|l| l.slot_entries = 2);
    for id in 1..=3 {
        tight.on_message(&enc(&query(5, id)), S);
    }
    assert_eq!(requests(&mut tight).len(), 2);
    // A slot that held another time is replaced.
    tight.on_message(&enc(&query(5 + 512, 3)), S);
    assert_eq!(requests(&mut tight).len(), 1);
}

// req: WIRE-002
#[test]
fn query_more_than_512_behind_is_dropped() {
    let mut s = serf();
    s.on_message(&enc(&query(999, 1)), S);
    assert_eq!(query_clock(&s), 1000);
    events(&mut s);
    // gossip.md §13.5: as events (§13.4), more than the 512 slots behind is dropped.
    s.on_message(&enc(&query(487, 2)), S);
    assert_eq!(requests(&mut s), []);
    s.on_message(&enc(&query(488, 3)), S);
    assert_eq!(requests(&mut s).len(), 1);
    // ruling: M4b-Q102 — an implausible time is dropped before it is witnessed.
    s.on_message(&enc(&query(u64::MAX - 1, 4)), S);
    assert_eq!(requests(&mut s), []);
    assert_eq!(query_clock(&s), 1000);
}

// req: WIRE-002
#[test]
fn relay_factor_above_5_is_clamped() {
    // ruling: M4b-Q76 — clamped to `max_relay_factor`.
    let mut q = query(5, 1);
    q.relay_factor = 9;
    let mut s = serf();
    peers(&mut s, 8);
    s.on_message(&enc(&q), S);
    assert_eq!(s.take_sends().len(), 1 + 5);
    let mut tight = serf_limits(|l| l.max_relay_factor = 2);
    peers(&mut tight, 8);
    tight.on_message(&enc(&q), S);
    assert_eq!(tight.take_sends().len(), 1 + 2);
}

// req: WIRE-002
#[test]
fn relay_is_forwarded_to_dest_addr() {
    let mut s = serf();
    let inner = response(5, 1, "n1", QUERY_FLAG_ACK, b"");
    s.on_message(&relay_to(addr(ORIGIN), "origin", &inner), S);
    assert_eq!(s.take_sends(), vec![(addr(ORIGIN), inner.clone())]);
    // ruling: M4b-Q76 — a 16-byte IP is IPv6.
    let v6: SocketAddr = "[fd00::9]:7000".parse().unwrap();
    s.on_message(&relay_to(v6, "origin", &inner), S);
    assert_eq!(s.take_sends(), vec![(v6, inner.clone())]);
    // An IP of another length names no address.
    let mut odd = relay_to(addr(ORIGIN), "origin", &inner);
    let at = odd.windows(3).position(|w| w == b"\xa4\x0a\x00").unwrap();
    odd[at] = 0xa3;
    odd.remove(at + 1);
    s.on_message(&odd, S);
    assert_eq!(s.take_sends(), []);
}

// req: WIRE-002
#[test]
fn oversized_relay_is_skipped_and_the_direct_response_still_sent() {
    let mut s = serf();
    peers(&mut s, 2);
    let mut q = query(5, 1);
    q.flags = 0;
    q.relay_factor = 2;
    s.on_message(&enc(&q), S);
    let [req] = requests(&mut s).try_into().unwrap();
    // A response of exactly 1024 bytes fits; its relay does not (ruling M4b-Q76).
    let base = response(5, 1, LOCAL, 0, &[b'r'; 1000]).len();
    let payload = vec![b'r'; 1000 + 1024 - base];
    let resp = response(5, 1, LOCAL, 0, &payload);
    assert_eq!(resp.len(), 1024);
    s.respond(&req, &payload, S).unwrap();
    assert_eq!(s.take_sends(), vec![(addr(ORIGIN), resp)]);
}

// req: WIRE-002
#[test]
fn received_query_over_1024_bytes_is_dropped() {
    // ruling: M4b-Q74 — the received length, trailing bytes included (M4b-Q101).
    let mut s = serf();
    let small = enc(&query(5, 1));
    let mut padded = small.clone();
    padded.resize(1025, 0);
    s.on_message(&padded, S);
    assert_eq!(events(&mut s), []);
    assert_eq!(s.take_sends(), []);
    assert_eq!(query_clock(&s), 1);
    padded.truncate(1024);
    s.on_message(&padded, S);
    assert_eq!(requests(&mut s).len(), 1);
    assert_eq!(queued(&mut s), vec![padded]);
    let mut tight = serf_limits(|l| l.query_size = small.len() - 1);
    tight.on_message(&small, S);
    assert_eq!(events(&mut tight), []);
}

// req: WIRE-002
#[test]
fn response_over_1024_bytes_is_dropped_at_the_origin() {
    // ruling: M4b-Q74.
    let mut s = serf();
    let id = s.query("q", b"", QueryParams::default(), S).unwrap();
    let mut r = response(id.ltime, id.id, "n1", 0, b"x");
    r.resize(1025, 0);
    s.on_message(&r, S);
    assert_eq!(replies(&mut s), []);
    r.truncate(1024);
    s.on_message(&r, S);
    assert_eq!(
        replies(&mut s),
        vec![(
            id,
            QueryReply::Response {
                from: "n1".into(),
                payload: b"x".to_vec()
            }
        )]
    );
}

// req: WIRE-002
#[test]
fn relay_to_a_filtered_address_is_dropped() {
    // ruling: M4b-Q76 — `DestAddr` passes the M4b-Q47 filter before it takes a token.
    let mut s = serf_limits(|l| l.relay_rate = 1);
    let inner = response(5, 1, "n1", QUERY_FLAG_ACK, b"");
    for bad in [
        "0.0.0.0:7000",
        "224.0.0.1:7000",
        "255.255.255.255:7000",
        "127.0.0.1:7000", // the local address is not loopback
        "[::]:7000",
        "[ff02::1]:7000",
        "10.0.0.9:0", // ruling: M4b-Q41 — port 0 names no destination
    ] {
        s.on_message(&relay_to(bad.parse().unwrap(), "x", &inner), S);
    }
    assert_eq!(s.take_sends(), []);
    s.on_message(&relay_to(addr(ORIGIN), "origin", &inner), S);
    assert_eq!(s.take_sends().len(), 1);
}

// req: WIRE-002
#[test]
fn relay_rate_drops_past_256_per_second() {
    // ruling: M4b-Q77 — 256 forwards per second, burst 256.
    let mut s = serf();
    let relay = relay_to(addr(ORIGIN), "origin", &response(5, 1, "n1", 0, b""));
    for _ in 0..257 {
        s.on_message(&relay, S);
    }
    assert_eq!(s.take_sends().len(), 256);
    s.on_message(&relay, 2 * S);
    assert_eq!(s.take_sends().len(), 1);
}

// req: WIRE-002
#[test]
fn relay_of_a_non_response_is_dropped() {
    // ruling: M4b-Q76 — the inner message must be a queryResponse.
    let mut s = serf();
    let to = addr(ORIGIN);
    let event = encode_serf(&SerfMsg::UserEvent(UserEvent::default()));
    for inner in [
        enc(&query(5, 1)),
        event,
        vec![QUERY_RESPONSE, 0xc1],
        Vec::new(),
    ] {
        s.on_message(&relay_to(to, "origin", &inner), S);
    }
    // ruling: M4b-Q74 — a relay over `query_response_size`.
    let mut big = relay_to(to, "origin", &response(5, 1, "n1", 0, b""));
    big.resize(1025, 0);
    s.on_message(&big, S);
    assert_eq!(s.take_sends(), []);
    big.truncate(1024);
    s.on_message(&big, S);
    assert_eq!(s.take_sends().len(), 1);
}

// req: WIRE-002
#[test]
fn responses_after_the_timeout_or_from_a_counted_node_are_dropped() {
    let mut s = serf();
    let mut params = QueryParams::default();
    params.request_ack = true;
    params.timeout = Some(S);
    let id = s.query("q", b"", params, S).unwrap();
    assert_eq!(s.poll_deadline(), Some(2 * S));
    // The local handling acks to the local address, like any member.
    assert_eq!(
        s.take_sends(),
        vec![(
            addr(1),
            response(id.ltime, id.id, LOCAL, QUERY_FLAG_ACK, b"")
        )]
    );
    let r =
        |from: &str, flags: u32, payload: &[u8]| response(id.ltime, id.id, from, flags, payload);
    s.on_message(&r("n1", QUERY_FLAG_ACK, b""), S);
    s.on_message(&r("n1", QUERY_FLAG_ACK, b""), S);
    // A node's response is counted apart from its ack.
    s.on_message(&r("n1", 0, b"a"), S);
    s.on_message(&r("n1", 0, b"b"), S);
    s.on_message(&response(id.ltime, id.id ^ 1, "n2", 0, b"c"), S);
    s.on_message(&response(id.ltime + 1, id.id, "n2", 0, b"c"), S);
    s.on_message(&r("n2", 0, b"late"), 2 * S);
    assert_eq!(
        replies(&mut s),
        vec![
            (id, QueryReply::Ack { from: "n1".into() }),
            (
                id,
                QueryReply::Response {
                    from: "n1".into(),
                    payload: b"a".to_vec()
                }
            ),
        ]
    );
    assert!(!s.query_done(id));
    s.handle_timeout(2 * S);
    assert!(s.query_done(id));
    s.on_message(&r("n3", 0, b"x"), S);
    assert_eq!(replies(&mut s), []);
}

// req: WIRE-002
#[test]
fn responses_are_capped_per_query() {
    // ruling: M4b-Q78 — acks and responses together.
    let mut s = serf_limits(|l| l.query_responses = 3);
    let id = s.query("q", b"", QueryParams::default(), S).unwrap();
    for from in ["a", "b"] {
        s.on_message(&response(id.ltime, id.id, from, QUERY_FLAG_ACK, b""), S);
    }
    for from in ["c", "d"] {
        s.on_message(&response(id.ltime, id.id, from, 0, b"r"), S);
    }
    assert_eq!(replies(&mut s).len(), 3);
}

// req: WIRE-002
#[test]
fn query_rate_drops_past_64_per_second() {
    // ruling: M4b-Q77 — 64 new queries per second by gossip, burst 64.
    let mut s = serf();
    for t in 1..=64 {
        s.on_message(&enc(&query(t, 1)), S);
    }
    assert_eq!(requests(&mut s).len(), 64);
    assert_eq!(s.take_sends().len(), 64);
    s.on_message(&enc(&query(65, 1)), S);
    assert_eq!(events(&mut s), []);
    assert_eq!(s.take_sends(), []);
    assert_eq!(queued(&mut s).len(), 64);
    // Not recorded: the same query a second later is accepted.
    s.on_message(&enc(&query(65, 1)), 2 * S);
    assert_eq!(requests(&mut s).len(), 1);
    // Local queries are exempt.
    for _ in 0..100 {
        s.query("q", b"", QueryParams::default(), 2 * S).unwrap();
    }
    assert_eq!(requests(&mut s).len(), 100);
    // Stream `user` messages reach the delegate's `notify_msg` as datagrams do, and pass the
    // same bucket.
    let clock = FakeClock::default();
    clock.advance(S);
    let d = SerfDelegate::new(serf(), Arc::new(clock), 1);
    for t in 1..=65 {
        d.notify_msg(&enc(&query(t, 1)));
    }
    assert_eq!(d.with(|s| requests(s).len()), 64);
}

// req: WIRE-002
#[test]
fn serf_ping_is_acked_and_not_shown() {
    // gossip.md §13.5, §12.5 obs: acked, no response, rebroadcast, never shown.
    let mut s = serf();
    let mut q = query(5, 7000);
    q.name = "_serf_ping".into();
    q.payload = Vec::new();
    let msg = enc(&q);
    s.on_message(&msg, S);
    assert_eq!(events(&mut s), []);
    assert_eq!(
        s.take_sends(),
        vec![(addr(ORIGIN), response(5, 7000, LOCAL, QUERY_FLAG_ACK, b""))]
    );
    assert_eq!(queued(&mut s), vec![msg]);
}

// req: WIRE-002
#[test]
fn broadcasts_take_intents_then_queries_then_events() {
    // gossip.md §11.2: join and leave intents, then queries, then user events.
    let mut s = serf();
    s.user_event("e", b"", false, S).unwrap();
    s.query("q", b"", QueryParams::default(), S).unwrap();
    s.join_intent(S).unwrap();
    let kinds: Vec<u8> = s.broadcasts(2, usize::MAX).iter().map(|m| m[0]).collect();
    assert_eq!(kinds, vec![JOIN, QUERY, USER_EVENT]);
}
