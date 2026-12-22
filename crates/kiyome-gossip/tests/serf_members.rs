//! Serf member status, join and leave intents, graceful and forced leave, and the three Serf
//! queues (unsu `docs/protocol/gossip.md` §9.2, §11.1, §11.2, §13.1–§13.3).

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

use kiyome_core::Clock;
use kiyome_gossip::MemberEvent;
use kiyome_gossip::internals::members::{Member, MemberState};
use kiyome_gossip::internals::serf::{
    JoinIntent, LamportClock, LeaveIntent, MemberStatus, Serf, SerfConfig, SerfConfigError,
    SerfDelegate, SerfError, SerfEvent, SerfLimits, SerfMember, SerfMsg, SerfPushPull, SerfTimings,
    TagsError, decode_serf, decode_tags, encode_serf, encode_tags,
};
use kiyome_testkit::SeededRng;
use support::{Board, S, VSN, addr, plain, test_lan, test_serf};

const LOCAL: &str = "n0";

fn serf_with(cfg: SerfConfig) -> Serf {
    Serf::new(
        LOCAL.into(),
        cfg,
        &test_lan(),
        Arc::new(SeededRng::new(1)),
        Duration::ZERO,
    )
}

/// A Serf for `n0` that has seen its own memberlist join.
fn serf() -> Serf {
    let mut s = serf_with(SerfConfig::new(BTreeMap::new(), test_serf()).unwrap());
    s.on_member_event(&MemberEvent::Join(ml_member(LOCAL, 1, b"")), Duration::ZERO);
    s.poll_event();
    s
}

fn ml_member(name: &str, last: u8, meta: &[u8]) -> Member {
    Member::new(
        name.into(),
        addr(last),
        meta.to_vec(),
        VSN,
        1,
        MemberState::Alive,
        Duration::ZERO,
    )
}

fn tags(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn ml_join(s: &mut Serf, name: &str, last: u8, now: Duration) {
    s.on_member_event(&MemberEvent::Join(ml_member(name, last, b"")), now);
}

fn ml_leave(s: &mut Serf, name: &str, last: u8, now: Duration) {
    s.on_member_event(&MemberEvent::Leave(ml_member(name, last, b"")), now);
}

fn leave(ltime: u64, node: &str, prune: bool) -> Vec<u8> {
    encode_serf(&SerfMsg::Leave(LeaveIntent {
        ltime,
        node: node.into(),
        prune,
    }))
}

fn join(ltime: u64, node: &str) -> Vec<u8> {
    encode_serf(&SerfMsg::Join(JoinIntent {
        ltime,
        node: node.into(),
    }))
}

fn events(s: &mut Serf) -> Vec<SerfEvent> {
    std::iter::from_fn(|| s.poll_event()).collect()
}

fn status(s: &Serf, name: &str) -> Option<(MemberStatus, u64)> {
    s.member(name).map(|m| (m.status, m.status_ltime))
}

/// Everything queued, taken once.
fn queued(s: &mut Serf) -> Vec<Vec<u8>> {
    s.broadcasts(2, usize::MAX)
}

// req: WIRE-002
#[test]
fn memberlist_join_makes_alive_and_emits_member_join() {
    let mut s = serf();
    let t = tags(&[("role", "node"), ("dc", "dc1")]);
    let meta = encode_tags(&t, 512).unwrap();
    s.on_member_event(&MemberEvent::Join(ml_member("n1", 2, &meta)), S);
    let m = s.member("n1").unwrap().clone();
    assert_eq!(
        (
            m.name.as_str(),
            m.addr,
            &m.tags,
            m.status,
            m.status_ltime,
            m.vsn
        ),
        ("n1", addr(2), &t, MemberStatus::Alive, 0, VSN)
    );
    assert_eq!(events(&mut s), vec![SerfEvent::MemberJoin(m)]);
    // Name order (§13.1 table; BTreeMap).
    let names: Vec<_> = s.members().map(|m| m.name.clone()).collect();
    assert_eq!(names, ["n0", "n1"]);
}

// req: WIRE-002
#[test]
fn held_leave_intent_makes_a_new_member_leaving() {
    let mut s = serf();
    // gossip.md §13.3: an intent for an unknown node is held and rebroadcast.
    s.on_message(&leave(5, "n1", false), S);
    s.on_message(&join(7, "n2"), S);
    assert!(s.member("n1").is_none());
    assert_eq!(queued(&mut s).len(), 2);
    ml_join(&mut s, "n1", 2, 2 * S);
    ml_join(&mut s, "n2", 3, 2 * S);
    // gossip.md §13.2: a held leave makes it leaving, a held join sets the status time.
    assert_eq!(status(&s, "n1"), Some((MemberStatus::Leaving, 5)));
    assert_eq!(status(&s, "n2"), Some((MemberStatus::Alive, 7)));
    // A held intent is replaced only by a newer one (§13.1: one per node, highest LTime).
    s.on_message(&join(3, "n3"), S);
    s.on_message(&leave(3, "n3", false), S);
    ml_join(&mut s, "n3", 4, 2 * S);
    assert_eq!(status(&s, "n3"), Some((MemberStatus::Alive, 3)));
}

// req: WIRE-002
#[test]
fn memberlist_leave_of_alive_is_failed_and_of_leaving_is_left() {
    let mut s = serf();
    ml_join(&mut s, "n1", 2, S);
    ml_join(&mut s, "n2", 3, S);
    s.on_message(&leave(10, "n2", false), S);
    assert_eq!(status(&s, "n2"), Some((MemberStatus::Leaving, 10)));
    events(&mut s);
    ml_leave(&mut s, "n1", 2, 2 * S);
    ml_leave(&mut s, "n2", 3, 2 * S);
    assert_eq!(status(&s, "n1").unwrap().0, MemberStatus::Failed);
    assert_eq!(status(&s, "n2").unwrap().0, MemberStatus::Left);
    let ev = events(&mut s);
    assert!(
        matches!(&ev[..], [SerfEvent::MemberFailed(a), SerfEvent::MemberLeave(b)]
        if a.name == "n1" && b.name == "n2")
    );
    // Other statuses are ignored (§13.2).
    ml_leave(&mut s, "n1", 2, 3 * S);
    ml_leave(&mut s, "unknown", 9, 3 * S);
    assert_eq!(events(&mut s), []);
}

// req: WIRE-002
#[test]
fn memberlist_update_refreshes_and_a_rejoin_revives() {
    let mut s = serf();
    ml_join(&mut s, "n1", 2, S);
    s.on_message(&join(4, "n1"), S);
    let meta = encode_tags(&tags(&[("role", "new")]), 512).unwrap();
    let mut moved = ml_member("n1", 3, &meta);
    s.on_member_event(&MemberEvent::Update(moved.clone()), S);
    s.on_member_event(&MemberEvent::Update(ml_member("unknown", 9, b"")), S);
    let m = s.member("n1").unwrap().clone();
    assert_eq!((m.addr, &m.tags), (addr(3), &tags(&[("role", "new")])));
    assert_eq!(events(&mut s).last(), Some(&SerfEvent::MemberUpdate(m)));
    // A failed member that memberlist reports again is alive with its status time kept
    // (gossip.md §13.2).
    ml_leave(&mut s, "n1", 3, S);
    moved.meta = Vec::new();
    s.on_member_event(&MemberEvent::Join(moved), 2 * S);
    assert_eq!(status(&s, "n1"), Some((MemberStatus::Alive, 4)));
    assert_eq!(s.member("n1").unwrap().tags, BTreeMap::new());
}

// req: WIRE-002
#[test]
fn own_memberlist_leave_after_begin_leave_is_left_not_failed() {
    let mut s = serf();
    ml_join(&mut s, "n1", 2, S);
    events(&mut s);
    s.begin_leave(S).unwrap();
    assert_eq!(status(&s, LOCAL).unwrap().0, MemberStatus::Leaving);
    // ruling: M4b-Q31 — memberlist's leave turns the leaving local node into left.
    ml_leave(&mut s, LOCAL, 1, 2 * S);
    assert_eq!(status(&s, LOCAL).unwrap().0, MemberStatus::Left);
    assert!(matches!(&events(&mut s)[..], [SerfEvent::MemberLeave(m)] if m.name == LOCAL));
    s.finish_leave();
    assert_eq!(status(&s, LOCAL).unwrap().0, MemberStatus::Left);
}

// req: WIRE-002
#[test]
fn join_intent_not_newer_than_status_time_is_ignored() {
    let mut s = serf();
    ml_join(&mut s, "n1", 2, S);
    s.on_message(&leave(5, "n1", false), S);
    s.on_message(&join(5, "n1"), S);
    assert_eq!(status(&s, "n1"), Some((MemberStatus::Leaving, 5)));
    assert_eq!(queued(&mut s), vec![leave(5, "n1", false)]);
    // A newer leave keeps a leaving member leaving (§13.3) and is rebroadcast.
    s.on_message(&leave(6, "n1", false), S);
    assert_eq!(status(&s, "n1"), Some((MemberStatus::Leaving, 6)));
    // A newer join applies: leaving goes back to alive, and it is rebroadcast (§13.3).
    s.on_message(&join(7, "n1"), S);
    assert_eq!(status(&s, "n1"), Some((MemberStatus::Alive, 7)));
    let q = queued(&mut s);
    assert!(q.contains(&leave(6, "n1", false)) && q.contains(&join(7, "n1")));
    assert!(!q.contains(&join(5, "n1")));
}

// req: WIRE-002
#[test]
fn leave_intent_about_self_is_refuted_by_a_join_intent_and_not_rebroadcast() {
    let mut s = serf();
    s.on_message(&leave(9, LOCAL, false), S);
    // Witnessed 9, so the clock is 10 and the refuting join carries it (§12.3, §13.3).
    assert_eq!(status(&s, LOCAL), Some((MemberStatus::Alive, 10)));
    assert_eq!(queued(&mut s), vec![join(10, LOCAL)]);
}

// req: WIRE-002
#[test]
fn leave_intent_not_newer_than_status_time_is_ignored_and_prunes_a_left_member() {
    let mut s = serf();
    ml_join(&mut s, "n1", 2, S);
    s.on_message(&join(5, "n1"), S);
    queued(&mut s);
    s.on_message(&leave(5, "n1", true), S);
    assert_eq!(status(&s, "n1"), Some((MemberStatus::Alive, 5)));
    s.on_message(&leave(6, "n1", false), S);
    ml_leave(&mut s, "n1", 2, S);
    assert_eq!(status(&s, "n1"), Some((MemberStatus::Left, 6)));
    events(&mut s);
    // gossip.md §13.3: a left member is pruned at once.
    s.on_message(&leave(7, "n1", true), S);
    assert!(s.member("n1").is_none());
    assert!(matches!(&events(&mut s)[..], [SerfEvent::MemberReap(m)] if m.name == "n1"));
    // A newer intent replaces the one held for an unknown node.
    s.on_message(&join(3, "n4"), S);
    s.on_message(&leave(4, "n4", false), S);
    ml_join(&mut s, "n4", 5, S);
    assert_eq!(status(&s, "n4"), Some((MemberStatus::Leaving, 4)));
}

// req: WIRE-002
#[test]
fn leave_intent_turns_failed_into_left_at_once() {
    let mut s = serf();
    ml_join(&mut s, "n1", 2, S);
    ml_leave(&mut s, "n1", 2, S);
    events(&mut s);
    s.on_message(&leave(5, "n1", false), 2 * S);
    assert_eq!(status(&s, "n1"), Some((MemberStatus::Left, 5)));
    assert!(matches!(&events(&mut s)[..], [SerfEvent::MemberLeave(m)] if m.name == "n1"));
    assert_eq!(queued(&mut s), vec![leave(5, "n1", false)]);
}

// req: WIRE-002
#[test]
fn force_leave_turns_failed_into_left() {
    let mut s = serf();
    ml_join(&mut s, "n1", 2, S);
    ml_join(&mut s, "n2", 3, S);
    ml_leave(&mut s, "n1", 2, S);
    events(&mut s);
    // Clock 1 after start-up (§12.3): the intent carries 1 and the clock moves to 2.
    let id = s.force_leave("n1", false, 2 * S).unwrap().unwrap();
    assert_eq!(status(&s, "n1"), Some((MemberStatus::Left, 1)));
    assert!(matches!(&events(&mut s)[..], [SerfEvent::MemberLeave(m)] if m.name == "n1"));
    assert!(!s.broadcast_done(id));
    assert_eq!(queued(&mut s), vec![leave(1, "n1", false)]);
    // Nothing to wait for with no other member alive.
    let mut alone = serf();
    assert_eq!(alone.force_leave("n9", false, S), Ok(None));
    // The local node leaves through `begin_leave`, never by force.
    assert_eq!(
        alone.force_leave(LOCAL, true, S),
        Err(SerfError::ForceLeaveSelf)
    );
    assert_eq!(status(&alone, LOCAL).unwrap().0, MemberStatus::Alive);
}

// req: WIRE-002
#[test]
fn force_leave_of_the_only_other_alive_member_is_queued() {
    // ruling: M4b-Q99 — "another member alive" is judged before the intent is applied.
    let mut s = serf();
    ml_join(&mut s, "n1", 2, S);
    let id = s.force_leave("n1", false, S).unwrap().unwrap();
    assert_eq!(status(&s, "n1"), Some((MemberStatus::Leaving, 1)));
    assert!(!s.broadcast_done(id));
    assert_eq!(queued(&mut s), vec![leave(1, "n1", false)]);
}

// req: WIRE-002
#[test]
fn graceful_leave_waits_only_when_another_member_is_alive() {
    let mut alone = serf();
    ml_join(&mut alone, "n1", 2, S);
    ml_leave(&mut alone, "n1", 2, S);
    assert_eq!(alone.begin_leave(2 * S), Ok(None));
    assert_eq!(queued(&mut alone), Vec::<Vec<u8>>::new());

    // Before memberlist reported the local node there is no member to mark.
    let mut early = serf_with(SerfConfig::new(BTreeMap::new(), test_serf()).unwrap());
    assert_eq!(early.begin_leave(S), Ok(None));
    early.finish_leave();
    assert_eq!(early.members().count(), 0);

    let mut s = serf();
    ml_join(&mut s, "n1", 2, S);
    let id = s.begin_leave(2 * S).unwrap().unwrap();
    assert_eq!(status(&s, LOCAL), Some((MemberStatus::Leaving, 1)));
    // 2 members: the retransmit limit is 4 x ceil(log10 3) = 4 (§11.1).
    for _ in 0..3 {
        assert_eq!(s.broadcasts(2, 1400), vec![leave(1, LOCAL, false)]);
        assert!(!s.broadcast_done(id));
    }
    s.broadcasts(2, 1400);
    assert!(s.broadcast_done(id));
}

// req: WIRE-002
#[test]
fn prune_reaps_at_once_when_failed_and_after_8_s_when_alive() {
    let mut s = serf();
    ml_join(&mut s, "n1", 2, Duration::ZERO);
    ml_join(&mut s, "n2", 3, Duration::ZERO);
    ml_leave(&mut s, "n1", 2, Duration::ZERO);
    events(&mut s);
    s.on_message(&leave(5, "n1", true), Duration::ZERO);
    assert!(s.member("n1").is_none());
    assert!(matches!(&events(&mut s)[..],
        [SerfEvent::MemberLeave(a), SerfEvent::MemberReap(b)] if a.name == "n1" && b.name == "n1"));

    s.on_message(&leave(6, "n2", true), Duration::ZERO);
    assert_eq!(status(&s, "n2"), Some((MemberStatus::Leaving, 6)));
    // Broadcast timeout plus leave propagate delay: 5 s + 3 s (§9.2, §13.3).
    assert_eq!(s.poll_deadline(), Some(8 * S));
    s.handle_timeout(Duration::from_millis(7999));
    assert!(s.member("n2").is_some());
    s.handle_timeout(8 * S);
    assert!(s.member("n2").is_none());
    assert!(matches!(&events(&mut s)[..], [SerfEvent::MemberReap(m)] if m.name == "n2"));
}

// req: WIRE-002
#[test]
fn prune_is_cancelled_when_the_member_refutes() {
    // ruling: M4b-Q100 — a member alive again at the deadline keeps its entry.
    let mut s = serf();
    ml_join(&mut s, "n2", 3, Duration::ZERO);
    s.on_message(&leave(6, "n2", true), Duration::ZERO);
    s.on_message(&join(7, "n2"), S);
    assert_eq!(s.poll_deadline(), Some(8 * S));
    s.handle_timeout(8 * S);
    assert_eq!(status(&s, "n2"), Some((MemberStatus::Alive, 7)));
    assert_eq!(s.poll_deadline(), Some(15 * S));
}

// req: WIRE-002
#[test]
fn forged_leave_for_us_is_refuted_whatever_our_table_entry_says() {
    // ruling: M4b-Q103 — the local lifecycle decides, not the table status.
    let mut s = serf();
    ml_leave(&mut s, LOCAL, 1, S); // memberlist reported us gone: the entry is failed
    assert_eq!(status(&s, LOCAL).unwrap().0, MemberStatus::Failed);
    queued(&mut s);
    s.on_message(&leave(9, LOCAL, true), S);
    assert_eq!(queued(&mut s), vec![join(10, LOCAL)]);
    assert!(s.member(LOCAL).is_some());
    // A forged join does not revive or change our status either; it only moves the time.
    s.on_message(&join(20, LOCAL), S);
    assert_eq!(status(&s, LOCAL), Some((MemberStatus::Failed, 20)));

    // Before memberlist reported us, an intent naming us is never held.
    let mut early = serf_with(SerfConfig::new(BTreeMap::new(), test_serf()).unwrap());
    early.on_message(&leave(5, LOCAL, false), S);
    early.on_member_event(&MemberEvent::Join(ml_member(LOCAL, 1, b"")), S);
    assert_eq!(status(&early, LOCAL).unwrap().0, MemberStatus::Alive);
    assert_eq!(queued(&mut early), vec![join(6, LOCAL)]);
}

// req: WIRE-002
#[test]
fn forged_prune_for_us_never_erases_us() {
    // ruling: M4b-Q103
    let mut s = serf();
    ml_join(&mut s, "n1", 2, S);
    s.on_message(&leave(5, LOCAL, true), S);
    s.begin_leave(S).unwrap();
    s.on_message(&leave(50, LOCAL, true), S);
    ml_leave(&mut s, LOCAL, 1, 2 * S);
    s.finish_leave();
    s.on_message(&leave(60, LOCAL, true), 2 * S);
    for t in [8 * S, 15 * S, 30 * S] {
        s.handle_timeout(t);
    }
    assert_eq!(status(&s, LOCAL), Some((MemberStatus::Left, 60)));
    assert!(
        events(&mut s)
            .iter()
            .all(|e| !matches!(e, SerfEvent::MemberReap(_)))
    );
}

// req: WIRE-002
#[test]
fn oversized_intent_is_dropped() {
    // ruling: M4b-Q101 — over `intent_size` (1024) bytes, trailing bytes included, the
    // intent is not decoded, witnessed, held or rebroadcast.
    let mut s = serf();
    let padded = |len: usize| {
        let mut m = leave(5, "u1", false);
        m.resize(len, 0xc0);
        m
    };
    s.on_message(&padded(1025), S);
    s.on_message(&leave(5, &"x".repeat(1100), false), S);
    assert_eq!(queued(&mut s), Vec::<Vec<u8>>::new());
    ml_join(&mut s, "u1", 2, S);
    assert_eq!(status(&s, "u1"), Some((MemberStatus::Alive, 0)));
    s.join_intent(S).unwrap();
    assert!(
        queued(&mut s).contains(&join(1, LOCAL)),
        "the clock did not move"
    );
    // 1024 bytes are accepted.
    s.on_message(&padded(1024), S);
    assert_eq!(status(&s, "u1"), Some((MemberStatus::Leaving, 5)));
}

// req: WIRE-002
#[test]
fn lamport_jump_past_2_pow_32_or_max_is_dropped() {
    // ruling: M4b-Q102 — checked against the member clock (1 after start-up) before
    // witnessing.
    let jump = 1u64 << 32;
    let mut s = serf();
    s.on_message(&leave(u64::MAX, "a", false), S);
    s.on_message(&join(u64::MAX, "a"), S);
    s.on_message(&leave(1 + jump + 1, "b", false), S);
    assert_eq!(queued(&mut s), Vec::<Vec<u8>>::new());
    s.on_message(&leave(1 + jump, "c", false), S);
    assert_eq!(queued(&mut s), vec![leave(1 + jump, "c", false)]);
    s.join_intent(S).unwrap();
    assert!(queued(&mut s).contains(&join(jump + 2, LOCAL)));

    // The top edge: nothing above `u64::MAX - 2^32`, however close the clock is.
    let top = u64::MAX - jump;
    let mut c = LamportClock::new();
    c.witness(top - 1);
    assert_eq!(c.time(), top);
    assert!(c.plausible(top));
    assert!(!c.plausible(top + 1));
    assert!(!c.plausible(u64::MAX));
}

// req: WIRE-002
#[test]
fn join_intent_witnesses_its_own_time() {
    let mut s = serf();
    // At start-up each clock is incremented once (§12.3): c = 1.
    s.join_intent(S).unwrap();
    assert_eq!(status(&s, LOCAL), Some((MemberStatus::Alive, 1)));
    s.join_intent(S).unwrap();
    assert_eq!(status(&s, LOCAL), Some((MemberStatus::Alive, 2)));
    // After witnessing 41 the clock is 42.
    s.on_message(&join(41, "n9"), S);
    s.join_intent(S).unwrap();
    let q = queued(&mut s);
    assert!(q.contains(&join(1, LOCAL)) && q.contains(&join(2, LOCAL)));
    assert!(q.contains(&join(42, LOCAL)));
    assert_eq!(status(&s, LOCAL), Some((MemberStatus::Alive, 42)));
}

// req: WIRE-002
#[test]
fn received_intent_is_rebroadcast_with_the_received_bytes() {
    let mut s = serf();
    ml_join(&mut s, "n1", 2, S);
    // {LTime 5 as a uint64 `cf`, Node "n1"}: re-encoding would give fixint 5 (ruling M4b-Q71).
    let mut wide = vec![1, 0x82, 0xa5];
    wide.extend_from_slice(b"LTime");
    wide.extend_from_slice(&[0xcf, 0, 0, 0, 0, 0, 0, 0, 5, 0xa4]);
    wide.extend_from_slice(b"Node");
    wide.extend_from_slice(&[0xa2, b'n', b'1']);
    assert_eq!(
        decode_serf(&wide).unwrap(),
        SerfMsg::Join(JoinIntent {
            ltime: 5,
            node: "n1".into()
        })
    );
    assert_ne!(wide, join(5, "n1"));
    s.on_message(&wide, S);
    assert_eq!(queued(&mut s), vec![wide]);
}

// req: WIRE-002
#[test]
fn push_pull_state_as_a_message_has_no_effect() {
    // ruling: M4b-Q98 — a type-2 message is never a gossip or stream `user` message (§12.1).
    let mut s = serf();
    let state = encode_serf(&SerfMsg::PushPull(SerfPushPull {
        ltime: 50,
        status_ltimes: BTreeMap::from([("n7".to_owned(), 40)]),
        ..SerfPushPull::default()
    }));
    s.on_message(&state, S);
    s.on_message(&[2], S);
    assert_eq!(queued(&mut s), Vec::<Vec<u8>>::new());
    assert_eq!(events(&mut s), []);
    // The member clock did not move: the next join intent still carries 1.
    s.join_intent(S).unwrap();
    assert_eq!(status(&s, LOCAL), Some((MemberStatus::Alive, 1)));
    // Undecodable messages and other types change nothing either.
    s.on_message(&[], S);
    s.on_message(&[0, 0xc1], S);
    s.on_message(&[7, 0x80], S);
    assert_eq!(queued(&mut s), vec![join(1, LOCAL)]);
}

// req: WIRE-002
#[test]
fn recent_intents_expire_after_5_minutes_and_are_capped() {
    let mut s = serf();
    s.on_message(&leave(5, "g1", false), Duration::ZERO);
    s.on_message(&leave(5, "g2", false), Duration::ZERO);
    // Held for 5 min (§9.2, §13.1).
    let five = Duration::from_secs(300);
    ml_join(&mut s, "g1", 2, five);
    assert_eq!(status(&s, "g1").unwrap().0, MemberStatus::Leaving);
    // Then dropped, at the latest by the next reap tick (§13.6).
    while let Some(t) = s.poll_deadline().filter(|t| *t <= five + 15 * S) {
        s.handle_timeout(t);
    }
    ml_join(&mut s, "g2", 3, five + 15 * S);
    assert_eq!(status(&s, "g2"), Some((MemberStatus::Alive, 0)));

    // ruling: M4b-Q75 — at most 4096 held; entry 4097 evicts the lowest LTime.
    let mut s = serf();
    assert_eq!(SerfLimits::default().recent_intents, 4096);
    for i in 0..=4096u64 {
        s.on_message(&leave(i + 10, &format!("u{i}"), false), S);
    }
    ml_join(&mut s, "u0", 2, S);
    ml_join(&mut s, "u1", 3, S);
    assert_eq!(status(&s, "u0"), Some((MemberStatus::Alive, 0)));
    assert_eq!(status(&s, "u1"), Some((MemberStatus::Leaving, 11)));
    // An intent older than every held one is not held, so not rebroadcast.
    let before = s.broadcasts(2, usize::MAX).len();
    s.on_message(&leave(1, "old", false), S);
    assert_eq!(s.broadcasts(2, usize::MAX).len(), before);
}

// req: WIRE-002
#[test]
fn serf_queue_is_pruned_to_max_of_2x_members_and_4096() {
    let mut s = serf();
    for i in 1..10u8 {
        ml_join(&mut s, &format!("m{i}"), i + 1, Duration::ZERO);
    }
    assert_eq!(s.members().count(), 10);
    // Leave intents for unknown nodes at rising times: each is held and rebroadcast.
    for i in 0..5000u64 {
        s.on_message(&leave(i + 1, &format!("u{i}"), false), Duration::ZERO);
    }
    // Checked every 30 s (§9.2); max(2 x 10, 4096) = 4096 stay (§11.1).
    assert_eq!(s.poll_deadline(), Some(15 * S));
    s.handle_timeout(15 * S);
    assert_eq!(s.poll_deadline(), Some(30 * S));
    s.handle_timeout(30 * S);
    let left = s.broadcasts(2, usize::MAX);
    assert_eq!(left.len(), 4096);
    // The newest survive: of equal counts and lengths, the oldest go first.
    assert!(left.contains(&leave(5000, "u4999", false)));
    assert!(!left.contains(&leave(1, "u0", false)));
}

// req: WIRE-002
#[test]
fn intent_queue_is_pruned_when_a_push_passes_the_depth() {
    let mut s = serf();
    // A flood of intents for unknown names between two queue checks (§11.1).
    for i in 0..5000u64 {
        s.on_message(&leave(i + 1, &format!("u{i}"), false), Duration::ZERO);
    }
    // No queue check has run, and max(2 x 1, 4096) = 4096 are queued (§11.1).
    assert!(s.poll_deadline().unwrap() > Duration::ZERO);
    let queued = s.broadcasts(2, usize::MAX);
    assert_eq!(queued.len(), 4096);
    assert!(queued.contains(&leave(5000, "u4999", false)));
}

// req: WIRE-002
#[test]
fn set_tags_encodes_with_the_prefix_and_refuses_over_512() {
    let mut s = serf();
    let t = tags(&[("role", "node"), ("dc", "dc1")]);
    let meta = s.set_tags(t.clone()).unwrap();
    assert_eq!(meta[0], 0xff);
    assert_eq!(meta, encode_tags(&t, 512).unwrap());
    assert_eq!(decode_tags(&meta), t);
    // §8.7: 512 bytes of meta.
    let long = tags(&[("k", &"v".repeat(600))]);
    assert!(matches!(
        s.set_tags(long),
        Err(TagsError::TooLong { max: 512, .. })
    ));
}

// req: WIRE-002
#[test]
fn serf_limits_default_to_the_section_9_2_values_and_rulings() {
    let l = SerfLimits::default();
    assert_eq!(l.user_event_size, 512); // gossip.md §9.2, §13.4
    assert_eq!((l.query_size, l.query_response_size), (1024, 1024)); // gossip.md §9.2
    assert_eq!((l.event_buffer, l.query_buffer), (512, 512)); // gossip.md §9.2
    assert_eq!(l.queue_min_depth, 4096); // gossip.md §9.2
    assert_eq!(l.snapshot_min_compact, 131_072); // gossip.md §14
    assert_eq!(l.max_state_entries, 1_048_576); // gossip.md §8.7
    assert_eq!(l.intent_size, 1024); // ruling M4b-Q101
    assert_eq!((l.slot_entries, l.recent_intents), (64, 4096)); // ruling M4b-Q75
    assert_eq!(l.max_relay_factor, 5); // gossip.md §5, ruling M4b-Q76
    assert_eq!(l.query_responses, 16_384); // ruling M4b-Q78
    assert_eq!((l.event_rate, l.query_rate, l.relay_rate), (512, 64, 256)); // ruling M4b-Q77
    assert_eq!(l.snapshot_line, 4096); // ruling M4b-Q79
    assert_eq!(l.event_stream, 4096); // ruling M4b-Q80
    assert_eq!(l.regex_size, 1 << 20); // ruling M4b-Q86
    assert_eq!(l.query_filters, 16); // ruling M4b-Q110
    assert_eq!(l.conflict_min_responses, 1); // ruling M4b-Q111
}

// req: WIRE-002
#[test]
fn serf_config_refuses_long_tags_and_zero_values() {
    type Zero = fn(&mut SerfLimits);
    type ZeroT = fn(&mut SerfTimings);
    let c = SerfConfig::new(BTreeMap::new(), test_serf()).unwrap();
    assert!(c.name_conflict_resolution); // gossip.md §3
    assert!(!c.ignore_old_events_on_join && !c.ignore_old_events_on_reconnect);
    assert_eq!(c.reconnect_timeout_tag, None);
    assert_eq!(c.limits, SerfLimits::default());

    let long = tags(&[("k", &"v".repeat(600))]);
    assert!(matches!(
        SerfConfig::new(long, test_serf()),
        Err(SerfConfigError::Tags(TagsError::TooLong { max: 512, .. }))
    ));

    let limits: [(&str, Zero); 22] = [
        ("user_event_size", |l| l.user_event_size = 0),
        ("query_size", |l| l.query_size = 0),
        ("query_response_size", |l| l.query_response_size = 0),
        ("event_buffer", |l| l.event_buffer = 0),
        ("query_buffer", |l| l.query_buffer = 0),
        ("queue_min_depth", |l| l.queue_min_depth = 0),
        ("snapshot_min_compact", |l| l.snapshot_min_compact = 0),
        ("max_state_entries", |l| l.max_state_entries = 0),
        ("slot_entries", |l| l.slot_entries = 0),
        ("recent_intents", |l| l.recent_intents = 0),
        ("intent_size", |l| l.intent_size = 0),
        ("max_relay_factor", |l| l.max_relay_factor = 0),
        ("query_responses", |l| l.query_responses = 0),
        ("event_rate", |l| l.event_rate = 0),
        ("query_rate", |l| l.query_rate = 0),
        ("relay_rate", |l| l.relay_rate = 0),
        ("snapshot_line", |l| l.snapshot_line = 0),
        ("snapshot_size", |l| l.snapshot_size = 0),
        ("event_stream", |l| l.event_stream = 0),
        ("regex_size", |l| l.regex_size = 0),
        ("query_filters", |l| l.query_filters = 0),
        ("conflict_min_responses", |l| l.conflict_min_responses = 0),
    ];
    for (name, zero) in limits {
        let mut c = SerfConfig::new(BTreeMap::new(), test_serf()).unwrap();
        zero(&mut c.limits);
        assert_eq!(
            c.validate(),
            Err(SerfConfigError::ZeroLimit(name)),
            "{name}"
        );
    }
    // ruling: M4b-Q114 — a snapshot file must hold the clocks, the leave line and some names.
    let mut c = SerfConfig::new(BTreeMap::new(), test_serf()).unwrap();
    c.limits.snapshot_size = 511;
    assert_eq!(
        c.validate(),
        Err(SerfConfigError::LimitTooSmall("snapshot_size", 512))
    );
    c.limits.snapshot_size = 512;
    assert_eq!(c.validate(), Ok(()));
    let mut t = test_serf();
    t.query_timeout_mult = 0;
    assert_eq!(
        SerfConfig::new(BTreeMap::new(), t).err(),
        Some(SerfConfigError::ZeroLimit("query_timeout_mult"))
    );

    let timings: [ZeroT; 8] = [
        |t| t.broadcast_timeout = Duration::ZERO,
        |t| t.leave_propagate_delay = Duration::ZERO,
        |t| t.reap_interval = Duration::ZERO,
        |t| t.reconnect_interval = Duration::ZERO,
        |t| t.reconnect_timeout = Duration::ZERO,
        |t| t.tombstone_timeout = Duration::ZERO,
        |t| t.recent_intent_timeout = Duration::ZERO,
        |t| t.queue_check_interval = Duration::ZERO,
    ];
    for zero in timings {
        let mut t = test_serf();
        zero(&mut t);
        assert_eq!(
            SerfConfig::new(BTreeMap::new(), t).err(),
            Some(SerfConfigError::ZeroInterval)
        );
    }
}

/// Two cores on the switchboard, each with a `SerfDelegate` and its tags in the meta.
fn serf_pool() -> Board<SerfDelegate> {
    let meta = |i: u8| encode_tags(&tags(&[("role", &format!("r{i}"))]), 512).unwrap();
    let mut i = 0u8;
    Board::build(
        2,
        7,
        &plain(),
        |cfg| {
            cfg.meta = meta(i);
            i += 1;
        },
        |n, clock| {
            let t = tags(&[("role", &format!("r{n}"))]);
            let cfg = SerfConfig::new(t, test_serf()).unwrap();
            let serf = Serf::new(
                format!("n{n}"),
                cfg,
                &test_lan(),
                Arc::new(SeededRng::new(u64::from(n))),
                clock.monotonic(),
            );
            SerfDelegate::new(serf, Arc::new(clock.clone()), 128)
        },
    )
}

// req: WIRE-002
#[test]
fn delegate_routes_memberlist_callbacks() {
    let mut p = serf_pool();
    p.join_all();
    p.run_for(S);
    for (i, other) in [(0, 1u8), (1, 0)] {
        let m: Option<SerfMember> = p.nodes[i]
            .d
            .with(|s| s.member(&format!("n{other}")).cloned());
        let m = m.unwrap();
        assert_eq!(m.status, MemberStatus::Alive);
        assert_eq!(m.tags, tags(&[("role", &format!("r{other}"))]));
        assert_eq!(m.addr, addr(other + 1));
    }
    // A join intent travels as a piggybacked `user` message (§11.2) and is applied there.
    let now = p.now();
    p.nodes[0].d.with(|s| s.join_intent(now)).unwrap();
    p.run_for(S);
    let seen = p.nodes[1]
        .d
        .with(|s| s.member("n0").map(|m| m.status_ltime));
    assert_eq!(seen, Some(1));
    // A member event reaches Serf through `notify_event` with the clock's time.
    let ev = p.nodes[1].d.with(|s| {
        std::iter::from_fn(|| s.poll_event())
            .filter(|e| matches!(e, SerfEvent::MemberJoin(_)))
            .count()
    });
    assert_eq!(ev, 2);
    assert_eq!(p.nodes[0].d.with(Serf::take_sends), []);
}
