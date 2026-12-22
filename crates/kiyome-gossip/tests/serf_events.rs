//! Serf user events and the Serf push/pull state (unsu `docs/protocol/gossip.md` §12.4,
//! §13.4; rulings M4b-Q15, M4b-Q74, M4b-Q75, M4b-Q77, M4b-Q81, M4b-Q84, M4b-Q98, M4b-Q102).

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
    EventEntry, EventSlot, JoinIntent, LeaveIntent, MemberStatus, Serf, SerfConfig, SerfDelegate,
    SerfError, SerfEvent, SerfLimits, SerfMsg, SerfPushPull, SerfWireError, UserEvent,
    begin_state_merge, decode_serf, decode_state, encode_serf,
};
use kiyome_gossip::{Delegate, MemberEvent};
use kiyome_testkit::{FakeClock, SeededRng};
use support::{S, VSN, addr, test_lan, test_serf};

const LOCAL: &str = "n0";

fn serf_with(cfg: SerfConfig) -> Serf {
    let mut s = Serf::new(
        LOCAL.into(),
        cfg,
        &test_lan(),
        Arc::new(SeededRng::new(1)),
        Duration::ZERO,
    );
    ml_join(&mut s, LOCAL, 1);
    s.poll_event();
    s
}

/// A Serf for `n0` that has seen its own memberlist join.
fn serf() -> Serf {
    serf_with(SerfConfig::new(BTreeMap::new(), test_serf()).unwrap())
}

/// A Serf whose limits `tweak` changed.
fn serf_limits(tweak: impl FnOnce(&mut SerfLimits)) -> Serf {
    let mut cfg = SerfConfig::new(BTreeMap::new(), test_serf()).unwrap();
    tweak(&mut cfg.limits);
    cfg.validate().unwrap();
    serf_with(cfg)
}

fn ml_join(s: &mut Serf, name: &str, last: u8) {
    let m = Member::new(
        name.into(),
        addr(last),
        Vec::new(),
        VSN,
        1,
        MemberState::Alive,
        Duration::ZERO,
    );
    s.on_member_event(&MemberEvent::Join(m), Duration::ZERO);
}

fn ev(ltime: u64, name: &str, payload: &[u8]) -> Vec<u8> {
    encode_serf(&SerfMsg::UserEvent(UserEvent {
        ltime,
        name: name.into(),
        payload: payload.to_vec(),
        cc: false,
    }))
}

/// A delivered event, with a user event as its fields: `UserEventInfo` is
/// `#[non_exhaustive]` (ruling M4b-Q127).
#[derive(Debug, PartialEq)]
enum Got {
    User(u64, String, Vec<u8>, bool),
    Other(SerfEvent),
}

fn info(ltime: u64, name: &str, payload: &[u8]) -> Got {
    Got::User(ltime, name.into(), payload.to_vec(), false)
}

fn events(s: &mut Serf) -> Vec<Got> {
    std::iter::from_fn(|| s.poll_event())
        .map(|e| match e {
            SerfEvent::User(u) => Got::User(u.ltime, u.name, u.payload, u.coalesce),
            e => Got::Other(e),
        })
        .collect()
}

/// Everything queued, then the queues drained (each message is retransmitted, §11.1).
fn queued(s: &mut Serf) -> Vec<Vec<u8>> {
    let first = s.broadcasts(2, usize::MAX);
    while !s.broadcasts(2, usize::MAX).is_empty() {}
    first
}

fn state_of(s: &Serf) -> SerfPushPull {
    decode_state(&s.local_state(), &SerfLimits::default()).unwrap()
}

fn clocks(s: &Serf) -> (u64, u64, u64) {
    let st = state_of(s);
    (st.ltime, st.event_ltime, st.query_ltime)
}

fn push_pull(state: SerfPushPull) -> Vec<u8> {
    encode_serf(&SerfMsg::PushPull(state))
}

/// A 512-slot buffer with one event per `(ltime, name)`, in slot `ltime mod 512`.
fn buffer(entries: &[(u64, &str)]) -> Vec<Option<EventSlot>> {
    let mut slots = vec![None; 512];
    for &(ltime, name) in entries {
        let slot = slots[usize::try_from(ltime % 512).unwrap()].get_or_insert(EventSlot {
            ltime,
            events: Vec::new(),
        });
        slot.events.push(EventEntry {
            name: name.into(),
            payload: Vec::new(),
        });
    }
    slots
}

fn key(k: &str) -> Vec<u8> {
    [&[0xa0 | u8::try_from(k.len()).unwrap()][..], k.as_bytes()].concat()
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

// req: EVT-001
#[test]
fn user_event_is_delivered_locally_and_queued_once() {
    let mut s = serf();
    // gossip.md §12.3, §13.4: the event clock starts at 1; LTime is the clock, then +1.
    s.user_event("deploy", b"v1", true, S).unwrap();
    let want = Got::User(1, "deploy".into(), b"v1".to_vec(), true);
    assert_eq!(events(&mut s), vec![want]);
    let sent = encode_serf(&SerfMsg::UserEvent(UserEvent {
        ltime: 1,
        name: "deploy".into(),
        payload: b"v1".to_vec(),
        cc: true,
    }));
    assert_eq!(queued(&mut s), vec![sent.clone()]);
    assert_eq!(clocks(&s).1, 2);
    // Its own copy coming back is a duplicate.
    s.on_message(&sent, S);
    assert_eq!(events(&mut s), []);
    s.user_event("deploy", b"v2", false, S).unwrap();
    assert_eq!(events(&mut s), vec![info(2, "deploy", b"v2")]);
}

// req: EVT-001
#[test]
fn event_over_the_size_limit_is_refused() {
    let mut s = serf();
    // gossip.md §13.4: name plus payload over 512 bytes.
    assert_eq!(
        s.user_event(&"n".repeat(13), &[0; 500], false, S),
        Err(SerfError::EventTooLarge { len: 513, max: 512 })
    );
    // 512 bytes of name plus payload, whose encoding exceeds 512.
    let len = ev(1, &"n".repeat(12), &[0; 500]).len();
    assert!(len > 512);
    assert_eq!(
        s.user_event(&"n".repeat(12), &[0; 500], false, S),
        Err(SerfError::EventTooLarge { len, max: 512 })
    );
    assert_eq!(events(&mut s), []);
    assert_eq!(queued(&mut s), Vec::<Vec<u8>>::new());
    // Refused events do not move the clock: 10 + 400 bytes is sent at LTime 1.
    s.user_event(&"n".repeat(10), &[0; 400], false, S).unwrap();
    assert_eq!(events(&mut s), vec![info(1, &"n".repeat(10), &[0; 400])]);
    // The limit is the configured one.
    let mut small = serf_limits(|l| l.user_event_size = 8);
    assert_eq!(
        small.user_event("e", b"12345678", false, S),
        Err(SerfError::EventTooLarge { len: 9, max: 8 })
    );
}

// req: EVT-001
#[test]
fn duplicate_event_is_dropped_and_not_rebroadcast() {
    let mut s = serf();
    let e = ev(5, "a", b"x");
    s.on_message(&e, S);
    assert_eq!(events(&mut s), vec![info(5, "a", b"x")]);
    assert_eq!(queued(&mut s), vec![e.clone()]);
    // gossip.md §13.4: the same LTime, name and payload.
    s.on_message(&e, S);
    assert_eq!(events(&mut s), []);
    assert_eq!(queued(&mut s), Vec::<Vec<u8>>::new());
    // Another payload at the same time is appended to the slot.
    s.on_message(&ev(5, "a", b"y"), S);
    assert_eq!(events(&mut s), vec![info(5, "a", b"y")]);
    assert_eq!(state_of(&s).events[5].as_ref().unwrap().events.len(), 2);
}

// req: EVT-001
#[test]
fn event_more_than_512_behind_is_dropped() {
    let mut s = serf();
    // gossip.md §13.4: witnessing 999 makes the event clock 1000.
    s.on_message(&ev(999, "tick", b""), S);
    events(&mut s);
    queued(&mut s);
    assert_eq!(clocks(&s).1, 1000);
    s.on_message(&ev(487, "old", b""), S);
    assert_eq!(events(&mut s), []);
    assert_eq!(queued(&mut s), Vec::<Vec<u8>>::new());
    s.on_message(&ev(488, "old", b""), S);
    assert_eq!(events(&mut s), vec![info(488, "old", b"")]);
}

// req: EVT-001
#[test]
fn slot_with_another_ltime_is_replaced() {
    let mut s = serf();
    s.on_message(&ev(3, "a", b""), S);
    // gossip.md §13.4: 515 mod 512 is slot 3.
    s.on_message(&ev(515, "b", b""), S);
    assert_eq!(events(&mut s), vec![info(3, "a", b""), info(515, "b", b"")]);
    assert_eq!(state_of(&s).events[3], buffer(&[(515, "b")])[3]);
}

// req: EVT-001
#[test]
fn slot_entries_are_capped_at_64() {
    // ruling: M4b-Q75 — at most `slot_entries` events per slot; later ones are dropped.
    let mut s = serf();
    for i in 0..64 {
        s.on_message(&ev(7, &format!("e{i}"), b""), S);
    }
    assert_eq!(events(&mut s).len(), 64);
    assert_eq!(queued(&mut s).len(), 64);
    s.on_message(&ev(7, "e64", b""), S);
    assert_eq!(events(&mut s), []);
    assert_eq!(queued(&mut s), Vec::<Vec<u8>>::new());
    let mut small = serf_limits(|l| l.slot_entries = 1);
    small.on_message(&ev(7, "a", b""), S);
    small.on_message(&ev(7, "b", b""), S);
    assert_eq!(events(&mut small), vec![info(7, "a", b"")]);
}

// req: EVT-001
#[test]
fn received_event_over_the_size_limit_is_dropped() {
    // ruling: M4b-Q74 — the received length, trailing bytes included (M4b-Q101), and the
    // name plus payload, against `user_event_size`.
    let mut s = serf();
    s.on_message(&ev(1, &"n".repeat(13), &[0; 500]), S);
    s.on_message(&ev(2, &"n".repeat(12), &[0; 500]), S);
    let small = ev(3, "a", b"");
    let mut padded = small.clone();
    padded.resize(513, 0);
    s.on_message(&padded, S);
    assert_eq!(events(&mut s), []);
    assert_eq!(queued(&mut s), Vec::<Vec<u8>>::new());
    // At the limit it is accepted, and the trailing bytes travel with it.
    padded.truncate(512);
    s.on_message(&padded, S);
    assert_eq!(events(&mut s), vec![info(3, "a", b"")]);
    assert_eq!(queued(&mut s), vec![padded]);
    let mut tight = serf_limits(|l| l.user_event_size = small.len() - 1);
    tight.on_message(&small, S);
    assert_eq!(events(&mut tight), []);
}

// req: EVT-001
#[test]
fn event_rate_drops_past_512_per_second() {
    // ruling: M4b-Q77 — 512 new events per second by gossip, burst 512.
    let mut s = serf();
    for i in 1..=512 {
        s.on_message(&ev(i, "e", b""), S);
    }
    assert_eq!(events(&mut s).len(), 512);
    s.on_message(&ev(513, "e", b""), S);
    assert_eq!(events(&mut s), []);
    assert_eq!(queued(&mut s).len(), 512);
    // Not recorded: the same event a second later is accepted.
    s.on_message(&ev(513, "e", b""), 2 * S);
    assert_eq!(events(&mut s), vec![info(513, "e", b"")]);
    // Local events and the push/pull replay are exempt.
    for _ in 0..600 {
        s.user_event("local", b"", false, 2 * S).unwrap();
    }
    assert_eq!(events(&mut s).len(), 600);
    let mut slow = serf_limits(|l| l.event_rate = 1);
    slow.on_message(&ev(1, "a", b""), S);
    slow.on_message(&ev(2, "b", b""), S);
    assert_eq!(events(&mut slow), vec![info(1, "a", b"")]);
}

// req: WIRE-002
#[test]
fn local_state_has_the_section_12_4_layout() {
    let mut s = serf();
    ml_join(&mut s, "n1", 2);
    ml_join(&mut s, "n2", 3);
    s.on_message(
        &encode_serf(&SerfMsg::Join(JoinIntent {
            ltime: 3,
            node: "n1".into(),
        })),
        S,
    );
    s.on_message(
        &encode_serf(&SerfMsg::Leave(LeaveIntent {
            ltime: 4,
            node: "n2".into(),
            prune: false,
        })),
        S,
    );
    let gone = Member::new(
        "n2".into(),
        addr(3),
        Vec::new(),
        VSN,
        1,
        MemberState::Left,
        Duration::ZERO,
    );
    s.on_member_event(&MemberEvent::Leave(gone), S);
    assert_eq!(s.member("n2").unwrap().status, MemberStatus::Left);
    s.user_event("e", b"p", false, S).unwrap();

    let bytes = s.local_state();
    assert_eq!(bytes[..2], [2, 0x86]);
    // gossip.md §12.4 obs, §12.5: keys in alphabetical order.
    let at: Vec<usize> = [
        "EventLTime",
        "Events",
        "LTime",
        "LeftMembers",
        "QueryLTime",
        "StatusLTimes",
    ]
    .iter()
    .map(|k| find(&bytes, &key(k)).unwrap())
    .collect();
    assert!(at.is_sorted());
    // 512 slots, an absent one as nil (`c0`).
    let events_at = [&key("Events")[..], &[0xdc, 0x02, 0x00, 0xc0]].concat();
    assert!(find(&bytes, &events_at).is_some());
    let st = decode_state(&bytes, &SerfLimits::default()).unwrap();
    assert_eq!(
        st,
        SerfPushPull {
            ltime: 5,
            status_ltimes: BTreeMap::from([("n0".into(), 0), ("n1".into(), 3), ("n2".into(), 4)]),
            left_members: vec!["n2".into()],
            event_ltime: 2,
            events: {
                let mut b = buffer(&[]);
                b[1] = Some(EventSlot {
                    ltime: 1,
                    events: vec![EventEntry {
                        name: "e".into(),
                        payload: b"p".to_vec(),
                    }],
                });
                b
            },
            query_ltime: 1,
        }
    );
    // The delegate hands memberlist the same bytes.
    let d = SerfDelegate::new(s, Arc::new(FakeClock::default()), 1);
    assert_eq!(d.local_state(true), bytes);
}

// req: WIRE-002
#[test]
fn merging_state_witnesses_each_clock_minus_one() {
    let mut s = serf();
    // gossip.md §12.4 step 1: witness each value minus one; a 0 is skipped.
    let st = SerfPushPull {
        ltime: 10,
        event_ltime: 20,
        query_ltime: 0,
        ..SerfPushPull::default()
    };
    s.merge_remote_state(&push_pull(st), false, S);
    assert_eq!(clocks(&s), (10, 20, 1));
    // ruling: M4b-Q105 — a fresh node (clocks at 1) catches up with clocks at 2^33 in two
    // merges: `min(v - 1, clock + 2^32)` each time.
    let far = 1u64 << 33;
    let mut fresh = serf();
    let st = push_pull(SerfPushPull {
        ltime: far,
        event_ltime: far,
        query_ltime: far,
        ..SerfPushPull::default()
    });
    fresh.merge_remote_state(&st, false, S);
    let half = (1 << 32) + 2;
    assert_eq!(clocks(&fresh), (half, half, half));
    fresh.merge_remote_state(&st, false, S);
    assert_eq!(clocks(&fresh), (far, far, far));
}

// req: WIRE-002
#[test]
fn forged_state_clocks_move_by_at_most_2_pow_32() {
    // ruling: M4b-Q105 — the witnessed value is at most `clock + 2^32`, as for one message.
    let top = u64::MAX - (1 << 32);
    let mut s = serf();
    let st = SerfPushPull {
        ltime: top,
        event_ltime: top,
        query_ltime: top,
        ..SerfPushPull::default()
    };
    s.merge_remote_state(&push_pull(st), false, S);
    let moved = 1 + (1 << 32) + 1;
    assert_eq!(clocks(&s), (moved, moved, moved));
    // Above `u64::MAX - 2^32` nothing is witnessed (ruling M4b-Q102).
    let mut s = serf();
    let st = SerfPushPull {
        ltime: top + 1,
        event_ltime: u64::MAX,
        query_ltime: top + 1,
        ..SerfPushPull::default()
    };
    s.merge_remote_state(&push_pull(st), false, S);
    assert_eq!(clocks(&s), (1, 1, 1));
}

// req: WIRE-002
#[test]
fn forged_status_time_far_above_the_state_clock_is_skipped() {
    // ruling: M4b-Q105 — merged times pass the M4b-Q102 check after step 1.
    let mut s = serf();
    ml_join(&mut s, "n1", 2);
    ml_join(&mut s, "n2", 3);
    let st = SerfPushPull {
        ltime: 10,
        status_ltimes: BTreeMap::from([
            ("n1".into(), 1 << 40),
            ("n2".into(), u64::MAX),
            ("n3".into(), 5),
        ]),
        left_members: vec!["n2".into()],
        ..SerfPushPull::default()
    };
    s.merge_remote_state(&push_pull(st), false, S);
    assert_eq!(s.member("n1").unwrap().status_ltime, 0);
    // `u64::MAX + 1` does not exist: the leave is skipped (no wrap to 0).
    let n2 = s.member("n2").unwrap();
    assert_eq!((n2.status, n2.status_ltime), (MemberStatus::Alive, 0));
    assert_eq!(clocks(&s).0, 10);
    ml_join(&mut s, "n3", 4);
    assert_eq!(s.member("n3").unwrap().status_ltime, 5);
}

// req: WIRE-002
#[test]
fn join_at_the_bound_moves_the_clock_by_2_pow_32_plus_2() {
    // ruling: M4b-Q105 — step 1 moves the member clock to `clock + 2^32 + 1`, the bound; a
    // status time exactly at the bound is applied and witnessed, one tick more.
    let mut s = serf();
    ml_join(&mut s, "n1", 2);
    let before = clocks(&s).0;
    let bound = before + (1 << 32) + 1;
    let st = SerfPushPull {
        ltime: u64::MAX - (1 << 32),
        status_ltimes: BTreeMap::from([("n1".into(), bound)]),
        ..SerfPushPull::default()
    };
    s.merge_remote_state(&push_pull(st), false, S);
    assert_eq!(s.member("n1").unwrap().status_ltime, bound);
    assert_eq!(clocks(&s).0, before + (1 << 32) + 2);
}

// req: WIRE-002
#[test]
fn forged_ascending_times_cannot_ratchet_the_clocks() {
    // ruling: M4b-Q105 — the clocks after step 1 bound every merged time, so ascending times
    // cannot each move the clock 2^32 further.
    let top = u64::MAX - (1 << 32);
    let mut s = serf();
    let names: Vec<String> = (0..5).map(|i| format!("m{i}")).collect();
    for n in &names {
        ml_join(&mut s, n, 2);
    }
    events(&mut s);
    let status = names
        .iter()
        .zip(0u64..)
        .map(|(n, k)| (n.clone(), (10 + k) + ((k + 1) << 32)))
        .collect();
    let mut slots = buffer(&[]);
    for k in 1..=5u64 {
        let ltime = (k << 32) + k + 10;
        slots[usize::try_from(ltime % 512).unwrap()] = Some(EventSlot {
            ltime,
            events: vec![EventEntry {
                name: format!("f{k}"),
                payload: Vec::new(),
            }],
        });
    }
    let st = SerfPushPull {
        ltime: top,
        status_ltimes: status,
        event_ltime: top,
        events: slots,
        ..SerfPushPull::default()
    };
    s.merge_remote_state(&push_pull(st), false, S);
    assert!(s.members().all(|m| m.status_ltime == 0));
    assert_eq!(events(&mut s), []);
    let (member, event, _) = clocks(&s);
    assert_eq!((member, event), (2 + (1 << 32), 2 + (1 << 32)));
}

// req: EVT-001
#[test]
fn ignore_old_minimum_never_sits_above_the_event_clock() {
    // ruling: M4b-Q105 — `event_min_time` is capped at the event clock.
    let mut s = serf();
    s.set_join_ignore_old(true);
    let st = push_pull(SerfPushPull {
        event_ltime: 1 << 40,
        events: buffer(&[(1 << 32, "old")]),
        ..SerfPushPull::default()
    });
    s.merge_remote_state(&st, true, S);
    let clock = clocks(&s).1;
    assert_eq!(clock, (1 << 32) + 2);
    // The replayed event is below the minimum; one at the clock is not.
    assert_eq!(events(&mut s), []);
    s.on_message(&ev(clock - 1, "below", b""), S);
    assert_eq!(events(&mut s), []);
    s.user_event("at", b"", false, S).unwrap();
    assert_eq!(events(&mut s), vec![info(clock, "at", b"")]);
}

// req: WIRE-002
#[test]
fn merging_state_applies_left_members_and_status_times() {
    let mut s = serf();
    ml_join(&mut s, "n1", 2);
    ml_join(&mut s, "n2", 3);
    events(&mut s);
    let st = SerfPushPull {
        ltime: 8,
        status_ltimes: BTreeMap::from([("n1".into(), 4), ("n2".into(), 6), ("n3".into(), 2)]),
        left_members: vec!["n1".into()],
        ..SerfPushPull::default()
    };
    s.merge_remote_state(&push_pull(st), false, S);
    // gossip.md §12.4 step 2: a leave intent at `StatusLTimes[name] + 1`.
    let n1 = s.member("n1").unwrap();
    assert_eq!((n1.status, n1.status_ltime), (MemberStatus::Leaving, 5));
    // Step 3: a join intent with that time; an unknown node's is held (§13.3).
    let n2 = s.member("n2").unwrap();
    assert_eq!((n2.status, n2.status_ltime), (MemberStatus::Alive, 6));
    ml_join(&mut s, "n3", 4);
    assert_eq!(s.member("n3").unwrap().status_ltime, 2);
    // ruling: M4b-Q104 — merged intents are applied, not queued.
    assert_eq!(queued(&mut s), Vec::<Vec<u8>>::new());
}

// req: EVT-001
#[test]
fn join_with_ignore_old_skips_the_replay() {
    let st = push_pull(SerfPushPull {
        event_ltime: 5,
        events: buffer(&[(1, "a"), (2, "b"), (3, "c"), (4, "d")]),
        ..SerfPushPull::default()
    });
    let mut s = serf();
    s.set_join_ignore_old(true);
    // gossip.md §12.4 step 4: the minimum accepted time becomes `EventLTime`.
    s.merge_remote_state(&st, true, S);
    assert_eq!(events(&mut s), []);
    s.on_message(&ev(4, "late", b""), S);
    assert_eq!(events(&mut s), []);
    s.on_message(&ev(5, "new", b""), S);
    assert_eq!(events(&mut s), vec![info(5, "new", b"")]);
    // Only for a join: the same state outside a join is replayed.
    let mut s = serf();
    s.set_join_ignore_old(true);
    s.merge_remote_state(&st, false, S);
    assert_eq!(events(&mut s).len(), 4);
    // And only when asked (ruling M4b-Q15: off by default).
    let mut s = serf();
    s.merge_remote_state(&st, true, S);
    assert_eq!(events(&mut s).len(), 4);
    let mut s = serf();
    s.set_join_ignore_old(true);
    s.set_join_ignore_old(false);
    s.merge_remote_state(&st, true, S);
    assert_eq!(events(&mut s).len(), 4);
}

// req: EVT-001
#[test]
fn merge_without_ignore_old_replays_every_slot() {
    let mut slots = buffer(&[(1, "a"), (2, "b"), (2, "c"), (4, "d")]);
    // ruling: M4b-Q75 — slots past `event_buffer` are ignored.
    slots.push(Some(EventSlot {
        ltime: 3,
        events: vec![EventEntry {
            name: "past".into(),
            payload: Vec::new(),
        }],
    }));
    let st = push_pull(SerfPushPull {
        event_ltime: 5,
        events: slots,
        ..SerfPushPull::default()
    });
    let mut s = serf();
    // gossip.md §12.4 step 5: every event of every slot, through §13.4.
    s.merge_remote_state(&st, true, S);
    assert_eq!(
        events(&mut s),
        vec![
            info(1, "a", b""),
            info(2, "b", b""),
            info(2, "c", b""),
            info(4, "d", b"")
        ]
    );
    // ruling: M4b-Q104 — accepted replayed events are queued as `{CC false, ..}`.
    let mut sent = queued(&mut s);
    sent.sort();
    let mut want = vec![
        ev(1, "a", b""),
        ev(2, "b", b""),
        ev(2, "c", b""),
        ev(4, "d", b""),
    ];
    want.sort();
    assert_eq!(sent, want);
    // A second merge finds duplicates only.
    s.merge_remote_state(&st, true, S);
    assert_eq!(events(&mut s), []);
    assert_eq!(queued(&mut s), Vec::<Vec<u8>>::new());
    // An accepted event whose encoding exceeds `user_event_size` is delivered, not queued.
    let mut tight = serf_limits(|l| l.user_event_size = ev(1, "a", b"").len() - 1);
    tight.merge_remote_state(&st, true, S);
    assert_eq!(events(&mut tight).len(), 4);
    assert_eq!(queued(&mut tight), Vec::<Vec<u8>>::new());
}

// req: EVT-001
#[test]
fn replay_delivers_every_event_and_queues_within_the_rate() {
    // ruling: M4b-Q77, M4b-Q104 — 10 slots of 60 events at one `now`: all are delivered,
    // and at most `event_rate` (512) are queued for rebroadcast.
    let entries: Vec<(u64, String)> = (1..=10)
        .flat_map(|t| (0..60).map(move |i| (t, format!("e{i}"))))
        .collect();
    let refs: Vec<(u64, &str)> = entries.iter().map(|(t, n)| (*t, n.as_str())).collect();
    let st = push_pull(SerfPushPull {
        event_ltime: 11,
        events: buffer(&refs),
        ..SerfPushPull::default()
    });
    let mut s = serf();
    s.merge_remote_state(&st, false, S);
    assert_eq!(events(&mut s).len(), 600);
    assert_eq!(queued(&mut s).len(), 512);
}

// req: EVT-001
#[test]
fn implausible_event_time_is_neither_delivered_nor_witnessed() {
    // ruling: M4b-Q102 — at event clock 1, `2 + 2^32` is a jump and `1 + 2^32` is not.
    let mut s = serf();
    s.on_message(&ev(2 + (1 << 32), "far", b""), S);
    assert_eq!(events(&mut s), []);
    assert_eq!(clocks(&s).1, 1);
    s.on_message(&ev(1 + (1 << 32), "near", b""), S);
    assert_eq!(events(&mut s), vec![info(1 + (1 << 32), "near", b"")]);
    assert_eq!(clocks(&s).1, 2 + (1 << 32));
}

// req: WIRE-002
#[test]
fn undecodable_state_is_ignored() {
    let limits = SerfLimits::default();
    let mut s = serf();
    let before = s.local_state();
    // gossip.md §12.4: logged and ignored.
    for bad in [
        &[][..],
        &[2],
        &[2, 0xc1],
        &[3, 0x80],
        &[2, 0x81, 0xa1, b'x'],
    ] {
        assert!(begin_state_merge(bad, false, false, &limits).is_err());
        s.merge_remote_state(bad, false, S);
    }
    assert_eq!(s.local_state(), before);
    assert_eq!(events(&mut s), []);
    // ruling: M4b-Q98 — the only type-2 decoder is the state decoder.
    assert_eq!(decode_serf(&[2, 0x80]), Err(SerfWireError::UnknownType(2)));
    // ruling: M4b-Q98 — the budget is `min(2·len, U)`: 1 MiB of nil slots exceeds `U` with
    // `max_state_entries` at 10, though not `2·len`.
    let mut huge = vec![2, 0x81];
    huge.extend(key("Events"));
    huge.extend([0xdd, 0x00, 0x10, 0x00, 0x00]);
    huge.resize(huge.len() + (1 << 20), 0xc0);
    let mut small = limits;
    small.max_state_entries = 10;
    assert!(matches!(
        begin_state_merge(&huge, false, false, &small),
        Err(SerfWireError::Decode(kiyome_codec::Error::Budget { .. }))
    ));
    let mut s = serf_limits(|l| l.max_state_entries = 10);
    let before = s.local_state();
    s.merge_remote_state(&huge, false, S);
    assert_eq!(s.local_state(), before);
    // With the default limits the same state decodes, and about 2.3 M bytes of nil slots exceeds
    // `U` (2 197 520) though not `2·len`.
    assert!(begin_state_merge(&huge, false, false, &limits).is_ok());
    let n: u32 = 2_300_000;
    let mut huger = vec![2, 0x81];
    huger.extend(key("Events"));
    huger.push(0xdd);
    huger.extend(n.to_be_bytes());
    huger.resize(huger.len() + n as usize, 0xc0);
    assert!(matches!(
        begin_state_merge(&huger, false, false, &limits),
        Err(SerfWireError::Decode(kiyome_codec::Error::Budget { .. }))
    ));
}

// req: WIRE-002
#[test]
fn state_over_max_state_entries_is_refused() {
    // ruling: M4b-Q75 — `StatusLTimes` plus `LeftMembers` over `max_state_entries`.
    let mut limits = SerfLimits::default();
    limits.max_state_entries = 10;
    let state = |n: usize| SerfPushPull {
        ltime: 50,
        status_ltimes: (0..6).map(|i| (format!("m{i}"), 3)).collect(),
        left_members: (0..n).map(|i| format!("m{i}")).collect(),
        ..SerfPushPull::default()
    };
    assert!(begin_state_merge(&push_pull(state(4)), false, false, &limits).is_ok());
    assert_eq!(
        begin_state_merge(&push_pull(state(5)), false, false, &limits).err(),
        Some(SerfWireError::TooManyEntries { len: 11, max: 10 })
    );
    // Ignored whole: not even the clocks are witnessed.
    let mut s = serf_limits(|l| l.max_state_entries = 10);
    s.merge_remote_state(&push_pull(state(5)), false, S);
    assert_eq!(clocks(&s), (1, 1, 1));
    s.merge_remote_state(&push_pull(state(4)), false, S);
    assert_eq!(clocks(&s).0, 50);
}

// req: WIRE-002
#[test]
fn state_merge_applies_4096_entries_per_step() {
    let mut s = serf();
    let names: Vec<String> = (0..5000).map(|i| format!("m{i:04}")).collect();
    for n in &names {
        ml_join(&mut s, n, 2);
    }
    let st = push_pull(SerfPushPull {
        ltime: 9,
        status_ltimes: names.iter().map(|n| (n.clone(), 7)).collect(),
        ..SerfPushPull::default()
    });
    let mut m = begin_state_merge(&st, false, false, &SerfLimits::default()).unwrap();
    let applied = |s: &Serf| s.members().filter(|m| m.status_ltime == 7).count();
    // ruling: M4b-Q84 — at most 4096 entries per step; step 1 witnesses the clocks first.
    assert!(!s.state_merge_step(&mut m, S));
    assert_eq!(applied(&s), 4096);
    assert_eq!(clocks(&s).0, 9);
    assert!(s.state_merge_step(&mut m, S));
    assert_eq!(applied(&s), 5000);
    assert!(s.state_merge_step(&mut m, S));
}

// req: WIRE-002
#[test]
fn delegate_stashes_state_merges_up_to_max_stashed() {
    // ruling: M4b-Q84 — at most `max_stashed`; when full, the state is dropped.
    let mut s = serf();
    s.set_join_ignore_old(true);
    let d = SerfDelegate::new(s, Arc::new(FakeClock::default()), 2);
    d.merge_remote_state(b"a", true);
    d.with(|s| s.set_join_ignore_old(false));
    d.merge_remote_state(b"b", false);
    d.merge_remote_state(b"c", true);
    assert_eq!(
        d.take_state_merges(),
        vec![(b"a".to_vec(), true, true), (b"b".to_vec(), false, false)]
    );
    assert_eq!(d.take_state_merges(), Vec::<(Vec<u8>, bool, bool)>::new());
    d.merge_remote_state(b"d", true);
    assert_eq!(d.take_state_merges(), vec![(b"d".to_vec(), true, false)]);
}
