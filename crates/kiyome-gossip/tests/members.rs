//! The member table and its state-change rules (unsu `docs/protocol/gossip.md` §10.1,
//! §10.6–§10.8, §10.11).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only crate

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use kiyome_core::Clock;
use kiyome_gossip::internals::members::{
    Effects, Member, MemberEvent, Members, MembersConfig, MembersError,
};
use kiyome_gossip::internals::queue::BroadcastQueue;
use kiyome_gossip::internals::wire::{Alive, Dead, MemberState, Msg, Suspect, Vsn, encode};
use kiyome_testkit::{FakeClock, SeededRng};
use proptest::prelude::*;

const S: Duration = Duration::from_secs(1);
/// `Vsn` of every Consul 2.1.1 member (gossip.md §8.1 obs).
const VSN: Vsn = Vsn([1, 5, 2, 2, 5, 4]);
const PORT: u16 = 9000;
const SELF: &str = "self";

/// The LAN column of gossip.md §9.1: suspicion multiplier 4, suspicion maximum multiplier 6,
/// probe interval 1 s, dead node reclaim time 30 s; the 512-byte meta limit of §8.7.
fn lan() -> MembersConfig {
    MembersConfig {
        suspicion_mult: 4,
        suspicion_max_mult: 6,
        probe_interval: S,
        dead_node_reclaim: Duration::from_secs(30),
        max_meta: 512,
    }
}

fn addr(last: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)), PORT)
}

/// The local node at incarnation 1 (gossip.md §10.1, §9.1).
fn table(clock: &FakeClock) -> Members {
    table_with(clock, VSN, 7)
}

fn table_with(clock: &FakeClock, vsn: Vsn, seed: u64) -> Members {
    let local = Member::new(
        SELF.into(),
        addr(1),
        b"own".to_vec(),
        vsn,
        1,
        MemberState::Alive,
        clock.monotonic(),
    );
    let (members, fx) = Members::new(local, lan(), Arc::new(SeededRng::new(seed)));
    assert!(
        fx.broadcast.is_some(),
        "the local node announces itself (§10.1)"
    );
    members
}

fn alive(node: &str, incarnation: u32, last: u8, meta: &[u8]) -> Alive {
    Alive {
        incarnation,
        node: node.into(),
        addr: vec![10, 0, 0, last],
        port: PORT,
        meta: meta.to_vec(),
        vsn: VSN,
    }
}

fn suspect(node: &str, incarnation: u32, from: &str) -> Suspect {
    Suspect {
        incarnation,
        node: node.into(),
        from: from.into(),
    }
}

fn dead(node: &str, incarnation: u32, from: &str) -> Dead {
    Dead {
        incarnation,
        node: node.into(),
        from: from.into(),
    }
}

fn state(m: &Members, name: &str) -> MemberState {
    m.get(name).expect("known member").state
}

fn ignored() -> Effects {
    Effects::default()
}

/// The refutation of §10.7: our own alive at `inc`, awareness +1.
fn assert_refuted(fx: &Effects, m: &Members, inc: u32) {
    let me = m.local();
    assert_eq!(me.incarnation, inc);
    assert_eq!(me.state, MemberState::Alive);
    assert_eq!(fx.awareness, 1);
    let own = Alive {
        incarnation: inc,
        node: SELF.into(),
        addr: vec![10, 0, 0, 1],
        port: PORT,
        meta: me.meta.clone(),
        vsn: VSN,
    };
    assert_eq!(fx.broadcast, Some((SELF.into(), encode(&Msg::Alive(own)))));
}

// req: WIRE-002
#[test]
fn new_member_joins_via_alive() {
    let clock = FakeClock::default();
    let mut m = table(&clock);
    clock.advance(S);
    let a = alive("a", 1, 2, b"x");
    let fx = m.on_alive(&a, clock.monotonic(), false);
    let got = m.get("a").unwrap().clone();
    assert_eq!(
        got,
        Member::new(
            "a".into(),
            addr(2),
            b"x".to_vec(),
            VSN,
            1,
            MemberState::Alive,
            S,
        )
    );
    assert_eq!(fx.events, vec![MemberEvent::Join(got)]);
    assert_eq!(fx.broadcast, Some(("a".into(), encode(&Msg::Alive(a)))));
    assert_eq!(m.len(), 2, "the local member is in the table (§10.1)");
}

// req: WIRE-002
#[test]
fn alive_with_port_0_takes_the_own_port() {
    let clock = FakeClock::default();
    let mut m = table(&clock);
    let mut a = alive("a", 1, 2, b"");
    a.port = 0; // gossip.md §8.1: 0 means the receiver's own port
    m.on_alive(&a, clock.monotonic(), false);
    assert_eq!(m.get("a").unwrap().addr, addr(2));
}

// req: WIRE-002
#[test]
fn older_or_equal_incarnation_alive_is_ignored() {
    let clock = FakeClock::default();
    let mut m = table(&clock);
    let now = clock.monotonic();
    m.on_alive(&alive("a", 5, 2, b"x"), now, false);
    assert_eq!(m.on_alive(&alive("a", 5, 2, b"y"), now, false), ignored());
    assert_eq!(m.on_alive(&alive("a", 4, 2, b"y"), now, false), ignored());
    assert_eq!(m.get("a").unwrap().meta, b"x");
    let fx = m.on_alive(&alive("a", 6, 2, b"y"), now, false);
    assert!(fx.broadcast.is_some());
    assert_eq!(m.get("a").unwrap().incarnation, 6);
}

// req: WIRE-002
#[test]
fn alive_with_invalid_vsn_is_dropped() {
    let clock = FakeClock::default();
    let mut m = table(&clock);
    // gossip.md §10.6: protocol min or max 0, or min above max.
    for vsn in [[0, 5, 2, 2, 5, 4], [1, 0, 2, 2, 5, 4], [5, 1, 2, 2, 5, 4]] {
        let mut a = alive("a", 1, 2, b"");
        a.vsn = Vsn(vsn);
        assert_eq!(m.on_alive(&a, clock.monotonic(), false), ignored());
    }
    assert!(m.get("a").is_none());
}

// req: WIRE-002
#[test]
fn alive_with_an_addr_not_4_or_16_bytes_is_dropped() {
    // gossip.md §8.8; push/pull node entries reach on_alive without the alive decode.
    let clock = FakeClock::default();
    let mut m = table(&clock);
    for bytes in [vec![], vec![10, 0, 0, 2, 9]] {
        let mut a = alive("a", 1, 2, b"");
        a.addr = bytes;
        assert_eq!(m.on_alive(&a, clock.monotonic(), false), ignored());
    }
    let mut v6 = alive("b", 1, 2, b"");
    v6.addr = vec![0; 16];
    assert!(
        m.on_alive(&v6, clock.monotonic(), false)
            .broadcast
            .is_some()
    );
    assert!(m.get("a").is_none());
}

// req: WIRE-002
#[test]
fn alive_about_a_left_self_is_dropped() {
    let clock = FakeClock::default();
    let mut m = table(&clock);
    m.leave(clock.monotonic());
    let fx = m.on_alive(&alive(SELF, 10, 1, b"own"), clock.monotonic(), false);
    assert_eq!(fx, ignored());
    assert_eq!(m.local().state, MemberState::Left);
    assert_eq!(m.local().incarnation, 1);
}

// req: WIRE-002
#[test]
fn alive_with_new_address_is_a_conflict_unless_left_or_reclaimable() {
    let clock = FakeClock::default();
    let mut m = table(&clock);
    m.on_alive(&alive("a", 1, 2, b""), clock.monotonic(), false);

    // Alive at the old address: a conflict (§10.11), dropped even at a greater incarnation.
    let fx = m.on_alive(&alive("a", 2, 9, b""), clock.monotonic(), false);
    let existing = m.get("a").unwrap().clone();
    let (old, claimant) = fx.conflict.clone().expect("conflict");
    assert_eq!(old, existing);
    assert_eq!(claimant.addr, addr(9));
    assert_eq!(fx.broadcast, None);
    assert_eq!(existing.addr, addr(2));

    // Dead for 29 s with a reclaim time of 30 s (§9.1): still a conflict.
    m.on_dead(&dead("a", 1, "b"), clock.monotonic());
    clock.advance(Duration::from_secs(29));
    let fx = m.on_alive(&alive("a", 1, 9, b""), clock.monotonic(), false);
    assert!(fx.conflict.is_some());
    assert_eq!(m.get("a").unwrap().addr, addr(2));

    // Dead for 31 s: the address is replaced, even at the old incarnation (§10.6).
    clock.advance(Duration::from_secs(2));
    let fx = m.on_alive(&alive("a", 1, 9, b""), clock.monotonic(), false);
    assert_eq!(fx.conflict, None);
    let a = m.get("a").unwrap().clone();
    assert_eq!((a.addr, a.state), (addr(9), MemberState::Alive));
    assert_eq!(
        fx.events,
        vec![MemberEvent::Join(m.get("a").unwrap().clone())]
    );

    // Left: replaced at once.
    m.on_alive(&alive("c", 1, 3, b""), clock.monotonic(), false);
    m.on_dead(&dead("c", 1, "c"), clock.monotonic());
    let fx = m.on_alive(&alive("c", 1, 4, b""), clock.monotonic(), false);
    assert_eq!(fx.conflict, None);
    assert_eq!(m.get("c").unwrap().addr, addr(4));

    // The local node is alive, so another address claiming its name is a conflict.
    let fx = m.on_alive(&alive(SELF, 5, 9, b"own"), clock.monotonic(), false);
    assert_eq!(fx.conflict.unwrap().0, m.local().clone());
    assert_eq!(m.local().incarnation, 1);
}

// req: WIRE-002
#[test]
fn alive_about_self_with_other_meta_is_refuted() {
    let clock = FakeClock::default();
    let mut m = table(&clock);
    let now = clock.monotonic();
    // Below ours: ignored.
    m.set_meta(b"own".to_vec(), now).unwrap(); // incarnation 2
    assert_eq!(m.on_alive(&alive(SELF, 1, 1, b"x"), now, false), ignored());
    // Equal incarnation, identical Meta and Vsn: not refuted.
    assert_eq!(
        m.on_alive(&alive(SELF, 2, 1, b"own"), now, false),
        ignored()
    );
    // Equal, other Meta: next incarnation i = 3 (a = 2 < i).
    let fx = m.on_alive(&alive(SELF, 2, 1, b"x"), now, false);
    assert_refuted(&fx, &m, 3);
    // a = 10 >= i = 4: jump to a + 1 (§10.7).
    let fx = m.on_alive(&alive(SELF, 10, 1, b"x"), now, false);
    assert_refuted(&fx, &m, 11);
    assert_eq!(m.local().meta, b"own");
    // Our own bootstrap or update is applied, not refuted.
    let fx = m.on_alive(&alive(SELF, 12, 1, b"new"), now, true);
    assert_eq!(fx.awareness, 0);
    assert_eq!(m.local().meta, b"new");
}

// req: WIRE-002
#[test]
fn meta_change_emits_update() {
    let clock = FakeClock::default();
    let mut m = table(&clock);
    let now = clock.monotonic();
    m.on_alive(&alive("a", 1, 2, b"x"), now, false);
    let fx = m.on_alive(&alive("a", 2, 2, b"y"), now, false);
    assert_eq!(
        fx.events,
        vec![MemberEvent::Update(m.get("a").unwrap().clone())]
    );
    let fx = m.on_alive(&alive("a", 3, 2, b"y"), now, false);
    assert!(fx.events.is_empty() && fx.broadcast.is_some());

    // set_meta re-announces at the next incarnation (§10.8).
    let fx = m.set_meta(b"tags".to_vec(), now).unwrap();
    assert_eq!(m.local().incarnation, 2);
    assert_eq!(fx.events, vec![MemberEvent::Update(m.local().clone())]);
    assert_eq!(
        fx.broadcast,
        Some((SELF.into(), encode(&Msg::Alive(alive(SELF, 2, 1, b"tags")))))
    );
}

// req: WIRE-002
#[test]
fn suspect_for_unknown_or_older_is_ignored() {
    let clock = FakeClock::default();
    let mut m = table(&clock);
    let now = clock.monotonic();
    assert_eq!(m.on_suspect(&suspect("nobody", 1, SELF), now), ignored());
    m.on_alive(&alive("a", 5, 2, b""), now, false);
    assert_eq!(m.on_suspect(&suspect("a", 4, SELF), now), ignored());
    assert_eq!(state(&m, "a"), MemberState::Alive);
    // Not alive and no timer: ignored.
    m.on_dead(&dead("a", 5, SELF), now);
    assert_eq!(m.on_suspect(&suspect("a", 9, SELF), now), ignored());
    assert_eq!(state(&m, "a"), MemberState::Dead);
}

// req: WIRE-002
#[test]
fn suspect_about_self_is_refuted_never_applied() {
    let clock = FakeClock::default();
    let mut m = table(&clock);
    let fx = m.on_suspect(&suspect(SELF, 1, "b"), clock.monotonic());
    assert_refuted(&fx, &m, 2);
    assert_eq!(fx.start_suspicion, None);
    assert_eq!(m.next_suspicion_deadline(), None);
}

// req: WIRE-002
#[test]
fn suspect_starts_the_timer_and_rebroadcasts() {
    let clock = FakeClock::default();
    let mut m = table(&clock);
    for (n, last) in [("a", 2), ("b", 3), ("c", 4), ("d", 5)] {
        m.on_alive(&alive(n, 1, last, b""), clock.monotonic(), false);
    }
    clock.advance(S);
    let s = suspect("a", 1, "b");
    let fx = m.on_suspect(&s, clock.monotonic());
    assert_eq!(fx.broadcast, Some(("a".into(), encode(&Msg::Suspect(s)))));
    assert_eq!(fx.start_suspicion.as_deref(), Some("a"));
    let a = m.get("a").unwrap();
    assert_eq!((a.state, a.state_change), (MemberState::Suspect, S));
    // n = 5: min 4 s, max 24 s, k = 2 (§10.5); the first deadline is max.
    assert_eq!(
        m.next_suspicion_deadline(),
        Some(S + Duration::from_secs(24))
    );

    // The first confirmer again: not counted. A new one: re-broadcast, deadline shrinks to
    // 24 - ln 2 / ln 3 x 20 = 11.381 s (§10.5).
    assert_eq!(
        m.on_suspect(&suspect("a", 1, "b"), clock.monotonic()),
        ignored()
    );
    let c = suspect("a", 1, "c");
    let fx = m.on_suspect(&c, clock.monotonic());
    assert_eq!(fx.broadcast, Some(("a".into(), encode(&Msg::Suspect(c)))));
    assert_eq!(fx.start_suspicion, None);
    let deadline = S + Duration::from_millis(11_381);
    assert_eq!(m.next_suspicion_deadline(), Some(deadline));

    // Not yet due: nothing. Due: a dead from the local node (§10.5).
    clock.advance(Duration::from_millis(11_380));
    assert_eq!(
        m.expire_suspicions(clock.monotonic()),
        Vec::<Effects>::new()
    );
    clock.advance(Duration::from_millis(1));
    let fired = m.expire_suspicions(clock.monotonic());
    assert_eq!(fired.len(), 1);
    assert_eq!(
        fired[0].broadcast,
        Some(("a".into(), encode(&Msg::Dead(dead("a", 1, SELF)))))
    );
    assert_eq!(state(&m, "a"), MemberState::Dead);
    assert_eq!(m.next_suspicion_deadline(), None);
}

// req: WIRE-002
#[test]
fn suspicion_from_an_older_state_change_does_not_fire() {
    let clock = FakeClock::default();
    let mut m = table(&clock);
    m.on_alive(&alive("a", 1, 2, b""), clock.monotonic(), false);
    m.on_suspect(&suspect("a", 1, "b"), clock.monotonic());
    // Refuted by a newer alive: the timer is cancelled.
    let fx = m.on_alive(&alive("a", 2, 2, b""), clock.monotonic(), false);
    assert_eq!(fx.cancel_suspicion.as_deref(), Some("a"));
    clock.advance(Duration::from_secs(60));
    assert_eq!(
        m.expire_suspicions(clock.monotonic()),
        Vec::<Effects>::new()
    );
    assert_eq!(state(&m, "a"), MemberState::Alive);
}

// req: WIRE-002
#[test]
fn dead_at_equal_incarnation_applies() {
    let clock = FakeClock::default();
    let mut m = table(&clock);
    let now = clock.monotonic();
    m.on_alive(&alive("a", 3, 2, b""), now, false);
    assert_eq!(m.on_dead(&dead("a", 2, "b"), now), ignored());
    let d = dead("a", 3, "b");
    let fx = m.on_dead(&d, now);
    assert_eq!(state(&m, "a"), MemberState::Dead);
    assert_eq!(
        fx.events,
        vec![MemberEvent::Leave(m.get("a").unwrap().clone())]
    );
    assert_eq!(fx.broadcast, Some(("a".into(), encode(&Msg::Dead(d)))));
    // Already dead: ignored.
    assert_eq!(m.on_dead(&dead("a", 4, "b"), now), ignored());
    assert_eq!(m.on_dead(&dead("nobody", 1, "b"), now), ignored());
}

// req: WIRE-002
#[test]
fn dead_from_self_name_means_left() {
    let clock = FakeClock::default();
    let mut m = table(&clock);
    let now = clock.monotonic();
    m.on_alive(&alive("a", 1, 2, b""), now, false);
    let fx = m.on_dead(&dead("a", 1, "a"), now);
    assert_eq!(state(&m, "a"), MemberState::Left);
    assert_eq!(
        fx.events,
        vec![MemberEvent::Leave(m.get("a").unwrap().clone())]
    );
}

// req: WIRE-002
#[test]
fn dead_about_self_refutes_unless_left() {
    let clock = FakeClock::default();
    let mut m = table(&clock);
    let now = clock.monotonic();
    let fx = m.on_dead(&dead(SELF, 1, "b"), now);
    assert_refuted(&fx, &m, 2);
    assert_eq!(fx.events, Vec::<MemberEvent>::new());

    // Leave: our own dead with From = own name, broadcast for the completion wait (§10.8).
    let fx = m.leave(now);
    assert_eq!(
        fx.broadcast,
        Some((SELF.into(), encode(&Msg::Dead(dead(SELF, 2, SELF)))))
    );
    assert_eq!(m.local().state, MemberState::Left);
    assert_eq!(fx.events, vec![MemberEvent::Leave(m.local().clone())]);
    // Left: no refutation any more.
    assert_eq!(m.on_dead(&dead(SELF, 2, "b"), now), ignored());
    assert_eq!(m.on_suspect(&suspect(SELF, 2, "b"), now), ignored());
    assert_eq!(m.local().state, MemberState::Left);
}

// req: WIRE-002
#[test]
fn dead_cancels_suspicion() {
    let clock = FakeClock::default();
    let mut m = table(&clock);
    let now = clock.monotonic();
    m.on_alive(&alive("a", 1, 2, b""), now, false);
    m.on_suspect(&suspect("a", 1, "b"), now);
    assert!(m.next_suspicion_deadline().is_some());
    let fx = m.on_dead(&dead("a", 1, "c"), now);
    assert_eq!(fx.cancel_suspicion.as_deref(), Some("a"));
    assert_eq!(m.next_suspicion_deadline(), None);
}

// req: WIRE-002
#[test]
fn named_broadcast_replaces_older_about_same_member() {
    let clock = FakeClock::default();
    let mut m = table(&clock);
    let now = clock.monotonic();
    let mut q = BroadcastQueue::new(4); // gossip.md §9.1 retransmit multiplier
    let s = suspect("a", 1, "b");
    for fx in [
        m.on_alive(&alive("a", 1, 2, b""), now, false),
        m.on_suspect(&s, now),
    ] {
        let (name, bytes) = fx.broadcast.unwrap();
        q.push(Some(name), bytes);
    }
    assert_eq!(q.len(), 1);
    assert_eq!(q.pick(2, 1400, m.len()), vec![encode(&Msg::Suspect(s))]);
}

// req: WIRE-002
#[test]
fn reap_drops_dead_after_the_gossip_to_the_dead_window() {
    let clock = FakeClock::default();
    let mut m = table(&clock);
    let now = clock.monotonic();
    let window = Duration::from_secs(30); // gossip.md §9.1 LAN gossip-to-the-dead window
    for (n, last) in [("a", 2), ("b", 3), ("c", 4)] {
        m.on_alive(&alive(n, 1, last, b""), now, false);
    }
    m.on_dead(&dead("a", 1, SELF), now);
    m.on_dead(&dead("b", 1, "b"), now);
    m.leave(now);
    clock.advance(window);
    m.reap(clock.monotonic(), window);
    assert_eq!(m.len(), 4, "not older than the window yet");
    clock.advance(Duration::from_millis(1));
    m.reap(clock.monotonic(), window);
    let mut names: Vec<_> = m.iter().map(|x| x.name.clone()).collect();
    names.sort();
    assert_eq!(names, ["c", SELF], "the local member is never reaped");
}

// req: WIRE-002
#[test]
fn new_members_take_random_positions() {
    let clock = FakeClock::default();
    let mut m = table(&clock);
    let names: Vec<String> = (0..32).map(|i| format!("n{i:02}")).collect();
    for (i, n) in names.iter().enumerate() {
        let last = u8::try_from(i + 2).unwrap();
        m.on_alive(&alive(n, 1, last, b""), clock.monotonic(), false);
    }
    let order: Vec<String> = m
        .iter()
        .map(|x| x.name.clone())
        .filter(|n| n != SELF)
        .collect();
    assert_ne!(order, names, "insertion order is not kept (§10.1)");
    let mut sorted = order.clone();
    sorted.sort();
    assert_eq!(sorted, names);
}

// req: WIRE-002
#[test]
fn simultaneous_suspicions_expire_in_name_order() {
    let clock = FakeClock::default();
    let mut m = table(&clock);
    let names = ["d", "b", "e", "a", "c"];
    for (i, n) in names.iter().enumerate() {
        let last = u8::try_from(i + 2).unwrap();
        m.on_alive(&alive(n, 1, last, b""), clock.monotonic(), false);
    }
    for n in names {
        m.on_suspect(&suspect(n, 1, SELF), clock.monotonic());
    }
    clock.advance(Duration::from_secs(3600));
    let fired: Vec<String> = m
        .expire_suspicions(clock.monotonic())
        .into_iter()
        .map(|fx| fx.broadcast.unwrap().0)
        .collect();
    assert_eq!(fired, ["a", "b", "c", "d", "e"]);
}

// req: WIRE-002
#[test]
fn refute_of_u32_max_wraps_to_0() {
    // ruling: M4b-Q12, M4b-Q33.
    let clock = FakeClock::default();
    let mut m = table(&clock);
    assert_eq!(m.refute(u32::MAX).incarnation, 0);
    assert_eq!(m.local().incarnation, 0);
}

// req: WIRE-002
#[test]
fn local_protocol_below_2_forces_the_own_port() {
    // gossip.md §8.1: with a local protocol current below 2 the port is always our own.
    let clock = FakeClock::default();
    let mut m = table_with(&clock, Vsn([1, 5, 1, 2, 5, 4]), 7);
    let mut a = alive("a", 1, 2, b"");
    a.port = 1234;
    m.on_alive(&a, clock.monotonic(), false);
    assert_eq!(m.get("a").unwrap().addr, addr(2));
}

// req: WIRE-002
#[test]
fn higher_incarnation_suspect_during_a_timer_only_confirms() {
    let clock = FakeClock::default();
    let mut m = table(&clock);
    for (n, last) in [("a", 2), ("b", 3), ("c", 4), ("d", 5)] {
        m.on_alive(&alive(n, 1, last, b""), clock.monotonic(), false);
    }
    m.on_suspect(&suspect("a", 1, "b"), clock.monotonic());
    // n = 5, k = 2 (§10.5): a new From counts and is re-broadcast; the stored inc stays.
    let s = suspect("a", 7, "c");
    let fx = m.on_suspect(&s, clock.monotonic());
    assert_eq!(fx.broadcast, Some(("a".into(), encode(&Msg::Suspect(s)))));
    assert_eq!(fx.start_suspicion, None);
    assert_eq!(m.get("a").unwrap().incarnation, 1);
}

// req: WIRE-002
#[test]
fn set_meta_after_a_leave_does_nothing() {
    let clock = FakeClock::default();
    let mut m = table(&clock);
    m.leave(clock.monotonic());
    let fx = m.set_meta(b"new".to_vec(), clock.monotonic()).unwrap();
    assert_eq!(fx, ignored());
    assert_eq!(m.local().meta, b"own");
    assert_eq!(m.local().incarnation, 1);
}

// req: WIRE-002
#[test]
fn set_meta_over_the_limit_is_refused() {
    // gossip.md §8.7: Meta at most 512 bytes.
    let clock = FakeClock::default();
    let mut m = table(&clock);
    assert!(m.set_meta(vec![0; 512], clock.monotonic()).is_ok());
    assert_eq!(
        m.set_meta(vec![0; 513], clock.monotonic()),
        Err(MembersError::MetaTooLong { len: 513, max: 512 })
    );
    assert_eq!(m.local().meta.len(), 512);
}

// req: WIRE-002
#[test]
fn same_seed_gives_the_same_order() {
    let clock = FakeClock::default();
    let order = |seed| {
        let mut m = table_with(&clock, VSN, seed);
        for i in 0..16u8 {
            m.on_alive(
                &alive(&format!("n{i}"), 1, i + 2, b""),
                clock.monotonic(),
                false,
            );
        }
        m.iter().map(|x| x.name.clone()).collect::<Vec<_>>()
    };
    assert_eq!(order(11), order(11));
    assert_ne!(order(11), order(12));
}

#[derive(Debug, Clone)]
enum Op {
    Alive(usize, u32, u8, u8, bool),
    Suspect(usize, u32, usize),
    Dead(usize, u32, usize),
    Leave,
    SetMeta(u8),
    Advance(u64),
    Reap,
    Expire,
}

const NAMES: [&str; 4] = [SELF, "a", "b", "c"];

fn incarnation() -> impl Strategy<Value = u32> {
    prop_oneof![0..4u32, (u32::MAX - 3)..=u32::MAX]
}

fn op() -> impl Strategy<Value = Op> {
    let node = 0..NAMES.len();
    prop_oneof![
        (node.clone(), incarnation(), 1..3u8, 0..2u8, any::<bool>())
            .prop_map(|(n, i, a, m, b)| Op::Alive(n, i, a, m, b)),
        (node.clone(), incarnation(), 0..NAMES.len()).prop_map(|(n, i, f)| Op::Suspect(n, i, f)),
        (node, incarnation(), 0..NAMES.len()).prop_map(|(n, i, f)| Op::Dead(n, i, f)),
        Just(Op::Leave),
        (0..2u8).prop_map(Op::SetMeta),
        (0..40_000u64).prop_map(Op::Advance),
        Just(Op::Reap),
        Just(Op::Expire),
    ]
}

proptest! {
    // req: ARC-6
    #[test]
    fn arbitrary_member_messages_never_panic(ops in prop::collection::vec(op(), 1..60)) {
        let clock = FakeClock::default();
        let mut m = table(&clock);
        let mut left = false;
        for op in ops {
            let before: Vec<Member> = m.iter().cloned().collect();
            let local_before = m.local().incarnation;
            let now = clock.monotonic();
            match op {
                Op::Alive(n, inc, a, meta, boot) => {
                    let mut msg = alive(NAMES[n], inc, a, &[meta]);
                    msg.vsn = VSN;
                    m.on_alive(&msg, now, boot);
                }
                Op::Suspect(n, inc, f) => { m.on_suspect(&suspect(NAMES[n], inc, NAMES[f]), now); }
                Op::Dead(n, inc, f) => { m.on_dead(&dead(NAMES[n], inc, NAMES[f]), now); }
                Op::Leave => { m.leave(now); left = true; }
                Op::SetMeta(b) => { m.set_meta(vec![b], now).unwrap(); }
                Op::Advance(ms) => clock.advance(Duration::from_millis(ms)),
                Op::Reap => m.reap(now, Duration::from_secs(30)),
                Op::Expire => { m.expire_suspicions(now); }
            }
            let me = m.local();
            let want = if left { MemberState::Left } else { MemberState::Alive };
            prop_assert_eq!(me.state, want);
            // ruling M4b-Q12: incarnations wrap as Go's uint32, so the only way down is to 0.
            prop_assert!(me.incarnation >= local_before || me.incarnation == 0);
            for old in before.iter().filter(|o| o.name != SELF) {
                if let Some(new) = m.get(&old.name) {
                    // An address replacement (§10.6) may apply an old incarnation.
                    prop_assert!(new.incarnation >= old.incarnation || new.addr != old.addr);
                }
            }
            let suspect = m.iter().any(|x| x.state == MemberState::Suspect);
            prop_assert_eq!(m.next_suspicion_deadline().is_some(), suspect);
            let mut names: Vec<&str> = m.iter().map(|x| x.name.as_str()).collect();
            let count = names.len();
            names.sort_unstable();
            names.dedup();
            prop_assert_eq!(names.len(), count, "names are unique");
        }
    }
}

// req: ARC-6
#[test]
fn mapped_local_address_is_canonical() {
    // An IPv4-mapped local address is stored as IPv4, as `on_alive` stores every address
    // (ruling M4b-Q47), so set_meta and our own echo are no conflict.
    let clock = FakeClock::default();
    let now = clock.monotonic();
    let mapped = SocketAddr::new(
        IpAddr::V6(Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped()),
        PORT,
    );
    let local = Member::new(
        SELF.into(),
        mapped,
        b"own".to_vec(),
        VSN,
        1,
        MemberState::Alive,
        now,
    );
    let (mut m, _) = Members::new(local, lan(), Arc::new(SeededRng::new(7)));
    assert_eq!(m.local().addr, addr(1));
    let fx = m.set_meta(b"tags".to_vec(), now).unwrap();
    assert_eq!((fx.conflict, m.local().incarnation), (None, 2));
    let mut echo = alive(SELF, 2, 1, b"tags");
    echo.addr = Ipv4Addr::new(10, 0, 0, 1)
        .to_ipv6_mapped()
        .octets()
        .to_vec();
    let fx = m.on_alive(&echo, now, false);
    assert_eq!(fx.conflict, None);
    assert_eq!(m.local().incarnation, 2);
}

// req: WIRE-002, ARC-6
#[test]
fn remote_meta_over_the_limit_is_ignored() {
    // ruling M4b-Q63: an alive (or push/pull entry, which arrives here as one) whose Meta is
    // over `Limits::meta` (512, §8.7) is ignored; compliant senders stay within it.
    let clock = FakeClock::default();
    let mut m = table(&clock);
    let now = clock.monotonic();
    assert_eq!(
        m.on_alive(&alive("a", 1, 2, &[b'm'; 513]), now, false),
        ignored()
    );
    assert!(m.get("a").is_none());
    m.on_alive(&alive("a", 1, 2, &[b'm'; 512]), now, false);
    assert_eq!(m.get("a").unwrap().meta.len(), 512);
    // An update over the limit leaves the known member as it was.
    assert_eq!(
        m.on_alive(&alive("a", 2, 2, &[b'n'; 513]), now, false),
        ignored()
    );
    assert_eq!(m.get("a").unwrap().incarnation, 1);
}

fn refuse(_: &Member) -> Result<(), String> {
    Err("refused".into())
}

// req: WIRE-002
#[test]
fn alive_refused_by_hook_changes_nothing() {
    // gossip.md §10.6 alive hook: a refused alive is dropped with no effect at all.
    let clock = FakeClock::default();
    let mut m = table(&clock);
    let now = clock.monotonic();
    let mut seen = Vec::new();
    let fx = m.on_alive_with(&alive("a", 1, 2, b"x"), now, false, |p| {
        seen.push(p.clone());
        Err("refused".into())
    });
    assert_eq!(fx, ignored(), "no broadcast, no event");
    assert!(m.get("a").is_none());
    // The hook gets the member as the message describes it (§13.8 single alive).
    assert_eq!(
        seen,
        [Member::new(
            "a".into(),
            addr(2),
            b"x".to_vec(),
            VSN,
            1,
            MemberState::Alive,
            now,
        )]
    );

    // A known member under suspicion: a refused newer alive neither applies nor cancels.
    m.on_alive(&alive("b", 1, 3, b"x"), now, false);
    m.on_suspect(&suspect("b", 1, "c"), now);
    let fx = m.on_alive_with(&alive("b", 2, 3, b"y"), now, false, refuse);
    assert_eq!(fx, ignored());
    let b = m.get("b").unwrap();
    assert_eq!(
        (b.incarnation, b.meta.as_slice(), b.state),
        (1, &b"x"[..], MemberState::Suspect)
    );
    clock.advance(Duration::from_secs(60));
    m.expire_suspicions(clock.monotonic());
    assert_eq!(state(&m, "b"), MemberState::Dead, "the timer still ran");
}

// req: WIRE-002
#[test]
fn alive_hook_not_called_for_local_node() {
    // ruling M4b-Q130: alives about the local node skip the hook.
    let clock = FakeClock::default();
    let mut m = table(&clock);
    let now = clock.monotonic();
    // An identical echo stays a no-op, a newer one with other Meta is still refuted.
    let fx = m.on_alive_with(&alive(SELF, 1, 1, b"own"), now, false, |_| {
        panic!("hook called for the local node")
    });
    assert_eq!(fx, ignored());
    let fx = m.on_alive_with(&alive(SELF, 5, 1, b"x"), now, false, |_| {
        panic!("hook called for the local node")
    });
    assert_refuted(&fx, &m, 6);
}
