//! The `Pool` on turmoil: Serf over memberlist with a fixed one-tick link latency, the §9.1 LAN
//! and §9.2 Serf timings, `SeededRng` and `SystemClock` on simulated time.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only crate

mod support;

use std::future::poll_fn;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use kiyome_core::Env;
use kiyome_gossip::{
    Framing, JoinError, Keyring, KeyringError, MemberStatus, MemberlistConfig, Pool, PoolConfig,
    PoolError, QueryParams, QueryReply, SecretKey, SerfConfig, SerfConfigError, SerfEvent,
    SerfMember, TokioTransport, Transport, distance, read_keyring_file, write_keyring_file,
};
use support::{PoolCluster, PoolSpec, S, TICK, VSN, tags, test_lan, test_serf};
use tokio_util::sync::CancellationToken;

/// The time after which a stuck test gives up.
const LIMIT: Duration = Duration::from_secs(120);

fn all(n: usize) -> Vec<usize> {
    (0..n).collect()
}

/// `n` pools joined through `n0`, run until every pool lists all of them alive.
fn converged_with(n: usize, tweak: impl FnMut(&mut PoolSpec)) -> PoolCluster<'static> {
    let mut c = PoolCluster::with(n, TICK, tweak);
    c.join_all_to_first();
    let (who, names) = (all(n), c.names(&all(n)));
    c.run_until(LIMIT, |c| c.all_alive(&who, &names))
        .expect("the pools converge");
    c
}

fn converged(n: usize) -> PoolCluster<'static> {
    converged_with(n, |_| {})
}

fn is_member_event(e: &SerfEvent, name: &str, kind: fn(&SerfEvent) -> Option<&SerfMember>) -> bool {
    kind(e).is_some_and(|m| m.name == name)
}

fn leave_of(e: &SerfEvent) -> Option<&SerfMember> {
    match e {
        SerfEvent::MemberLeave(m) => Some(m),
        _ => None,
    }
}

fn failed_of(e: &SerfEvent) -> Option<&SerfMember> {
    match e {
        SerfEvent::MemberFailed(m) => Some(m),
        _ => None,
    }
}

fn reap_of(e: &SerfEvent) -> Option<&SerfMember> {
    match e {
        SerfEvent::MemberReap(m) => Some(m),
        _ => None,
    }
}

fn update_of(e: &SerfEvent) -> Option<&SerfMember> {
    match e {
        SerfEvent::MemberUpdate(m) => Some(m),
        _ => None,
    }
}

fn user_ltime(c: &PoolCluster<'_>, i: usize, name: &str) -> Option<u64> {
    c.peers[i]
        .events_where(|e| matches!(e, SerfEvent::User(u) if u.name == name))
        .iter()
        .find_map(|(_, e)| match e {
            SerfEvent::User(u) => Some(u.ltime),
            _ => None,
        })
}

fn key(b: u8) -> SecretKey {
    SecretKey::try_from(vec![b; 32]).unwrap()
}

// req: WIRE-002
#[test]
fn five_pools_converge_with_tags() {
    let mut c = PoolCluster::with(5, TICK, |s| {
        s.tags = tags(&[("role", "node"), ("id", &s.name.clone())]);
    });
    let start = c.now();
    c.join_all_to_first();
    let t = test_lan();
    // gossip.md §10.9, §10.10: a push/pull interval plus five gossip rounds.
    let bound = t.push_pull_interval + 5 * t.gossip_interval;
    let (who, names) = (all(5), c.names(&all(5)));
    let left = (start + bound).saturating_sub(c.now());
    let done = c.run_until(left, |c| {
        c.all_alive(&who, &names)
            && c.peers.iter().all(|p| {
                p.view
                    .lock()
                    .unwrap()
                    .iter()
                    .all(|m| m.tags == tags(&[("role", "node"), ("id", &m.name)]))
            })
    });
    assert!(
        done.is_some(),
        "every pool lists all 5 with their tags within {bound:?}"
    );
}

// req: WIRE-002
#[test]
fn graceful_leave_is_left_on_peers_not_failed() {
    let mut c = converged(5);
    let before = c.now();
    c.call(4, |p| async move { p.leave().await }).unwrap();
    // gossip.md §13.3: the intent wait, memberlist's wait (5 s each) and the 3 s delay.
    assert!(
        c.now().checked_sub(before).unwrap() <= 13 * S,
        "leave took {:?}",
        c.now().checked_sub(before).unwrap()
    );
    let peers = [0, 1, 2, 3];
    let done = c.run_until(LIMIT, |c| {
        peers
            .iter()
            .all(|&i| c.peers[i].status_of("n4") == Some(MemberStatus::Left))
    });
    assert!(done.is_some(), "every peer lists n4 as left");
    for i in peers {
        let p = &c.peers[i];
        assert_eq!(
            p.events_where(|e| is_member_event(e, "n4", leave_of)).len(),
            1,
            "{}",
            p.name
        );
        assert!(
            p.events_where(|e| is_member_event(e, "n4", failed_of))
                .is_empty(),
            "{}",
            p.name
        );
    }
}

// A push/pull while the leave intent waits in the queue: the leaving node must not tell its peer
// the time of the leave without saying that it is one (gossip.md §12.4).
// req: WIRE-002
#[test]
fn a_join_during_the_leave_does_not_undo_it() {
    let mut c = converged(2);
    let addr = c.peers[1].host.clone();
    // The push/pull (TCP) overtakes the leave intent (UDP).
    let stall = c.peers[1].transport.stall_udp.clone();
    stall.store(true, Ordering::SeqCst);
    let (leaving, first) = c.call(1, |p| async move {
        let mut leave = Box::pin(async move { p.leave().await });
        let first = poll_fn(|cx| Poll::Ready(leave.as_mut().poll(cx))).await;
        (leave, first)
    });
    assert!(first.is_pending());
    c.join(0, &[&addr]).unwrap();
    stall.store(false, Ordering::SeqCst);
    c.call(1, |_| leaving).unwrap();
    let done = c.run_until(LIMIT, |c| {
        c.peers[0].status_of("n1") != Some(MemberStatus::Alive)
            && c.peers[0].status_of("n1") != Some(MemberStatus::Leaving)
    });
    assert!(done.is_some(), "the peer sees n1 go");
    assert_eq!(c.peers[0].status_of("n1"), Some(MemberStatus::Left));
}

// As above, with a join of the leaving node itself, and one when it has left.
// req: WIRE-002
#[test]
fn an_own_join_during_or_after_the_leave_does_not_undo_it() {
    for after in [Some(0), Some(100), Some(300), None] {
        let mut c = converged(3);
        let addr = vec![c.peers[0].host.clone()];
        let to = addr.clone();
        let (left, joined) = c.call(2, move |p| async move {
            if let Some(after) = after {
                let join = async {
                    tokio::time::sleep(Duration::from_millis(after)).await;
                    p.join(&to).await
                };
                tokio::join!(p.leave(), join)
            } else {
                (p.leave().await, p.join(&to).await)
            }
        });
        left.unwrap();
        assert_eq!(joined.unwrap(), 1);
        // At once: as long as it runs, the others can still ask it.
        c.shutdown(2);
        c.run_for(30 * S);
        for p in &c.peers[..2] {
            assert_eq!(p.status_of("n2"), Some(MemberStatus::Left), "{after:?}");
            let failed = p.events_where(|e| is_member_event(e, "n2", failed_of));
            assert!(failed.is_empty(), "{after:?}: {failed:?}");
        }
        // Started again it is a member as any other.
        c.restart(2);
        c.join(2, &[&addr[0]]).unwrap();
        let (who, names) = (all(3), c.names(&all(3)));
        let back = c.run_until(LIMIT, |c| c.all_alive(&who, &names));
        assert!(back.is_some(), "back, {after:?}");
    }
}

// req: WIRE-002
#[test]
fn crashed_member_is_failed_then_reaped() {
    let reconnect_timeout = 60 * S;
    let mut c = converged_with(5, |s| s.serf.reconnect_timeout = reconnect_timeout);
    c.sim.crash("n4");
    let peers = [0, 1, 2, 3];
    let reap = test_serf().reap_interval;
    let done = c.run_until(LIMIT + reconnect_timeout, |c| {
        peers.iter().all(|&i| {
            !c.peers[i]
                .events_where(|e| is_member_event(e, "n4", reap_of))
                .is_empty()
        })
    });
    assert!(done.is_some(), "every peer reaps n4");
    // The views are refreshed once a tick.
    c.run_for(10 * TICK);
    for i in peers {
        let p = &c.peers[i];
        let failed = p.events_where(|e| is_member_event(e, "n4", failed_of));
        let reaped = p.events_where(|e| is_member_event(e, "n4", reap_of));
        assert_eq!((failed.len(), reaped.len()), (1, 1), "{}", p.name);
        // gossip.md §13.6: past the reconnect timeout, at the next reap tick.
        let kept = reaped[0].0.checked_sub(failed[0].0).unwrap();
        assert!(
            kept > reconnect_timeout && kept <= reconnect_timeout + reap + S,
            "{} kept n4 for {kept:?}",
            p.name
        );
        assert_eq!(p.status_of("n4"), None);
    }
}

// req: WIRE-002
#[test]
fn late_partition_heals_through_reconnect() {
    let mut c = converged(5);
    let (a, b) = (["n0", "n1"], ["n2", "n3", "n4"]);
    for x in a {
        for y in b {
            c.sim.partition(x, y);
        }
    }
    // gossip.md §9.1: twice the gossip-to-the-dead window, so memberlist alone cannot heal.
    c.run_for(2 * test_lan().gossip_to_the_dead);
    assert_eq!(c.peers[0].status_of("n2"), Some(MemberStatus::Failed));
    assert_eq!(c.peers[2].status_of("n0"), Some(MemberStatus::Failed));
    for x in a {
        for y in b {
            c.sim.repair(x, y);
        }
    }
    // gossip.md §13.6: the reconnect tick joins a failed member.
    let (who, names) = (all(5), c.names(&all(5)));
    assert!(
        c.run_until(90 * S, |c| c.all_alive(&who, &names)).is_some(),
        "all 5 alive again within 90 s"
    );
}

// req: WIRE-002
#[test]
fn set_tags_propagates_as_member_update() {
    let mut c = converged_with(3, |s| s.tags = tags(&[("role", "node")]));
    let new = tags(&[("role", "x")]);
    let t = new.clone();
    c.call(0, |p| async move { p.set_tags(t).await }).unwrap();
    assert_eq!(c.peers[0].member("n0").unwrap().tags, new);
    let done = c.run_until(LIMIT, |c| {
        [1, 2].iter().all(|&i| {
            c.peers[i]
                .events_where(|e| is_member_event(e, "n0", update_of))
                .iter()
                .any(|(_, e)| update_of(e).is_some_and(|m| m.tags == new))
                && c.peers[i].member("n0").is_some_and(|m| m.tags == new)
        })
    });
    assert!(done.is_some(), "both peers see the update");
}

// req: WIRE-002
#[test]
fn merge_check_rejects_a_join() {
    let seen: Arc<Mutex<Vec<SerfMember>>> = Arc::default();
    let record = seen.clone();
    let mut c = PoolCluster::with(2, TICK, |s| {
        s.tags = tags(&[("role", "node")]);
        if s.name == "n1" {
            let record = record.clone();
            s.merge_check = Some(Arc::new(move |peers: &[SerfMember]| {
                record.lock().unwrap().extend_from_slice(peers);
                Err("rejected-by-check".to_owned())
            }));
        }
    });
    let names = c.call(1, |p| async move {
        let err = p.join(&["n0".to_owned()]).await.unwrap_err();
        let names: Vec<String> = p.members().into_iter().map(|m| m.name).collect();
        (err, names)
    });
    let (err, names) = names;
    assert!(
        err.to_string()
            .contains("merge rejected: rejected-by-check"),
        "{err}"
    );
    // Nothing of n0's state was merged. (n0 merged n1's, so its gossip can still reach n1.)
    assert_eq!(names, ["n1"]);
    // §10.10 step 2: the check saw the peers as Serf members, tags decoded and alive.
    let seen = seen.lock().unwrap();
    let n0 = seen.iter().find(|m| m.name == "n0").expect("n0 checked");
    assert_eq!(n0.tags, tags(&[("role", "node")]));
    assert_eq!(n0.status, MemberStatus::Alive);
}

// req: WIRE-002
#[test]
fn merge_check_sees_who_left() {
    // gossip.md §13.8 join set and §2: a product can refuse two members with one ID, unless one of
    // them has left. n2 leaves n0's pool, then n1 joins it.
    let seen: Arc<Mutex<Vec<SerfMember>>> = Arc::default();
    let record = seen.clone();
    let mut c = PoolCluster::with(3, TICK, |s| {
        if s.name == "n1" {
            let record = record.clone();
            s.merge_check = Some(Arc::new(move |peers: &[SerfMember]| {
                record.lock().unwrap().extend_from_slice(peers);
                Ok(())
            }));
        }
    });
    c.join(2, &["n0"]).unwrap();
    c.call(2, |p| async move { p.leave().await }).unwrap();
    seen.lock().unwrap().clear();
    c.join(1, &["n0"]).unwrap();
    let seen = seen.lock().unwrap();
    let status = |name| seen.iter().find(|m| m.name == name).map(|m| m.status);
    assert_eq!(status("n0"), Some(MemberStatus::Alive));
    assert_eq!(status("n2"), Some(MemberStatus::Left));
}

// req: WIRE-002
#[test]
fn merge_check_keeps_out_gossiped_alive() {
    // gossip.md §13.8 single alive: a member the check refuses at join is also kept out when
    // its alive arrives by gossip or a periodic push/pull. n0 (A) admits only servers; n1 (B)
    // is one, n2 (C) is not.
    let mut c = PoolCluster::with(3, TICK, |s| {
        let role = if s.name == "n2" { "client" } else { "server" };
        s.tags = tags(&[("role", role)]);
        if s.name == "n0" {
            s.merge_check = Some(Arc::new(|peers: &[SerfMember]| {
                match peers
                    .iter()
                    .find(|m| m.tags.get("role").map(String::as_str) != Some("server"))
                {
                    Some(m) => Err(format!("{} is not a server", m.name)),
                    None => Ok(()),
                }
            }));
        }
    });
    // A joins B while B is alone, then C joins B.
    c.join(0, &["n1"]).unwrap();
    c.join(2, &["n1"]).unwrap();
    // A join now sees C in B's set and is refused.
    let err = c.join(0, &["n1"]).unwrap_err();
    assert!(err.to_string().contains("n2 is not a server"), "{err}");
    // C's alive reaches A by gossip and by push/pull (30 s interval); it never gets in.
    let leaked = c.run_until(Duration::from_secs(90), |c| {
        c.peers[0].member("n2").is_some()
    });
    assert_eq!(leaked, None, "A must never list C");
    assert_eq!(c.peers[0].status_of("n1"), Some(MemberStatus::Alive));
    // B does list C, so C's alive was there to gossip.
    assert_eq!(c.peers[1].status_of("n2"), Some(MemberStatus::Alive));
}

// req: WIRE-002
#[test]
fn leave_completes_when_the_broadcast_times_out() {
    let mut c = converged(3);
    // Every datagram n0 sends waits: the peers stay listed, and no broadcast leaves.
    c.peers[0].transport.stall_udp.store(true, Ordering::SeqCst);
    // ruling: M4b-Q126 — a tag update whose broadcast is still queued at the timeout is Ok.
    let before = c.now();
    c.call(
        0,
        |p| async move { p.set_tags(tags(&[("role", "x")])).await },
    )
    .unwrap();
    let took = c.now().checked_sub(before).unwrap();
    assert!(
        took >= test_serf().broadcast_timeout,
        "set_tags took {took:?}"
    );
    let before = c.now();
    c.call(0, |p| async move { p.leave().await }).unwrap();
    let took = c.now().checked_sub(before).unwrap();
    // gossip.md §13.3: both 5 s waits run out, then the 3 s delay.
    assert!(took >= 13 * S && took <= 14 * S, "leave took {took:?}");
    let status = c.call(0, |p| async move { p.local_member().status });
    assert_eq!(status, MemberStatus::Left);
}

// req: EVT-001
#[test]
fn user_event_reaches_every_member_once() {
    let mut c = converged(5);
    c.call(0, |p| async move { p.user_event("deploy", b"v1", false) })
        .unwrap();
    c.run_for(10 * S);
    for p in &c.peers {
        let got = p.events_where(|e| matches!(e, SerfEvent::User(u) if u.name == "deploy"));
        assert_eq!(got.len(), 1, "{}", p.name);
        let SerfEvent::User(u) = &got[0].1 else {
            unreachable!()
        };
        assert_eq!(u.payload, b"v1");
        assert!(!u.coalesce);
    }
}

/// Runs a query on pool `i` and collects every reply until the handle ends.
fn collect(c: &mut PoolCluster<'_>, i: usize, params: QueryParams) -> (Vec<QueryReply>, Duration) {
    let before = c.now();
    let replies = c.call(i, move |p| async move {
        let mut h = p.query("ping", b"", params).unwrap();
        let mut got = Vec::new();
        while let Some(r) = h.next().await {
            got.push(r);
        }
        got
    });
    (replies, c.now().checked_sub(before).unwrap())
}

fn acks(r: &[QueryReply]) -> Vec<String> {
    let mut v: Vec<String> = r
        .iter()
        .filter_map(|r| match r {
            QueryReply::Ack { from } => Some(from.clone()),
            _ => None,
        })
        .collect();
    v.sort();
    v
}

fn responses(r: &[QueryReply]) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = r
        .iter()
        .filter_map(|r| match r {
            QueryReply::Response { from, payload } => Some((from.clone(), payload.clone())),
            _ => None,
        })
        .collect();
    v.sort();
    v
}

// req: WIRE-002
#[test]
fn query_collects_acks_and_responses_within_timeout() {
    let mut c = converged_with(5, |s| s.respond = Some(b"pong".to_vec()));
    let mut params = QueryParams::default();
    params.request_ack = true;
    let (replies, took) = collect(&mut c, 0, params);
    let names: Vec<String> = c.names(&all(5)).into_iter().collect();
    assert_eq!(acks(&replies), names);
    let pong: Vec<(String, Vec<u8>)> = names
        .iter()
        .map(|n| (n.clone(), b"pong".to_vec()))
        .collect();
    assert_eq!(responses(&replies), pong);
    // gossip.md §13.5: 200 ms x 16 x ceil(log10(5 + 1)) = 3.2 s, then `None`.
    let timeout = Duration::from_millis(3200);
    assert!(took >= timeout && took <= timeout + S, "{took:?}");
}

// req: WIRE-002
#[test]
fn relayed_response_arrives_when_direct_is_lost() {
    let mut c = converged_with(5, |s| s.respond = Some(b"pong".to_vec()));
    c.sim.partition_oneway("n4", "n0");
    let mut params = QueryParams::default();
    params.request_ack = true;
    params.relay_factor = 2;
    let (replies, _) = collect(&mut c, 0, params);
    // gossip.md §13.5: n4's direct ack and response are lost; a relay forwards each.
    assert!(acks(&replies).contains(&"n4".to_owned()), "{replies:?}");
    assert!(
        responses(&replies).contains(&("n4".to_owned(), b"pong".to_vec())),
        "{replies:?}"
    );
    // One per node, however many copies arrive.
    assert_eq!(acks(&replies).len(), 5);
    assert_eq!(responses(&replies).len(), 5);
}

// req: WIRE-002
#[test]
fn restart_from_snapshot_rejoins_without_join_addresses() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_owned();
    let mut c = converged_with(5, |s| {
        s.snapshot = Some(path.join(format!("{}.snap", s.name)));
    });
    c.call(4, |p| async move { p.user_event("before", b"", false) })
        .unwrap();
    c.run_for(2 * S);
    let before = user_ltime(&c, 4, "before").expect("delivered locally");
    let status_before = c.peers[0].member("n4").unwrap().status_ltime;
    c.restart(4);
    c.run_for(TICK);
    c.peers[4].view.lock().unwrap().clear();
    // gossip.md §13.6: the snapshot's alive set is joined, without any join address. Well
    // within a push/pull interval (§9.1), so no peer's periodic push/pull can have done it.
    let (who, names) = (all(5), c.names(&all(5)));
    assert!(
        c.run_until(5 * S, |c| c.all_alive(&who, &names)).is_some(),
        "n4 rejoins from its snapshot"
    );
    // gossip.md §14: the clocks were restored, so they are not lower than before.
    c.call(4, |p| async move { p.user_event("after", b"", false) })
        .unwrap();
    c.run_for(S);
    let after = user_ltime(&c, 4, "after").expect("delivered locally");
    assert!(after > before, "event clock {after} after {before}");
    let local = c.call(4, |p| async move { p.local_member() });
    assert!(
        local.status_ltime >= status_before,
        "{local:?} after {status_before}"
    );
}

// req: WIRE-002
#[test]
fn a_node_that_left_rejoins_only_with_rejoin_after_leave() {
    // gossip.md §14: the option at the start counts, not the one at the leave.
    for (left_with, started_with) in [(false, false), (true, false), (false, true), (true, true)] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_owned();
        let option = Arc::new(AtomicBool::new(left_with));
        let shared = Arc::clone(&option);
        let mut c = converged_with(3, |s| {
            s.snapshot = Some(path.join(format!("{}.snap", s.name)));
            s.rejoin_after_leave = Arc::clone(&shared);
        });
        c.call(2, |p| async move { p.leave().await }).unwrap();
        c.shutdown(2);
        assert_eq!(c.peers[0].status_of("n2"), Some(MemberStatus::Left));
        c.peers[2].view.lock().unwrap().clear();
        option.store(started_with, Ordering::SeqCst);
        c.restart(2);
        let (who, names) = (all(3), c.names(&all(3)));
        let back = c.run_until(5 * S, |c| c.all_alive(&who, &names)).is_some();
        assert_eq!(back, started_with, "left with {left_with}");
        if !started_with {
            assert!(c.all_alive(&[2], &c.names(&[2])), "n2 is alone");
        }
    }
}

// req: WIRE-002
#[test]
fn keyring_changes_rewrite_the_keyring_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("n0.keyring");
    write_keyring_file(&file, &Keyring::new(Vec::new(), key(1))).unwrap();
    let path = file.clone();
    let mut c = PoolCluster::with(1, TICK, move |s| s.keyring = Some(path.clone()));
    let on_disk = |f: &std::path::Path| read_keyring_file(f).unwrap().keys().to_vec();
    let got = c.call(0, |p| async move { p.keyring().list() });
    // gossip.md §8.5: the file is loaded at start.
    assert_eq!(got, [key(1)]);
    c.call(0, |p| async move { p.keyring().install(key(2)).await })
        .unwrap();
    assert_eq!(on_disk(&file), [key(1), key(2)]);
    c.call(0, |p| async move { p.keyring().use_key(&key(2)).await })
        .unwrap();
    assert_eq!(on_disk(&file), [key(2), key(1)]);
    c.call(0, |p| async move { p.keyring().remove(&key(1)).await })
        .unwrap();
    assert_eq!(on_disk(&file), [key(2)]);
    let refused = c.call(0, |p| async move { p.keyring().remove(&key(2)).await });
    assert!(
        matches!(
            refused,
            Err(PoolError::Keyring(KeyringError::RemovePrimary))
        ),
        "{refused:?}"
    );
    assert_eq!(on_disk(&file), [key(2)]);
    // A change whose future is dropped once it started still writes before the next change.
    let ring = c.call(0, |p| async move {
        let k = p.keyring();
        k.install(key(1)).await.unwrap();
        let one = key(1);
        let mut dropped = Box::pin(k.use_key(&one));
        tokio::select! {
            biased;
            // The write runs on a real blocking thread and may already be done.
            r = &mut dropped => r.unwrap(),
            () = std::future::ready(()) => {}
        }
        drop(dropped);
        k.install(key(3)).await.unwrap();
        k.list()
    });
    assert_eq!(ring, [key(1), key(2), key(3)]);
    assert_eq!(on_disk(&file), ring);
}

// req: WIRE-002
#[test]
fn minority_pool_stops_on_name_conflict() {
    let mut c = converged(3);
    // A second node named n1, on another host.
    let x = c.add(PoolSpec {
        host: "x".into(),
        seed: 9,
        ..PoolSpec::new("n1")
    });
    let _ = c.join(x, &["n0"]);
    // gossip.md §13.7: n0 and n2 answer with n1's other address; 0 of 2 match.
    assert!(
        c.run_until(LIMIT, |c| c.peers[x].stream_ended.load(Ordering::SeqCst))
            .is_some(),
        "the minority pool ends its stream"
    );
    let r = c.call(x, |p| async move { p.user_event("e", b"", false) });
    assert!(matches!(r, Err(PoolError::Stopped)), "{r:?}");
    assert_eq!(c.join(x, &["n0"]), Err(JoinError::Stopped));
    // The original n1 keeps running.
    assert!(!c.peers[1].stream_ended.load(Ordering::SeqCst));
    assert_eq!(c.peers[0].status_of("n1"), Some(MemberStatus::Alive));
}

// req: EVT-001
#[test]
fn full_event_stream_drops_and_counts() {
    let mut c = PoolCluster::with(1, TICK, |s| s.limits.event_stream = 4);
    c.peers[0].drain.store(false, Ordering::SeqCst);
    for i in 0..10 {
        c.call(0, move |p| async move {
            p.user_event(&format!("e{i}"), b"", false)
        })
        .unwrap();
    }
    c.run_for(S);
    // ruling: M4b-Q80 — the local join and 10 events into 4 places.
    let dropped = c.call(0, |p| async move { p.dropped_events() });
    assert_eq!(dropped, 7);
    c.peers[0].drain.store(true, Ordering::SeqCst);
    c.run_for(S);
    let got: Vec<SerfEvent> = c.peers[0]
        .events
        .lock()
        .unwrap()
        .iter()
        .map(|(_, e)| e.clone())
        .collect();
    assert_eq!(got.len(), 4);
    assert!(matches!(&got[0], SerfEvent::MemberJoin(m) if m.name == "n0"));
    for (i, e) in got[1..].iter().enumerate() {
        assert!(
            matches!(e, SerfEvent::User(u) if u.name == format!("e{i}")),
            "{e:?}"
        );
    }
}

// req: ARC-7
#[test]
fn pool_shutdown_leaves_no_tasks() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_owned();
    let mut c = converged_with(3, |s| {
        s.snapshot = Some(path.join(format!("{}.snap", s.name)));
        // The last one is dropped, not shut down.
        s.drop_pool = s.name == "n2";
    });
    // A query still collecting at the end.
    c.call(0, |p| async move {
        drop(p.query("q", b"", QueryParams::default()).unwrap());
    });
    for i in 0..3 {
        c.shutdown(i);
        let p = &c.peers[i];
        assert_eq!(
            p.tasks_after.load(Ordering::SeqCst),
            p.tasks_before.load(Ordering::SeqCst),
            "{}",
            p.name
        );
        assert!(
            p.rebound.load(Ordering::SeqCst),
            "{} freed its ports",
            p.name
        );
        assert!(p.stream_ended.load(Ordering::SeqCst), "{}", p.name);
    }
}

// req: WIRE-002
#[test]
fn force_leave_turns_a_failed_member_left_everywhere() {
    let mut c = converged(4);
    c.sim.crash("n3");
    let peers = [0, 1, 2];
    let failed = c.run_until(LIMIT, |c| {
        peers
            .iter()
            .all(|&i| c.peers[i].status_of("n3") == Some(MemberStatus::Failed))
    });
    assert!(failed.is_some(), "n3 fails");
    let me = c.call(0, |p| async move { p.force_leave("n0", false).await });
    assert!(matches!(me, Err(PoolError::Serf(_))), "{me:?}");
    c.call(0, |p| async move { p.force_leave("n3", false).await })
        .unwrap();
    // gossip.md §13.3: a failed member becomes left at once, here and at every peer.
    let left = c.run_until(LIMIT, |c| {
        peers.iter().all(|&i| {
            c.peers[i].status_of("n3") == Some(MemberStatus::Left)
                && !c.peers[i]
                    .events_where(|e| is_member_event(e, "n3", leave_of))
                    .is_empty()
        })
    });
    assert!(left.is_some(), "every peer lists n3 as left");
    c.call(0, |p| async move { p.force_leave("n3", true).await })
        .unwrap();
    // With prune, it is erased (§13.3 Prune).
    let reaped = c.run_until(LIMIT, |c| {
        peers.iter().all(|&i| c.peers[i].status_of("n3").is_none())
    });
    assert!(reaped.is_some(), "every peer erases n3");
}

// req: WIRE-002
#[test]
fn force_leave_prune_on_a_failed_member_removes_it_at_once() {
    let mut c = converged(4);
    c.sim.crash("n3");
    let peers = [0, 1, 2];
    let failed = c.run_until(LIMIT, |c| {
        peers
            .iter()
            .all(|&i| c.peers[i].status_of("n3") == Some(MemberStatus::Failed))
    });
    assert!(failed.is_some(), "n3 fails");
    // gossip.md §13.3: leave with Prune on a failed member is left, then erased, at once.
    let names = c.call(0, |p| async move {
        p.force_leave("n3", true).await.unwrap();
        // No await between the call and the read: no `left` state shows.
        p.members().into_iter().map(|m| m.name).collect::<Vec<_>>()
    });
    assert!(!names.contains(&"n3".to_string()), "{names:?}");
    let seen = c.peers[0]
        .events_where(|e| is_member_event(e, "n3", leave_of) || is_member_event(e, "n3", reap_of));
    assert!(
        matches!(&seen[..], [(_, l), (_, r)] if leave_of(l).is_some() && reap_of(r).is_some()),
        "member-leave, then member-reap: {seen:?}"
    );
    let gone = c.run_until(LIMIT, |c| {
        peers.iter().all(|&i| c.peers[i].status_of("n3").is_none())
    });
    assert!(gone.is_some(), "every peer drops n3");
}

// req: CAT-003
#[test]
fn coordinates_are_sampled_from_probes() {
    let mut c = converged(3);
    // gossip.md §15.3: every probe's ack carries the coordinate.
    c.run_for(10 * S);
    let (local, n0, n1) = c.call(0, |p| async move {
        (p.coordinate(), p.coordinate_of("n0"), p.coordinate_of("n1"))
    });
    assert_eq!(n0.as_ref(), Some(&local));
    let n1 = n1.expect("n1's coordinate is cached");
    assert!(distance(&local, &n1).is_some());
    assert_eq!(
        c.call(0, |p| async move { p.coordinate_of("nobody") }),
        None
    );
}

/// A UDP socket and a TCP listener on one free loopback port.
async fn bind_pair() -> (tokio::net::UdpSocket, tokio::net::TcpListener, u16) {
    for _ in 0..100 {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = TokioTransport.udp_local_addr(&udp).unwrap().port();
        if let Ok(l) = tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
            return (udp, l, port);
        }
    }
    panic!("no free port pair");
}

async fn start_on_loopback(
    f: impl FnOnce(&mut PoolConfig),
) -> Result<Pool<TokioTransport>, PoolError> {
    let (udp, listener, port) = bind_pair().await;
    let advertise = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let ml = MemberlistConfig::new(
        "a".into(),
        advertise,
        test_lan(),
        Framing::new(),
        VSN,
        Vec::new(),
    )
    .unwrap();
    let mut cfg = PoolConfig::new(ml, SerfConfig::new(tags(&[]), test_serf()).unwrap());
    f(&mut cfg);
    let env = Env::system().unwrap();
    let (pool, _events) = Pool::start(
        TokioTransport,
        udp,
        listener,
        cfg,
        env,
        CancellationToken::new(),
    )
    .await?;
    Ok(pool)
}

// req: ARC-6
#[tokio::test]
async fn start_refuses_a_bad_config_or_snapshot_or_keyring_file() {
    let dir = tempfile::tempdir().unwrap();
    let snap = dir.path().join("a.snap");
    // A zero interval is refused before the snapshot is opened (created).
    let r = start_on_loopback(|c| {
        c.serf.timings.reap_interval = Duration::ZERO;
        c.snapshot_path = Some(snap.clone());
    })
    .await;
    assert!(
        matches!(r, Err(PoolError::Config(SerfConfigError::ZeroInterval))),
        "{r:?}"
    );
    assert!(!snap.exists());
    // ruling: M4b-Q114 — a snapshot over `snapshot_size` does not start.
    std::fs::write(&snap, vec![b'#'; 600]).unwrap();
    let r = start_on_loopback(|c| {
        c.serf.limits.snapshot_size = 512;
        c.snapshot_path = Some(snap.clone());
    })
    .await;
    assert!(
        matches!(&r, Err(PoolError::Io(e)) if e.kind() == std::io::ErrorKind::InvalidData),
        "{r:?}"
    );
    // A keyring file that does not load does not start; a missing one is no keyring.
    let ring = dir.path().join("a.keyring");
    std::fs::write(&ring, b"not json").unwrap();
    let r = start_on_loopback(|c| c.keyring_path = Some(ring.clone())).await;
    assert!(matches!(r, Err(PoolError::KeyringFile(_))), "{r:?}");
    std::fs::remove_file(&ring).unwrap();
    // Nor does one that cannot be read, here a directory.
    let folder = dir.path().to_owned();
    let r = start_on_loopback(|c| c.keyring_path = Some(folder)).await;
    assert!(matches!(r, Err(PoolError::KeyringFile(_))), "{r:?}");
    let pool = start_on_loopback(|c| c.keyring_path = Some(ring.clone()))
        .await
        .unwrap();
    assert_eq!(pool.keyring().list(), []);
    assert_eq!(pool.local_member().name, "a");
    pool.shutdown().await;
}
