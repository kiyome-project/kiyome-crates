//! The async shell on turmoil: members over simulated UDP and TCP with a fixed one-tick link
//! latency, the §9.1 LAN timings, `SeededRng` and `SystemClock` on simulated time.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only crate

mod support;

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use kiyome_core::Env;
use kiyome_gossip::frame::{Framing, Label};
use kiyome_gossip::keyring::{Keyring, SecretKey};
use kiyome_gossip::memberlist::{
    JoinError, Memberlist, MemberlistConfig, PushPull, TokioTransport, Transport, encode_push_pull,
};
use kiyome_gossip::members::{MemberEvent, MemberState};
use kiyome_gossip::suspicion::{SuspicionParams, bounds};
use kiyome_gossip::wire;
use support::{Cluster, PORT, Recorder, S, Spec, TICK, VSN, addr, alive_msg, plain, test_lan};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

/// The time after which a stuck test gives up.
const LIMIT: Duration = Duration::from_secs(120);

fn all(n: usize) -> Vec<usize> {
    (0..n).collect()
}

/// `n` plain members joined through `n0`, run until every member lists all of them alive.
fn converged(n: usize) -> Cluster<'static> {
    let mut c = Cluster::plain(n, TICK);
    c.join_all_to_first();
    let (who, names) = (all(n), c.names(&all(n)));
    c.run_until(LIMIT, |c| c.all_alive(&who, &names))
        .expect("the pool converges");
    c
}

fn join_error(r: Result<usize, JoinError>) -> Vec<(String, String)> {
    match r {
        Err(JoinError::NoneSucceeded(errs)) => errs,
        other => panic!("join should fail, got {other:?}"),
    }
}

fn key(b: u8) -> SecretKey {
    SecretKey::try_from(vec![b; 32]).unwrap()
}

/// Its own keyring per member, so a rotation on one does not reach the others.
fn encrypted(k: &SecretKey) -> Framing {
    Framing {
        keyring: Some(Arc::new(RwLock::new(Keyring::new(Vec::new(), k.clone())))),
        ..plain()
    }
}

// req: WIRE-002
// req: ARC-7
#[test]
fn five_members_converge_through_one_seed() {
    let mut c = Cluster::plain(5, TICK);
    c.join_all_to_first();
    let t = test_lan();
    let bound = t.push_pull_interval + 5 * t.gossip_interval;
    let (who, names) = (all(5), c.names(&all(5)));
    assert!(
        c.run_until(bound, |c| c.all_alive(&who, &names)).is_some(),
        "every member lists 5 alive within {bound:?}"
    );
}

// req: WIRE-002
#[test]
fn fifty_members_converge() {
    // The member count is fixed; the tick grows to keep the wall time down.
    let mut c = Cluster::plain(50, 10 * TICK);
    c.join_all_to_first();
    let t = test_lan();
    let bound = t.push_pull_interval + 5 * t.gossip_interval;
    let (who, names) = (all(50), c.names(&all(50)));
    assert!(
        c.run_until(bound, |c| c.all_alive(&who, &names)).is_some(),
        "every member lists 50 alive within {bound:?}"
    );
}

// req: WIRE-002
#[test]
fn join_checks_the_expected_name() {
    let mut c = Cluster::plain(2, TICK);
    let errs = join_error(c.join(1, &["n7/n0"]));
    assert_eq!(errs.len(), 1);
    assert_eq!(errs[0].0, "n7/n0");
    assert!(errs[0].1.contains("n7"), "{errs:?}");
    assert_eq!(c.join(1, &["n0/n0", "bad/"]).unwrap(), 1);
    assert_eq!(join_error(c.join(1, &[])), []);
}

// req: WIRE-002
#[test]
fn failed_member_is_detected_within_the_suspicion_bound() {
    let mut c = converged(5);
    let t = test_lan();
    // gossip.md §10.5, for the 5 members of the pool.
    let (min, max, _) = bounds(&SuspicionParams {
        n: 5,
        suspicion_mult: t.suspicion_mult,
        suspicion_max_mult: t.suspicion_max_mult,
        probe_interval: t.probe_interval,
    });
    let crashed = c.now();
    c.sim.crash("n4");
    let survivors = [0, 1, 2, 3];
    // gossip.md §10.2–§10.5: a probe pass, one probe, then the longest suspicion.
    let b = 5 * t.probe_interval + t.probe_interval + max;
    let done = c.run_until(b, |c| {
        survivors
            .iter()
            .all(|&i| c.peers[i].state_of("n4") == Some(MemberState::Dead))
    });
    assert!(done.is_some(), "every survivor marks n4 dead within {b:?}");
    // The first suspicion of n4 anywhere starts the clock: a survivor may mark it dead on
    // another's `dead` before its own timer runs out (gossip.md §10.6).
    let suspect = survivors
        .iter()
        .filter_map(|&i| c.peers[i].first_seen("n4", MemberState::Suspect))
        .min()
        .unwrap();
    assert!(suspect >= crashed);
    for i in survivors {
        let p = &c.peers[i];
        let dead = p.first_seen("n4", MemberState::Dead).unwrap();
        // The monitor samples once a tick, so the suspicion may be seen one tick late.
        assert!(
            dead + TICK >= suspect + min,
            "{} marked n4 dead {:?} after its first suspicion, before min {min:?}",
            p.name,
            dead.saturating_sub(suspect)
        );
    }
}

// req: WIRE-002
#[test]
fn partition_heals_and_members_rejoin() {
    let mut c = converged(5);
    let (a, b) = (["n0", "n1"], ["n2", "n3", "n4"]);
    for x in a {
        for y in b {
            c.sim.partition(x, y);
        }
    }
    let marked = c.run_until(LIMIT, |c| {
        let sees_dead = |i: usize, others: &[&str]| {
            others
                .iter()
                .all(|o| c.peers[i].state_of(o) == Some(MemberState::Dead))
        };
        [0, 1].iter().all(|&i| sees_dead(i, &b)) && [2, 3, 4].iter().all(|&i| sees_dead(i, &a))
    });
    assert!(marked.is_some(), "both sides mark the other dead");
    for x in a {
        for y in b {
            c.sim.repair(x, y);
        }
    }
    // Repaired at once, the last `dead` broadcasts are still queued and reach the other side,
    // a gossip target while dead within the window (gossip.md §10.9); it refutes (§10.6,
    // §10.7). Once the queues drain, memberlist alone never contacts a dead member again (the
    // periodic push/pull picks an alive one, §10.10): that is Serf's reconnect (§13.6).
    let t = test_lan();
    let (who, names) = (all(5), c.names(&all(5)));
    assert!(
        c.run_until(2 * t.push_pull_interval, |c| c.all_alive(&who, &names))
            .is_some(),
        "all 5 alive again within two push/pull intervals"
    );
    // gossip.md §10.7: each member came back by refuting at a higher incarnation.
    for p in &c.peers {
        for m in p.view.lock().unwrap().iter() {
            assert!(
                m.incarnation >= 2,
                "{} sees {} at {}",
                p.name,
                m.name,
                m.incarnation
            );
        }
    }
}

// req: WIRE-002
#[test]
fn leave_propagates_as_left_not_failed() {
    let mut c = converged(5);
    let t = test_lan();
    // gossip.md §10.8: Serf passes its broadcast timeout, 5 s.
    c.call(4, |ml| async move { ml.leave(5 * S).await })
        .unwrap();
    c.shutdown(4);
    let survivors = [0, 1, 2, 3];
    let left = c
        .run_until(LIMIT, |c| {
            survivors
                .iter()
                .all(|&i| c.peers[i].state_of("n4") == Some(MemberState::Left))
        })
        .expect("every survivor records n4 as left");
    for i in survivors {
        let p = &c.peers[i];
        assert_eq!(p.first_seen("n4", MemberState::Suspect), None, "{}", p.name);
        assert_eq!(p.first_seen("n4", MemberState::Dead), None, "{}", p.name);
        let events = p.delegate.events.lock().unwrap();
        assert!(
            events
                .iter()
                .any(|e| matches!(e, MemberEvent::Leave(m) if m.name == "n4"))
        );
    }
    // gossip.md §10.2, §10.8: dropped once the gossip-to-the-dead window has passed and a probe
    // pass ends.
    let gone = c
        .run_until(t.gossip_to_the_dead + 10 * t.probe_interval, |c| {
            survivors.iter().all(|&i| c.peers[i].member("n4").is_none())
        })
        .expect("every survivor drops n4");
    assert!(gone + t.probe_interval >= left + t.gossip_to_the_dead);
}

// req: WIRE-002
#[test]
fn restarted_member_reclaims_its_name_on_a_new_address_after_30s() {
    let mut c = converged(5);
    let t = test_lan();
    let old = c.peers[4].member("n4").unwrap().addr;
    c.sim.crash("n4");
    let survivors = [0, 1, 2, 3];
    let dead = c
        .run_until(LIMIT, |c| {
            survivors
                .iter()
                .all(|&i| c.peers[i].state_of("n4") == Some(MemberState::Dead))
        })
        .expect("n4 is marked dead");
    // gossip.md §10.6, §10.11: the address may be replaced once dead for the reclaim time.
    c.run_for(t.dead_node_reclaim + S);
    assert!(c.now() >= dead + t.dead_node_reclaim);
    let new = c.add(Spec {
        host: "n4-new".into(),
        seed: 99,
        ..Spec::new("n4")
    });
    c.join(new, &["n0"]).unwrap();
    let mut who = survivors.to_vec();
    who.push(new);
    let names = c.names(&who);
    c.run_until(LIMIT, |c| c.all_alive(&who, &names))
        .expect("n4 is alive again everywhere");
    for i in survivors {
        let a = c.peers[i].member("n4").unwrap().addr;
        assert_ne!(a, old, "{} still has the old address", c.peers[i].name);
    }
}

// req: WIRE-002
#[test]
fn meta_update_propagates() {
    let mut c = converged(5);
    c.call(2, |ml| async move {
        ml.update_meta(b"v2".to_vec(), 5 * S).await
    })
    .unwrap();
    assert_eq!(c.peers[2].member("n2").unwrap().meta, b"v2");
    let updated = |c: &Cluster, i: usize| {
        c.peers[i]
            .delegate
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, MemberEvent::Update(m) if m.name == "n2" && m.meta == b"v2"))
    };
    let others = [0, 1, 3, 4];
    assert!(
        c.run_until(LIMIT, |c| others.iter().all(|&i| updated(c, i)))
            .is_some(),
        "every member sees the update"
    );
}

// req: WIRE-002
#[test]
fn udp_loss_is_covered_by_tcp_fallback() {
    let mut c = converged(5);
    c.peers[3].transport.drop_udp.store(true, Ordering::SeqCst);
    let start = c.now();
    let t = test_lan();
    c.run_for(20 * t.probe_interval);
    let names = c.names(&all(5));
    assert!(c.all_alive(&all(5), &names));
    for p in &c.peers {
        let history = p.history.lock().unwrap();
        assert!(
            !history
                .iter()
                .any(|s| s.at >= start && s.state != MemberState::Alive),
            "{} saw a failure: {history:?}",
            p.name
        );
    }
}

// req: WIRE-006
#[test]
fn encrypted_pool_rejects_plaintext() {
    let k1 = key(1);
    let mut c = Cluster::new(TICK);
    for i in 0..3 {
        c.add(Spec {
            framing: encrypted(&k1),
            seed: i,
            ..Spec::new(&format!("n{i}"))
        });
    }
    // n3 has no key; n4 has the key but sends and accepts plaintext (gossip.md §8.5 flags).
    c.add(Spec {
        seed: 3,
        ..Spec::new("n3")
    });
    c.add(Spec {
        framing: Framing {
            verify_incoming: false,
            verify_outgoing: false,
            ..encrypted(&k1)
        },
        seed: 4,
        ..Spec::new("n4")
    });
    c.join(1, &["n0"]).unwrap();
    c.join(2, &["n0"]).unwrap();
    // gossip.md §8.5 obs: the err reply is sealed, so a member without keys cannot read it.
    let errs = join_error(c.join(3, &["n0"]));
    assert_eq!(
        errs,
        [(
            "n0".to_owned(),
            "remote state is encrypted and encryption is not configured".to_owned()
        )]
    );
    // gossip.md §7, §8.6: a plaintext push/pull is refused and the initiator reports it.
    let errs = join_error(c.join(4, &["n0"]));
    assert_eq!(
        errs,
        [(
            "n0".to_owned(),
            "remote error: encryption is configured but remote state is not encrypted".to_owned()
        )]
    );
    c.run_for(10 * S);
    let names = c.names(&[0, 1, 2]);
    assert!(c.all_alive(&[0, 1, 2], &names));
    for i in 0..3 {
        let history = c.peers[i].history.lock().unwrap();
        assert!(!history.iter().any(|s| s.name == "n3" || s.name == "n4"));
    }
}

// req: WIRE-006
#[test]
fn keyring_rotation_keeps_membership() {
    let (k1, k2) = (key(1), key(2));
    let mut c = Cluster::new(TICK);
    for i in 0..5 {
        c.add(Spec {
            framing: encrypted(&k1),
            seed: i,
            ..Spec::new(&format!("n{i}"))
        });
    }
    c.join_all_to_first();
    let (who, names) = (all(5), c.names(&all(5)));
    c.run_until(LIMIT, |c| c.all_alive(&who, &names)).unwrap();
    let rings: Vec<_> = (0..5)
        .map(|i| c.call(i, |ml| async move { ml.keyring() }))
        .collect();
    let start = c.now();
    let t = test_lan();
    for r in &rings {
        r.install(k2.clone());
        c.run_for(t.probe_interval);
    }
    for r in &rings {
        r.use_key(&k2).unwrap();
        c.run_for(t.probe_interval);
    }
    for r in &rings {
        r.remove(&k1).unwrap();
        c.run_for(t.probe_interval);
    }
    c.run_for(5 * t.probe_interval);
    for r in &rings {
        assert_eq!(r.list(), std::slice::from_ref(&k2));
    }
    assert!(c.all_alive(&who, &names));
    for p in &c.peers {
        let history = p.history.lock().unwrap();
        assert!(
            !history
                .iter()
                .any(|s| s.at >= start && s.state != MemberState::Alive),
            "{} saw a failure",
            p.name
        );
    }
}

// req: WIRE-006
#[test]
fn labelled_pool_ignores_unlabelled_member() {
    let labelled = Framing {
        label: Some(Label::new("pool-a").unwrap()),
        ..plain()
    };
    let mut c = Cluster::new(TICK);
    for i in 0..3 {
        c.add(Spec {
            framing: labelled.clone(),
            seed: i,
            ..Spec::new(&format!("n{i}"))
        });
    }
    c.add(Spec {
        seed: 3,
        ..Spec::new("n3")
    });
    c.join(1, &["n0"]).unwrap();
    c.join(2, &["n0"]).unwrap();
    // gossip.md §8.6: a label mismatch closes the stream with no reply.
    let errs = join_error(c.join(3, &["n0"]));
    assert_eq!(errs.len(), 1);
    c.run_for(10 * S);
    for i in 0..3 {
        assert!(c.peers[i].member("n3").is_none());
    }
    assert_eq!(c.peers[3].alive(), BTreeSet::from(["n3".to_owned()]));
}

// req: ARC-6
#[test]
fn oversized_datagram_is_dropped() {
    let mut c = Cluster::plain(1, TICK);
    let datagram = |name: &str, len: usize| {
        let mut b = wire::encode(&alive_msg(name, addr(9), VSN, b""));
        b.resize(len, 0); // gossip.md §8.2: bytes after the message are ignored (M4b-Q18)
        b
    };
    // gossip.md §8.7: a datagram that does not fit the 65 536-byte buffer is dropped whole;
    // truncated, this one would still decode.
    let (big, fits) = (datagram("ghost", 70_000), datagram("ghost2", 65_536));
    c.sim.client("x", async move {
        let s = turmoil::net::UdpSocket::bind(("0.0.0.0", PORT)).await?;
        let to = SocketAddr::new(turmoil::lookup("n0"), PORT);
        tokio::time::sleep(10 * TICK).await;
        s.send_to(&big, to).await?;
        s.send_to(&fits, to).await?;
        Ok(())
    });
    c.run_until(S, |c| c.peers[0].member("ghost2").is_some())
        .expect("a datagram that fits is handled");
    assert!(c.peers[0].member("ghost").is_none());
}

/// A push/pull request from a member with no nodes.
fn push_pull_request() -> Vec<u8> {
    plain()
        .seal_stream(&encode_push_pull(&PushPull::default()))
        .unwrap()
}

// req: ARC-6
#[test]
fn push_pull_concurrency_is_capped() {
    let mut c = Cluster::plain(1, TICK);
    c.peers[0]
        .transport
        .stall_accepted
        .store(true, Ordering::SeqCst);
    let replies: Arc<Mutex<Vec<usize>>> = Arc::default();
    let out = replies.clone();
    c.sim.client("x", async move {
        tokio::time::sleep(10 * TICK).await;
        let to = SocketAddr::new(turmoil::lookup("n0"), PORT);
        let mut tasks = Vec::new();
        for _ in 0..200 {
            let out = out.clone();
            tasks.push(tokio::spawn(async move {
                let mut s = turmoil::net::TcpStream::connect(to).await.unwrap();
                s.write_all(&push_pull_request()).await.unwrap();
                let mut reply = Vec::new();
                let _ = s.read_to_end(&mut reply).await;
                out.lock().unwrap().push(reply.len());
            }));
        }
        for t in tasks {
            t.await?;
        }
        Ok(())
    });
    // gossip.md §8.6: at most 128 push/pulls at once; the next is dropped.
    let closed = |_: &Cluster| replies.lock().unwrap().len();
    c.run_until(5 * S, |c| closed(c) == 72)
        .expect("72 push/pulls over the cap are closed");
    c.run_for(100 * TICK);
    assert!(replies.lock().unwrap().iter().all(|&n| n == 0));
    c.peers[0]
        .transport
        .stall_accepted
        .store(false, Ordering::SeqCst);
    c.run_until(5 * S, |c| closed(c) == 200)
        .expect("the held push/pulls finish");
    let answered = replies.lock().unwrap().iter().filter(|&&n| n > 0).count();
    assert_eq!(answered, 128);
}

// req: ARC-6
#[test]
fn slow_stream_closes_at_the_tcp_timeout() {
    let mut c = Cluster::plain(1, TICK);
    let t = test_lan();
    let closes: Arc<Mutex<Vec<Duration>>> = Arc::default();
    let out = closes.clone();
    c.sim.client("x", async move {
        tokio::time::sleep(10 * TICK).await;
        let to = SocketAddr::new(turmoil::lookup("n0"), PORT);
        let mut tasks = Vec::new();
        // ruling M4b-Q11: 256 inbound streams at once; the next is closed.
        for _ in 0..257 {
            let out = out.clone();
            tasks.push(tokio::spawn(async move {
                let mut s = turmoil::net::TcpStream::connect(to).await.unwrap();
                let opened = turmoil::sim_elapsed().unwrap();
                // A push/pull that never finishes.
                s.write_all(&[wire::PUSH_PULL]).await.unwrap();
                let _ = s.read_to_end(&mut Vec::new()).await;
                out.lock()
                    .unwrap()
                    .push(turmoil::sim_elapsed().unwrap().saturating_sub(opened));
            }));
        }
        for t in tasks {
            t.await?;
        }
        Ok(())
    });
    let n = |_: &Cluster| closes.lock().unwrap().len();
    c.run_until(t.tcp_timeout + 5 * S, |c| n(c) == 257)
        .expect("every stream closes");
    let closes = closes.lock().unwrap().clone();
    let early: Vec<_> = closes.iter().filter(|&&d| d < S).collect();
    assert_eq!(early.len(), 1, "one stream over the cap: {early:?}");
    // gossip.md §8.6: the deadline is the TCP timeout from accept.
    for d in closes.iter().filter(|&&d| d >= S) {
        assert!(
            *d + 5 * TICK >= t.tcp_timeout && *d <= t.tcp_timeout + 5 * TICK,
            "{d:?}"
        );
    }
    // The slots are free again.
    c.add(Spec {
        seed: 1,
        ..Spec::new("n1")
    });
    assert_eq!(c.join(1, &["n0"]).unwrap(), 1);
}

// req: ARC-7
#[test]
fn shutdown_leaves_no_tasks() {
    let mut c = converged(3);
    // A stream still open at shutdown.
    c.sim.client("x", async move {
        let to = SocketAddr::new(turmoil::lookup("n0"), PORT);
        let mut s = turmoil::net::TcpStream::connect(to).await?;
        s.write_all(&[wire::PUSH_PULL]).await?;
        let _ = s.read_to_end(&mut Vec::new()).await;
        Ok(())
    });
    c.run_for(50 * TICK);
    for i in 0..3 {
        c.shutdown(i);
        let p = &c.peers[i];
        assert_eq!(
            p.tasks_after.load(Ordering::SeqCst),
            p.tasks_before.load(Ordering::SeqCst),
            "{}",
            p.name
        );
    }
}

// req: ARC-7
#[tokio::test]
async fn tokio_transport_joins_two_members() {
    let t = TokioTransport;
    let mut started = Vec::new();
    for name in ["a", "b"] {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = t.udp_local_addr(&udp).unwrap().port();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .unwrap();
        let advertise = SocketAddr::from(([127, 0, 0, 1], port));
        let cfg =
            MemberlistConfig::new(name.into(), advertise, test_lan(), plain(), VSN, Vec::new())
                .unwrap();
        let ml = Memberlist::start(
            t,
            udp,
            listener,
            cfg,
            Env::system().unwrap(),
            Arc::new(Recorder::default()),
            CancellationToken::new(),
        )
        .await
        .unwrap();
        started.push((ml, advertise));
    }
    let to = format!("localhost:{}", started[0].1.port());
    assert_eq!(started[1].0.join(&[to]).await.unwrap(), 1);
    for (ml, _) in &started {
        assert_eq!(ml.members().len(), 2);
    }
    for (ml, _) in started {
        ml.shutdown().await;
    }
}

// req: ARC-7
#[tokio::test]
async fn start_refuses_a_port_other_than_the_advertised_one() {
    let t = TokioTransport;
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = t.udp_local_addr(&udp).unwrap().port();
    let cfg = MemberlistConfig::new(
        "a".into(),
        SocketAddr::from(([127, 0, 0, 1], port)),
        test_lan(),
        plain(),
        VSN,
        Vec::new(),
    )
    .unwrap();
    let r = Memberlist::start(
        t,
        udp,
        listener,
        cfg,
        Env::system().unwrap(),
        Arc::new(Recorder::default()),
        CancellationToken::new(),
    )
    .await;
    assert!(r.is_err());
}
