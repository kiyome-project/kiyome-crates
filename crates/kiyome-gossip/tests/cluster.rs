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
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use kiyome_core::Env;
use kiyome_gossip::internals::frame::{Framing, Label};
use kiyome_gossip::internals::members::{Member, MemberEvent, MemberState};
use kiyome_gossip::internals::suspicion::{SuspicionParams, bounds};
use kiyome_gossip::internals::wire;
use kiyome_gossip::internals::{PushPull, encode_push_pull, stream_reply_for_error};
use kiyome_gossip::{Delegate, JoinError, Memberlist, MemberlistConfig, TokioTransport, Transport};
use kiyome_gossip::{Keyring, KeyringHandle, SecretKey};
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
    plain().with_keyring(KeyringHandle::new(Keyring::new(Vec::new(), k.clone())))
}

// req: WIRE-002
// req: ARC-7
#[test]
fn five_members_converge_through_one_seed() {
    let mut c = Cluster::plain(5, TICK);
    let t = test_lan();
    let bound = t.push_pull_interval + 5 * t.gossip_interval;
    // The bound counts from before the joins, so it covers them too.
    let start = c.now();
    c.join_all_to_first();
    let (who, names) = (all(5), c.names(&all(5)));
    let done = c.run_until(bound, |c| c.all_alive(&who, &names));
    assert!(
        done.is_some_and(|d| d <= start + bound),
        "every member lists 5 alive within {bound:?}"
    );
}

// req: WIRE-002
#[test]
fn fifty_members_converge() {
    // The member count is fixed; the tick grows to keep the wall time down.
    let mut c = Cluster::plain(50, 10 * TICK);
    let t = test_lan();
    let bound = t.push_pull_interval + 5 * t.gossip_interval;
    // The bound counts from before the joins, so it covers them too.
    let start = c.now();
    c.join_all_to_first();
    let (who, names) = (all(50), c.names(&all(50)));
    let done = c.run_until(bound, |c| c.all_alive(&who, &names));
    assert!(
        done.is_some_and(|d| d <= start + bound),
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
        framing: encrypted(&k1).with_verify(false, false),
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
    let labelled = plain().with_label(Label::new("pool-a").unwrap());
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
    // The initiator sees the stream end without a reply.
    assert_eq!(errs, [("n0".to_owned(), "stream ended".to_owned())]);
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
                // A label header that never finishes: the read before the body, which only the
                // TCP timeout ends (the body has its own rate, ruling M4b-Q60).
                s.write_all(&[wire::HAS_LABEL]).await.unwrap();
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

/// A UDP socket and a TCP listener on one free loopback port; retried when another process
/// holds the TCP port.
async fn bind_pair(t: TokioTransport) -> (tokio::net::UdpSocket, tokio::net::TcpListener, u16) {
    for _ in 0..100 {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = t.udp_local_addr(&udp).unwrap().port();
        match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
            Ok(l) => return (udp, l, port),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {}
            Err(e) => panic!("bind: {e}"),
        }
    }
    panic!("no free port pair");
}

/// A plain member `name` on a free loopback port with delegate `d`.
async fn on_loopback(name: &str, d: Arc<dyn Delegate>) -> (Memberlist<TokioTransport>, SocketAddr) {
    let t = TokioTransport;
    let (udp, listener, port) = bind_pair(t).await;
    let advertise = SocketAddr::from(([127, 0, 0, 1], port));
    let cfg = MemberlistConfig::new(name.into(), advertise, test_lan(), plain(), VSN, Vec::new())
        .unwrap();
    let ml = Memberlist::start(
        t,
        udp,
        listener,
        cfg,
        Env::system().unwrap(),
        d,
        CancellationToken::new(),
    )
    .await
    .unwrap();
    (ml, advertise)
}

// req: ARC-7
#[tokio::test]
async fn tokio_transport_joins_two_members() {
    let mut started = Vec::new();
    for name in ["a", "b"] {
        started.push(on_loopback(name, Arc::new(Recorder::default())).await);
    }
    let to = format!("127.0.0.1:{}", started[0].1.port());
    assert_eq!(started[1].0.join(&[to]).await.unwrap(), 1);
    // The listener merges after it replies, so the seed may list the joiner a moment later.
    tokio::time::timeout(Duration::from_secs(10), async {
        while started.iter().any(|(ml, _)| ml.members().len() != 2) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("both members list each other");
    for (ml, _) in started {
        ml.shutdown().await;
    }
}

/// A delegate whose `local_state` (`in_state`) or `notify_merge` says it was entered, then
/// blocks its thread until `release` is dropped.
struct Blocking {
    in_state: bool,
    entered: Mutex<mpsc::Sender<()>>,
    release: Mutex<mpsc::Receiver<()>>,
}

impl Blocking {
    fn block(&self) {
        let _ = self.entered.lock().unwrap().send(());
        let _ = self.release.lock().unwrap().recv();
    }
}

impl Delegate for Blocking {
    fn local_state(&self, _: bool) -> Vec<u8> {
        if self.in_state {
            self.block();
        }
        Vec::new()
    }
    fn notify_merge(&self, _: &[Member]) -> Result<(), String> {
        if !self.in_state {
            self.block();
        }
        Ok(())
    }
}

/// `b` joins `a`, whose delegate blocks in `local_state` (`in_state`) or `notify_merge`.
/// While it blocks, `a.members()` must return within 1 s: the core lock is not held.
async fn members_answer_while_the_delegate_blocks(in_state: bool) {
    let (entered_tx, entered) = mpsc::channel();
    let (release, release_rx) = mpsc::channel::<()>();
    let d = Blocking {
        in_state,
        entered: Mutex::new(entered_tx),
        release: Mutex::new(release_rx),
    };
    let (a, at) = on_loopback("a", Arc::new(d)).await;
    let (b, _) = on_loopback("b", Arc::new(Recorder::default())).await;
    let join = tokio::spawn(async move {
        let r = b.join(&[at.to_string()]).await;
        (b, r)
    });
    tokio::task::block_in_place(|| {
        entered
            .recv_timeout(Duration::from_secs(10))
            .expect("the delegate is called");
        let listed = std::thread::scope(|s| {
            let (tx, rx) = mpsc::channel();
            let a = &a;
            s.spawn(move || tx.send(a.members().len()));
            let listed = rx.recv_timeout(Duration::from_secs(1));
            drop(release);
            listed
        });
        assert!(listed.is_ok(), "members() waited for the delegate");
    });
    let (b, r) = join.await.unwrap();
    assert_eq!(r.unwrap(), 1);
    a.shutdown().await;
    b.shutdown().await;
}

// req: ARC-6
#[tokio::test(flavor = "multi_thread")]
async fn notify_merge_runs_without_the_core_lock() {
    // ruling: M4b-Q84 — a join's `notify_merge` (gossip.md §10.10 step 2) runs outside it.
    members_answer_while_the_delegate_blocks(false).await;
}

// req: ARC-6
#[tokio::test(flavor = "multi_thread")]
async fn push_pull_reply_state_runs_without_the_core_lock() {
    // ruling: M4b-Q84 — the reply's `local_state` (gossip.md §10.10) runs outside it.
    members_answer_while_the_delegate_blocks(true).await;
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

// req: ARC-6
#[test]
fn udp_flood_waits_in_the_socket_not_the_core() {
    let mut c = Cluster::plain(1, TICK);
    let transport = c.peers[0].transport.clone();
    transport.stall_udp.store(true, Ordering::SeqCst);
    let acks: Arc<Mutex<usize>> = Arc::default();
    let out = acks.clone();
    c.sim.client("x", async move {
        let s = turmoil::net::UdpSocket::bind(("0.0.0.0", PORT)).await?;
        let to = SocketAddr::new(turmoil::lookup("n0"), PORT);
        tokio::time::sleep(10 * TICK).await;
        for seq_no in 0..100 {
            let ping = wire::Msg::Ping(wire::Ping {
                seq_no,
                node: String::new(),
                source_addr: None,
                source_port: None,
                source_node: None,
            });
            s.send_to(&plain().seal_packet(&wire::encode(&ping)).unwrap(), to)
                .await?;
        }
        let mut buf = vec![0u8; 65_536];
        loop {
            let (n, _) = s.recv_from(&mut buf).await?;
            let leaves = support::leaves(&plain(), &buf[..n]);
            *out.lock().unwrap() += leaves
                .iter()
                .filter(|m| matches!(m, wire::Msg::Ack(_)))
                .count();
        }
    });
    // ruling M4b-Q58: with the first ack's send held, no further datagram is read.
    c.run_for(S);
    assert_eq!(transport.received.load(Ordering::SeqCst), 1);
    transport.stall_udp.store(false, Ordering::SeqCst);
    c.run_until(S, |_| *acks.lock().unwrap() == 100)
        .expect("every ping is acked once the sends go out");
}

// req: ARC-6
#[test]
fn fifth_stream_decode_waits_for_a_permit() {
    let mut c = Cluster::plain(1, TICK);
    // (when the slow streams were dropped, when the fifth got its reply, its length)
    let seen: Arc<Mutex<Option<(Duration, Duration, usize)>>> = Arc::default();
    let out = seen.clone();
    c.sim.client("x", async move {
        tokio::time::sleep(10 * TICK).await;
        let to = SocketAddr::new(turmoil::lookup("n0"), PORT);
        let mut slow = Vec::new();
        for _ in 0..4 {
            // A push/pull whose body never comes: it holds a decode permit.
            let mut s = turmoil::net::TcpStream::connect(to).await?;
            s.write_all(&[wire::PUSH_PULL]).await?;
            slow.push(s);
        }
        tokio::time::sleep(10 * TICK).await;
        let mut fifth = turmoil::net::TcpStream::connect(to).await?;
        let ping = wire::Msg::Ping(wire::Ping {
            seq_no: 7,
            node: String::new(),
            source_addr: None,
            source_port: None,
            source_node: None,
        });
        fifth
            .write_all(&plain().seal_stream(&wire::encode(&ping)).unwrap())
            .await?;
        let reader = tokio::spawn(async move {
            let mut reply = Vec::new();
            let _ = fifth.read_to_end(&mut reply).await;
            (turmoil::sim_elapsed().unwrap(), reply.len())
        });
        // Within the body grace (ruling M4b-Q60), so the slow streams still hold their permits.
        tokio::time::sleep(S / 2).await;
        let dropped = turmoil::sim_elapsed().unwrap();
        drop(slow);
        let (at, len) = reader.await?;
        *out.lock().unwrap() = Some((dropped, at, len));
        Ok(())
    });
    c.run_until(5 * S, |_| seen.lock().unwrap().is_some())
        .expect("the fifth stream is answered");
    let (dropped, at, len) = seen.lock().unwrap().unwrap();
    // ruling M4b-Q59: four bodies are read at once; the fifth waits, within its deadline, until
    // a permit is free.
    assert!(
        at >= dropped,
        "answered at {at:?}, before the permits were freed at {dropped:?}"
    );
    assert!(len > 0, "the fifth stream got its ack");
}

// req: ARC-6
#[test]
fn join_to_a_silent_peer_fails_at_the_tcp_timeout() {
    let mut c = Cluster::plain(1, TICK);
    c.sim.client("silent", async {
        let l = turmoil::net::TcpListener::bind(("0.0.0.0", PORT)).await?;
        let mut held = Vec::new();
        loop {
            held.push(l.accept().await?);
        }
    });
    c.run_for(10 * TICK);
    let t = test_lan();
    let start = c.now();
    let errs = join_error(c.join(0, &["silent"]));
    let took = c.now().saturating_sub(start);
    assert_eq!(errs.len(), 1);
    assert!(errs[0].1.contains("timed out"), "{errs:?}");
    assert!(
        took >= t.tcp_timeout && took <= t.tcp_timeout + 10 * TICK,
        "{took:?}"
    );
}

// req: ARC-6
#[test]
fn remote_error_text_is_sanitised_in_join_error() {
    let mut c = Cluster::plain(1, TICK);
    c.sim.client("liar", async {
        let l = turmoil::net::TcpListener::bind(("0.0.0.0", PORT)).await?;
        // ruling M4b-Q96: a newline to inject a log line, and 1000 bytes of text.
        let text = format!("bad\nINJECTED {}", "x".repeat(1000));
        let reply = plain()
            .seal_stream_reply(&stream_reply_for_error(&text))
            .unwrap();
        let mut held = Vec::new();
        loop {
            let (mut s, _) = l.accept().await?;
            s.write_all(&reply).await?;
            held.push(s);
        }
    });
    c.run_for(10 * TICK);
    let r = c.join(0, &["liar"]);
    let shown = r.clone().unwrap_err().to_string();
    let errs = join_error(r);
    assert_eq!(errs.len(), 1);
    let text = errs[0].1.strip_prefix("remote error: ").unwrap();
    assert!(text.starts_with("bad?INJECTED x"), "{text}");
    assert!(text.len() <= 256, "{} bytes", text.len());
    assert!(!shown.chars().any(char::is_control), "{shown}");
}

// req: ARC-6
#[test]
fn unread_reply_closes_at_the_tcp_timeout() {
    let mut c = Cluster::new(TICK);
    // A large reply that the peer never takes: writes on accepted streams are held.
    c.add(Spec {
        local_state: vec![0xab; 1 << 20],
        ..Spec::new("n0")
    });
    c.peers[0]
        .transport
        .stall_accepted
        .store(true, Ordering::SeqCst);
    let t = test_lan();
    let closed: Arc<Mutex<Option<Duration>>> = Arc::default();
    let out = closed.clone();
    c.sim.client("x", async move {
        tokio::time::sleep(10 * TICK).await;
        let to = SocketAddr::new(turmoil::lookup("n0"), PORT);
        let mut s = turmoil::net::TcpStream::connect(to).await?;
        let opened = turmoil::sim_elapsed().unwrap();
        s.write_all(&push_pull_request()).await?;
        let _ = s.read_to_end(&mut Vec::new()).await;
        *out.lock().unwrap() = Some(turmoil::sim_elapsed().unwrap().saturating_sub(opened));
        Ok(())
    });
    let after = |_: &Cluster| *closed.lock().unwrap();
    c.run_until(t.tcp_timeout + 5 * S, |c| after(c).is_some())
        .expect("the stream is closed");
    let d = after(&c).unwrap();
    // gossip.md §8.6: the deadline is the TCP timeout from accept.
    assert!(
        d + 5 * TICK >= t.tcp_timeout && d <= t.tcp_timeout + 5 * TICK,
        "{d:?}"
    );
}

// req: ARC-7
#[test]
fn dropping_a_member_stops_its_tasks() {
    let mut c = Cluster::new(TICK);
    let counts: Arc<Mutex<Option<(usize, usize)>>> = Arc::default();
    let out = counts.clone();
    c.sim.client("x", async move {
        let advertise = SocketAddr::new(turmoil::lookup("x"), PORT);
        let udp = turmoil::net::UdpSocket::bind(("0.0.0.0", PORT)).await?;
        let listener = turmoil::net::TcpListener::bind(("0.0.0.0", PORT)).await?;
        let cfg =
            MemberlistConfig::new("x".into(), advertise, test_lan(), plain(), VSN, Vec::new())?;
        let env = Env::new(
            Arc::new(kiyome_core::SystemClock::new()),
            Arc::new(kiyome_testkit::SeededRng::new(1)),
            Arc::new(kiyome_testkit::SeqIdGen::default()),
        );
        let before = support::alive_tasks();
        let ml = Memberlist::start(
            support::TurmoilTransport::default(),
            udp,
            listener,
            cfg,
            env,
            Arc::new(Recorder::default()),
            CancellationToken::new(),
        )
        .await?;
        tokio::time::sleep(10 * TICK).await;
        assert!(support::alive_tasks() > before);
        drop(ml);
        tokio::time::sleep(10 * TICK).await;
        *out.lock().unwrap() = Some((before, support::alive_tasks()));
        Ok(())
    });
    c.run_until(S, |_| counts.lock().unwrap().is_some())
        .expect("the client finishes");
    let (before, after) = counts.lock().unwrap().unwrap();
    assert_eq!(after, before);
}

// req: ARC-7
#[test]
fn leave_reports_a_stop_while_waiting() {
    let mut c = converged(2);
    // A stop while the leave waits for its broadcast is not a timeout.
    let stop = c.peers[1].stop.clone();
    let r = c.call(1, |ml| async move {
        let cancel = async {
            tokio::time::sleep(TICK).await;
            stop.cancel();
        };
        tokio::join!(ml.leave(3600 * S), cancel).0
    });
    assert_eq!(r, Err(kiyome_gossip::LeaveError::Stopped));
}

/// A ping request on a stream, sealed plain.
fn stream_ping_request() -> Vec<u8> {
    let ping = wire::Msg::Ping(wire::Ping {
        seq_no: 7,
        node: String::new(),
        source_addr: None,
        source_port: None,
        source_node: None,
    });
    plain().seal_stream(&wire::encode(&ping)).unwrap()
}

// req: ARC-6
#[test]
fn trickling_streams_lose_their_decode_permits() {
    // (start, when each trickle closed, when the fifth was answered and its length)
    type Seen = (Duration, Vec<Duration>, Option<(Duration, usize)>);
    let mut c = Cluster::plain(1, TICK);
    let limits = plain().limits;
    let seen: Arc<Mutex<Seen>> = Arc::default();
    let out = seen.clone();
    c.sim.client("x", async move {
        tokio::time::sleep(10 * TICK).await;
        let to = SocketAddr::new(turmoil::lookup("n0"), PORT);
        out.lock().unwrap().0 = turmoil::sim_elapsed().unwrap();
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let out = out.clone();
            tasks.push(tokio::spawn(async move {
                // A valid push/pull, one byte every 100 ms: far below 1 MiB/s.
                let s = turmoil::net::TcpStream::connect(to).await.unwrap();
                let (mut rd, mut wr) = s.into_split();
                let trickle = tokio::spawn(async move {
                    for b in push_pull_request() {
                        if wr.write_all(&[b]).await.is_err() {
                            break;
                        }
                        tokio::time::sleep(100 * TICK).await;
                    }
                });
                // Seen as soon as the listener closes, not at the next write.
                let _ = rd.read_to_end(&mut Vec::new()).await;
                out.lock().unwrap().1.push(turmoil::sim_elapsed().unwrap());
                trickle.abort();
            }));
        }
        tokio::time::sleep(10 * TICK).await;
        let mut fifth = turmoil::net::TcpStream::connect(to).await?;
        fifth.write_all(&stream_ping_request()).await?;
        let mut reply = Vec::new();
        let _ = fifth.read_to_end(&mut reply).await;
        out.lock().unwrap().2 = Some((turmoil::sim_elapsed().unwrap(), reply.len()));
        for t in tasks {
            t.await?;
        }
        Ok(())
    });
    c.run_until(5 * S, |_| {
        let s = seen.lock().unwrap();
        s.1.len() == 4 && s.2.is_some()
    })
    .expect("the trickles close and the fifth stream is answered");
    let (start, closed, fifth) = seen.lock().unwrap().clone();
    let (answered, len) = fifth.unwrap();
    // ruling M4b-Q60: a trickle loses its permit just after the grace, long before the TCP
    // timeout, and the waiting stream proceeds.
    for t in &closed {
        let d = t.saturating_sub(start);
        assert!(
            d >= limits.stream_body_grace && d <= limits.stream_body_grace + 100 * TICK,
            "{d:?}"
        );
    }
    assert!(answered.saturating_sub(start) <= limits.stream_body_grace + 100 * TICK);
    assert!(len > 0, "the fifth stream got its ack");
}

/// Sends a 3 MiB push/pull to `n0` at `chunk` bytes every 31 ms and returns the reply length.
fn send_large_body(chunk: usize) -> usize {
    let mut c = Cluster::plain(1, TICK);
    let reply: Arc<Mutex<Option<usize>>> = Arc::default();
    let out = reply.clone();
    c.sim.client("x", async move {
        tokio::time::sleep(10 * TICK).await;
        let to = SocketAddr::new(turmoil::lookup("n0"), PORT);
        let pp = PushPull {
            user_state: vec![0x5a; 3 << 20],
            ..PushPull::default()
        };
        // Uncompressed, so the body really is 3 MiB on the wire.
        let raw = plain().with_compression(false);
        let body = raw.seal_stream(&encode_push_pull(&pp)).unwrap();
        let mut s = turmoil::net::TcpStream::connect(to).await?;
        for part in body.chunks(chunk) {
            if s.write_all(part).await.is_err() {
                break;
            }
            tokio::time::sleep(31 * TICK).await;
        }
        let mut r = Vec::new();
        let _ = s.read_to_end(&mut r).await;
        *out.lock().unwrap() = Some(r.len());
        Ok(())
    });
    c.run_until(20 * S, |_| reply.lock().unwrap().is_some())
        .expect("the sender finishes");
    reply.lock().unwrap().unwrap()
}

// req: ARC-6
#[test]
fn large_body_above_the_rate_is_unaffected() {
    // ruling M4b-Q60: 64 KiB every 31 ms is about 2 MiB/s, so 3 MiB takes 1.5 s, past the
    // grace, and is answered.
    assert!(send_large_body(64 << 10) > 0);
    // At about 0.5 MiB/s the same body falls behind and the stream closes without a reply.
    assert_eq!(send_large_body(16 << 10), 0);
}

// req: ARC-7
#[test]
fn stream_ping_names_the_canonical_advertise_address() {
    // The core stores an IPv4-mapped advertise address as IPv4 (ruling M4b-Q47), so its UDP
    // pings carry a 4-byte SourceAddr; the shell's stream ping (gossip.md §10.3 step 5) must
    // carry the same.
    // (the stream ping's SourceAddr, the 4 bytes of x's address)
    type Seen = (Option<Vec<u8>>, Vec<u8>);
    let mut c = Cluster::new(TICK);
    let seen: Arc<Mutex<Option<Seen>>> = Arc::default();
    let out = seen.clone();
    // The probe target: announces itself, ignores UDP pings and records the stream ping.
    c.sim.host("t", move || {
        let out = out.clone();
        async move {
            let udp = turmoil::net::UdpSocket::bind(("0.0.0.0", PORT)).await?;
            let listener = turmoil::net::TcpListener::bind(("0.0.0.0", PORT)).await?;
            tokio::time::sleep(10 * TICK).await;
            let me = SocketAddr::new(turmoil::lookup("t"), PORT);
            let alive = plain()
                .seal_packet(&wire::encode(&alive_msg("t", me, VSN, b"")))
                .unwrap();
            udp.send_to(&alive, (turmoil::lookup("x"), PORT)).await?;
            loop {
                let (mut s, _) = listener.accept().await?;
                let msg = plain().read_stream(&mut s).await.unwrap();
                if let Ok(wire::Msg::Ping(p)) = wire::decode(&msg) {
                    let x = support::ip_bytes(SocketAddr::new(turmoil::lookup("x"), PORT));
                    *out.lock().unwrap() = Some((p.source_addr, x));
                }
            }
        }
    });
    c.sim.client("x", async move {
        let std::net::IpAddr::V4(ip) = turmoil::lookup("x") else {
            unreachable!("turmoil hosts are IPv4")
        };
        let advertise = SocketAddr::new(ip.to_ipv6_mapped().into(), PORT);
        let udp = turmoil::net::UdpSocket::bind(("0.0.0.0", PORT)).await?;
        let listener = turmoil::net::TcpListener::bind(("0.0.0.0", PORT)).await?;
        let cfg =
            MemberlistConfig::new("x".into(), advertise, test_lan(), plain(), VSN, Vec::new())?;
        let env = Env::new(
            Arc::new(kiyome_core::SystemClock::new()),
            Arc::new(kiyome_testkit::SeededRng::new(1)),
            Arc::new(kiyome_testkit::SeqIdGen::default()),
        );
        let _ml = Memberlist::start(
            support::TurmoilTransport::default(),
            udp,
            listener,
            cfg,
            env,
            Arc::new(Recorder::default()),
            CancellationToken::new(),
        )
        .await?;
        std::future::pending::<()>().await;
        Ok(())
    });
    c.run_until(10 * S, |_| seen.lock().unwrap().is_some())
        .expect("the probe falls back to a stream ping");
    let (source, x) = seen.lock().unwrap().clone().unwrap();
    assert_eq!(x.len(), 4);
    assert_eq!(source, Some(x));
}

/// Member `name` whose probe, gossip and push/pull timers are 1000 s apart, so its first
/// timer deadline (a random offset within each interval, gossip.md §10.2) is far off and only a
/// wake sends what it queued in the first moments.
fn quiet(name: &str, seed: u64) -> Spec {
    let mut timings = test_lan();
    timings.probe_interval = 1000 * S;
    timings.gossip_interval = 1000 * S;
    timings.push_pull_interval = 1000 * S;
    Spec {
        timings,
        seed,
        ..Spec::new(name)
    }
}

/// A cluster of two quiet members, run until their timer loops have made their first pass
/// (the local join event) and sleep.
fn quiet_pair() -> Cluster<'static> {
    let mut c = Cluster::new(TICK);
    c.add(quiet("n0", 0));
    c.add(quiet("n1", 1));
    c.run_for(10 * TICK);
    c
}

/// Bounds the wait for a wake-driven datagram: far below any timer deadline of [`quiet`].
const WOKEN: Duration = Duration::from_millis(50);

fn got(c: &Cluster, i: usize, msg: &[u8]) -> bool {
    c.peers[i]
        .delegate
        .msgs
        .lock()
        .unwrap()
        .iter()
        .any(|m| m == msg)
}

// req: WIRE-002
#[test]
fn best_effort_datagram_reaches_the_peer_delegate() {
    // gossip.md §12.1: a query response travels as a bare best-effort `user` datagram. It
    // arrives long before the sender's first timer deadline, so the wake sent it.
    let mut c = quiet_pair();
    c.call(0, |ml| async move {
        let to = SocketAddr::new(turmoil::lookup("n1"), PORT);
        ml.send_best_effort(to, &[5, 1, 2]);
    });
    c.run_until(WOKEN, |c| got(c, 1, &[5, 1, 2]))
        .expect("the peer's delegate gets it at once");
}

// req: WIRE-002
#[test]
fn delegate_send_after_a_stream_user_message_goes_out_at_once() {
    // ruling: M4b-Q73 — a stream `user` message (gossip.md §8.6) whose delegate queues a
    // datagram has it sent before the receiver's next timer deadline.
    let mut c = quiet_pair();
    let n0 = c.call(1, |_| async {
        SocketAddr::new(turmoil::lookup("n0"), PORT)
    });
    *c.peers[1].delegate.echo_to.lock().unwrap() = Some(n0);
    let h = kiyome_codec::to_vec(&wire::UserMsgHeader { user_msg_len: 3 }).unwrap();
    let req = plain()
        .seal_stream(&[&[wire::USER][..], &h, &[5, 1, 2]].concat())
        .unwrap();
    c.sim.client("x", async move {
        let mut s = turmoil::net::TcpStream::connect((turmoil::lookup("n1"), PORT)).await?;
        s.write_all(&req).await?;
        std::future::pending::<()>().await;
        Ok(())
    });
    c.run_until(WOKEN, |c| got(c, 1, &[5, 1, 2]))
        .expect("n1 reads the stream message");
    c.run_until(WOKEN, |c| got(c, 0, &[5, 1, 2]))
        .expect("n1 sends the queued datagram at once");
}
