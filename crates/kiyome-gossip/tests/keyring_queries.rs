//! The keyring queries between pools (unsu `docs/protocol/agent-operations.md` §8).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only crate

mod support;

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Duration;

use kiyome_gossip::{
    KeyOp, KeyReport, Keyring, MemberStatus, QueryParams, QueryReply, SecretKey, read_keyring_file,
    write_keyring_file,
};
use support::{PoolCluster, PoolSpec, S, TICK};

const LIMIT: Duration = Duration::from_secs(120);
/// For changes: files are written in real time, and simulated time goes on meanwhile.
const LONG: Option<Duration> = Some(Duration::from_secs(600));

fn key(b: u8) -> SecretKey {
    SecretKey::try_from(vec![b; 32]).unwrap()
}

fn file(dir: &Path, i: usize) -> PathBuf {
    dir.join(format!("n{i}.keyring"))
}

fn on_disk(dir: &Path, i: usize) -> Vec<SecretKey> {
    read_keyring_file(&file(dir, i)).unwrap().keys().to_vec()
}

/// `n` pools in one cluster that answer key queries and have `keys`, the first as primary.
fn cluster(
    n: usize,
    dir: &Path,
    keys: &[SecretKey],
    mut tweak: impl FnMut(&mut PoolSpec),
) -> PoolCluster<'static> {
    let mut c = PoolCluster::with(n, TICK, |s| {
        let path = dir.join(format!("{}.keyring", s.name));
        if let Some((primary, rest)) = keys.split_first() {
            write_keyring_file(&path, &Keyring::new(rest.to_vec(), primary.clone())).unwrap();
        }
        s.keyring = Some(path);
        s.key_queries = true;
        tweak(s);
    });
    c.join_all_to_first();
    let who: Vec<usize> = (0..n).collect();
    let names = c.names(&who);
    c.run_until(LIMIT, |c| c.all_alive(&who, &names))
        .expect("the pools converge");
    c
}

fn ask(c: &mut PoolCluster<'_>, op: KeyOp, relay: u8, timeout: Option<Duration>) -> KeyReport {
    c.call(
        0,
        move |p| async move { p.key_op(op, relay, timeout).await },
    )
    .unwrap()
}

/// The names that did it, and the texts of the others.
fn split(r: &KeyReport) -> (Vec<&str>, Vec<(&str, &str)>) {
    let did = r.replies.iter().filter(|(_, r)| r.ok);
    let not = r.replies.iter().filter(|(_, r)| !r.ok);
    (
        did.map(|(n, _)| n.as_str()).collect(),
        not.map(|(n, r)| (n.as_str(), r.message.as_str())).collect(),
    )
}

// req: SEC-002
#[test]
fn all_nodes_answer() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cluster(4, dir.path(), &[key(1), key(2)], |_| {});
    let before = c.now();
    let r = ask(&mut c, KeyOp::List, 0, None);
    // The wait ends with the last answer, not with the 3.2 s of the query.
    assert!(c.now().checked_sub(before).unwrap() < 2 * S);
    assert_eq!((r.nodes, r.silent.len()), (4, 0));
    assert_eq!(split(&r).0, ["n0", "n1", "n2", "n3"]);
    for reply in r.replies.values() {
        assert_eq!(reply.keys, [key(1), key(2)]);
        assert_eq!(reply.primary, Some(key(1)));
    }
}

// req: SEC-002
#[test]
fn a_silent_node_hides_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cluster(4, dir.path(), &[key(1)], |_| {});
    for other in ["n0", "n1", "n2"] {
        c.sim.partition("n3", other);
    }
    let before = c.now();
    let r = ask(&mut c, KeyOp::List, 0, None);
    let took = c.now().checked_sub(before).unwrap();
    // agent-operations.md §8.1: 3.2 s in a pool of 4.
    let timeout = Duration::from_millis(3200);
    assert!(took >= timeout && took <= timeout + S, "{took:?}");
    assert_eq!((r.nodes, r.silent.as_slice()), (4, &["n3".to_owned()][..]));
    assert_eq!(split(&r).0, ["n0", "n1", "n2"]);
    assert!(r.replies.values().all(|r| r.keys == [key(1)]));
}

// req: SEC-002
#[test]
fn a_failed_node_is_not_counted() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cluster(4, dir.path(), &[key(1)], |_| {});
    c.sim.crash("n3");
    c.run_until(LIMIT, |c| {
        c.peers[0].status_of("n3") == Some(MemberStatus::Failed)
    })
    .expect("n3 fails");
    let r = ask(&mut c, KeyOp::Install(key(2)), 0, LONG);
    assert_eq!((r.nodes, r.silent.len()), (3, 0));
    assert_eq!(split(&r).0, ["n0", "n1", "n2"]);
}

// req: SEC-002
#[test]
fn use_before_install() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cluster(3, dir.path(), &[key(1)], |_| {});
    // All but n1 have the key.
    for i in [0, 2] {
        c.call(i, |p| async move { p.keyring().install(key(2)).await })
            .unwrap();
    }
    let r = ask(&mut c, KeyOp::Use(key(2)), 0, LONG);
    let text = "requested key is not in the keyring";
    assert_eq!(split(&r), (vec!["n0", "n2"], vec![("n1", text)]));
    // n1 keeps its primary, which the others still read.
    for (i, keys) in [
        (0, vec![key(2), key(1)]),
        (1, vec![key(1)]),
        (2, vec![key(2), key(1)]),
    ] {
        assert_eq!(on_disk(dir.path(), i), keys);
    }
}

// req: SEC-002
#[test]
fn a_relayed_answer_counts_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cluster(5, dir.path(), &[key(1)], |_| {});
    // Only a relay brings the answer of n4.
    c.sim.partition_oneway("n4", "n0");
    let r = ask(&mut c, KeyOp::List, 2, None);
    assert_eq!((r.nodes, r.silent.len(), r.replies.len()), (5, 0, 5));
}

// req: SEC-002
#[test]
fn a_change_is_in_the_file_before_the_answer() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cluster(3, dir.path(), &[key(1)], |_| {});
    for (op, keys) in [
        (KeyOp::Install(key(2)), vec![key(1), key(2)]),
        (KeyOp::Use(key(2)), vec![key(2), key(1)]),
        (KeyOp::Remove(key(1)), vec![key(2)]),
        // Unknown by now.
        (KeyOp::Remove(key(1)), vec![key(2)]),
    ] {
        let r = ask(&mut c, op, 0, LONG);
        assert_eq!(split(&r).0.len(), 3, "{r:?}");
        for i in 0..3 {
            assert_eq!(on_disk(dir.path(), i), keys);
        }
    }
    let r = ask(&mut c, KeyOp::Remove(key(2)), 0, LONG);
    let text = "removing the primary key is not allowed";
    assert_eq!(split(&r).1, ["n0", "n1", "n2"].map(|n| (n, text)));
    // The pool goes on with the new key.
    c.run_for(40 * S);
    assert_eq!(ask(&mut c, KeyOp::List, 0, None).replies.len(), 3);
}

// req: SEC-002
#[test]
fn a_file_that_cannot_be_written_is_told() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cluster(2, dir.path(), &[key(1)], |_| {});
    // In the way of the temporary file.
    std::fs::create_dir(dir.path().join("n1.keyring.tmp")).unwrap();
    let r = ask(&mut c, KeyOp::Install(key(2)), 0, LONG);
    let (did, not) = split(&r);
    assert_eq!((did, not.len()), (vec!["n0"], 1));
    assert!(not[0].1.contains("its file was not written"), "{not:?}");
    assert_eq!(on_disk(dir.path(), 1), [key(1)]);
}

// req: SEC-002
#[test]
fn a_ring_of_16_keys_refuses_a_17th() {
    let dir = tempfile::tempdir().unwrap();
    let keys: Vec<SecretKey> = (1..=16).map(key).collect();
    let mut c = cluster(2, dir.path(), &keys, |_| {});
    let r = ask(&mut c, KeyOp::List, 0, None);
    assert!(r.replies.values().all(|r| r.keys == keys), "{r:?}");
    let r = ask(&mut c, KeyOp::Install(key(17)), 0, LONG);
    let text = "the keyring holds 16 keys already; remove one first";
    assert_eq!(split(&r).1, [("n0", text), ("n1", text)]);
    // One that is there is no 17th.
    let r = ask(&mut c, KeyOp::Install(key(16)), 0, LONG);
    assert_eq!(split(&r).0, ["n0", "n1"]);
}

// req: SEC-002
#[test]
fn a_list_that_does_not_fit_is_a_refusal() {
    let dir = tempfile::tempdir().unwrap();
    // A file can hold more keys than a query installs.
    let keys: Vec<SecretKey> = (1..=30).map(key).collect();
    let mut c = cluster(2, dir.path(), &keys, |_| {});
    let r = ask(&mut c, KeyOp::List, 0, None);
    let text = "the list of 30 keys does not fit an answer";
    // The asking node needs no packet.
    assert_eq!(split(&r), (vec!["n0"], vec![("n1", text)]));
}

// req: SEC-002
#[test]
fn without_keys_all_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cluster(2, dir.path(), &[], |_| {});
    for op in [KeyOp::List, KeyOp::Install(key(1))] {
        let r = ask(&mut c, op, 0, LONG);
        let text = "Keyring is empty (encryption not enabled)";
        assert_eq!(split(&r).1, [("n0", text), ("n1", text)]);
    }
    assert!(!file(dir.path(), 0).exists());
}

// req: SEC-002
#[test]
fn a_use_that_reaches_nobody_is_done_here_in_time() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cluster(3, dir.path(), &[key(1), key(2)], |_| {});
    // Every datagram of n0 waits, so the query does not go out.
    c.peers[0].transport.stall_udp.store(true, Ordering::SeqCst);
    let r = ask(&mut c, KeyOp::Use(key(2)), 0, Some(8 * S));
    assert!(r.silent.ends_with(&["n1".into(), "n2".into()]), "{r:?}");
    let keys = c.call(0, |p| async move { p.keyring().list() });
    assert_eq!(keys, [key(2), key(1)]);
}

// req: SEC-002
#[test]
fn other_queries_go_on_to_the_product() {
    let dir = tempfile::tempdir().unwrap();
    let pong = |s: &mut PoolSpec| s.respond = Some(b"pong".to_vec());
    let mut c = cluster(2, dir.path(), &[key(1)], pong);
    for (name, answer) in [
        ("ping", "pong"),
        // And this is none for it.
        ("_serf_use-key", "the key query does not decode"),
    ] {
        let replies = c.call(0, move |p| async move {
            let mut h = p.query(name, b"junk", QueryParams::default()).unwrap();
            let mut got = Vec::new();
            while let Some(r) = h.next().await {
                got.push(r);
            }
            got
        });
        assert_eq!(replies.len(), 2, "{name}");
        for r in replies {
            let QueryReply::Response { payload, .. } = r else {
                panic!("{r:?}");
            };
            let text = String::from_utf8_lossy(&payload);
            assert!(text.contains(answer), "{name}: {text}");
        }
    }
}

// req: SEC-002
#[test]
fn off_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let off = |s: &mut PoolSpec| s.key_queries = s.name == "n0";
    let mut c = cluster(3, dir.path(), &[key(1)], off);
    let r = ask(&mut c, KeyOp::Install(key(2)), 0, None);
    assert_eq!((r.nodes, split(&r).0), (3, vec!["n0"]));
    assert_eq!(r.silent, ["n1", "n2"]);
    assert_eq!(on_disk(dir.path(), 1), [key(1)]);
    // Nor are they shown to the product.
    let seen = c.peers[1].events_where(|e| matches!(e, kiyome_gossip::SerfEvent::Query(_)));
    assert_eq!(seen.len(), 0);
}
