//! Watch sets: blocking queries wake on a change to what they read, never
//! miss one, and are not woken by unrelated writes (STS-3).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Wake, Waker};
use std::time::Duration;

use imbl::OrdMap;
use kiyome_state::{KEY_BUCKETS, Store, Watch, WatchSet, bucket};
use tokio::time::timeout;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum T {
    A,
    B,
}

type S = Store<OrdMap<String, u64>, T>;

/// Counts wakeups.
#[derive(Default)]
struct Counter(AtomicUsize);

impl Wake for Counter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn poll(w: &mut Watch, waker: &Waker) -> bool {
    Pin::new(w).poll(&mut Context::from_waker(waker)).is_ready()
}

fn ready(w: &mut Watch) -> bool {
    poll(w, Waker::noop())
}

fn set(keys: &[&str], tables: &[T]) -> WatchSet<T> {
    let mut ws = WatchSet::new();
    for k in keys {
        ws.key(k);
    }
    for &t in tables {
        ws.table(t);
    }
    ws
}

/// A key that does not share a bucket with `other`.
fn key_apart_from(other: &str) -> String {
    (0..100)
        .map(|i| format!("key-{i}"))
        .find(|k| bucket(k) != bucket(other))
        .unwrap()
}

const SHORT: Duration = Duration::from_millis(10);

// req: STS-3
#[test]
fn a_commit_wakes_watchers_of_what_changed() {
    let mut store = S::new();
    let reader = store.reader();
    let snap = reader.snapshot();
    let ws = set(&["web"], &[]);
    let mut w = reader.watch(&ws, snap.index());

    let counter = Arc::new(Counter::default());
    let waker = Waker::from(Arc::clone(&counter));
    assert!(!poll(&mut w, &waker));
    // Polling again replaces the waker; the newest one is woken.
    assert!(!poll(&mut w, &waker));

    let mut txn = store.txn(1).unwrap();
    txn.touch_key("web");
    assert_eq!(counter.0.load(Ordering::SeqCst), 0, "woken before commit");
    let _ = txn.commit();

    assert_eq!(counter.0.load(Ordering::SeqCst), 1);
    assert!(poll(&mut w, &waker));
    // A woken query finds the change.
    assert!(ws.changed_after(&reader.snapshot(), snap.index()));
}

// req: STS-3
#[tokio::test]
async fn a_watch_wakes_on_its_table_only() {
    let mut store = S::new();
    let reader = store.reader();
    let mut w = reader.watch(&set(&[], &[T::B]), 0);
    let mut txn = store.txn(1).unwrap();
    txn.touch(T::A);
    let _ = txn.commit();
    assert!(timeout(SHORT, &mut w).await.is_err());

    let mut txn = store.txn(2).unwrap();
    txn.touch(T::B);
    let _ = txn.commit();
    assert!(timeout(SHORT, &mut w).await.is_ok());
}

// req: STS-3
#[tokio::test]
async fn a_watch_wakes_on_its_key() {
    let mut store = S::new();
    let reader = store.reader();
    let other = key_apart_from("web");
    let mut w = reader.watch(&set(&["web"], &[]), 0);
    let mut txn = store.txn(1).unwrap();
    txn.touch_key(&other);
    let _ = txn.commit();
    assert!(timeout(SHORT, &mut w).await.is_err());

    let mut txn = store.txn(2).unwrap();
    txn.touch_key("web");
    let _ = txn.commit();
    assert!(timeout(SHORT, &mut w).await.is_ok());
}

// req: STS-3
#[tokio::test]
async fn a_watch_completes_at_once_when_the_change_came_first() {
    let mut store = S::new();
    let reader = store.reader();
    let snap = reader.snapshot();
    // The query ran on `snap`; then a write lands before it starts waiting.
    let mut txn = store.txn(1).unwrap();
    txn.touch_key("n1");
    let _ = txn.commit();

    let w = reader.watch(&set(&["n1"], &[]), snap.index());
    assert!(timeout(SHORT, w).await.is_ok());
    // Watching from the new index waits again.
    let w = reader.watch(&set(&["n1"], &[]), 1);
    assert!(timeout(SHORT, w).await.is_err());
}

// req: STS-3
#[test]
fn unrelated_writes_and_discarded_txns_do_not_wake() {
    let mut store = S::new();
    let reader = store.reader();
    let other = key_apart_from("web");
    let mut w = reader.watch(&set(&["web"], &[]), 0);
    {
        let mut txn = store.txn(1).unwrap();
        txn.touch_key("web");
        // Dropped: discarded, nobody is woken.
    }
    assert!(!ready(&mut w));
    let mut txn = store.txn(1).unwrap();
    txn.touch_key(&other);
    txn.touch(T::B);
    let _ = txn.commit();
    assert!(!ready(&mut w));
}

// req: STS-3
#[test]
fn table_watches_see_every_change_to_the_table() {
    let mut store = S::new();
    let reader = store.reader();
    let mut a = reader.watch(&set(&[], &[T::A]), 0);
    let mut b = reader.watch(&set(&[], &[T::B]), 0);
    let mut txn = store.txn(5).unwrap();
    txn.set_table_index(T::A, 3);
    let _ = txn.commit();
    assert!(ready(&mut a));
    assert!(!ready(&mut b));
}

// req: STS-3
#[test]
fn an_empty_set_waits_until_the_callers_timeout() {
    let mut store = S::new();
    let reader = store.reader();
    let ws = WatchSet::new();
    assert!(ws.is_empty());
    let mut w = reader.watch(&ws, 0);
    let mut txn = store.txn(1).unwrap();
    txn.touch(T::A);
    let _ = txn.commit();
    assert!(!ready(&mut w));
}

// req: STS-3
#[test]
fn many_waiters_on_one_key_all_wake() {
    let mut store = S::new();
    let reader = store.reader();
    let ws = set(&["n1"], &[]);
    let mut watches: Vec<Watch> = (0..10).map(|_| reader.watch(&ws, 0)).collect();
    // Some waiters give up (timeout) before the change.
    watches.truncate(6);
    let mut txn = store.txn(1).unwrap();
    txn.touch_key("n1");
    let _ = txn.commit();
    assert!(watches.iter_mut().all(ready));
}

// req: STS-3
#[test]
fn buckets_are_stable_and_in_range() {
    assert_eq!(bucket("web"), bucket(&String::from("web")));
    let buckets: std::collections::BTreeSet<u16> =
        (0..64).map(|i| bucket(&format!("alloc-{i}"))).collect();
    assert!(buckets.iter().all(|&b| b < KEY_BUCKETS));
    assert!(buckets.len() > 32, "{buckets:?}");
}

// req: STS-3
#[test]
fn watches_that_went_away_are_swept() {
    let mut store = S::new();
    let reader = store.reader();
    let ws = set(&[], &[T::A]);
    for _ in 0..100 {
        // A query that timed out: its watch is dropped unfired.
        drop(reader.watch(&ws, 0));
    }
    let pending = reader.watch_registrations();
    assert!(pending < 100, "{pending} registrations kept");
    let mut live = reader.watch(&ws, 0);
    let mut txn = store.txn(1).unwrap();
    txn.touch(T::A);
    let _ = txn.commit();
    assert!(ready(&mut live));
    assert_eq!(reader.watch_registrations(), 0);
}

// req: STS-3
#[test]
fn dropped_watches_are_swept_under_load() {
    let store = S::new();
    let reader = store.reader();
    let ws = set(&[], &[T::A]);
    for _ in 0..10_000 {
        drop(reader.watch(&ws, 0));
    }
    let live: Vec<Watch> = (0..10_000).map(|_| reader.watch(&ws, 0)).collect();
    assert!(reader.watch_registrations() <= 2 * live.len() + 64);
}

// req: STS-3
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_woken_watch_sees_the_change() {
    let mut store = S::new();
    let reader = store.reader();
    let mut handles = Vec::new();
    for _ in 0..8 {
        let reader = reader.clone();
        handles.push(tokio::spawn(async move {
            let mut ws = WatchSet::new();
            ws.table(T::A);
            let mut seen = 0;
            while seen < 1_000 {
                let snap = reader.snapshot();
                seen = snap.index();
                if seen >= 1_000 {
                    break;
                }
                reader.watch(&ws, seen).await;
                // A woken watch finds the change on the latest snapshot.
                assert!(ws.changed_after(&reader.snapshot(), seen));
            }
        }));
    }
    for i in 1..=1_000 {
        let mut txn = store.txn(i).unwrap();
        txn.touch(T::A);
        let _ = txn.commit();
        if i % 50 == 0 {
            tokio::task::yield_now().await;
        }
    }
    for h in handles {
        timeout(Duration::from_secs(10), h).await.unwrap().unwrap();
    }
}
