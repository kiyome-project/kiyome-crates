//! Store, readers and transactions of the generic engine (STS-1, STS-3).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only

use imbl::OrdMap;
use kiyome_state::{Error, Store, Tables, WatchSet};
use proptest::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum T {
    A,
    B,
}

impl Tables for T {
    type Key = str;
}

type D = OrdMap<String, u64>;
type S = Store<D, T>;

// req: STS-1
#[test]
fn txn_index_must_increase() {
    let mut store = S::new();
    assert_eq!(
        store.txn(0).err(),
        Some(Error::IndexNotAfter {
            index: 0,
            current: 0
        })
    );
    let _ = store.txn(5).unwrap().commit();
    let err = store.txn(5).err().unwrap();
    assert_eq!(
        err,
        Error::IndexNotAfter {
            index: 5,
            current: 5
        }
    );
    assert_eq!(
        err.to_string(),
        "transaction index 5 is not after the store index 5"
    );
    assert!(store.txn(4).is_err());
    assert_eq!(store.txn(6).unwrap().index(), 6);
}

// req: STS-1
#[test]
fn txn_rejects_an_index_not_after_the_current() {
    let mut store = S::new();
    let _ = store.txn(5).unwrap().commit();
    assert_eq!(
        store.txn(5).err(),
        Some(Error::IndexNotAfter {
            index: 5,
            current: 5
        })
    );
}

// req: STS-1
#[test]
fn snapshots_are_isolated_from_later_writes() {
    let mut store = S::new();
    let reader = store.reader();
    let empty = reader.snapshot();

    let mut txn = store.txn(10).unwrap();
    txn.data_mut().insert("k".into(), 1);
    // Uncommitted writes are visible inside the transaction only.
    assert_eq!(txn.state().get("k"), Some(&1));
    assert!(reader.snapshot().get("k").is_none());
    let committed = txn.commit();

    assert_eq!(committed.index(), 10);
    assert_eq!(committed.get("k"), Some(&1));
    assert!(empty.get("k").is_none());
    assert_eq!(empty.index(), 0);
    assert_eq!(reader.snapshot().index(), 10);
    assert_eq!(store.snapshot().index(), 10);

    let mut txn = store.txn(11).unwrap();
    txn.data_mut().remove("k");
    let _ = txn.commit();
    assert_eq!(committed.get("k"), Some(&1));
    assert!(reader.snapshot().get("k").is_none());
}

// req: STS-1
#[test]
fn readers_see_nothing_until_commit() {
    let mut store = S::new();
    let reader = store.reader();
    let mut txn = store.txn(1).unwrap();
    txn.data_mut().insert("k".into(), 1);
    txn.touch(T::A);
    assert_eq!(reader.snapshot().index(), 0);
    assert_eq!(reader.snapshot().table_index(T::A), 0);
    assert!(reader.snapshot().is_empty());
    let _ = txn.commit();
    assert_eq!(reader.snapshot().index(), 1);
    assert_eq!(reader.snapshot().table_index(T::A), 1);
}

// req: STS-1
#[test]
fn a_dropped_txn_changes_nothing_and_wakes_nobody() {
    let mut store = S::new();
    let reader = store.reader();
    let mut w = Box::pin(reader.watch(WatchSet::new().table(T::A), 0));
    {
        let mut txn = store.txn(3).unwrap();
        txn.data_mut().insert("k".into(), 1);
        txn.touch(T::A);
    }
    let snap = store.snapshot();
    assert_eq!(snap.index(), 0);
    assert!(snap.get("k").is_none());
    assert_eq!(snap.table_index(T::A), 0);
    // The index was not consumed.
    assert!(store.txn(3).is_ok());
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    assert!(std::future::Future::poll(w.as_mut(), &mut cx).is_pending());
}

// req: STS-1
#[test]
fn next_txn_writes_at_the_next_index() {
    let mut store = S::new();
    let txn = store.next_txn();
    assert_eq!(txn.index(), 1);
    let _ = txn.commit();
    let _ = store.txn(5).unwrap().commit();
    let txn = store.next_txn();
    assert_eq!(txn.index(), 6);
    assert_eq!(txn.commit().index(), 6);
}

// req: STS-1
#[test]
fn touches_set_table_indexes_and_the_snapshot_lists_them() {
    let mut store = S::new();
    let mut txn = store.txn(7).unwrap();
    txn.touch(T::A);
    let _ = txn.commit();
    let mut txn = store.txn(9).unwrap();
    txn.touch_key("k");
    let snap = txn.commit();
    assert_eq!(snap.table_index(T::A), 7);
    assert_eq!(snap.table_index(T::B), 0);
    assert_eq!(snap.table_indexes().collect::<Vec<_>>(), vec![(T::A, 7)]);
}

// req: STS-1
#[test]
fn max_index_is_the_highest_of_the_tables() {
    let mut store = S::new();
    assert_eq!(store.snapshot().max_index([T::A, T::B]), 0);
    let mut txn = store.txn(3).unwrap();
    txn.touch(T::A);
    let _ = txn.commit();
    let mut txn = store.txn(5).unwrap();
    txn.touch(T::B);
    let snap = txn.commit();
    assert_eq!(snap.max_index([T::A, T::B]), 5);
    assert_eq!(snap.max_index([T::A]), 3);
    let slice: &[T] = &[T::A, T::B];
    assert_eq!(snap.max_index(slice), 5);
    assert_eq!(snap.max_index(std::iter::empty::<T>()), 0);
}

// req: STS-3
#[test]
fn key_index_is_the_last_change_of_the_keys_bucket() {
    let mut store = S::new();
    assert_eq!(store.snapshot().key_index("k"), 0);
    let mut txn = store.txn(4).unwrap();
    txn.touch_key("k");
    let _ = txn.commit();
    let mut txn = store.txn(6).unwrap();
    txn.touch(T::A);
    let snap = txn.commit();
    assert_eq!(snap.key_index("k"), 4);
    assert_eq!(snap.key_index(&String::from("k")), 4);
    // After an install every key may have changed at the install's index.
    let snap = store.install(10, D::new(), []).unwrap();
    assert_eq!(snap.key_index("k"), 10);
    let mut txn = store.txn(11).unwrap();
    txn.touch_key("k");
    assert_eq!(txn.commit().key_index("k"), 11);
}

// req: SNAP-001
#[test]
fn table_index_can_be_set_for_restore() {
    let mut store = S::new();
    let mut txn = store.txn(21).unwrap();
    txn.set_table_index(T::B, 12);
    let snap = txn.commit();
    assert_eq!(snap.table_index(T::B), 12);
    assert_eq!(snap.index(), 21);
}

// req: STS-1
#[test]
fn install_rejects_index_zero() {
    let mut store = S::new();
    assert_eq!(
        store.install(0, D::new(), [(T::A, 1)]).err(),
        Some(Error::ZeroIndex)
    );
    assert_eq!(store.snapshot().index(), 0);
}

// req: STS-1
#[test]
fn install_sets_exactly_the_given_table_indexes() {
    let mut store = S::new();
    let mut txn = store.txn(4).unwrap();
    txn.touch(T::B);
    txn.touch_key("k");
    let _ = txn.commit();
    let mut data = D::new();
    data.insert("x".into(), 9);
    let snap = store.install(10, data, [(T::A, 6)]).unwrap();
    assert_eq!(snap.index(), 10);
    assert_eq!(snap.restored_at(), 10);
    assert_eq!(snap.table_index(T::A), 6);
    assert_eq!(snap.table_index(T::B), 0);
    assert_eq!(snap.get("x"), Some(&9));
    assert_eq!(store.snapshot().index(), 10);
}

// req: STS-3
#[test]
fn install_may_move_the_index_backwards() {
    let mut store = S::new();
    let reader = store.reader();
    let _ = store.txn(100).unwrap().commit();
    let s = reader.snapshot();
    let mut ws = WatchSet::new();
    ws.table(T::A);
    let watches: Vec<_> = (0..3).map(|_| Box::pin(reader.watch(&ws, 100))).collect();
    let _ = store.install(50, D::new(), []).unwrap();
    assert_eq!(reader.snapshot().index(), 50);
    assert_eq!(s.index(), 100);
    assert!(store.txn(51).is_ok());
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    for mut w in watches {
        assert!(std::future::Future::poll(w.as_mut(), &mut cx).is_ready());
    }
    assert!(ws.changed_after(&reader.snapshot(), 49));
}

proptest! {
    // req: STS-1
    #[test]
    fn table_index_is_the_last_touching_txn(
        txns in prop::collection::vec((any::<bool>(), any::<bool>()), 1..20)
    ) {
        let mut store = S::new();
        let (mut a, mut b) = (0, 0);
        for (i, (ta, tb)) in txns.into_iter().enumerate() {
            let n = i as u64 + 1;
            let mut txn = store.txn(n).unwrap();
            if ta { txn.touch(T::A); a = n; }
            if tb { txn.touch(T::B); b = n; }
            let _ = txn.commit();
        }
        let s = store.snapshot();
        prop_assert_eq!(s.table_index(T::A), a);
        prop_assert_eq!(s.table_index(T::B), b);
    }
}
