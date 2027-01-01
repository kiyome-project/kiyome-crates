//! Watch sets for blocking queries (STS-3).
//!
//! A blocking query runs against a [`Snapshot`](crate::Snapshot), notes what
//! it read in a [`WatchSet`], and if its result is not newer than the
//! client's index, waits with [`Reader::watch`](crate::Reader::watch)
//! until something it read changes after the snapshot. Then it runs again.
//!
//! Interest is tracked per table and per key. Keys are hashed into
//! [`KEY_BUCKETS`] buckets, and every [`State`] records the
//! Raft index of each bucket's last change. Two keys in one bucket can wake
//! each other: a spurious wakeup, which costs one re-run of the query and is
//! never wrong. A missed wakeup cannot happen: a waiter registers before it
//! checks the latest state, and a commit publishes its state before it wakes
//! anybody.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Debug;
use std::future::Future;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::task::{Context, Poll, Waker};

use crate::store::State;

/// Number of buckets keys are hashed into.
pub const KEY_BUCKETS: u16 = 4096;

/// The bucket `key`'s changes are recorded in. Deterministic in-process.
#[must_use]
pub fn bucket<K: Hash + ?Sized>(key: &K) -> u16 {
    let mut h = DefaultHasher::new();
    key.hash(&mut h);
    let b = h.finish() % u64::from(KEY_BUCKETS);
    u16::try_from(b).unwrap_or_default()
}

/// The product's table enum, naming the type of the keys its reads watch.
///
/// [`WatchSet::key`], [`Txn::touch_key`](crate::Txn::touch_key) and
/// [`State::key_index`] take only `&T::Key`:
///
/// ```
/// use kiyome_state::{Tables, WatchSet};
///
/// #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
/// enum Table { Kvs }
/// #[derive(Hash)]
/// enum WatchKey { Kv(String) }
/// impl Tables for Table {
///     type Key = WatchKey;
/// }
///
/// let mut ws = WatchSet::<Table>::new();
/// ws.key(&WatchKey::Kv("a".into())).table(Table::Kvs);
/// ```
///
/// so a key of another type does not compile instead of silently never
/// waking:
///
/// ```compile_fail
/// # use kiyome_state::{Tables, WatchSet};
/// # #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
/// # enum Table { Kvs }
/// # #[derive(Hash)]
/// # enum WatchKey { Kv(String) }
/// # impl Tables for Table {
/// #     type Key = WatchKey;
/// # }
/// let mut ws = WatchSet::<Table>::new();
/// ws.key("a");
/// ```
pub trait Tables {
    /// What a read watches below a whole table.
    type Key: Hash + ?Sized;
}

/// A unit of change notification: a whole table or one key bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Slot<T> {
    Table(T),
    Bucket(u16),
}

impl<T: Copy + Ord> Slot<T> {
    /// The Raft index of the slot's last change in `state`.
    pub(crate) fn index<D>(self, state: &State<D, T>) -> u64 {
        let changed = match self {
            Self::Table(t) => state.table_index(t),
            Self::Bucket(b) => state.bucket_index(b),
        };
        changed.max(state.restored_at())
    }
}

/// What a query read: tables and keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchSet<T> {
    slots: BTreeSet<Slot<T>>,
}

impl<T> Default for WatchSet<T> {
    fn default() -> Self {
        Self {
            slots: BTreeSet::new(),
        }
    }
}

impl<T: Copy + Ord> WatchSet<T> {
    /// An empty set. Watching it waits forever (until the caller's timeout).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Watches every change to `table`.
    pub fn table(&mut self, table: T) -> &mut Self {
        self.slots.insert(Slot::Table(table));
        self
    }

    /// Watches changes to `key`.
    pub fn key(&mut self, key: &T::Key) -> &mut Self
    where
        T: Tables,
    {
        self.slots.insert(Slot::Bucket(bucket(key)));
        self
    }

    /// Whether nothing is watched.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Whether `state` has a change to any watched table or key after `index`.
    /// A restore counts as a change to everything at its own index.
    #[must_use]
    pub fn changed_after<D>(&self, state: &State<D, T>, index: u64) -> bool {
        self.slots.iter().any(|s| s.index(state) > index)
    }
}

/// One waiting [`Watch`]: fired once, then done.
#[derive(Debug, Default)]
struct Waiter {
    /// The state index the watch was created with.
    index: u64,
    fired: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl Waiter {
    fn fire(&self) {
        self.fired.store(true, Ordering::Release);
        if let Some(w) = lock(&self.waker).take() {
            w.wake();
        }
    }

    fn is_fired(&self) -> bool {
        self.fired.load(Ordering::Acquire)
    }
}

fn lock<V>(m: &Mutex<V>) -> MutexGuard<'_, V> {
    // Nothing under these locks can be left half-updated by a panic.
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Waiters by slot. Shared by the store and its readers.
#[derive(Debug)]
pub(crate) struct Hub<T> {
    waiters: Mutex<HashMap<Slot<T>, Vec<Weak<Waiter>>>>,
}

impl<T> Default for Hub<T> {
    fn default() -> Self {
        Self {
            waiters: Mutex::new(HashMap::new()),
        }
    }
}

impl<T: Copy + Ord + Hash> Hub<T> {
    fn register(&self, slots: &BTreeSet<Slot<T>>, waiter: &Arc<Waiter>) {
        let mut map = lock(&self.waiters);
        for &slot in slots {
            let list = map.entry(slot).or_default();
            // Drop waiters that went away (timed-out queries) once the list
            // has doubled since the last sweep.
            if list.len() == list.capacity() {
                list.retain(|w| w.strong_count() > 0);
            }
            list.push(Arc::downgrade(waiter));
        }
    }

    /// Wakes everybody waiting on `slots` for a commit at `index`. Call after
    /// publishing the state that changed them. A registered unfired waiter
    /// has an index at most the store's (`Shared::watch` fires any other at
    /// once), so one whose index is already `index` or later registered
    /// after the publish and has seen the change: it stays registered, and a
    /// wakeup always means a change.
    pub(crate) fn fire(&self, slots: &BTreeSet<Slot<T>>, index: u64) {
        let mut fired = Vec::new();
        {
            let mut map = lock(&self.waiters);
            for slot in slots {
                let Some(list) = map.get_mut(slot) else {
                    continue;
                };
                list.retain(|w| match w.upgrade() {
                    Some(w) if w.index < index => {
                        fired.push(w);
                        false
                    }
                    Some(_) => true,
                    None => false,
                });
                if list.is_empty() {
                    map.remove(slot);
                }
            }
        }
        for w in fired {
            w.fire();
        }
    }

    /// Wakes every waiter (after an install replaced the whole state).
    pub(crate) fn fire_all(&self) {
        let all: Vec<Weak<Waiter>> = lock(&self.waiters).drain().flat_map(|(_, v)| v).collect();
        for w in all.iter().filter_map(Weak::upgrade) {
            w.fire();
        }
    }

    /// Registered waiters, including ones that went away and are not swept
    /// yet.
    pub(crate) fn registered(&self) -> usize {
        lock(&self.waiters).values().map(Vec::len).sum()
    }
}

/// A future that completes when a watched table or key changes after the
/// index it was created with. It has no timeout of its own: wrap it in the
/// runtime's timer.
#[derive(Debug)]
#[must_use = "a watch does nothing unless awaited"]
pub struct Watch {
    waiter: Arc<Waiter>,
}

impl Watch {
    /// Registers `set` with `hub`. The caller must then check the latest
    /// state and call [`Watch::fire`] if it already has a change after
    /// `index`: register before checking, so no commit falls in between.
    pub(crate) fn new<T: Copy + Ord + Hash>(hub: &Hub<T>, set: &WatchSet<T>, index: u64) -> Self {
        let waiter = Arc::new(Waiter {
            index,
            ..Waiter::default()
        });
        hub.register(&set.slots, &waiter);
        Self { waiter }
    }

    /// Completes the watch.
    pub(crate) fn fire(&self) {
        self.waiter.fire();
    }
}

impl Future for Watch {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        // Store the waker before checking: `fire` sets the flag before it
        // takes the waker under the same lock, so either it finds this waker
        // or this check sees the flag.
        *lock(&self.waiter.waker) = Some(cx.waker().clone());
        if self.waiter.is_fired() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // req: STS-3 (a watch that registers between the publish of a commit and its wakeups has seen
    // the change, and waits for the next one)
    #[test]
    fn a_watch_from_after_the_publish_waits_for_the_next_commit() {
        let hub = Hub::default();
        let mut set = WatchSet::new();
        set.table(0_u8);
        let [before, after, gone] = [4, 5, 5].map(|index| Watch::new(&hub, &set, index));
        // Coverage counts the best instantiation of a generic function, not the sum of all: the
        // other ways through `fire` are here too, a watch given up and a table nobody watches.
        drop(gone);
        set.table(1);
        hub.fire(&set.slots, 5);
        assert!(before.waiter.is_fired());
        assert!(!after.waiter.is_fired());
        assert_eq!(hub.registered(), 1);
        hub.fire(&set.slots, 6);
        assert!(after.waiter.is_fired());
        assert_eq!(hub.registered(), 0);
    }
}
