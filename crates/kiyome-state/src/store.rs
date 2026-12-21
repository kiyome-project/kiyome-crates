//! The store, its readers and write transactions (STS-1, STS-3).

use std::borrow::Borrow;
use std::collections::BTreeSet;
use std::fmt::Debug;
use std::hash::Hash;
use std::ops::Deref;
use std::sync::Arc;

use arc_swap::ArcSwap;
use imbl::OrdMap;

use crate::watch::{Hub, Slot, Tables, Watch, WatchSet, bucket};

/// A state store error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A transaction must move the store forward: Raft applies each index once
    /// and in order.
    #[error("transaction index {index} is not after the store index {current}")]
    IndexNotAfter {
        /// The index the transaction was opened at.
        index: u64,
        /// The store's index.
        current: u64,
    },
    /// Index 0 is the empty store; an install must be at a real Raft index.
    #[error("index 0 cannot be installed")]
    ZeroIndex,
}

/// The state at one Raft index: the product's data `D` plus the index of each
/// table and key bucket.
///
/// Cloning is cheap when `D` is built of persistent maps. Read the data
/// through `Deref<Target = D>`.
#[derive(Debug, Clone)]
pub struct State<D, T: Clone + Ord> {
    index: u64,
    table_index: OrdMap<T, u64>,
    /// Raft index of the last change per watch-key bucket.
    bucket_index: OrdMap<u16, u64>,
    /// Index of the install this state descends from: everything may have
    /// changed at it, so watches treat it as a floor.
    restored_at: u64,
    data: D,
}

impl<D, T: Clone + Ord> Deref for State<D, T> {
    type Target = D;

    fn deref(&self) -> &D {
        &self.data
    }
}

impl<D, T: Copy + Ord> State<D, T> {
    /// The Raft index of the last write applied to this state.
    #[must_use]
    pub fn index(&self) -> u64 {
        self.index
    }

    /// The Raft index of the last change to `table` (0 if never written).
    #[must_use]
    pub fn table_index(&self, table: T) -> u64 {
        self.table_index.get(&table).copied().unwrap_or(0)
    }

    /// The highest index of `tables` (0 if none was written): the index a
    /// read over them reports. Takes tables or references to them.
    /// Deliberately raw, like [`table_index`](Self::table_index): a table
    /// never written reads 0, and unlike [`key_index`](Self::key_index) it
    /// is not floored at [`restored_at`](Self::restored_at), as an install
    /// restores each table's real index.
    #[must_use]
    pub fn max_index(&self, tables: impl IntoIterator<Item = impl Borrow<T>>) -> u64 {
        tables
            .into_iter()
            .map(|t| self.table_index(*t.borrow()))
            .max()
            .unwrap_or(0)
    }

    /// The Raft index of the last change to `key`'s bucket, or of the install
    /// this state descends from if that is later (0 if neither). Never lower
    /// than the key's real last change; may be higher, as keys share
    /// buckets.
    #[must_use]
    pub fn key_index(&self, key: &T::Key) -> u64
    where
        T: Tables,
    {
        Slot::<T>::Bucket(bucket(key)).index(self)
    }

    /// The index of the install this state descends from (0 if none).
    #[must_use]
    pub fn restored_at(&self) -> u64 {
        self.restored_at
    }

    /// Every table that has an index, with it, in table order.
    pub fn table_indexes(&self) -> impl Iterator<Item = (T, u64)> + '_ {
        self.table_index.iter().map(|(t, i)| (*t, *i))
    }

    pub(crate) fn bucket_index(&self, bucket: u16) -> u64 {
        self.bucket_index.get(&bucket).copied().unwrap_or(0)
    }
}

/// A consistent, immutable view of the state at one Raft index.
///
/// Taking a snapshot is a single atomic load; it never blocks the writer or
/// other readers, and later writes never change it.
#[derive(Debug, Clone)]
pub struct Snapshot<D, T: Clone + Ord>(Arc<State<D, T>>);

impl<D, T: Clone + Ord> Deref for Snapshot<D, T> {
    type Target = State<D, T>;

    fn deref(&self) -> &State<D, T> {
        &self.0
    }
}

/// What the store and its readers share.
#[derive(Debug)]
struct Shared<D, T: Clone + Ord> {
    root: ArcSwap<State<D, T>>,
    hub: Hub<T>,
}

impl<D, T: Copy + Ord + Hash> Shared<D, T> {
    fn snapshot(&self) -> Snapshot<D, T> {
        Snapshot(self.root.load_full())
    }

    fn watch(&self, set: &WatchSet<T>, index: u64) -> Watch {
        // Register first, then load: a commit publishes before it fires.
        let watch = Watch::new(&self.hub, set, index);
        let state = self.root.load();
        // An index above the store's can only come from before a backwards
        // install: the caller's view is gone, so it must re-run.
        if index > state.index || set.changed_after(&state, index) {
            watch.fire();
        }
        watch
    }
}

/// The state store: one writer and any number of [`Reader`]s.
///
/// The store is not `Clone`, and [`txn`](Self::txn) takes `&mut self`, so
/// there is exactly one writer.
#[derive(Debug)]
pub struct Store<D, T: Clone + Ord> {
    shared: Arc<Shared<D, T>>,
}

/// A cloneable read handle on a [`Store`].
#[derive(Debug, Clone)]
pub struct Reader<D, T: Clone + Ord> {
    shared: Arc<Shared<D, T>>,
}

impl<D, T> Reader<D, T>
where
    D: Clone + Send + Sync + 'static,
    T: Copy + Ord + Hash + Debug + Send + Sync + 'static,
{
    /// The latest committed state.
    #[must_use]
    pub fn snapshot(&self) -> Snapshot<D, T> {
        self.shared.snapshot()
    }

    /// Waits until a table or key in `set` changes after Raft index `index`
    /// (normally the index of the snapshot the query ran on). Completes at
    /// once if that already happened. May complete spuriously; re-run the
    /// query and compare its index. Pass the index of the snapshot the query
    /// ran on, never the client's `?index=`; an index above the store's fires
    /// at once.
    pub fn watch(&self, set: &WatchSet<T>, index: u64) -> Watch {
        self.shared.watch(set, index)
    }

    /// Registrations of pending watches, one per watched table or key
    /// bucket, for metrics. Watches dropped without a change (timed-out
    /// queries) count until their slot is swept or changes.
    #[must_use]
    pub fn watch_registrations(&self) -> usize {
        self.shared.hub.registered()
    }
}

impl<D, T> Default for Store<D, T>
where
    D: Default + Clone + Send + Sync + 'static,
    T: Copy + Ord + Hash + Debug + Send + Sync + 'static,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<D, T> Store<D, T>
where
    D: Clone + Send + Sync + 'static,
    T: Copy + Ord + Hash + Debug + Send + Sync + 'static,
{
    /// An empty store at index 0.
    #[must_use]
    pub fn new() -> Self
    where
        D: Default,
    {
        let state = State {
            index: 0,
            table_index: OrdMap::new(),
            bucket_index: OrdMap::new(),
            restored_at: 0,
            data: D::default(),
        };
        Self {
            shared: Arc::new(Shared {
                root: ArcSwap::from_pointee(state),
                hub: Hub::default(),
            }),
        }
    }

    /// The latest committed state.
    #[must_use]
    pub fn snapshot(&self) -> Snapshot<D, T> {
        self.shared.snapshot()
    }

    /// A read handle that sees every later commit.
    #[must_use]
    pub fn reader(&self) -> Reader<D, T> {
        Reader {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Replaces the whole state with `data` at Raft index `index` and wakes
    /// every watch. Exactly the tables in `table_index` get an index; any
    /// other reads 0. The index may be lower than the store's current one.
    ///
    /// # Errors
    /// [`Error::ZeroIndex`] for index 0; the store is then unchanged.
    pub fn install(
        &mut self,
        index: u64,
        data: D,
        table_index: impl IntoIterator<Item = (T, u64)>,
    ) -> Result<Snapshot<D, T>, Error> {
        if index == 0 {
            return Err(Error::ZeroIndex);
        }
        let state = Arc::new(State {
            index,
            table_index: table_index.into_iter().collect(),
            bucket_index: OrdMap::new(),
            restored_at: index,
            data,
        });
        // Publish first: a woken query must find the change.
        self.shared.root.store(Arc::clone(&state));
        self.shared.hub.fire_all();
        Ok(Snapshot(state))
    }

    /// Opens a write transaction for the Raft entry at `index`.
    ///
    /// Nothing is visible to readers until [`Txn::commit`]; dropping the
    /// transaction discards its writes and wakes nobody.
    ///
    /// # Errors
    /// [`Error::IndexNotAfter`] if `index` is not greater than the store's
    /// current index.
    pub fn txn(&mut self, index: u64) -> Result<Txn<'_, D, T>, Error> {
        let state = State::clone(&self.shared.root.load());
        if index <= state.index {
            return Err(Error::IndexNotAfter {
                index,
                current: state.index,
            });
        }
        Ok(Txn {
            store: self,
            state,
            index,
            touched: BTreeSet::new(),
        })
    }

    /// Opens a write transaction at the store's current index + 1: the
    /// next entry of a log that only this store's owner writes.
    pub fn next_txn(&mut self) -> Txn<'_, D, T> {
        let state = State::clone(&self.shared.root.load());
        let index = state.index + 1;
        Txn {
            store: self,
            state,
            index,
            touched: BTreeSet::new(),
        }
    }
}

/// A write transaction at one Raft index.
///
/// The product writes through [`data_mut`](Self::data_mut) and marks what
/// changed with [`touch`](Self::touch) and [`touch_key`](Self::touch_key),
/// which set the index of the table or key bucket to the transaction's.
#[derive(Debug)]
pub struct Txn<'a, D, T: Clone + Ord> {
    store: &'a mut Store<D, T>,
    state: State<D, T>,
    index: u64,
    touched: BTreeSet<Slot<T>>,
}

impl<D, T> Txn<'_, D, T>
where
    D: Clone + Send + Sync + 'static,
    T: Copy + Ord + Hash + Debug + Send + Sync + 'static,
{
    /// The Raft index this transaction writes at.
    #[must_use]
    pub fn index(&self) -> u64 {
        self.index
    }

    /// The state including this transaction's writes so far.
    #[must_use]
    pub fn state(&self) -> &State<D, T> {
        &self.state
    }

    /// The data, to write.
    pub fn data_mut(&mut self) -> &mut D {
        &mut self.state.data
    }

    /// Moves `table`'s index to the transaction's index and wakes its
    /// watchers on commit.
    pub fn touch(&mut self, table: T) {
        self.set_table_index(table, self.index);
    }

    /// Moves the index of `key`'s bucket to the transaction's index and wakes
    /// its watchers on commit.
    pub fn touch_key(&mut self, key: &T::Key)
    where
        T: Tables,
    {
        let b = bucket(key);
        self.state.bucket_index.insert(b, self.index);
        self.touched.insert(Slot::Bucket(b));
    }

    /// Sets a table's index directly, for restoring a snapshot's index
    /// records, and wakes its watchers on commit.
    pub fn set_table_index(&mut self, table: T, index: u64) {
        self.state.table_index.insert(table, index);
        self.touched.insert(Slot::Table(table));
    }

    /// Publishes the writes to all readers, wakes the watches on what changed
    /// and returns the new state.
    #[allow(
        clippy::must_use_candidate,
        reason = "the writer commits for the side effect; the snapshot is a convenience"
    )]
    pub fn commit(mut self) -> Snapshot<D, T> {
        self.state.index = self.index;
        let state = Arc::new(self.state);
        let shared = &self.store.shared;
        // Publish first: a woken query must find the change (STS-3).
        shared.root.store(Arc::clone(&state));
        shared.hub.fire(&self.touched, self.index);
        Snapshot(state)
    }
}
