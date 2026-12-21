//! Generic MVCC in-memory state store (STS-1, STS-3).
//!
//! The engine is generic over the product's data `D` and its table enum `T`.
//! A [`Store`] holds the current [`State`] behind an atomic pointer; a write
//! builds the next state from a cheap clone in a [`Txn`] and publishes it on
//! [`Txn::commit`]. Blocking queries wait on a [`WatchSet`] through a
//! [`Reader`].
//!
//! # Migrating from 0.4
//!
//! Watch keys are typed by the table enum: implement [`Tables`] for it with
//! the product's watch key type,
//!
//! ```text
//! impl kiyome_state::Tables for Table {
//!     type Key = WatchKey;
//! }
//! ```
//!
//! and [`WatchSet::key`], [`Txn::touch_key`] and [`State::key_index`]
//! accept only `&WatchKey`. Calls that pass `&WatchKey` stay as they are; a
//! call on a `WatchSet` whose type is inferred only later may need it spelled
//! out (`WatchSet::<Table>::new()`) for a reference to coerce. A product's
//! own "highest index of these tables" and "index of this key's bucket"
//! helpers can give way to [`State::max_index`] and [`State::key_index`].

mod store;
mod watch;

pub use store::{Error, Reader, Snapshot, State, Store, Txn};
pub use watch::{KEY_BUCKETS, Tables, Watch, WatchSet, bucket};
