//! Generic MVCC in-memory state store (STS-1, STS-3).
//!
//! The engine is generic over the product's data `D` and its table enum `T`.
//! A [`Store`] holds the current [`State`] behind an atomic pointer; a write
//! builds the next state from a cheap clone in a [`Txn`] and publishes it on
//! [`Txn::commit`]. Blocking queries wait on a [`WatchSet`] through a
//! [`Reader`].

mod store;
mod watch;

pub use store::{Error, Reader, Snapshot, State, Store, Txn};
pub use watch::{KEY_BUCKETS, Watch, WatchSet, bucket};
