//! Consensus integration on openraft (spec 05 §1, ADR-0002, ADR-0003).
//!
//! - [`log_store`]: durable Raft log, vote and commit pointer on redb.
//! - [`durable`]: a log purge that waits for the snapshot covering it.
//! - [`network`]: Raft RPCs over any byte stream ([`network::Connector`]).
//! - [`kv`]: a reference key-value state machine used by tests and the
//!   Phase 0 consensus spike.
//!
//! Nothing here is Nomad-specific; the replicated state machines (`ronin-fsm`,
//! `unsu-fsm`) and the `kiyome-rpc` transport plug in later.

// openraft's storage traits are async; the redb and in-memory implementations are synchronous.
#![allow(clippy::unused_async_trait_impl)]

pub mod durable;
pub mod kv;
pub mod log_store;
pub mod network;

pub use network::respond;
pub use openraft;
