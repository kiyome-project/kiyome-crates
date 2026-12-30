//! Consensus integration on openraft (spec 05 §1, ADR-0002, ADR-0003).
//!
//! - [`log_store`]: durable Raft log, vote and commit pointer on redb.
//! - [`durable`]: a log purge that waits for the snapshot covering it.
//! - [`network`]: Raft RPCs over any byte stream ([`network::Connector`]).
//! - `elections`, with the feature `pre-vote`: elections that do not depose a leader with a quorum.
//! - [`kv`]: a reference key-value state machine used by tests and the
//!   Phase 0 consensus spike.
//!
//! Nothing here is Nomad-specific; the replicated state machines (`ronin-fsm`,
//! `unsu-fsm`) and the `kiyome-rpc` transport plug in later.
//!
//! # A voter that lost its log
//!
//! A voter that comes back empty, or without the end of its log, is refilled by its leader, also by
//! one that ran on meanwhile (openraft's feature `loosen-follower-log-revert`; ruling: M4d-Q120).
//! openraft logs a warning through `tracing`, and nothing else tells of the loss: a program without
//! a subscriber does not learn of it. The warning can be missing too. It comes from a leader that
//! saw what the voter held and asks for it again. A leader elected since never saw it, and one that
//! has already purged its log past that point can send its snapshot without asking. With six voters
//! or more, if that voter then dies before its refill and just a majority is left, nothing is
//! committed until a missing voter returns or another leader is elected.
//!
//! That does not make it safe to use a node ID again. The server has forgotten its vote, so it can
//! vote twice in one term. It has also forgotten entries that it had confirmed: they count as
//! stored on it, and if the leader dies before the refill, the others can elect a leader without
//! them. Remove an emptied server from the members, and add it under a new ID.

// openraft's storage traits are async; the redb and in-memory implementations are synchronous.
#![allow(clippy::unused_async_trait_impl)]

pub mod durable;
#[cfg(feature = "pre-vote")]
pub mod elections;
pub mod kv;
pub mod log_store;
pub mod network;

#[cfg(feature = "pre-vote")]
pub use elections::elections;
pub use network::respond;
pub use openraft;
