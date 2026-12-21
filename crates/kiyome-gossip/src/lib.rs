//! Gossip membership: the memberlist wire, failure detection and dissemination
//! (unsu `docs/protocol/gossip.md`).
//!
//! The product passes every product value (node name, timings, tags, label, keys); this crate
//! holds no product constant. [`Limits`] defaults to the library limits of §8.7,
//! which both products share.

pub mod awareness;
pub mod frame;
pub mod keyring;
pub mod limits;
pub mod lzw;
pub mod members;
pub mod queue;
pub mod suspicion;
pub mod wire;

pub use limits::Limits;
pub use wire::{Msg, Vsn, WireError};
