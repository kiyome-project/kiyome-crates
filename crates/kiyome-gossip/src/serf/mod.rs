//! Serf: the layer above memberlist (gossip.md §12–§13). Sans-I/O like the core.

mod clock;
mod messages;
mod tags;

pub use clock::LamportClock;
pub use messages::*;
pub use tags::{TagsError, decode_tags, encode_tags};
