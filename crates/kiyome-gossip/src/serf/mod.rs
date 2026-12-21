//! Serf: the layer above memberlist (gossip.md §12–§13). Sans-I/O like the core.

mod clock;
mod config;
mod delegate;
mod messages;
mod state;
mod tags;

pub use clock::LamportClock;
pub use config::{SerfConfig, SerfConfigError, SerfLimits, SerfTimings};
pub use delegate::SerfDelegate;
pub use messages::*;
pub use state::{
    MemberStatus, Serf, SerfError, SerfEvent, SerfMember, StateMerge, UserEventInfo,
    begin_state_merge,
};
pub use tags::{TagsError, decode_tags, encode_tags};
