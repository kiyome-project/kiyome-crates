//! Serf: the layer above memberlist (gossip.md §12–§13). Sans-I/O like the core.

mod clock;
mod config;
mod delegate;
mod keys;
mod messages;
mod snapshot;
mod state;
mod tags;

pub use clock::LamportClock;
pub use config::{SerfConfig, SerfConfigError, SerfLimits, SerfTimings};
pub use delegate::{MergeCheck, SerfDelegate};
pub use keys::{KEY_REQUEST, KEY_RESPONSE, KeyOp, KeyReply, KeyReport};
pub(crate) use keys::{MAX_KEYS, NO_KEYS};
pub use messages::*;
pub use snapshot::{Replay, Snapshot, SnapshotRecord, format_record, parse_line};
pub use state::{
    MemberStatus, QueryId, QueryParams, QueryReply, QueryRequest, Serf, SerfAction, SerfError,
    SerfEvent, SerfMember, StateMerge, UserEventInfo, begin_state_merge, default_query_timeout,
};
pub use tags::{TagsError, decode_tags, encode_tags};
