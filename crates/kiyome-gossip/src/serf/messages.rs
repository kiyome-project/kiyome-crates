//! Serf messages: one type byte, then a msgpack map (gossip.md §12.2), carried in memberlist
//! `user` messages and the push/pull user state (§12.1).
//!
//! Every field is always written, keys in alphabetical order (§12.5). Integers take
//! `kiyome-codec`'s default rule for the Go type of §12.2 and §13.7 (rulings M4b-Q71,
//! M4b-Q90); readers accept every width. Byte fields are written old-spec raw, and an empty
//! `Payload` or `Filters` as nil (ruling M4b-Q61). Decoding is lenient as for memberlist
//! (rulings M4b-Q18, M4b-Q19, M4b-Q21).

use std::collections::BTreeMap;
use std::fmt;

use kiyome_codec::Options;
use serde::{Deserialize, Serialize};

use super::config::SerfLimits;
use crate::wire::raw;

/// leave intent (gossip.md §12.2).
pub const LEAVE: u8 = 0; // gossip.md §12.2
/// join intent.
pub const JOIN: u8 = 1; // gossip.md §12.2
/// push/pull user state (§12.4).
pub const PUSH_PULL: u8 = 2; // gossip.md §12.2
/// user event.
pub const USER_EVENT: u8 = 3; // gossip.md §12.2
/// query.
pub const QUERY: u8 = 4; // gossip.md §12.2
/// query response.
pub const QUERY_RESPONSE: u8 = 5; // gossip.md §12.2
/// conflict response: the first byte of a `_serf_conflict` response payload, not a message.
pub const CONFLICT_RESPONSE: u8 = 6; // gossip.md §12.2
/// relay.
pub const RELAY: u8 = 9; // gossip.md §12.2

/// Query flag: ask for an ack.
pub const QUERY_FLAG_ACK: u32 = 1; // gossip.md §12.2
/// Query flag: do not rebroadcast.
pub const QUERY_FLAG_NO_BROADCAST: u32 = 2; // gossip.md §12.2

/// Bytes that `Debug` shows only the length of: a keyring query and its answer hold keys.
pub(crate) struct Hidden<'a>(pub(crate) &'a [u8]);

impl fmt::Debug for Hidden<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} bytes>", self.0.len())
    }
}

/// ruling: M4b-Q97 — nil in a list or map field decodes as empty; encoding writes `90`/`80`.
fn nil_as_empty<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

/// `Filters`: nil when empty (gossip.md §12.2 obs, ruling M4b-Q61), else an array of raw
/// byte strings; nil elements read as empty (ruling M4b-Q21).
mod filters {
    use serde::{Deserialize, Deserializer, Serializer};
    use serde_bytes::{ByteBuf, Bytes};

    pub(super) fn serialize<S: Serializer>(f: &[Vec<u8>], s: S) -> Result<S::Ok, S::Error> {
        if f.is_empty() {
            s.serialize_none()
        } else {
            s.collect_seq(f.iter().map(|b| Bytes::new(b)))
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Vec<u8>>, D::Error> {
        Ok(Option::<Vec<Option<ByteBuf>>>::deserialize(d)?
            .unwrap_or_default()
            .into_iter()
            .map(|b| b.map(ByteBuf::into_vec).unwrap_or_default())
            .collect())
    }
}

/// leave (gossip.md §12.2, §13.3).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct LeaveIntent {
    /// Member clock time.
    #[serde(rename = "LTime")]
    pub ltime: u64,
    /// The leaving node.
    pub node: String,
    /// Erase the member from the table.
    pub prune: bool,
}

/// join (gossip.md §12.2, §13.3).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct JoinIntent {
    /// Member clock time.
    #[serde(rename = "LTime")]
    pub ltime: u64,
    /// The joining node.
    pub node: String,
}

/// userEvent (gossip.md §12.2, §13.4).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct UserEvent {
    /// Event clock time.
    #[serde(rename = "LTime")]
    pub ltime: u64,
    /// Event name.
    pub name: String,
    /// Event payload.
    #[serde(
        serialize_with = "raw::nil_if_empty",
        deserialize_with = "raw::deserialize"
    )]
    pub payload: Vec<u8>,
    /// May be coalesced.
    #[serde(rename = "CC")]
    pub cc: bool,
}

/// query (gossip.md §12.2, §13.5).
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct Query {
    /// Query clock time.
    #[serde(rename = "LTime")]
    pub ltime: u64,
    /// Random non-negative 31-bit id.
    #[serde(rename = "ID")]
    pub id: u32,
    /// The sender's address, where responses go.
    #[serde(with = "raw")]
    pub addr: Vec<u8>,
    /// The sender's port.
    pub port: u16,
    /// The sender's node name.
    pub source_node: String,
    /// Encoded [`Filter`]s, all of which must match.
    #[serde(with = "filters")]
    pub filters: Vec<Vec<u8>>,
    /// [`QUERY_FLAG_ACK`] and [`QUERY_FLAG_NO_BROADCAST`].
    pub flags: u32,
    /// Number of members each response is relayed through.
    pub relay_factor: u8,
    /// Go duration, nanoseconds.
    pub timeout: i64,
    /// Query name.
    pub name: String,
    /// Query payload.
    #[serde(
        serialize_with = "raw::nil_if_empty",
        deserialize_with = "raw::deserialize"
    )]
    pub payload: Vec<u8>,
}

/// Without the payload, which can hold a gossip key.
impl fmt::Debug for Query {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Query")
            .field("ltime", &self.ltime)
            .field("id", &self.id)
            .field("addr", &self.addr)
            .field("port", &self.port)
            .field("source_node", &self.source_node)
            .field("filters", &self.filters)
            .field("flags", &self.flags)
            .field("relay_factor", &self.relay_factor)
            .field("timeout", &self.timeout)
            .field("name", &self.name)
            .field("payload", &Hidden(&self.payload))
            .finish()
    }
}

/// queryResponse (gossip.md §12.2, §13.5). An ack has [`QUERY_FLAG_ACK`] and no payload.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct QueryResponse {
    /// The query's `LTime`.
    #[serde(rename = "LTime")]
    pub ltime: u64,
    /// The query's `ID`.
    #[serde(rename = "ID")]
    pub id: u32,
    /// The responding node.
    pub from: String,
    /// [`QUERY_FLAG_ACK`] for an ack.
    pub flags: u32,
    /// Response payload.
    #[serde(
        serialize_with = "raw::nil_if_empty",
        deserialize_with = "raw::deserialize"
    )]
    pub payload: Vec<u8>,
}

/// Without the payload, which can hold a gossip key.
impl fmt::Debug for QueryResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueryResponse")
            .field("ltime", &self.ltime)
            .field("id", &self.id)
            .field("from", &self.from)
            .field("flags", &self.flags)
            .field("payload", &Hidden(&self.payload))
            .finish()
    }
}

/// The `DestAddr` of a relay (gossip.md §12.2).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct RelayAddr {
    /// IP, 4 or 16 bytes.
    #[serde(rename = "IP", with = "raw")]
    pub ip: Vec<u8>,
    /// Port (Go `int`).
    pub port: i64,
    /// IPv6 zone.
    pub zone: String,
}

/// The header of a relay; the wrapped message follows it (gossip.md §12.2, §12.5).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct RelayHeader {
    /// Where the relay target forwards the message.
    pub dest_addr: RelayAddr,
    /// The destination's node name.
    pub dest_name: String,
}

/// One event of an [`EventSlot`] (gossip.md §12.4).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct EventEntry {
    /// Event name.
    pub name: String,
    /// Event payload.
    #[serde(
        serialize_with = "raw::nil_if_empty",
        deserialize_with = "raw::deserialize"
    )]
    pub payload: Vec<u8>,
}

/// The events of one event time (gossip.md §12.4).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct EventSlot {
    /// Event clock time.
    #[serde(rename = "LTime")]
    pub ltime: u64,
    /// Its events.
    #[serde(deserialize_with = "nil_as_empty")]
    pub events: Vec<EventEntry>,
}

/// pushPull: the Serf push/pull user state (gossip.md §12.2, §12.4).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct SerfPushPull {
    /// Member clock.
    #[serde(rename = "LTime")]
    pub ltime: u64,
    /// Status time of every known member.
    #[serde(rename = "StatusLTimes", deserialize_with = "nil_as_empty")]
    pub status_ltimes: BTreeMap<String, u64>,
    /// Members in the left state.
    #[serde(deserialize_with = "nil_as_empty")]
    pub left_members: Vec<String>,
    /// Event clock.
    #[serde(rename = "EventLTime")]
    pub event_ltime: u64,
    /// The event buffer, one slot per event time modulo its length; `None` is nil.
    #[serde(deserialize_with = "nil_as_empty")]
    pub events: Vec<Option<EventSlot>>,
    /// Query clock.
    #[serde(rename = "QueryLTime")]
    pub query_ltime: u64,
}

/// A member as a `_serf_conflict` response carries it, after [`CONFLICT_RESPONSE`]
/// (gossip.md §13.7; widths per ruling M4b-Q90).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct MemberRecord {
    /// Node name.
    pub name: String,
    /// Address.
    #[serde(with = "raw")]
    pub addr: Vec<u8>,
    /// Port.
    pub port: u16,
    /// Tags.
    #[serde(deserialize_with = "nil_as_empty")]
    pub tags: BTreeMap<String, String>,
    /// Status (gossip.md §13.1).
    pub status: i64,
    /// memberlist protocol min.
    pub protocol_min: u8,
    /// memberlist protocol max.
    pub protocol_max: u8,
    /// memberlist protocol current.
    pub protocol_cur: u8,
    /// Serf protocol min.
    pub delegate_min: u8,
    /// Serf protocol max.
    pub delegate_max: u8,
    /// Serf protocol current.
    pub delegate_cur: u8,
}

/// A `_serf_conflict` response payload: `[6]` + the record, or msgpack nil when the node is
/// unknown (gossip.md §13.7).
#[must_use]
pub fn encode_conflict_response(record: Option<&MemberRecord>) -> Vec<u8> {
    let mut out = vec![CONFLICT_RESPONSE];
    // shortcut: as in `encode_serf`, the codec fails only over 4 GiB.
    out.extend(kiyome_codec::to_vec(&record).unwrap_or_default());
    out
}

/// Reads a `_serf_conflict` response payload (gossip.md §13.7): `Some(None)` for nil, `None`
/// when it is not `[6]` + a record or nil. The decode budget is `2 · len` (ruling M4b-Q93).
#[must_use]
pub fn decode_conflict_response(buf: &[u8]) -> Option<Option<MemberRecord>> {
    match buf.split_first() {
        // Trailing bytes after the record or nil are ignored, as for every body (M4b-Q18).
        Some((&CONFLICT_RESPONSE, body)) => partial(body).ok().map(|(r, _)| r),
        _ => None,
    }
}

/// A Serf message (gossip.md §12.2). Conflict responses and key messages are payloads.
#[derive(Clone, PartialEq, Eq)]
pub enum SerfMsg {
    /// leave intent.
    Leave(LeaveIntent),
    /// join intent.
    Join(JoinIntent),
    /// push/pull user state. [`encode_serf`] writes it; only [`decode_state`] reads it
    /// (ruling M4b-Q98).
    PushPull(SerfPushPull),
    /// user event.
    UserEvent(UserEvent),
    /// query.
    Query(Query),
    /// query response.
    QueryResponse(QueryResponse),
    /// relay: the header and the wrapped `[type][msgpack]` message, undecoded.
    Relay(RelayHeader, Vec<u8>),
}

/// Without what a relay wraps, which can hold a gossip key.
impl fmt::Debug for SerfMsg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, body): (_, &dyn fmt::Debug) = match self {
            Self::Leave(b) => ("Leave", b),
            Self::Join(b) => ("Join", b),
            Self::PushPull(b) => ("PushPull", b),
            Self::UserEvent(b) => ("UserEvent", b),
            Self::Query(b) => ("Query", b),
            Self::QueryResponse(b) => ("QueryResponse", b),
            Self::Relay(header, inner) => {
                let mut t = f.debug_tuple("Relay");
                return t.field(header).field(&Hidden(inner)).finish();
            }
        };
        f.debug_tuple(name).field(body).finish()
    }
}

/// A Serf message that could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SerfWireError {
    /// No bytes.
    #[error("empty Serf message")]
    Empty,
    /// A type byte that is not a [`SerfMsg`].
    #[error("unknown Serf message type {0}")]
    UnknownType(u8),
    /// The body did not decode, or exceeded the decode budget.
    #[error("Serf message body: {0}")]
    Decode(#[from] kiyome_codec::Error),
    /// A push/pull state whose `StatusLTimes` plus `LeftMembers` exceed
    /// `SerfLimits::max_state_entries` (ruling M4b-Q75).
    #[error("Serf push/pull state has {len} entries, over {max}")]
    TooManyEntries {
        /// `StatusLTimes` plus `LeftMembers`.
        len: usize,
        /// The limit.
        max: usize,
    },
}

/// Encodes `[type][msgpack]`; a relay is `[9][header][inner]`, with no length (gossip.md
/// §12.5).
#[must_use]
pub fn encode_serf(m: &SerfMsg) -> Vec<u8> {
    let (kind, body) = match m {
        SerfMsg::Leave(b) => (LEAVE, kiyome_codec::to_vec(b)),
        SerfMsg::Join(b) => (JOIN, kiyome_codec::to_vec(b)),
        SerfMsg::PushPull(b) => (PUSH_PULL, kiyome_codec::to_vec(b)),
        SerfMsg::UserEvent(b) => (USER_EVENT, kiyome_codec::to_vec(b)),
        SerfMsg::Query(b) => (QUERY, kiyome_codec::to_vec(b)),
        SerfMsg::QueryResponse(b) => (QUERY_RESPONSE, kiyome_codec::to_vec(b)),
        SerfMsg::Relay(h, inner) => (
            RELAY,
            kiyome_codec::to_vec(h).map(|mut b| {
                b.extend_from_slice(inner);
                b
            }),
        ),
    };
    let mut out = vec![kind];
    // shortcut: the codec fails only on a string or byte slice over 4 GiB, which then
    // encodes as the bare type byte that every receiver rejects; Serf limits keep sends far
    // below.
    out.extend(body.unwrap_or_default());
    out
}

/// Decodes one Serf gossip message. Bytes after the body are ignored (ruling M4b-Q18), except
/// for a relay, whose rest is the wrapped message.
///
/// The decode budget is `2 · len` (ruling M4b-Q93); it bounds elements, not memory. The
/// push/pull user state is not a gossip message (§12.1): [`decode_state`] reads it, with its
/// own budget (ruling M4b-Q98).
///
/// # Errors
/// [`SerfWireError::Empty`] for no bytes, [`SerfWireError::UnknownType`] for a type that is
/// not a gossip [`SerfMsg`] (the push/pull state included) and [`SerfWireError::Decode`] for a
/// body that does not decode or exceeds the budget.
pub fn decode_serf(buf: &[u8]) -> Result<SerfMsg, SerfWireError> {
    let (&kind, body) = buf.split_first().ok_or(SerfWireError::Empty)?;
    Ok(match kind {
        LEAVE => SerfMsg::Leave(partial(body)?.0),
        JOIN => SerfMsg::Join(partial(body)?.0),
        USER_EVENT => SerfMsg::UserEvent(partial(body)?.0),
        QUERY => SerfMsg::Query(partial(body)?.0),
        QUERY_RESPONSE => SerfMsg::QueryResponse(partial(body)?.0),
        RELAY => {
            let (h, used) = partial(body)?;
            SerfMsg::Relay(h, body.get(used..).unwrap_or_default().to_vec())
        }
        other => return Err(SerfWireError::UnknownType(other)),
    })
}

/// Decodes the push/pull user state `[2][msgpack]` (gossip.md §12.4). Bytes after the body
/// are ignored (ruling M4b-Q18).
///
/// ruling: M4b-Q98 — the budget is `min(2·len, U)`, `U = 2·max_state_entries +
/// event_buffer·(4 + 3·slot_entries) + 16` from `limits`, so a state cannot cost more than
/// the configured entries and slots allow, however long it is.
///
/// # Errors
/// [`SerfWireError::Empty`] for no bytes, [`SerfWireError::UnknownType`] for another type and
/// [`SerfWireError::Decode`] for a body that does not decode or exceeds the budget.
pub fn decode_state(buf: &[u8], limits: &SerfLimits) -> Result<SerfPushPull, SerfWireError> {
    let (&kind, body) = buf.split_first().ok_or(SerfWireError::Empty)?;
    if kind != PUSH_PULL {
        return Err(SerfWireError::UnknownType(kind));
    }
    let n = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
    let per_slot = n(limits.slot_entries).saturating_mul(3).saturating_add(4);
    let cap = n(limits.max_state_entries)
        .saturating_mul(2)
        .saturating_add(n(limits.event_buffer).saturating_mul(per_slot))
        .saturating_add(16);
    let mut opts = Options::default();
    opts.max_elements = Some(n(body.len()).saturating_mul(2).min(cap));
    Ok(kiyome_codec::from_slice_partial_with(body, opts)?.0)
}

/// Decodes one value from the front of `buf`, and the bytes it used.
pub(crate) fn partial<'de, T: Deserialize<'de>>(
    buf: &'de [u8],
) -> Result<(T, usize), kiyome_codec::Error> {
    // ruling: M4b-Q93 — Serf bodies nest (tags maps, filter arrays, the 512-slot event
    // buffer, whose empty slots `80` cost two units per byte), so the budget is `2 · len`,
    // which no valid input exceeds; a hostile one is still bounded by its length.
    let mut opts = Options::default();
    opts.max_elements = Some(
        u64::try_from(buf.len())
            .unwrap_or(u64::MAX)
            .saturating_mul(2),
    );
    kiyome_codec::from_slice_partial_with(buf, opts)
}

/// A query filter (gossip.md §12.2, §13.5).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Filter {
    /// Type 0: the local node name must be listed.
    Nodes(Vec<String>),
    /// Type 1: `expr` (a regular expression, unanchored) must match the local value of `tag`.
    Tag {
        /// Tag name.
        tag: String,
        /// Regular expression.
        expr: String,
    },
}

/// The body of a type 1 filter; its keys are written `{Expr, Tag}` (ruling M4b-Q91).
#[derive(Serialize, Deserialize, Default)]
#[serde(default, rename_all = "PascalCase")]
struct TagFilter {
    tag: String,
    expr: String,
}

const FILTER_NODES: u8 = 0; // gossip.md §12.2
const FILTER_TAG: u8 = 1; // gossip.md §12.2

/// Encodes `[filter type][msgpack]` (gossip.md §12.2).
#[must_use]
pub fn encode_filter(f: &Filter) -> Vec<u8> {
    let (kind, body) = match f {
        Filter::Nodes(nodes) => (FILTER_NODES, kiyome_codec::to_vec(nodes)),
        Filter::Tag { tag, expr } => (
            FILTER_TAG,
            kiyome_codec::to_vec(&TagFilter {
                tag: tag.clone(),
                expr: expr.clone(),
            }),
        ),
    };
    let mut out = vec![kind];
    // shortcut: as in `encode_serf`; a bare type byte does not decode as a filter.
    out.extend(body.unwrap_or_default());
    out
}

/// Decodes a filter; `None` for an unknown type or a body that does not decode, which makes
/// the query not apply here (gossip.md §13.5).
#[must_use]
pub fn decode_filter(buf: &[u8]) -> Option<Filter> {
    let (&kind, body) = buf.split_first()?;
    match kind {
        FILTER_NODES => Some(Filter::Nodes(partial(body).ok()?.0)),
        FILTER_TAG => {
            let f: TagFilter = partial(body).ok()?.0;
            Some(Filter::Tag {
                tag: f.tag,
                expr: f.expr,
            })
        }
        _ => None,
    }
}
