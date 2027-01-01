//! memberlist messages: one type byte, then a msgpack map (`gossip.md` §8.1).
//!
//! Structs are maps keyed by field name in alphabetical order, as `kiyome_codec` writes them.
//! Go `int` fields are `i64`, so they take the signed forms §8.1 observed (656 is `d1 02 90`);
//! byte slices are old-spec raw. `omitempty` fields are `Option` and left out when `None`.
//! Every decode of received bytes has a budget of one unit per input byte
//! (`kiyome_codec::Options::max_elements`), so a length header cannot make it allocate more
//! than the input holds.
//!
//! Decoding is lenient where that costs no safety (rulings M4b-Q18 to M4b-Q21): bytes after
//! the body are ignored, a missing field is zero and a nil byte field is empty. An `alive` is
//! held to what Consul checks (§8.8): a `Vsn` of at least six bytes (M4b-Q20) and an `Addr` of
//! 4 or 16 (M4b-Q22).

use std::fmt;

use kiyome_codec::Options;
use serde::{Deserialize, Serialize};

use crate::serf::Hidden;

/// ping (gossip.md §8.1).
pub const PING: u8 = 0; // gossip.md §8.1
/// indirectPing.
pub const INDIRECT_PING: u8 = 1; // gossip.md §8.1
/// ackResp.
pub const ACK_RESP: u8 = 2; // gossip.md §8.1
/// suspect.
pub const SUSPECT: u8 = 3; // gossip.md §8.1
/// alive.
pub const ALIVE: u8 = 4; // gossip.md §8.1
/// dead.
pub const DEAD: u8 = 5; // gossip.md §8.1
/// pushPull (stream only, §10.10).
pub const PUSH_PULL: u8 = 6; // gossip.md §8.1
/// compound (framing, §8.2).
pub const COMPOUND: u8 = 7; // gossip.md §8.1
/// user (the delegate's payload).
pub const USER: u8 = 8; // gossip.md §8.1
/// compress (framing, §8.4).
pub const COMPRESS: u8 = 9; // gossip.md §8.1
/// encrypt (stream framing, §8.5).
pub const ENCRYPT: u8 = 10; // gossip.md §8.1
/// nackResp.
pub const NACK_RESP: u8 = 11; // gossip.md §8.1
/// hasCrc (packet prefix, §8.3).
pub const HAS_CRC: u8 = 12; // gossip.md §8.1
/// err (stream reply to a request that could not be read).
pub const ERR: u8 = 13; // gossip.md §8.1
/// hasLabel (label prefix, §8.3).
pub const HAS_LABEL: u8 = 244; // gossip.md §8.1

/// The six version bytes: memberlist protocol min, max and current, then the delegate's
/// min, max and current (gossip.md §8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Vsn(pub [u8; 6]);

impl Serialize for Vsn {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for Vsn {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        // ruling: M4b-Q20 (revised, gossip.md §8.8) — bytes past six are ignored. A short
        // `Vsn` is padded with zeros here; `decode` and the push/pull decode check the raw
        // length first and drop the alive or node entry (`RawLengths`).
        Ok(Vsn::padded(&raw::deserialize(d)?))
    }
}

/// Byte fields: written old-spec raw, read from raw, bin or nil.
pub(crate) mod raw {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(bytes)
    }

    // ruling: M4b-Q61 — an empty value is written as nil `c0`, as the reference writes an
    // empty ack `Payload` (gossip.md §10.3 obs). It is the only empty byte field in the
    // Consul-written captures, so the other byte fields keep `serialize`.
    pub fn nil_if_empty<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        if bytes.is_empty() {
            s.serialize_none()
        } else {
            s.serialize_bytes(bytes)
        }
    }

    // ruling: M4b-Q21 — msgpack nil decodes as an empty byte field (`Meta`, `Addr`,
    // `Payload`, `Target`, `Buf`, `Vsn`) — interop risk: none known; gossip.md does not say
    // whether the reference writes nil for an empty slice, and rejecting it would drop the
    // whole message.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        Ok(Option::<serde_bytes::ByteBuf>::deserialize(d)?
            .map(serde_bytes::ByteBuf::into_vec)
            .unwrap_or_default())
    }
}

impl Vsn {
    /// The first six bytes of `bytes`, padded with zeros (ruling M4b-Q20).
    fn padded(bytes: &[u8]) -> Self {
        let mut vsn = [0; 6];
        for (to, from) in vsn.iter_mut().zip(bytes) {
            *to = *from;
        }
        Vsn(vsn)
    }

    /// False when the memberlist protocol min or max is 0 or min is above max; such an
    /// `alive` is dropped (gossip.md §10.6).
    #[must_use]
    pub fn valid(&self) -> bool {
        let [min, max, ..] = self.0;
        min != 0 && max != 0 && min <= max
    }
}

/// Member list `State` values (gossip.md §8.1).
///
/// Deliberately exhaustive: the wire value set of §8.1 (ruling M4b-Q95).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberState {
    /// 0.
    Alive = 0,
    /// 1.
    Suspect = 1,
    /// 2.
    Dead = 2,
    /// 3.
    Left = 3,
}

/// ping (gossip.md §8.1).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct Ping {
    /// Sequence number, echoed by the ack.
    pub seq_no: u32,
    /// The node the sender means to reach.
    pub node: String,
    /// Address to answer to (omitempty).
    #[serde(skip_serializing_if = "Option::is_none", with = "serde_bytes")]
    pub source_addr: Option<Vec<u8>>,
    /// Port to answer to (omitempty).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_port: Option<u16>,
    /// The sender's node name (omitempty).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_node: Option<String>,
}

/// indirectPing (gossip.md §8.1).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct IndirectPing {
    /// Sequence number.
    pub seq_no: u32,
    /// Target address.
    #[serde(with = "raw")]
    pub target: Vec<u8>,
    /// Target port.
    pub port: u16,
    /// Target node name.
    pub node: String,
    /// Whether the relay answers with a nack when the target does not.
    pub nack: bool,
    /// Address to answer to (omitempty).
    #[serde(skip_serializing_if = "Option::is_none", with = "serde_bytes")]
    pub source_addr: Option<Vec<u8>>,
    /// Port to answer to (omitempty).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_port: Option<u16>,
    /// The sender's node name (omitempty).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_node: Option<String>,
}

/// ackResp (gossip.md §8.1).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct Ack {
    /// The ping's sequence number.
    pub seq_no: u32,
    /// The delegate's payload (a coordinate on UDP, §15.3; empty on a stream, §8.6).
    #[serde(
        serialize_with = "raw::nil_if_empty",
        deserialize_with = "raw::deserialize"
    )]
    pub payload: Vec<u8>,
}

/// nackResp (gossip.md §8.1).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct Nack {
    /// The indirect ping's sequence number.
    pub seq_no: u32,
}

/// suspect (gossip.md §8.1).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct Suspect {
    /// The member's incarnation.
    pub incarnation: u32,
    /// The suspected member.
    pub node: String,
    /// The suspecting member.
    pub from: String,
}

/// alive (gossip.md §8.1).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct Alive {
    /// The member's incarnation.
    pub incarnation: u32,
    /// The member.
    pub node: String,
    /// Its address, 4 or 16 bytes.
    #[serde(with = "raw")]
    pub addr: Vec<u8>,
    /// Its port; 0 means the receiver's own bind port (§8.1).
    pub port: u16,
    /// Its meta (the delegate's tags).
    #[serde(with = "raw")]
    pub meta: Vec<u8>,
    /// Its version bytes.
    pub vsn: Vsn,
}

/// dead (gossip.md §8.1). `from == node` announces that the node left.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct Dead {
    /// The member's incarnation.
    pub incarnation: u32,
    /// The member.
    pub node: String,
    /// The member that declares it dead.
    pub from: String,
}

/// compress (gossip.md §8.1, §8.4): framing, not a [`Msg`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct Compress {
    /// 0 is LZW; anything else is dropped.
    pub algo: u8,
    /// The compressed message.
    #[serde(with = "raw")]
    pub buf: Vec<u8>,
}

/// err (gossip.md §8.1, §8.6).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct ErrResp {
    /// The error text.
    pub error: String,
}

/// The header of a `user` message on a stream; that many raw bytes follow (gossip.md §8.1,
/// §8.6).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct UserMsgHeader {
    /// Length of the user message (Go `int`).
    pub user_msg_len: i64,
}

/// The push/pull header; `nodes` [`PushNodeState`]s and `user_state_len` raw bytes follow
/// (gossip.md §10.10).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct PushPullHeader {
    /// Whether this exchange is a join.
    pub join: bool,
    /// Number of node states that follow (Go `int`).
    pub nodes: i64,
    /// Length of the delegate's state after the nodes (Go `int`).
    pub user_state_len: i64,
}

/// One node of a push/pull (gossip.md §10.10).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct PushNodeState {
    /// Address, 4 or 16 bytes.
    #[serde(with = "raw")]
    pub addr: Vec<u8>,
    /// Incarnation.
    pub incarnation: u32,
    /// Meta (the delegate's tags).
    #[serde(with = "raw")]
    pub meta: Vec<u8>,
    /// Node name.
    pub name: String,
    /// Port; 0 means the receiver's own bind port (§8.1).
    pub port: u16,
    /// A [`MemberState`] value (Go `int`).
    pub state: i64,
    /// Version bytes.
    pub vsn: Vsn,
}

/// A message that is dispatched on its own (gossip.md §8.2 step 4). Compound and compress
/// are framing; push/pull and the stream `user` form are stream messages.
#[derive(Clone, PartialEq, Eq)]
pub enum Msg {
    /// ping.
    Ping(Ping),
    /// indirectPing.
    IndirectPing(IndirectPing),
    /// ackResp.
    Ack(Ack),
    /// nackResp.
    Nack(Nack),
    /// suspect.
    Suspect(Suspect),
    /// alive.
    Alive(Alive),
    /// dead.
    Dead(Dead),
    /// user in a packet: the delegate's message follows the type byte directly (§8.1).
    User(Vec<u8>),
    /// err.
    Err(ErrResp),
}

/// Without what `user` carries, which can hold a gossip key.
impl fmt::Debug for Msg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, body): (_, &dyn fmt::Debug) = match self {
            Self::Ping(b) => ("Ping", b),
            Self::IndirectPing(b) => ("IndirectPing", b),
            Self::Ack(b) => ("Ack", b),
            Self::Nack(b) => ("Nack", b),
            Self::Suspect(b) => ("Suspect", b),
            Self::Alive(b) => ("Alive", b),
            Self::Dead(b) => ("Dead", b),
            Self::User(b) => ("User", &Hidden(b)),
            Self::Err(b) => ("Err", b),
        };
        f.debug_tuple(name).field(body).finish()
    }
}

/// A message that could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WireError {
    /// No bytes.
    #[error("empty message")]
    Empty,
    /// A type byte that is not a [`Msg`], including the framing and stream types.
    #[error("unknown message type {0}")]
    UnknownType(u8),
    /// The body did not decode, or exceeded the decode budget.
    #[error("message body: {0}")]
    Decode(#[from] kiyome_codec::Error),
    /// An `alive` whose `Vsn` has fewer than six bytes (gossip.md §8.8).
    #[error("alive Vsn has {0} bytes, at least 6 are needed")]
    ShortVsn(usize),
    /// An `alive` whose `Addr` is not 4 or 16 bytes (gossip.md §8.8).
    #[error("alive Addr has {0} bytes, not 4 or 16")]
    AddrLength(usize),
}

/// Encodes `[type][msgpack body]`.
#[must_use]
pub fn encode(msg: &Msg) -> Vec<u8> {
    let (kind, body) = match msg {
        Msg::Ping(b) => (PING, kiyome_codec::to_vec(b)),
        Msg::IndirectPing(b) => (INDIRECT_PING, kiyome_codec::to_vec(b)),
        Msg::Ack(b) => (ACK_RESP, kiyome_codec::to_vec(b)),
        Msg::Nack(b) => (NACK_RESP, kiyome_codec::to_vec(b)),
        Msg::Suspect(b) => (SUSPECT, kiyome_codec::to_vec(b)),
        Msg::Alive(b) => (ALIVE, kiyome_codec::to_vec(b)),
        Msg::Dead(b) => (DEAD, kiyome_codec::to_vec(b)),
        Msg::User(b) => return [&[USER], b.as_slice()].concat(),
        Msg::Err(b) => (ERR, kiyome_codec::to_vec(b)),
    };
    let mut out = vec![kind];
    // shortcut: the codec fails only on a string or byte slice over 4 GiB, which then
    // encodes as the bare type byte that every receiver rejects; Limits keep sends far below.
    out.extend(body.unwrap_or_default());
    out
}

/// Decodes one message, with the decode budget of the module docs.
///
/// # Errors
/// [`WireError::Empty`] for no bytes, [`WireError::UnknownType`] for a type that is not a
/// [`Msg`], [`WireError::Decode`] for a body that does not decode or exceeds the budget, and
/// [`WireError::ShortVsn`] or [`WireError::AddrLength`] for an `alive` that §8.8 drops.
pub fn decode(buf: &[u8]) -> Result<Msg, WireError> {
    let (&kind, body) = buf.split_first().ok_or(WireError::Empty)?;
    Ok(match kind {
        PING => Msg::Ping(body_of(body)?),
        INDIRECT_PING => Msg::IndirectPing(body_of(body)?),
        ACK_RESP => Msg::Ack(body_of(body)?),
        NACK_RESP => Msg::Nack(body_of(body)?),
        SUSPECT => Msg::Suspect(body_of(body)?),
        ALIVE => {
            // ruling: M4b-Q20 (revised), M4b-Q22 — gossip.md §8.8: Consul ignores an alive
            // whose Vsn is under six bytes or whose Addr is not 4 or 16 bytes, nil included.
            body_of::<RawLengths>(body)?.check()?;
            Msg::Alive(body_of(body)?)
        }
        DEAD => Msg::Dead(body_of(body)?),
        USER => Msg::User(body.to_vec()),
        ERR => Msg::Err(body_of(body)?),
        other => return Err(WireError::UnknownType(other)),
    })
}

/// The raw `Addr` and `Vsn` of an `alive` or a push/pull node entry, whose lengths [`Alive`]
/// and [`PushNodeState`] do not keep.
#[derive(Deserialize, Default)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct RawLengths {
    #[serde(with = "raw")]
    pub(crate) addr: Vec<u8>,
    #[serde(with = "raw")]
    pub(crate) vsn: Vec<u8>,
}

impl RawLengths {
    /// gossip.md §8.8: a `Vsn` of at least six bytes and an `Addr` of 4 or 16.
    pub(crate) fn check(&self) -> Result<(), WireError> {
        if self.vsn.len() < 6 {
            return Err(WireError::ShortVsn(self.vsn.len()));
        }
        if !matches!(self.addr.len(), 4 | 16) {
            return Err(WireError::AddrLength(self.addr.len()));
        }
        Ok(())
    }
}

/// A push/pull node entry as sent: [`PushNodeState`] with the raw `Vsn`, so one decode both
/// checks the lengths and gives the entry (gossip.md §8.8, §10.10).
#[derive(Deserialize, Default)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct RawNode {
    #[serde(with = "raw")]
    addr: Vec<u8>,
    incarnation: u32,
    #[serde(with = "raw")]
    meta: Vec<u8>,
    name: String,
    port: u16,
    state: i64,
    #[serde(with = "raw")]
    vsn: Vec<u8>,
}

impl RawNode {
    /// The entry, or `None` when its lengths fail [`RawLengths::check`].
    pub(crate) fn into_node(self) -> Option<PushNodeState> {
        let lengths = RawLengths {
            addr: self.addr,
            vsn: self.vsn,
        };
        lengths.check().ok()?;
        Some(PushNodeState {
            vsn: Vsn::padded(&lengths.vsn),
            addr: lengths.addr,
            incarnation: self.incarnation,
            meta: self.meta,
            name: self.name,
            port: self.port,
            state: self.state,
        })
    }
}

// ruling: M4b-Q19 — every body struct is `#[serde(default)]`: a missing field is zero, empty
// or `None` — interop risk: a message the reference would reject is accepted with zeros; a
// zero `Vsn` still fails `Vsn::valid` (§10.6).
pub(crate) fn body_of<'de, T: Deserialize<'de>>(body: &'de [u8]) -> Result<T, WireError> {
    // ruling: M4b-Q18 — bytes after a complete body are ignored; compound and stream lengths
    // stay strict (framing, Task 5) — interop risk: none known; gossip.md is silent on
    // trailing bytes.
    Ok(partial_of(body)?.0)
}

/// Decodes one value from the front of `buf` with the decode budget of the module docs, and
/// the bytes it used.
pub(crate) fn partial_of<'de, T: Deserialize<'de>>(
    buf: &'de [u8],
) -> Result<(T, usize), WireError> {
    // ruling: M4b-Q93 — the budget is `len`, not `2 · len`: every gossip.md §8.1
    // body is one flat map of scalars and byte fields, which costs at most one unit per byte
    // (an entry is one unit and at least two bytes; a byte field sent as an array is one unit
    // per byte). Only collections of empty collections cost more, and no §8.1 field holds one,
    // so `len` rejects no valid message and drops unknown nested ones (`tests/wire.rs`).
    let mut opts = Options::default();
    opts.max_elements = Some(u64::try_from(buf.len()).unwrap_or(u64::MAX));
    Ok(kiyome_codec::from_slice_partial_with(buf, opts)?)
}
