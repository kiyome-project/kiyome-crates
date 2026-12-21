//! Push/pull state exchange, join addresses and stream requests (unsu `docs/protocol/gossip.md`
//! §8.6, §10.10).
//!
//! The core stays sans-I/O; the async shell (Task 11) runs the streams. What it must do:
//!
//! **Listener**, for each accepted stream, under a deadline of `tcp_timeout` from accept and
//! within the stream caps (§8.6, ruling M4b-Q11):
//! 1. `msg = framing.read_stream(r)`. On an error `e`, write
//!    `framing.seal_stream_reply(&stream_reply_for_error(&e.to_string()))` when `e.answered()`,
//!    then close.
//! 2. `req = decode_stream_request(&msg, &framing.limits)`; an error as in step 1.
//! 3. Under the core's lock, `reply = core.stream_reply(d, &req)`; release the lock and write
//!    `framing.seal_stream_reply(&reply)` when there is one. No reply closes the stream.
//! 4. For a [`StreamRequest::PushPull`], after the reply is written: under the lock,
//!    `core.merge_push_pull(d, remote, now)` (§10.10: the listener replies, then merges). An
//!    error is logged; the reply was already sent.
//!
//! **Initiator**, for [`Transmit::PushPull`](super::Transmit::PushPull) (`join` false) and for
//! each resolved join address (`join` true, [`parse_join_addr`]):
//! 1. Under the lock, `pp = core.local_push_pull(d, join)`; write
//!    `framing.seal_stream(&encode_push_pull(&pp))`.
//! 2. `msg = framing.read_stream_reply(r)`, then `remote = decode_push_pull_reply(&msg, limits)`:
//!    an `err` reply is [`PushPullError::Remote`] (`remote error: <text>`) and any other type
//!    aborts the exchange (§8.6).
//! 3. Under the lock, `core.merge_push_pull(d, remote, now)`. A join succeeds when at least one
//!    exchange does (§10.10).

use std::fmt;
use std::time::Duration;

use super::core::ip_bytes;
use super::{Core, Delegate};
use crate::frame::StreamError;
use crate::limits::Limits;
use crate::members::{Member, MemberState};
use crate::wire::{
    self, Ack, Alive, Dead, ERR, ErrResp, Msg, PING, PUSH_PULL, Ping, PushNodeState,
    PushPullHeader, RawLengths, Suspect, USER, UserMsgHeader, Vsn, encode, partial_of,
};

/// One side's state in a push/pull exchange (gossip.md §10.10).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PushPull {
    /// Whether the exchange is a join; the reply copies the request's (§10.10 obs).
    pub join: bool,
    /// The node states.
    pub nodes: Vec<PushNodeState>,
    /// The delegate's state, raw.
    pub user_state: Vec<u8>,
}

/// A push/pull message that could not be decoded, or a reply that was not one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PushPullError {
    /// A message of another type; an initiator aborts on such a reply (§8.6).
    #[error("expected a push/pull message, got type {0}")]
    NotPushPull(u8),
    /// `Nodes` or `UserStateLen` over the limits (§8.7), checked before any node is read.
    #[error("push/pull over the size limits")]
    TooLarge,
    /// Empty, truncated or not decodable.
    #[error("malformed push/pull message")]
    Malformed,
    /// The peer answered with `err` (§8.6).
    #[error("remote error: {0}")]
    Remote(String),
}

/// Why a merge failed (gossip.md §10.10); nothing was merged.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MergeError {
    /// A member's current protocol lies outside the range all alive members support.
    #[error(
        "member {member} uses {kind} protocol {version}, outside the supported range {min} to {max}"
    )]
    Protocol {
        /// The member's name.
        member: String,
        /// Which protocol.
        kind: ProtocolKind,
        /// Its current version.
        version: u8,
        /// The largest minimum among the alive members.
        min: u8,
        /// The smallest maximum among the alive members.
        max: u8,
    },
    /// The delegate rejected a join (§10.10 step 2), with its reason.
    #[error("merge rejected: {0}")]
    Rejected(String),
}

/// The two protocol ranges of `Vsn` (gossip.md §8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolKind {
    /// Bytes 0 to 2: memberlist's min, max and current.
    Memberlist,
    /// Bytes 3 to 5: the delegate's (Serf's) min, max and current.
    Delegate,
}

impl fmt::Display for ProtocolKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Memberlist => "memberlist",
            Self::Delegate => "delegate",
        })
    }
}

impl ProtocolKind {
    /// `(min, max, current)` of this protocol in `vsn`.
    fn of(self, vsn: Vsn) -> (u8, u8, u8) {
        let [p_min, p_max, p_cur, d_min, d_max, d_cur] = vsn.0;
        match self {
            Self::Memberlist => (p_min, p_max, p_cur),
            Self::Delegate => (d_min, d_max, d_cur),
        }
    }
}

/// A join address that is not `[name/]host[:port]` (gossip.md §10.10).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("join address {0:?} is not [name/]host[:port]")]
pub struct AddrError(pub String);

/// A request read from a stream (gossip.md §8.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamRequest {
    /// pushPull (§10.10).
    PushPull(PushPull),
    /// A stream ping, answered with an empty-payload ack.
    Ping(Ping),
    /// A user message for the delegate.
    User(Vec<u8>),
}

/// `[6]`, the header map `{Join, Nodes, UserStateLen}`, the node-state maps, then the raw user
/// state (gossip.md §10.10).
#[must_use]
pub fn encode_push_pull(pp: &PushPull) -> Vec<u8> {
    let header = PushPullHeader {
        join: pp.join,
        nodes: i64::try_from(pp.nodes.len()).unwrap_or(i64::MAX),
        user_state_len: i64::try_from(pp.user_state.len()).unwrap_or(i64::MAX),
    };
    let mut out = vec![PUSH_PULL];
    // shortcut: the codec fails only on a string or byte slice over 4 GiB, which then encodes
    // as nothing and the receiver refuses the message; Limits keep our state far below that.
    out.extend(kiyome_codec::to_vec(&header).unwrap_or_default());
    for n in &pp.nodes {
        out.extend(kiyome_codec::to_vec(n).unwrap_or_default());
    }
    out.extend_from_slice(&pp.user_state);
    out
}

/// Decodes `[6]` + header + nodes + user state (gossip.md §10.10). The header is checked
/// against `limits.push_pull_nodes` and `limits.push_pull_state` before any node is read
/// (§8.7), and the node list grows per decoded entry, never from the header.
///
/// A node entry whose raw `Vsn` is under six bytes or whose `Addr` is not 4 or 16 bytes is
/// dropped alone, as an `alive` would be (§8.8, §10.6; rulings M4b-Q20, M4b-Q22), and so is one
/// whose `State` is not 0 to 3. Bytes after the user state are ignored (ruling M4b-Q18).
///
/// # Errors
/// [`PushPullError::NotPushPull`] for another type, [`PushPullError::TooLarge`] for a header
/// over the limits and [`PushPullError::Malformed`] for anything that does not decode.
pub fn decode_push_pull(buf: &[u8], limits: &Limits) -> Result<PushPull, PushPullError> {
    let (&kind, rest) = buf.split_first().ok_or(PushPullError::Malformed)?;
    if kind != PUSH_PULL {
        return Err(PushPullError::NotPushPull(kind));
    }
    let malformed = |_| PushPullError::Malformed;
    let (h, used) = partial_of::<PushPullHeader>(rest).map_err(malformed)?;
    let mut rest = rest.get(used..).unwrap_or_default();
    let count = usize::try_from(h.nodes).map_err(|_| PushPullError::Malformed)?;
    let user_len = usize::try_from(h.user_state_len).map_err(|_| PushPullError::Malformed)?;
    // gossip.md §8.7: both checked before any node is read.
    if count > limits.push_pull_nodes || user_len > limits.push_pull_state {
        return Err(PushPullError::TooLarge);
    }
    let mut nodes = Vec::new();
    for _ in 0..count {
        let (lengths, _) = partial_of::<RawLengths>(rest).map_err(malformed)?;
        let (node, used) = partial_of::<PushNodeState>(rest).map_err(malformed)?;
        rest = rest.get(used..).unwrap_or_default();
        // ruling: a `State` other than the four of gossip.md §8.1 drops the entry; no protocol
        // fact says how the reference treats one.
        if lengths.check().is_ok() && state_of(node.state).is_some() {
            nodes.push(node);
        }
    }
    let user_state = rest
        .get(..user_len)
        .ok_or(PushPullError::Malformed)?
        .to_vec();
    Ok(PushPull {
        join: h.join,
        nodes,
        user_state,
    })
}

/// Decodes the reply an initiator read (gossip.md §8.6): a push/pull, or an `err` reply as
/// [`PushPullError::Remote`].
///
/// # Errors
/// As [`decode_push_pull`], plus [`PushPullError::Remote`].
pub fn decode_push_pull_reply(msg: &[u8], limits: &Limits) -> Result<PushPull, PushPullError> {
    if msg.first() == Some(&ERR) {
        return match wire::decode(msg) {
            Ok(Msg::Err(e)) => Err(PushPullError::Remote(e.error)),
            _ => Err(PushPullError::Malformed),
        };
    }
    decode_push_pull(msg, limits)
}

/// Decodes a request the listener read (gossip.md §8.6): pushPull, ping or user. A user
/// message's `UserMsgLen` is checked against `limits.stream_user_msg` before its bytes are
/// taken.
///
/// # Errors
/// [`StreamError::UnknownType`] for any other type (closed without a reply),
/// [`StreamError::TooLarge`] over the limits and [`StreamError::Malformed`] for what does not
/// decode (both answered with `err`).
pub fn decode_stream_request(msg: &[u8], limits: &Limits) -> Result<StreamRequest, StreamError> {
    let (&kind, body) = msg.split_first().ok_or(StreamError::Malformed)?;
    match kind {
        PUSH_PULL => match decode_push_pull(msg, limits) {
            Ok(pp) => Ok(StreamRequest::PushPull(pp)),
            Err(PushPullError::TooLarge) => Err(StreamError::TooLarge),
            Err(_) => Err(StreamError::Malformed),
        },
        PING => match wire::decode(msg) {
            Ok(Msg::Ping(p)) => Ok(StreamRequest::Ping(p)),
            _ => Err(StreamError::Malformed),
        },
        USER => {
            let (h, used) =
                partial_of::<UserMsgHeader>(body).map_err(|_| StreamError::Malformed)?;
            let len = usize::try_from(h.user_msg_len).map_err(|_| StreamError::Malformed)?;
            // gossip.md §8.6, §8.7: at most 20 MiB.
            if len > limits.stream_user_msg {
                return Err(StreamError::TooLarge);
            }
            let bytes = body
                .get(used..)
                .and_then(|b| b.get(..len))
                .ok_or(StreamError::Malformed)?;
            Ok(StreamRequest::User(bytes.to_vec()))
        }
        other => Err(StreamError::UnknownType(other)),
    }
}

/// `[13]{Error}`, the reply to a request that could not be read (gossip.md §8.6).
#[must_use]
pub fn stream_reply_for_error(text: &str) -> Vec<u8> {
    encode(&Msg::Err(ErrResp { error: text.into() }))
}

/// Parses a join address `[name/]host[:port]` (gossip.md §10.10) into the expected node name,
/// the host and the port; `default_port` is the local bind port. An IPv6 host is written in
/// brackets, and the host comes back without them. Host names are resolved by the caller.
///
/// # Errors
/// [`AddrError`] for an empty name or host, a bad port, or an IPv6 address without brackets.
pub fn parse_join_addr(
    s: &str,
    default_port: u16,
) -> Result<(Option<String>, String, u16), AddrError> {
    let err = || AddrError(s.to_owned());
    let (name, rest) = match s.split_once('/') {
        Some(("", _)) => return Err(err()),
        Some((name, rest)) => (Some(name), rest),
        None => (None, s),
    };
    let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
        let (host, tail) = v6.split_once(']').ok_or_else(err)?;
        match tail {
            "" => (host, None),
            t => (host, Some(t.strip_prefix(':').ok_or_else(err)?)),
        }
    } else {
        match rest.split_once(':') {
            // ruling: a second colon means IPv6 without brackets, which is refused instead of
            // guessed at; no protocol fact involved.
            Some((_, p)) if p.contains(':') => return Err(err()),
            Some((host, p)) => (host, Some(p)),
            None => (rest, None),
        }
    };
    if host.is_empty() {
        return Err(err());
    }
    let port = match port {
        Some(p) => p.parse().map_err(|_| err())?,
        None => default_port,
    };
    Ok((name.map(str::to_owned), host.to_owned(), port))
}

/// A wire `State` (gossip.md §8.1).
fn state_of(state: i64) -> Option<MemberState> {
    Some(match state {
        0 => MemberState::Alive,
        1 => MemberState::Suspect,
        2 => MemberState::Dead,
        3 => MemberState::Left,
        _ => return None,
    })
}

impl Core {
    /// This node's side of a push/pull: every member, the local one included, and the
    /// delegate's state (gossip.md §10.10).
    #[must_use]
    pub fn local_push_pull(&self, d: &dyn Delegate, join: bool) -> PushPull {
        let nodes = self
            .members
            .iter()
            .map(|m| PushNodeState {
                addr: ip_bytes(m.addr),
                incarnation: m.incarnation,
                meta: m.meta.clone(),
                name: m.name.clone(),
                port: m.addr.port(),
                state: m.state as i64,
                vsn: m.vsn,
            })
            .collect();
        PushPull {
            join,
            nodes,
            user_state: d.local_state(join),
        }
    }

    /// Merges a peer's push/pull in the order of gossip.md §10.10: (1) protocol verification,
    /// (2) the delegate's `notify_merge` when `join` is true, (3) each node entry through the
    /// §10.6 handlers (alive as `alive`, left as `dead` from the node, dead and suspect as a
    /// `suspect` from the local node), (4) the user state to `merge_remote_state`.
    ///
    /// # Errors
    /// [`MergeError::Protocol`] or [`MergeError::Rejected`]; then nothing is merged.
    pub fn merge_push_pull(
        &mut self,
        d: &dyn Delegate,
        remote: PushPull,
        now: Duration,
    ) -> Result<(), MergeError> {
        self.now = now;
        self.deliver_events(d);
        let peers: Vec<Member> = remote
            .nodes
            .iter()
            .filter_map(|n| {
                Some(Member {
                    name: n.name.clone(),
                    addr: self.members.addr_of(&n.addr, n.port)?,
                    meta: n.meta.clone(),
                    vsn: n.vsn,
                    incarnation: n.incarnation,
                    state: state_of(n.state)?,
                    state_change: now,
                })
            })
            .collect();
        self.verify_protocol(&peers)?;
        if remote.join {
            d.notify_merge(&peers).map_err(MergeError::Rejected)?;
        }
        for n in remote.nodes {
            let fx = match state_of(n.state) {
                Some(MemberState::Alive) => {
                    let alive = Alive {
                        incarnation: n.incarnation,
                        node: n.name,
                        addr: n.addr,
                        port: n.port,
                        meta: n.meta,
                        vsn: n.vsn,
                    };
                    self.members.on_alive(&alive, now, false)
                }
                Some(MemberState::Left) => {
                    let dead = Dead {
                        incarnation: n.incarnation,
                        node: n.name.clone(),
                        from: n.name,
                    };
                    self.members.on_dead(&dead, now)
                }
                Some(MemberState::Dead | MemberState::Suspect) => {
                    let suspect = Suspect {
                        incarnation: n.incarnation,
                        node: n.name,
                        from: self.cfg.name.clone(),
                    };
                    self.members.on_suspect(&suspect, now)
                }
                None => continue,
            };
            self.apply(d, fx);
        }
        d.merge_remote_state(&remote.user_state, remote.join);
        Ok(())
    }

    /// gossip.md §10.10 "Protocol verification", the local members first.
    fn verify_protocol(&self, peers: &[Member]) -> Result<(), MergeError> {
        let all: Vec<&Member> = self.members.iter().chain(peers).collect();
        for kind in [ProtocolKind::Memberlist, ProtocolKind::Delegate] {
            let (mut min, mut max) = (u8::MIN, u8::MAX);
            for m in all.iter().filter(|m| m.state == MemberState::Alive) {
                let (lo, hi, _) = kind.of(m.vsn);
                min = min.max(lo);
                max = max.min(hi);
            }
            for m in &all {
                let (_, _, version) = kind.of(m.vsn);
                if !(min..=max).contains(&version) {
                    return Err(MergeError::Protocol {
                        member: m.name.clone(),
                        kind,
                        version,
                        min,
                        max,
                    });
                }
            }
        }
        Ok(())
    }

    /// The reply to a stream request (gossip.md §8.6), unsealed, or `None` to close the stream
    /// without one. A push/pull gets the local state with the request's `Join`; the shell
    /// writes it and then calls [`Core::merge_push_pull`] (§10.10). A ping gets an ack with the
    /// same `SeqNo` and an empty payload, unless its `Node` is set and not ours. A user message
    /// goes to the delegate and gets no reply.
    #[must_use]
    pub fn stream_reply(&self, d: &dyn Delegate, req: &StreamRequest) -> Option<Vec<u8>> {
        match req {
            StreamRequest::PushPull(pp) => {
                Some(encode_push_pull(&self.local_push_pull(d, pp.join)))
            }
            StreamRequest::Ping(p) => (p.node.is_empty() || p.node == self.cfg.name).then(|| {
                encode(&Msg::Ack(Ack {
                    seq_no: p.seq_no,
                    payload: Vec::new(),
                }))
            }),
            StreamRequest::User(m) => {
                d.notify_msg(m);
                None
            }
        }
    }
}
