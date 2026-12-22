//! memberlist: the sans-I/O [`Core`] and the [`Delegate`] it calls (ARC-2, ruling M4b-Q3), the
//! push/pull and stream messages (`pushpull`), and the async [`Memberlist`] shell that runs the
//! core over a [`Transport`](crate::Transport).

mod core;
mod pushpull;
mod shell;

use std::net::SocketAddr;
use std::time::Duration;

pub use self::core::{Core, Transmit};
pub(crate) use self::core::{ip_bytes, usable};
pub use self::pushpull::{
    AddrError, Merge, MergeError, ProtocolKind, PushPull, PushPullError, StreamRequest,
    decode_push_pull, decode_push_pull_reply, decode_stream_request, encode_push_pull, merge_peers,
    parse_join_addr, stream_reply_for_error, verify_push_pull,
};
pub use self::shell::{JoinError, LeaveError, Memberlist, MetaError, StartError};
use crate::members::{Member, MemberEvent};

/// What the layer above memberlist (Serf, M4b-2) plugs in. Synchronous, called under the
/// core's lock (so [`Delegate::notify_alive`] is too), except [`Delegate::local_state`] and
/// [`Delegate::notify_merge`], which the shell calls without it (ruling M4b-Q84); every method
/// has a do-nothing default.
pub trait Delegate: Send + Sync {
    /// A `user` message arrived (gossip.md §8.1 type 8): the bytes after the type byte.
    fn notify_msg(&self, msg: &[u8]) {
        let _ = msg;
    }

    /// Messages to piggyback, each costing `overhead` bytes on top of its length, within
    /// `limit` bytes in total (gossip.md §11.2). The core wraps each as `[8][message]`.
    fn broadcasts(&self, overhead: usize, limit: usize) -> Vec<Vec<u8>> {
        let _ = (overhead, limit);
        Vec::new()
    }

    /// State for a push/pull (gossip.md §10.10). The shell calls it without the core lock.
    fn local_state(&self, join: bool) -> Vec<u8> {
        let _ = join;
        Vec::new()
    }

    /// A peer's push/pull state (gossip.md §10.10).
    fn merge_remote_state(&self, state: &[u8], join: bool) {
        let _ = (state, join);
    }

    /// The payload of an ack to a UDP ping (gossip.md §10.3; for Serf, the coordinate). It
    /// must keep the encoded ack, with the label and encryption cost, within the UDP budget
    /// (1400 bytes, §8.7); a larger payload is dropped and the ack goes without it (ruling
    /// M4b-Q48).
    fn ack_payload(&self) -> Vec<u8> {
        Vec::new()
    }

    /// A probe completed with an ack that carried a payload (gossip.md §10.3 step 3).
    fn notify_ping_complete(&self, node: &Member, rtt: Duration, payload: &[u8]) {
        let _ = (node, rtt, payload);
    }

    /// May reject the members of a join (gossip.md §10.10 merge step 2). The shell calls it
    /// without the core lock.
    ///
    /// # Errors
    /// The reason, which fails the exchange.
    fn notify_merge(&self, peers: &[Member]) -> Result<(), String> {
        let _ = peers;
        Ok(())
    }

    /// May refuse a remote `alive`, gossiped or a push/pull entry, join or periodic (gossip.md
    /// §10.6 alive hook, §10.10 merge step 3); a refused one is dropped with no effect. `peer`
    /// is built from the message. Never called for alives about the local node (ruling
    /// M4b-Q130).
    ///
    /// # Errors
    /// The reason, which drops that one message.
    fn notify_alive(&self, peer: &Member) -> Result<(), String> {
        let _ = peer;
        Ok(())
    }

    /// An `alive` claimed a known name from another address (gossip.md §10.11).
    fn notify_conflict(&self, existing: &Member, other: &Member) {
        let _ = (existing, other);
    }

    /// A member joined, left or changed its meta (gossip.md §10.6).
    fn notify_event(&self, ev: &MemberEvent) {
        let _ = ev;
    }

    /// Best-effort datagrams `(to, message)` queued during a callback (for Serf, query acks,
    /// responses and relays; gossip.md §12.1, §13.5). The core drains them before it returns
    /// from handling a datagram, a timeout or a merge step, and the shell after a stream `user`
    /// message; each goes as one bare best-effort `user` datagram, as
    /// [`Memberlist::send_best_effort`] sends it.
    /// Called under the core's lock, like every method here (ruling M4b-Q73).
    ///
    /// The core does not cap how many sends are queued, so the delegate must bound them (for
    /// Serf, the relay factor and the per-second rates of rulings M4b-Q76 and M4b-Q77).
    fn take_sends(&self) -> Vec<(SocketAddr, Vec<u8>)> {
        Vec::new()
    }
}
