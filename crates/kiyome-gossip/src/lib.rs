//! Gossip membership: the memberlist wire, failure detection and dissemination, and Serf with
//! its snapshot file and Vivaldi coordinates (unsu `docs/protocol/gossip.md`).
//!
//! Products run a [`Pool`]: Serf over a [`Memberlist`]. The product passes every product value
//! (node name, timings, tags, label, keys); this crate holds no product constant. [`Limits`]
//! and [`SerfLimits`] default to the library limits of §8.7 and §9.2 and the plan's rulings,
//! which both products share.
//!
//! # Accepted risks
//!
//! - **Incarnation wrap** (rulings M4b-Q12, M4b-Q33). Incarnations wrap as Go's `uint32`. A
//!   forged `alive`, `suspect` or `dead` at `u32::MAX` leaves its victim unable to refute (the
//!   refute wraps to 0, which peers ignore) until peers reap it, and a `set_meta` at
//!   `u32::MAX` is lost the same way. Wrap-aware comparison would diverge from the reference.
//!   A sender that can inject gossip can already declare any node dead; gossip encryption
//!   with `verify_incoming` is the defence.
//! - **Spoofed acks and reflection** (rulings M4b-Q35, M4b-Q36). Acks are matched by `SeqNo`
//!   only, not by source address, because relays and multi-homed peers answer from other
//!   addresses (§10.3), and a ping's reply goes to its `SourceAddr` (§8.3). On a port that
//!   untrusted hosts can reach, a plaintext pool therefore allows spoofed acks and reflection;
//!   gossip encryption with `verify_incoming` is the defence.
//! - **Unbounded member table** (§8.7). The table has no cap, so an `alive` storm in a
//!   plaintext pool also redirects probes and gossip to the announced addresses. One push/pull
//!   may add up to 1 048 576 members (§8.7, §10.10), each with a queued `alive`. The merge is
//!   linear and applied in batches of 4096 (ruling M4b-Q52), and a queue pick seeks rather than
//!   walks, but memory and every later probe pass and gossip tick grow with the table. Gossip
//!   encryption with `verify_incoming` is the defence.
//! - **Stream memory** (ruling M4b-Q59). At most `Limits::stream_decodes` (4) inbound streams
//!   read, decompress and decode a body at once, each up to the 40 MiB decompressed limit
//!   (§8.4, §8.7). A decoded push/pull is larger than its body: a node entry takes about 160 B
//!   in memory (a 96-byte struct plus the name and address allocations) for 63 B on the wire,
//!   so `push_pull_nodes` (1 048 576) bounds one at about 0.17 GB, and the 40 MiB limit fits
//!   about 665 000 minimal entries, about 0.1 GB. A join merge also clones the peer list for
//!   `notify_merge` (about 0.1 GB more). Up to `Limits::push_pulls` (128, §8.6) decoded
//!   push/pulls are held through a reply the peer may read slowly (until the TCP timeout) and
//!   through the merge, so the worst case is tens of GB. LZW expands highly repetitive input
//!   about 2000 times (§8.4), so about 20 KB on the wire is a full 40 MiB decode. A plaintext
//!   pool, or any key holder, can fill all of this. Products should lower `push_pull_nodes`
//!   and `push_pulls` (and may lower the push/pull size limits) to what their pools need.
//! - **Slow bodies** (ruling M4b-Q60). A body holding a decode permit must arrive at
//!   `Limits::stream_body_rate` (1 MiB/s) on average after a grace of
//!   `Limits::stream_body_grace` (1 s), or its stream is closed. That bounds a trickle, not
//!   the work: under compression the 4 permits are CPU-bound, decompressing and decoding
//!   bodies of about 20 KB, so a sender with on the order of 100 KB/s keeps them all busy
//!   (not about 4 MiB/s, which only trickling bodies need). Encryption does not prevent a
//!   trickle, as the body is read before it is decrypted; the CPU-bound case needs a key
//!   holder or a plaintext pool. The TCP timeout and network ACLs on the gossip port are the
//!   defences.
//! - **Unauthenticated encryption version** (§8.5). The version byte is outside the additional
//!   data, so an on-path attacker can turn version 1 into 0. The receiver then strips PKCS#7
//!   padding the sender never added: the message is dropped, or, when its last bytes look
//!   like padding, opened up to 16 bytes short. The layout is the reference's (§8.5).
//! - **Paged verification** (ruling M4b-Q84). Under the core lock the shell only copies the
//!   member table in pages of 4096; protocol verification, the `notify_merge` peer list,
//!   `local_state` and the reply encoding run without it. Pages taken between other updates
//!   may miss or repeat a member, so a merge the reference refuses may pass here; the next
//!   push/pull re-verifies. Each running merge and reply holds its own copy of the table.
//! - **Blocked merges** (§10.10). Protocol verification covers every known member, so a member
//!   announced with a current protocol outside the others' range makes every later push/pull
//!   and join fail until it is dropped. Gossip encryption with `verify_incoming` is the defence.
//! - **Serf intents** (gossip.md §11.1, §13.3, ruling M4b-Q75). Intents for unknown nodes are
//!   held up to `SerfLimits::recent_intents` (4096) for the recent intent timeout, and every
//!   intent accepted as new is rebroadcast. A forged intent at a rising `LTime` is always
//!   accepted, and the Serf queues are pruned to `max(2 x members,
//!   SerfLimits::queue_min_depth)` only every queue check interval, so between checks a flood
//!   grows the intent queue by what it gets accepted, up to `SerfLimits::intent_size` (1024)
//!   bytes per intent (ruling M4b-Q101). A received time above `u64::MAX - 2^32`, or more than
//!   2^32 ahead of the member clock, is dropped (ruling M4b-Q102), so a single forged time
//!   cannot wrap the clock (M4b-Q12). Repeated forgeries can still advance it by up to 2^32
//!   each, and about 2^32 of them would reach the top, where every received intent is
//!   dropped; until the forger stops, a forged status time also makes later legitimate
//!   intents look old. There, as for events and queries, no local join or leave intent is
//!   sent: [`Pool::join`] returns `JoinError::ClockExhausted` after memberlist joined, and
//!   [`Pool::leave`] and [`Pool::force_leave`] return `SerfError::ClockExhausted` with
//!   nothing changed. A forged leave naming the local node is refuted while it has not begun
//!   to leave, and never prunes it (ruling M4b-Q103). Gossip encryption with
//!   `verify_incoming` is the defence.
//! - **Serf user events** (gossip.md §13.4, rulings M4b-Q74, M4b-Q75, M4b-Q77). A received
//!   event over `SerfLimits::user_event_size` (512) bytes, as received or as name plus
//!   payload, is dropped; the buffer has `event_buffer` (512) slots of at most
//!   `slot_entries` (64) events, so it can hold about 512 x 64 x 512 B, 16 MiB. At most
//!   `event_rate` (512) new events per second are accepted from gossip and rebroadcast;
//!   events over the rate are dropped unrecorded, so a flood also crowds out legitimate
//!   events. Event times pass the M4b-Q102 check as intents do.
//! - **Serf queries and relays** (gossip.md §13.5, rulings M4b-Q74 to M4b-Q78, M4b-Q86,
//!   M4b-Q106, M4b-Q110). A received query over `SerfLimits::query_size` (1024) bytes, or a
//!   response or relay over `query_response_size` (1024), as received, is dropped. The query
//!   buffer has `query_buffer` (512) slots of at most `slot_entries` (64) ids. At most
//!   `query_rate` (64) new queries per second are accepted from datagrams and streams alike;
//!   each is rebroadcast and can make this node send one ack and one response to the query's
//!   `Addr:Port`, each also relayed through up to `max_relay_factor` (5) members; an unusable
//!   `Addr:Port` gets nothing (ruling M4b-Q106). A forged `Addr:Port` in a plaintext pool
//!   therefore makes each node send at most `2 x query_rate x (1 + max_relay_factor)`
//!   datagrams per second, of which at most `2 x query_rate` go to the forged address. Relay
//!   forwards to `DestAddr` pass the M4b-Q47 address filter and at most `relay_rate` (256) go
//!   per second. A query with more than `query_filters` (16) filters does not apply here but
//!   is still recorded and rebroadcast (ruling M4b-Q110), so an accepted query compiles at
//!   most 16 tag expressions, each with the linear-time `regex` crate and its compiled size
//!   capped at `regex_size` (1 MiB). A local query collects at most `query_responses`
//!   (16 384) acks and responses, each up to 1 KiB plus the node name, until its timeout; the
//!   caller bounds how many queries run at once, and replies stay queued until polled. Query
//!   times pass the M4b-Q102 check. Gossip encryption with `verify_incoming` is the defence.
//! - **Keyring queries** (unsu `docs/protocol/agent-operations.md` §8). Only with
//!   [`PoolConfig::key_queries`]. Whoever can send a query that this node accepts reads and
//!   changes its keys, so the option needs a keyring and both verification flags: without
//!   `verify_incoming` any sender can ask, and without `verify_outgoing` the keys go out in
//!   plaintext. With one of them off every keyring query is refused, asked or to be answered. A new
//!   key travels sealed with the old one, so whoever has the old one and listens gets it too: to shut
//!   out somebody who has a key, bring the new one by another way. They wait in a queue of `query_rate` (64) and are answered one after the other,
//!   each change with a file write; those on top get no answer. A keyring takes 16 keys this
//!   way, and a list that does not fit `query_response_size` is a refusal. Keys are in no
//!   `Debug`, but messages that wait to be sent hold them in memory that is not zeroized.
//! - **Serf push/pull state** (gossip.md §12.4, rulings M4b-Q75, M4b-Q84, M4b-Q98, M4b-Q104,
//!   M4b-Q105). A state is decoded with the budget `min(2 x len, 2 x max_state_entries +
//!   event_buffer x (4 + 3 x slot_entries) + 16)`, refused whole above `max_state_entries`
//!   (1 048 576) `StatusLTimes` plus `LeftMembers`, and slots past `event_buffer` are
//!   ignored; a decode at that budget can still build a few million slots before they are
//!   dropped. The delegate stashes up to `Limits::push_pulls` (128) raw states, each up to
//!   the 20 MiB `UserStateLen` of §8.7 (about 2.5 GiB at the defaults), for the pool loop;
//!   they are held after the push/pull permit is released, on top of the stream memory
//!   above, so products should lower `push_pulls`. Each clock of a state is witnessed as at most
//!   `clock + 2^32`, and the clocks after that step bound every merged status time, intent
//!   and replayed event, and the ignore-old minimum, so a forged state moves a clock by
//!   at most 2^32 + 2 per state (an item exactly at the bound adds one tick), and a node more
//!   than 2^32 behind needs several push/pulls to catch up. Every replayed event that is new
//!   here is delivered, but rebroadcast only with an `event_rate` token; the event queue is
//!   then pruned to `max(2 x members, queue_min_depth)`. A local event is refused once the
//!   event clock passes `u64::MAX - 2^32`. Gossip encryption with `verify_incoming` is the
//!   defence.
//! - **Serf name conflicts** (gossip.md §13.7, rulings M4b-Q83, M4b-Q88, M4b-Q111, M4b-Q113).
//!   Anyone can forge `_serf_conflict` responses in a plaintext pool, and a lost resolution
//!   shuts the node down: one forged non-matching response is enough when it is the only one
//!   counted. A reply counts only when its `From` is a member here, not the local node, alive
//!   or leaving, under a name not yet counted, with a `[6]` + record or nil payload; others
//!   are dropped before they take a `query_responses` slot, so forgeries under unknown or
//!   failed names cannot crowd out genuine replies, and the count is bounded by the table.
//!   With fewer than `SerfLimits::conflict_min_responses` (1) counted the node stays, so a
//!   forged `alive` claiming the local name with no reply does nothing. `From` is not
//!   authenticated, so one sender is counted once under each alive or leaving name it claims
//!   before the real member answers; non-matching replies at least as many as matching ones
//!   (a tie included) shut the node down. One resolution runs at a time. Every receiver
//!   answers a conflict query with its record for the named node (address, tags, status),
//!   which a forged query's `Addr:Port` receives within the `query_rate` bound above. Gossip
//!   encryption with `verify_incoming` is the defence.
//! - **Serf snapshot file** (gossip.md §14, rulings M4b-Q79, M4b-Q114 to M4b-Q117). The file
//!   is read back at start as untrusted: a path that is not a regular file or a file over
//!   `SerfLimits::snapshot_size` (1 GiB) is refused, lines over `snapshot_line` (4096) bytes
//!   and malformed lines are skipped, a torn last line is skipped and compacted away before
//!   the next append, and the replayed alive set, which is the rejoin list, holds at most
//!   `max_state_entries` (1 048 576) names, so replay memory is bounded by the file size.
//!   A name that is empty or holds CR or LF is never written, so a member name cannot inject
//!   lines. A restored clock is applied as a push/pull state clock (ruling M4b-Q105): nothing
//!   above `u64::MAX - 2^32` and at most 2^32 ahead, so a corrupt file cannot cut the node off
//!   from Serf; a pool clock above 2^32 can then make a restarted node deliver some buffered
//!   events again. Whoever can write the file (mode 0600, the node's own user) can still,
//!   by naming alive members, choose where the node rejoins; after a `leave` only with
//!   [`PoolConfig::rejoin_after_leave`]. Compaction waits for
//!   `snapshot_min_compact` (128 KiB) and for twice the size after the last compaction, so
//!   long network-sourced names cannot force a rewrite every flush, but never past half of
//!   `snapshot_size`; it writes alive lines in name order
//!   up to a quarter of `snapshot_size`, and at most `max_state_entries` names are recorded,
//!   so the node never writes a file it would refuse at start, at the cost of a shorter
//!   rejoin list when names are long. Because names sort first, whoever can create members
//!   (any sender in a plaintext pool) can fill that quarter with low-sorting names and crowd
//!   genuine members out of the rejoin list. Written records are buffered in memory for up to
//!   500 ms; the alive set kept for compaction holds at most `max_state_entries` names.
//! - **Serf reap and reconnect** (gossip.md §13.6, rulings M4b-Q103, M4b-Q112). A member's own
//!   tag named by `SerfConfig::reconnect_timeout_tag` sets how long it is kept once failed or
//!   left, clamped to the longer of the reconnect and tombstone timeouts, so a forged member
//!   can pick a shorter stay but not an unbounded one; the local node is never reaped. A
//!   reconnect asks the `Pool` to join a failed member's last address, at most once per
//!   reconnect interval. Forged members therefore stay in Serf for `reconnect_timeout` or
//!   `tombstone_timeout` after memberlist reaps them; when they take this node's
//!   `StatusLTimes` plus `LeftMembers` past `max_state_entries`, peers refuse its push/pull
//!   state whole (ruling M4b-Q75).
//! - **Serf forgery** (gossip.md §12–§13, ruling M4b-Q83). In a plaintext pool anyone can forge
//!   join and leave intents, user events, queries, responses and `_serf_conflict` responses;
//!   a forged conflict response can shut a node down. The bullets above bound what each
//!   forgery costs; gossip encryption with `verify_incoming` is the defence.
//! - **Work under the Serf lock** (ruling M4b-Q92). Memberlist callbacks take the Serf lock,
//!   so whatever holds it blocks the core: `local_state` encodes the whole Serf table for
//!   every push/pull, and query relay targets, the alive count for query timeouts and
//!   [`Pool::members`] walk it. At large tables this stalls probing and can make healthy
//!   members look slow to answer.
//! - **Network coordinates** (gossip.md §15.4, ruling M4b-Q121). In a plaintext pool any member
//!   can move or reset another node's network coordinate (gossip.md §15.4 has no magnitude
//!   bound; a finite huge remote coordinate forces a step-5 reset, and a node holding a huge
//!   coordinate for one probe interval can make the peers that ping it reset once).
//!   Coordinates are advisory RTT estimates; gossip encryption is the defence.
//! - **Pool event stream** (ruling M4b-Q80). [`Pool`]'s [`EventStream`] holds
//!   `SerfLimits::event_stream` (4096) events; when the product reads too slowly, new events
//!   are dropped and counted ([`Pool::dropped_events`]), so a slow reader never stalls gossip
//!   but can miss events; [`Pool::members`] stays the source of truth. Each running
//!   [`Pool::query`] holds up to `query_responses` replies until its timeout, so the product
//!   bounds how many queries run at once.

mod awareness;
mod config;
mod coordinate;
mod frame;
mod keyring;
mod limits;
mod lzw;
mod memberlist;
mod members;
mod pool;
mod queue;
mod serf;
mod suspicion;
mod transport;
mod wire;

pub use config::{ConfigError, MemberlistConfig, Timings};
pub use coordinate::{Coordinate, distance};
pub use frame::{Framing, Label, LabelError};
pub use keyring::{
    KeyError, Keyring, KeyringError, KeyringFileError, KeyringHandle, SecretKey, read_keyring_file,
    write_keyring_file,
};
pub use limits::Limits;
pub use memberlist::{Delegate, JoinError, LeaveError, Memberlist, MetaError, StartError};
pub use members::{Member, MemberEvent};
pub use pool::{EventStream, Pool, PoolConfig, PoolError, PoolKeyring, QueryHandle};
pub use serf::{
    Filter, KeyOp, KeyReply, KeyReport, MemberStatus, MergeCheck, QueryParams, QueryReply,
    QueryRequest, SerfConfig, SerfConfigError, SerfError, SerfEvent, SerfLimits, SerfMember,
    SerfTimings, TagsError, UserEventInfo,
};
#[cfg(feature = "turmoil")]
pub use transport::TurmoilTransport;
pub use transport::{TokioTransport, Transport};
pub use wire::{MemberState, Vsn};

/// The sans-I/O core, the wire and the framing, for this crate's tests and fuzzing. Not part of
/// the stable API: anything here may change in any release (ruling M4b-Q85). The
/// `#[doc(hidden)]` methods of root types (the framing and sealing primitives) are internals
/// too (ruling M4b-Q95).
#[doc(hidden)]
pub mod internals {
    pub use crate::memberlist::{
        AddrError, Core, Merge, MergeError, ProtocolKind, PushPull, PushPullError, StreamRequest,
        Transmit, decode_push_pull, decode_push_pull_reply, decode_stream_request,
        encode_push_pull, merge_peers, parse_join_addr, stream_reply_for_error, verify_push_pull,
    };

    /// Vivaldi network coordinates (gossip.md §15).
    pub mod coordinate {
        pub use crate::coordinate::*;
    }
    /// Awareness (gossip.md §10.4).
    pub mod awareness {
        pub use crate::awareness::*;
    }
    /// Packet and stream framing (gossip.md §8.2–§8.6).
    pub mod frame {
        pub use crate::frame::*;
    }
    /// The keyring and AES-GCM (gossip.md §8.5).
    pub mod keyring {
        pub use crate::keyring::*;
    }
    /// LZW (gossip.md §8.4).
    pub mod lzw {
        pub use crate::lzw::*;
    }
    /// The member table (gossip.md §10).
    pub mod members {
        pub use crate::members::*;
    }
    /// The broadcast queue (gossip.md §11).
    pub mod queue {
        pub use crate::queue::*;
    }
    /// Serf: the wire (Lamport clocks, messages, filters, tags; gossip.md §12), the
    /// configuration, the sans-I/O state machine and its memberlist delegate (§13).
    pub mod serf {
        pub use crate::serf::*;
    }
    /// Suspicion timers (gossip.md §10.5).
    pub mod suspicion {
        pub use crate::suspicion::*;
    }
    /// The wire messages (gossip.md §8.1).
    pub mod wire {
        pub use crate::wire::*;
    }
}
