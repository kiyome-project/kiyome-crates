//! Gossip membership: the memberlist wire, failure detection and dissemination
//! (unsu `docs/protocol/gossip.md`).
//!
//! The product passes every product value (node name, timings, tags, label, keys); this crate
//! holds no product constant. [`Limits`] defaults to the library limits of §8.7,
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
//!   read, decompress and decode a body at once, so transient memory from inbound streams is
//!   bounded by 4 x the 40 MiB decompressed limit (§8.4, §8.7). In a plaintext pool any host
//!   that reaches the port can hold that much; gossip encryption with `verify_incoming` is the
//!   defence.
//! - **Blocked merges** (§10.10). Protocol verification covers every known member, so a member
//!   announced with a current protocol outside the others' range makes every later push/pull
//!   and join fail until it is dropped. Gossip encryption with `verify_incoming` is the defence.

pub mod awareness;
pub mod config;
pub mod frame;
pub mod keyring;
pub mod limits;
pub mod lzw;
pub mod memberlist;
pub mod members;
pub mod queue;
pub mod suspicion;
pub mod transport;
pub mod wire;

pub use limits::Limits;
pub use wire::{Msg, Vsn, WireError};
