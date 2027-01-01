//! The sans-I/O Serf: member status from memberlist events, join and leave intents, leave and
//! force-leave, user events, queries, name conflicts, reap and reconnect, the push/pull state
//! and the three Serf queues (gossip.md §11.1, §11.2, §12.4, §13.1–§13.7).
//!
//! `now` is an argument from the caller's monotonic clock, as for the memberlist core.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use kiyome_core::Rng;
use kiyome_core::rng::{below, shuffle};
use kiyome_gotypes::duration::parse_go;
use regex::RegexBuilder;

use super::clock::{LamportClock, TOP};
use super::config::{META_LIMIT, SerfConfig, SerfLimits};
use super::keys::KeyOp;
use super::messages::{
    EventEntry, EventSlot, Filter, Hidden, JOIN, JoinIntent, LEAVE, LeaveIntent, MemberRecord,
    QUERY, QUERY_FLAG_ACK, QUERY_FLAG_NO_BROADCAST, QUERY_RESPONSE, Query, QueryResponse, RELAY,
    RelayAddr, RelayHeader, SerfMsg, SerfPushPull, SerfWireError, USER_EVENT, UserEvent,
    decode_conflict_response, decode_filter, decode_serf, decode_state, encode_conflict_response,
    encode_filter, encode_serf,
};
use super::snapshot::{Replay, SnapshotRecord};
use super::tags::{TagsError, decode_tags, encode_tags};
use crate::config::Timings;
use crate::coordinate::{
    Coordinate, CoordinateClient, CoordinateConfig, decode_ack_payload, encode_ack_payload,
};
use crate::memberlist::{ip_bytes, usable};
use crate::members::{Member, MemberEvent, MemberState, ip_from};
use crate::queue::{BroadcastId, BroadcastQueue};
use crate::wire::Vsn;

/// A Serf member's status (gossip.md §13.1; the values are those of the `conflictResponse`
/// `Status` and Consul's API).
///
/// Deliberately exhaustive: the status value set of §13.1 (ruling M4b-Q95).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberStatus {
    /// Never listed.
    None = 0,
    /// Alive.
    Alive = 1,
    /// Sent a leave intent; not yet gone from memberlist.
    Leaving = 2,
    /// Left gracefully.
    Left = 3,
    /// Gone from memberlist without a leave intent.
    Failed = 4,
}

/// A Serf member (gossip.md §13.1). Products only read members (ruling M4b-Q95).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SerfMember {
    /// Node name.
    pub name: String,
    /// Address and port.
    pub addr: SocketAddr,
    /// Tags, decoded from the memberlist `Meta` (gossip.md §12.2).
    pub tags: BTreeMap<String, String>,
    /// Status.
    pub status: MemberStatus,
    /// The member clock time of the last applied intent.
    pub status_ltime: u64,
    /// The six version bytes.
    pub vsn: Vsn,
}

impl SerfMember {
    /// A member as memberlist reports it: left or else alive, tags decoded, status time 0.
    pub(crate) fn from_memberlist(m: &Member) -> Self {
        Self {
            name: m.name.clone(),
            addr: m.addr,
            tags: decode_tags(&m.meta),
            status: match m.state {
                MemberState::Left => MemberStatus::Left,
                _ => MemberStatus::Alive,
            },
            status_ltime: 0,
            vsn: m.vsn,
        }
    }

    /// Address, port, tags and `Vsn` from memberlist (gossip.md §13.2).
    fn refresh(&mut self, m: &Member) {
        self.addr = m.addr;
        self.tags = decode_tags(&m.meta);
        self.vsn = m.vsn;
    }
}

/// What Serf reports to the product.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SerfEvent {
    /// A member became alive.
    MemberJoin(SerfMember),
    /// A member left gracefully.
    MemberLeave(SerfMember),
    /// A member failed.
    MemberFailed(SerfMember),
    /// A member's address, tags or version changed.
    MemberUpdate(SerfMember),
    /// A member was erased from the table.
    MemberReap(SerfMember),
    /// A user event was accepted (gossip.md §13.4).
    User(UserEventInfo),
    /// A query applies here (gossip.md §13.5); answer it with `Pool::respond`.
    Query(QueryRequest),
}

/// What Serf asks the `Pool` to do, from [`Serf::poll_action`] (gossip.md §13.6, §13.7).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SerfAction {
    /// Run a memberlist join to a failed member (gossip.md §13.6 reconnect).
    Join {
        /// `name/ip:port`.
        addr: String,
        /// `ignore_old_events_on_reconnect` (rulings M4b-Q15, M4b-Q81).
        ignore_old: bool,
    },
    /// Stop without a leave: the local node is the minority in a name conflict (gossip.md
    /// §13.7; ruling M4b-Q88).
    Shutdown,
}

/// `_serf_` queries are internal and never shown (gossip.md §13.5).
const INTERNAL_QUERY: &str = "_serf_"; // gossip.md §13.5
/// The name conflict query (gossip.md §13.5, §13.7).
const CONFLICT_QUERY: &str = "_serf_conflict"; // gossip.md §13.7
/// `Vsn` index of the Serf protocol max, and the least that relays (gossip.md §8.1, §13.5).
const VSN_SERF_MAX: usize = 4; // gossip.md §8.1
const RELAY_MIN_PROTOCOL: u8 = 5; // gossip.md §13.5
/// `Vsn` index of the Serf protocol current, and the least that queries (gossip.md §8.1,
/// §13.5).
const VSN_SERF_CUR: usize = 5; // gossip.md §8.1
const QUERY_MIN_PROTOCOL: u8 = 4; // gossip.md §13.5

/// How a query is sent (gossip.md §12.2, §13.5). Build it from `Default` and
/// set the fields (ruling M4b-Q127).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct QueryParams {
    /// Filters, all of which must match at a member for the query to apply there.
    pub filters: Vec<Filter>,
    /// Ask every member the query applies to for an ack.
    pub request_ack: bool,
    /// Members each ack and response is relayed through.
    pub relay_factor: u8,
    /// `None` is [`default_query_timeout`] over the alive members.
    pub timeout: Option<Duration>,
}

/// A query sent from here: its `LTime` and `ID`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QueryId {
    /// Query clock time.
    pub ltime: u64,
    /// Random 31-bit id.
    pub id: u32,
}

/// A query that applies here (gossip.md §13.5).
#[derive(Clone, PartialEq, Eq)]
pub struct QueryRequest {
    /// Query clock time.
    pub ltime: u64,
    /// Query id.
    pub id: u32,
    /// Query name.
    pub name: String,
    /// Query payload.
    pub payload: Vec<u8>,
    /// The querying node.
    pub source_node: String,
    /// A response is refused from this time on: receipt plus `Timeout`, or receipt for
    /// a `Timeout` of zero or below (ruling M4b-Q107). On the monotonic scale of the pool's
    /// clock (`Env::clock`), not a wall-clock time.
    pub deadline: Duration,
    /// The query's `Addr:Port`, where acks and responses go; `None` when it names no usable
    /// address (ruling M4b-Q106).
    to: Option<SocketAddr>,
    /// `RelayFactor`, clamped to `max_relay_factor` (ruling M4b-Q76).
    relay_factor: u8,
    responded: Responded,
}

/// Without the payload, which can hold a gossip key.
impl fmt::Debug for QueryRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueryRequest")
            .field("ltime", &self.ltime)
            .field("id", &self.id)
            .field("name", &self.name)
            .field("payload", &Hidden(&self.payload))
            .field("source_node", &self.source_node)
            .field("deadline", &self.deadline)
            .field("to", &self.to)
            .field("relay_factor", &self.relay_factor)
            .field("responded", &self.responded)
            .finish()
    }
}

/// Whether a [`QueryRequest`] was answered. Clones share it, and equality ignores it.
#[derive(Debug, Clone, Default)]
struct Responded(Arc<AtomicBool>);

impl PartialEq for Responded {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Responded {}

/// An ack or response to a query sent from here (gossip.md §13.5).
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum QueryReply {
    /// The query reached `from` and applies there.
    Ack {
        /// The responding node.
        from: String,
    },
    /// `from` answered.
    Response {
        /// The responding node.
        from: String,
        /// Response payload.
        payload: Vec<u8>,
    },
}

/// Without the payload, which can hold a gossip key.
impl fmt::Debug for QueryReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ack { from } => f.debug_struct("Ack").field("from", from).finish(),
            Self::Response { from, payload } => f
                .debug_struct("Response")
                .field("from", from)
                .field("payload", &Hidden(payload))
                .finish(),
        }
    }
}

/// A local query collecting acks and responses until its deadline (gossip.md §13.5).
#[derive(Debug)]
struct Pending {
    sent: BroadcastId,
    deadline: Duration,
    acks: BTreeSet<String>,
    responses: BTreeSet<String>,
}

/// A running name conflict resolution (gossip.md §13.7; ruling M4b-Q83: one at a time).
#[derive(Debug)]
struct Conflict {
    id: QueryId,
    /// Counted responses (ruling M4b-Q111).
    responses: usize,
    /// Those naming the local address and port.
    matching: usize,
}

/// The `_serf_conflict` record of `m` (gossip.md §13.7; widths per ruling M4b-Q90).
fn record_of(m: &SerfMember) -> MemberRecord {
    let [
        protocol_min,
        protocol_max,
        protocol_cur,
        delegate_min,
        delegate_max,
        delegate_cur,
    ] = m.vsn.0;
    MemberRecord {
        name: m.name.clone(),
        addr: ip_bytes(m.addr),
        port: m.addr.port(),
        tags: m.tags.clone(),
        status: m.status as i64, // gossip.md §13.1
        protocol_min,
        protocol_max,
        protocol_cur,
        delegate_min,
        delegate_max,
        delegate_cur,
    }
}

/// The default query timeout (gossip.md §13.5): `gossip_interval x mult x ceil(log10(alive +
/// 1))`.
#[must_use]
pub fn default_query_timeout(gossip_interval: Duration, mult: u32, alive: usize) -> Duration {
    // ceil(log10(n + 1)) is the number of decimal digits of n, and 0 for 0.
    let digits = alive.checked_ilog10().map_or(0, |d| d.saturating_add(1));
    gossip_interval.saturating_mul(mult).saturating_mul(digits)
}

/// Applies a restored snapshot clock `v` (ruling M4b-Q115) and records it as last written.
fn restore_clock(clock: &mut LamportClock, v: u64, written: &mut u64) {
    clock.catch_up(v.saturating_add(1));
    if v < TOP {
        *written = (*written).max(v);
    }
}

/// The slot of `ltime` in a buffer of `len` slots whose clock is at `clock`, or `None` when
/// it is more than `len` behind (gossip.md §13.4, §13.5: the length is the window).
fn slot_of(ltime: u64, clock: u64, len: usize) -> Option<usize> {
    let window = u64::try_from(len).unwrap_or(u64::MAX);
    if clock > window && ltime < clock.saturating_sub(window) {
        return None;
    }
    usize::try_from(ltime.checked_rem(window)?).ok()
}

/// A user event (gossip.md §12.2, §13.4). Products only read it (ruling M4b-Q127).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UserEventInfo {
    /// Event clock time.
    pub ltime: u64,
    /// Event name.
    pub name: String,
    /// Event payload.
    pub payload: Vec<u8>,
    /// May be coalesced (`CC`).
    pub coalesce: bool,
}

/// A Serf call that is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SerfError {
    /// A user event whose name plus payload, or whose encoded message, exceeds
    /// `SerfLimits::user_event_size` (gossip.md §13.4).
    #[error("user event of {len} bytes, over {max}")]
    EventTooLarge {
        /// Name plus payload, or the encoded message, bytes.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// `force_leave` named the local node, which leaves with `begin_leave`.
    #[error("the local node cannot be forced out; leave it instead")]
    ForceLeaveSelf,
    /// The member, event or query clock is above `u64::MAX - 2^32`, where peers drop every
    /// time (ruling M4b-Q102).
    #[error("the clock is exhausted")]
    ClockExhausted,
    /// An encoded query over `SerfLimits::query_size` (gossip.md §13.5).
    #[error("query of {len} bytes, over {max}")]
    QueryTooLarge {
        /// The encoded query, bytes.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// The local Serf protocol (`Vsn[5]`, 0 before memberlist reported the local member) is
    /// below 4, the least that sends queries (gossip.md §13.5).
    #[error("Serf protocol {0} is too old for queries")]
    ProtocolTooOld(u8),
    /// An encoded response over `SerfLimits::query_response_size` (gossip.md §13.5).
    #[error("query response of {len} bytes, over {max}")]
    ResponseTooLarge {
        /// The encoded response, bytes.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// The query was answered already (gossip.md §13.5: at most once).
    #[error("the query was answered already")]
    AlreadyResponded,
    /// The query's deadline passed.
    #[error("the query's deadline passed")]
    DeadlinePassed,
}

/// Where the local node is in its own leave (ruling M4b-Q103).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lifecycle {
    Alive,
    Leaving,
    Left,
}

/// An intent for a node that memberlist has not reported yet (gossip.md §13.1).
#[derive(Debug, Clone, Copy)]
struct Recent {
    ltime: u64,
    leave: bool,
    at: Duration,
}

/// Inbound messages per second as a token bucket whose burst is the rate, kept as the time
/// the bucket would be full again (ruling M4b-Q77).
#[derive(Debug, Clone, Copy)]
struct Rate {
    full_at: Duration,
    cost: Duration,
}

impl Rate {
    fn new(per_second: u32) -> Self {
        Self {
            full_at: Duration::ZERO,
            cost: Duration::from_secs(1)
                .checked_div(per_second)
                .unwrap_or(Duration::MAX),
        }
    }

    /// Takes a token at `now`; false when none is left.
    fn take(&mut self, now: Duration) -> bool {
        let next = self.full_at.max(now).saturating_add(self.cost);
        if next > now.saturating_add(Duration::from_secs(1)) {
            return false;
        }
        self.full_at = next;
        true
    }
}

/// Entries applied per [`Serf::state_merge_step`].
// ruling: M4b-Q84 — as memberlist's merge batches (M4b-Q52).
const STATE_BATCH: usize = 4096;

/// A Serf push/pull state that passed [`begin_state_merge`], for [`Serf::state_merge_step`]
/// (gossip.md §12.4; ruling M4b-Q84).
#[derive(Debug)]
pub struct StateMerge {
    /// Steps 1 and 4, for the first step.
    clocks: Option<Clocks>,
    /// The member and event clocks after step 1: the highest times applied (ruling
    /// M4b-Q105).
    bounds: (u64, u64),
    /// Steps 2, 3 and 5, in order.
    work: std::vec::IntoIter<Work>,
}

#[derive(Debug)]
struct Clocks {
    member: u64,
    event: u64,
    query: u64,
    ignore_old: bool,
}

#[derive(Debug)]
enum Work {
    Leave(LeaveIntent),
    Join(JoinIntent),
    Event(UserEvent),
}

/// Decodes and checks a Serf push/pull state without any lock (gossip.md §12.4; ruling
/// M4b-Q84). `ignore_old` is the join's ignore-old mark (§12.4 step 4, ruling M4b-Q81); it
/// applies only when `join` is true. Slots past `event_buffer` are ignored (ruling M4b-Q75).
///
/// # Errors
/// As [`decode_state`], and [`SerfWireError::TooManyEntries`] when `StatusLTimes` plus
/// `LeftMembers` exceed `max_state_entries` (ruling M4b-Q75).
pub fn begin_state_merge(
    state: &[u8],
    join: bool,
    ignore_old: bool,
    limits: &SerfLimits,
) -> Result<StateMerge, SerfWireError> {
    let s: SerfPushPull = decode_state(state, limits)?;
    let len = s.status_ltimes.len().saturating_add(s.left_members.len());
    if len > limits.max_state_entries {
        return Err(SerfWireError::TooManyEntries {
            len,
            max: limits.max_state_entries,
        });
    }
    let left: BTreeSet<&String> = s.left_members.iter().collect();
    // gossip.md §12.4 step 2: a leave at `StatusLTimes[name] + 1`.
    let leaves = s.left_members.iter().filter_map(|node| {
        let at = s.status_ltimes.get(node).copied().unwrap_or(0);
        Some(Work::Leave(LeaveIntent {
            ltime: at.checked_add(1)?,
            node: node.clone(),
            prune: false,
        }))
    });
    // Step 3: a join for every other name.
    let joins = s
        .status_ltimes
        .iter()
        .filter(|(node, _)| !left.contains(node))
        .map(|(node, &ltime)| {
            Work::Join(JoinIntent {
                ltime,
                node: node.clone(),
            })
        });
    let mut work: Vec<Work> = leaves.chain(joins).collect();
    // Step 5: every event of every slot.
    for slot in s.events.into_iter().take(limits.event_buffer).flatten() {
        work.extend(slot.events.into_iter().map(|e| {
            Work::Event(UserEvent {
                ltime: slot.ltime,
                name: e.name,
                payload: e.payload,
                cc: false,
            })
        }));
    }
    Ok(StateMerge {
        clocks: Some(Clocks {
            member: s.ltime,
            event: s.event_ltime,
            query: s.query_ltime,
            ignore_old: join && ignore_old,
        }),
        bounds: (0, 0),
        work: work.into_iter(),
    })
}

/// Serf over memberlist, sans-I/O (ARC-2).
pub struct Serf {
    name: String,
    /// Set only by `begin_leave` and `finish_leave` (ruling M4b-Q103).
    lifecycle: Lifecycle,
    cfg: SerfConfig,
    rng: Arc<dyn Rng>,
    /// memberlist's gossip interval, for the default query timeout (gossip.md §13.5).
    gossip_interval: Duration,
    member_clock: LamportClock,
    event_clock: LamportClock,
    query_clock: LamportClock,
    /// The minimum accepted event time (gossip.md §13.4).
    event_min_time: u64,
    /// The minimum accepted query time (gossip.md §13.5, §14).
    query_min_time: u64,
    /// A snapshot is kept: set by `restore` (gossip.md §14).
    snapshotting: bool,
    /// Snapshot lines not yet polled (gossip.md §14).
    snap: VecDeque<SnapshotRecord>,
    /// The last member, event and query clock values handed to the snapshot.
    snap_written: [u64; 3],
    /// The alive set of the replayed snapshot (gossip.md §13.6 rejoin).
    rejoin: BTreeMap<String, SocketAddr>,
    /// One slot per event time modulo its length (gossip.md §13.4).
    event_buffer: Vec<Option<EventSlot>>,
    event_rate: Rate,
    /// The query ids seen at each query time modulo its length (gossip.md §13.5).
    query_buffer: Vec<Option<(u64, Vec<u32>)>>,
    query_rate: Rate,
    relay_rate: Rate,
    /// Keyring queries are answered ([`Serf::answer_key_queries`]).
    key_queries: bool,
    /// Those not yet polled.
    key_requests: VecDeque<QueryRequest>,
    /// Local queries collecting replies.
    pending: BTreeMap<QueryId, Pending>,
    replies: VecDeque<(QueryId, QueryReply)>,
    /// The ignore-old mark of the running join (gossip.md §12.4 step 4, ruling M4b-Q81).
    join_ignore_old: bool,
    members: BTreeMap<String, SerfMember>,
    recent: BTreeMap<String, Recent>,
    /// `recent` by `(LTime, name)`, for eviction (ruling M4b-Q75).
    recent_order: BTreeSet<(u64, String)>,
    intents: BroadcastQueue,
    queries: BroadcastQueue,
    events: BroadcastQueue,
    /// Members to erase at a time (gossip.md §13.3 Prune).
    prunes: BTreeMap<String, Duration>,
    /// When each failed or left member last failed or left (gossip.md §13.1, §13.6).
    down_since: BTreeMap<String, Duration>,
    conflict: Option<Conflict>,
    /// At most one join per reconnect tick and one shutdown per resolution.
    actions: VecDeque<SerfAction>,
    out: VecDeque<SerfEvent>,
    sends: Vec<(SocketAddr, Vec<u8>)>,
    next_queue_check: Duration,
    next_reap: Duration,
    next_reconnect: Duration,
    /// The local coordinate (gossip.md §15), with the reference's default configuration.
    coord: CoordinateClient,
    /// The latest coordinate of each member (§15.6): at most one per member of `members`,
    /// dropped on erase (ruling M4b-Q82).
    coords: BTreeMap<String, Coordinate>,
}

/// The name only: the queues can hold gossip keys.
impl fmt::Debug for Serf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Serf")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl Serf {
    /// A Serf for the local node `name`; `cfg` must pass [`SerfConfig::validate`]. The three
    /// queues use the retransmit multiplier of `ml` (gossip.md §11.1), and each clock is
    /// incremented once (§12.3). The local member appears with memberlist's join event.
    #[must_use]
    pub fn new(
        name: String,
        cfg: SerfConfig,
        ml: &Timings,
        rng: Arc<dyn Rng>,
        now: Duration,
    ) -> Self {
        let mut clock = LamportClock::new();
        clock.increment(); // gossip.md §12.3
        let t = cfg.timings;
        Self {
            name,
            lifecycle: Lifecycle::Alive,
            // gossip.md §15: the library default, which Consul does not change.
            coord: CoordinateClient::new(CoordinateConfig::default(), Arc::clone(&rng)),
            rng,
            gossip_interval: ml.gossip_interval,
            member_clock: clock,
            event_clock: clock,
            query_clock: clock,
            event_min_time: 0,
            query_min_time: 0,
            snapshotting: false,
            snap: VecDeque::new(),
            snap_written: [0; 3],
            rejoin: BTreeMap::new(),
            event_buffer: vec![None; cfg.limits.event_buffer],
            event_rate: Rate::new(cfg.limits.event_rate),
            query_buffer: vec![None; cfg.limits.query_buffer],
            query_rate: Rate::new(cfg.limits.query_rate),
            relay_rate: Rate::new(cfg.limits.relay_rate),
            key_queries: false,
            key_requests: VecDeque::new(),
            pending: BTreeMap::new(),
            replies: VecDeque::new(),
            join_ignore_old: false,
            members: BTreeMap::new(),
            recent: BTreeMap::new(),
            recent_order: BTreeSet::new(),
            intents: BroadcastQueue::new(ml.retransmit_mult),
            queries: BroadcastQueue::new(ml.retransmit_mult),
            events: BroadcastQueue::new(ml.retransmit_mult),
            prunes: BTreeMap::new(),
            down_since: BTreeMap::new(),
            conflict: None,
            actions: VecDeque::new(),
            out: VecDeque::new(),
            sends: Vec::new(),
            next_queue_check: now.saturating_add(t.queue_check_interval),
            next_reap: now.saturating_add(t.reap_interval),
            next_reconnect: now.saturating_add(t.reconnect_interval),
            coords: BTreeMap::new(),
            cfg,
        }
    }

    /// Applies a memberlist event (gossip.md §13.2).
    pub fn on_member_event(&mut self, ev: &MemberEvent, now: Duration) {
        match ev {
            MemberEvent::Join(m) => self.on_join(m, now),
            MemberEvent::Leave(m) => {
                let Some(member) = self.members.get_mut(&m.name) else {
                    return;
                };
                let (status, event): (_, fn(SerfMember) -> SerfEvent) = match member.status {
                    MemberStatus::Leaving => (MemberStatus::Left, SerfEvent::MemberLeave),
                    MemberStatus::Alive => (MemberStatus::Failed, SerfEvent::MemberFailed),
                    _ => return,
                };
                member.status = status;
                let ev = event(member.clone());
                self.out.push_back(ev);
                self.down_since.insert(m.name.clone(), now);
                if self.snapshotting {
                    self.snap.push_back(SnapshotRecord::NotAlive {
                        name: m.name.clone(),
                    });
                }
            }
            MemberEvent::Update(m) => {
                if let Some(member) = self.members.get_mut(&m.name) {
                    member.refresh(m);
                    let ev = SerfEvent::MemberUpdate(member.clone());
                    self.out.push_back(ev);
                }
            }
        }
    }

    fn on_join(&mut self, m: &Member, now: Duration) {
        let held = self.held(&m.name, now).copied();
        self.down_since.remove(&m.name);
        let member = match self.members.entry(m.name.clone()) {
            Entry::Vacant(e) => {
                let mut new = SerfMember::from_memberlist(m);
                if let Some(r) = held {
                    new.status_ltime = r.ltime;
                    if r.leave {
                        new.status = MemberStatus::Leaving;
                    }
                }
                e.insert(new)
            }
            Entry::Occupied(e) => {
                let known = e.into_mut();
                known.status = MemberStatus::Alive;
                known.refresh(m);
                known
            }
        };
        let ev = SerfEvent::MemberJoin(member.clone());
        if self.snapshotting {
            self.snap.push_back(SnapshotRecord::Alive {
                name: member.name.clone(),
                addr: member.addr,
            });
        }
        self.out.push_back(ev);
    }

    /// Handles a Serf message, the bytes after the memberlist `user` type (gossip.md §12.1),
    /// from a datagram or a stream. An intent, user event or query accepted as new is
    /// rebroadcast with the received bytes (§11.2). The push/pull state is not a `user`
    /// message and does not decode here (ruling M4b-Q98).
    pub fn on_message(&mut self, msg: &[u8], now: Duration) {
        // ruling: M4b-Q101 — an intent over `intent_size` bytes, trailing bytes included,
        // could never be sent on; it is dropped before its decode.
        // ruling: M4b-Q74 — so is a user event over `user_event_size`.
        let limits = self.cfg.limits;
        match msg.first() {
            Some(&(JOIN | LEAVE)) if msg.len() > limits.intent_size => return,
            Some(&USER_EVENT) if msg.len() > limits.user_event_size => return,
            // ruling: M4b-Q74 — and a query, response or relay over its limit.
            Some(&QUERY) if msg.len() > limits.query_size => return,
            Some(&(QUERY_RESPONSE | RELAY)) if msg.len() > limits.query_response_size => return,
            _ => {}
        }
        match decode_serf(msg) {
            // ruling: M4b-Q102 — an implausible time is dropped before it is witnessed.
            Ok(SerfMsg::Join(j)) if self.member_clock.plausible(j.ltime) => {
                if self.on_join_intent(&j, now) {
                    self.push_intent(msg.to_vec());
                }
            }
            Ok(SerfMsg::Leave(l)) if self.member_clock.plausible(l.ltime) => {
                if self.on_leave_intent(&l, now) {
                    self.push_intent(msg.to_vec());
                }
            }
            Ok(SerfMsg::UserEvent(e)) if self.on_user_event(&e, Some(now)) => {
                self.events.push(None, msg.to_vec());
            }
            // gossip.md §13.5: rebroadcast unless asked not to, even if the filters do not match.
            Ok(SerfMsg::Query(q))
                if self.on_query(&q, now, true) && q.flags & QUERY_FLAG_NO_BROADCAST == 0 =>
            {
                self.queries.push(None, msg.to_vec());
            }
            Ok(SerfMsg::QueryResponse(r)) => self.on_response(r, now),
            Ok(SerfMsg::Relay(h, inner)) => self.on_relay(&h, inner, now),
            _ => {}
        }
    }

    /// gossip.md §13.4 receive; with `gossip_at`, the event also needs a token of the
    /// `event_rate` bucket (ruling M4b-Q77). True when it is recorded and delivered.
    fn on_user_event(&mut self, e: &UserEvent, gossip_at: Option<Duration>) -> bool {
        let limits = self.cfg.limits;
        // ruling: M4b-Q102 — an implausible time is dropped before it is witnessed.
        // ruling: M4b-Q74 — so is a name plus payload over `user_event_size`.
        if !self.event_clock.plausible(e.ltime)
            || e.name.len().saturating_add(e.payload.len()) > limits.user_event_size
        {
            return false;
        }
        self.event_clock.witness(e.ltime);
        if e.ltime < self.event_min_time {
            return false;
        }
        let Some(slot) = slot_of(e.ltime, self.event_clock.time(), self.event_buffer.len())
            .and_then(|i| self.event_buffer.get_mut(i))
        else {
            return false;
        };
        let same = slot.as_ref().filter(|s| s.ltime == e.ltime);
        let dup = |x: &EventEntry| x.name == e.name && x.payload == e.payload;
        // ruling: M4b-Q75 — at most `slot_entries` per slot.
        if same.is_some_and(|s| s.events.iter().any(dup) || s.events.len() >= limits.slot_entries) {
            return false;
        }
        if gossip_at.is_some_and(|now| !self.event_rate.take(now)) {
            return false;
        }
        let entry = EventEntry {
            name: e.name.clone(),
            payload: e.payload.clone(),
        };
        match slot {
            Some(s) if s.ltime == e.ltime => s.events.push(entry),
            _ => {
                *slot = Some(EventSlot {
                    ltime: e.ltime,
                    events: vec![entry],
                });
            }
        }
        self.snap_clock(1, e.ltime);
        self.out.push_back(SerfEvent::User(UserEventInfo {
            ltime: e.ltime,
            name: e.name.clone(),
            payload: e.payload.clone(),
            coalesce: e.cc,
        }));
        true
    }

    /// Sends a user event (gossip.md §13.4): `LTime` is the event clock, which is then
    /// incremented; the event is applied locally and queued.
    ///
    /// # Errors
    /// [`SerfError::EventTooLarge`] when the name plus payload, or the encoded message,
    /// exceeds `user_event_size`, and [`SerfError::ClockExhausted`] when the event clock is
    /// above `u64::MAX - 2^32`; nothing changes.
    pub fn user_event(
        &mut self,
        name: &str,
        payload: &[u8],
        coalesce: bool,
        now: Duration,
    ) -> Result<(), SerfError> {
        // ruling: M4b-Q77 — only events that arrive by gossip take a rate token.
        let _ = now;
        let max = self.cfg.limits.user_event_size;
        let len = name.len().saturating_add(payload.len());
        if len > max {
            return Err(SerfError::EventTooLarge { len, max });
        }
        let ltime = self.event_clock.time();
        // ruling: M4b-Q102 — peers would drop a time this high, and the clock must not wrap.
        if !self.event_clock.plausible(ltime) {
            return Err(SerfError::ClockExhausted);
        }
        let e = UserEvent {
            ltime,
            name: name.to_owned(),
            payload: payload.to_vec(),
            cc: coalesce,
        };
        let msg = encode_serf(&SerfMsg::UserEvent(e.clone()));
        if msg.len() > max {
            return Err(SerfError::EventTooLarge {
                len: msg.len(),
                max,
            });
        }
        self.event_clock.increment();
        self.on_user_event(&e, None);
        self.events.push(None, msg);
        Ok(())
    }

    /// Sends a query (gossip.md §13.5): a random 31-bit `ID`, `LTime` the query clock read
    /// before the local handling (which witnesses it), and the local member's address, port
    /// and name. The local node handles it as any member does, then it is queued; acks and
    /// responses arrive through [`Serf::poll_reply`] until the timeout.
    ///
    /// Every pending query is kept until its timeout with up to `query_responses` replies, so
    /// the caller bounds how many queries run at once.
    ///
    /// # Errors
    /// [`SerfError::ProtocolTooOld`] below Serf protocol 4, [`SerfError::ClockExhausted`]
    /// when the query clock is above `u64::MAX - 2^32` (ruling M4b-Q102) and
    /// [`SerfError::QueryTooLarge`] for an encoded query over `query_size`; nothing changes.
    pub fn query(
        &mut self,
        name: &str,
        payload: &[u8],
        params: QueryParams,
        now: Duration,
    ) -> Result<QueryId, SerfError> {
        let local = self.members.get(&self.name);
        let addr = local.map_or(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)), |m| m.addr);
        let vsn = local.and_then(|m| m.vsn.0.get(VSN_SERF_CUR).copied());
        let vsn = vsn.unwrap_or(0);
        if vsn < QUERY_MIN_PROTOCOL {
            return Err(SerfError::ProtocolTooOld(vsn));
        }
        let ltime = self.query_clock.time();
        if !self.query_clock.plausible(ltime) {
            return Err(SerfError::ClockExhausted);
        }
        let alive = self
            .members
            .values()
            .filter(|m| m.status == MemberStatus::Alive);
        let timeout = params.timeout.unwrap_or_else(|| {
            let mult = self.cfg.timings.query_timeout_mult;
            default_query_timeout(self.gossip_interval, mult, alive.count())
        });
        let q = Query {
            ltime,
            // gossip.md §13.5: a random non-negative 31-bit number.
            id: u32::try_from(self.rng.next_u64() >> 33).unwrap_or(0),
            addr: ip_bytes(addr),
            port: addr.port(),
            source_node: self.name.clone(),
            filters: params
                .filters
                .into_iter()
                .map(|f| encode_filter(&f))
                .collect(),
            flags: if params.request_ack {
                QUERY_FLAG_ACK
            } else {
                0
            },
            relay_factor: params.relay_factor,
            timeout: i64::try_from(timeout.as_nanos()).unwrap_or(i64::MAX),
            name: name.to_owned(),
            payload: payload.to_vec(),
        };
        let msg = encode_serf(&SerfMsg::Query(q.clone()));
        let max = self.cfg.limits.query_size;
        if msg.len() > max {
            return Err(SerfError::QueryTooLarge {
                len: msg.len(),
                max,
            });
        }
        let id = QueryId { ltime, id: q.id };
        let pending = Pending {
            sent: self.queries.push(None, msg),
            deadline: now.saturating_add(timeout),
            acks: BTreeSet::new(),
            responses: BTreeSet::new(),
        };
        self.pending.insert(id, pending);
        self.on_query(&q, now, false);
        Ok(id)
    }

    /// gossip.md §13.5 receive; one that arrives by gossip also needs a `query_rate` token
    /// (ruling M4b-Q77). True when it is new and recorded, whether its filters match or not.
    fn on_query(&mut self, q: &Query, now: Duration, gossip: bool) -> bool {
        // ruling: M4b-Q102 — an implausible time is dropped before it is witnessed.
        if !self.query_clock.plausible(q.ltime) {
            return false;
        }
        self.query_clock.witness(q.ltime);
        if q.ltime < self.query_min_time {
            return false;
        }
        let limits = self.cfg.limits;
        let Some(slot) = slot_of(q.ltime, self.query_clock.time(), self.query_buffer.len())
            .and_then(|i| self.query_buffer.get_mut(i))
        else {
            return false;
        };
        let same = slot.as_ref().filter(|(t, _)| *t == q.ltime);
        // ruling: M4b-Q75 — at most `slot_entries` ids per slot.
        if same.is_some_and(|(_, ids)| ids.contains(&q.id) || ids.len() >= limits.slot_entries) {
            return false;
        }
        if gossip && !self.query_rate.take(now) {
            return false;
        }
        match slot {
            Some((t, ids)) if *t == q.ltime => ids.push(q.id),
            _ => *slot = Some((q.ltime, vec![q.id])),
        }
        // ruling: M4b-Q110 — over `query_filters` filters, the query does not apply here.
        if q.filters.len() > limits.query_filters || !self.filters_match(&q.filters) {
            return true;
        }
        let local = self.local_ip();
        let req = QueryRequest {
            ltime: q.ltime,
            id: q.id,
            name: q.name.clone(),
            payload: q.payload.clone(),
            source_node: q.source_node.clone(),
            // ruling: M4b-Q107 — a `Timeout` of zero or below ends at receipt.
            deadline: now
                .saturating_add(Duration::from_nanos(u64::try_from(q.timeout).unwrap_or(0))),
            // ruling: M4b-Q106 — an `Addr` that is not 4 or 16 bytes, fails the M4b-Q47
            // filter or has port 0 names no reply address.
            to: ip_from(&q.addr)
                .filter(|ip| usable(*ip, local))
                .zip(Some(q.port).filter(|p| *p != 0))
                .map(|(ip, port)| SocketAddr::new(ip, port)),
            // ruling: M4b-Q76 — clamped.
            relay_factor: q.relay_factor.min(limits.max_relay_factor),
            responded: Responded::default(),
        };
        if q.flags & QUERY_FLAG_ACK != 0 {
            let ack = QueryResponse {
                ltime: q.ltime,
                id: q.id,
                from: self.name.clone(),
                flags: QUERY_FLAG_ACK,
                payload: Vec::new(),
            };
            // ruling: M4b-Q108 — an ack over `query_response_size` is not sent.
            let _ = self.reply(&req, ack);
        }
        if q.name == CONFLICT_QUERY {
            self.answer_conflict(&req, &q.payload);
        }
        if self.key_queries && KeyOp::is_query(&q.name) {
            // Else the same datagram, sent again after a restart, works once more.
            self.snap_clock(2, q.ltime);
            self.key_requests.push_back(req);
        } else if !q.name.starts_with(INTERNAL_QUERY) {
            self.snap_clock(2, q.ltime);
            self.out.push_back(SerfEvent::Query(req));
        }
        true
    }

    /// From now on a keyring query is kept for [`Serf::poll_key_request`]; before, as any
    /// internal query without an answer here, it is only rebroadcast.
    pub fn answer_key_queries(&mut self) {
        self.key_queries = true;
    }

    /// The next keyring query to answer with [`Serf::answer_key`], oldest first.
    pub fn poll_key_request(&mut self) -> Option<QueryRequest> {
        self.key_requests.pop_front()
    }

    /// Whether other members still wait for the query `q` of this node.
    #[must_use]
    pub fn query_waits(&self, q: &QueryRequest) -> bool {
        let id = QueryId {
            ltime: q.ltime,
            id: q.id,
        };
        let alive = |m: &SerfMember| m.name != self.name && m.status == MemberStatus::Alive;
        q.source_node == self.name
            && self
                .pending
                .get(&id)
                .is_some_and(|p| !self.queries.is_done(p.sent))
            && self.members.values().any(alive)
    }

    /// As [`Serf::respond`], but an own query is answered without a packet
    /// (agent-operations.md §8.1), which need not come back to this node.
    ///
    /// # Errors
    /// As [`Serf::respond`].
    pub fn answer_key(
        &mut self,
        q: &QueryRequest,
        payload: &[u8],
        now: Duration,
    ) -> Result<(), SerfError> {
        let id = QueryId {
            ltime: q.ltime,
            id: q.id,
        };
        if q.source_node != self.name || !self.pending.contains_key(&id) {
            return self.respond(q, payload, now);
        }
        let r = QueryResponse {
            ltime: q.ltime,
            id: q.id,
            from: self.name.clone(),
            flags: 0,
            payload: payload.to_vec(),
        };
        self.on_response(r, now);
        Ok(())
    }

    /// gossip.md §13.7: every receiver but the node named answers with `[6]` + its record
    /// for the name, nil when unknown.
    fn answer_conflict(&mut self, q: &QueryRequest, name: &[u8]) {
        if name == self.name.as_bytes() {
            return;
        }
        let record = std::str::from_utf8(name)
            .ok()
            .and_then(|n| self.members.get(n))
            .map(record_of);
        let r = QueryResponse {
            ltime: q.ltime,
            id: q.id,
            from: self.name.clone(),
            flags: 0,
            payload: encode_conflict_response(record.as_ref()),
        };
        // gossip.md §13.5: a response over `query_response_size` is not sent.
        let _ = self.reply(q, r);
    }

    /// memberlist reports that `other` claims the name of `existing` (gossip.md §10.11,
    /// §13.7). Only a conflict about the local node acts, and only with name conflict
    /// resolution on: a `_serf_conflict` query naming the local node, with the default
    /// timeout, whose outcome may be [`SerfAction::Shutdown`]. One resolution runs at a time
    /// (ruling M4b-Q83); other conflicts, and one about another node, do nothing observable
    /// (ruling M4b-Q113).
    pub fn on_conflict(&mut self, existing: &Member, other: &Member, now: Duration) {
        // ruling: M4b-Q113 — "only logged" cases (another node's conflict, a running
        // resolution, resolution off) do nothing observable; the claimant is for the log.
        let _ = other;
        if existing.name != self.name
            || !self.cfg.name_conflict_resolution
            || self.conflict.is_some()
        {
            return;
        }
        let name = self.name.clone();
        // ruling: M4b-Q113 — a query this node cannot send (protocol too old, clock
        // exhausted) does nothing observable.
        if let Ok(id) = self.query(CONFLICT_QUERY, name.as_bytes(), QueryParams::default(), now) {
            self.conflict = Some(Conflict {
                id,
                responses: 0,
                matching: 0,
            });
        }
    }

    /// A reply to the running conflict query that counts (ruling M4b-Q111): a response, not
    /// an ack, whose `From` is a member here other than the local node and alive or leaving,
    /// with a payload of `[6]` + a record or nil (gossip.md §13.7). `None` when it does not
    /// count.
    #[allow(clippy::option_option)] // as `decode_conflict_response`: nil is a reply
    fn conflict_record(&self, r: &QueryResponse) -> Option<Option<MemberRecord>> {
        let member = self.members.get(&r.from).filter(|m| {
            m.name != self.name && matches!(m.status, MemberStatus::Alive | MemberStatus::Leaving)
        });
        if r.flags & QUERY_FLAG_ACK != 0 || member.is_none() {
            return None;
        }
        decode_conflict_response(&r.payload)
    }

    /// Counts a conflict reply that passed [`Serf::conflict_record`] and the per-name
    /// duplicate rule; nil counts as a response that does not match.
    fn count_conflict(&mut self, record: Option<MemberRecord>) {
        let local = self.members.get(&self.name).map(|m| m.addr);
        // ruling: M4b-Q111 — `Addr` compared in canonical form (M4b-Q47).
        let matched = record.zip(local).is_some_and(|(m, at)| {
            ip_from(&m.addr) == Some(at.ip().to_canonical()) && m.port == at.port()
        });
        if let Some(c) = self.conflict.as_mut() {
            c.responses = c.responses.saturating_add(1);
            c.matching = c.matching.saturating_add(usize::from(matched));
        }
    }

    /// The next action for the `Pool`, oldest first.
    pub fn poll_action(&mut self) -> Option<SerfAction> {
        self.actions.pop_front()
    }

    /// Whether every filter matches here (gossip.md §13.5).
    fn filters_match(&self, filters: &[Vec<u8>]) -> bool {
        filters.iter().all(|f| match decode_filter(f) {
            Some(Filter::Nodes(nodes)) => nodes.contains(&self.name),
            Some(Filter::Tag { tag, expr }) => {
                let value = self.cfg.tags.get(&tag).map_or("", String::as_str);
                // ruling: M4b-Q86 — compiled size capped at `regex_size`; an expression that
                // does not compile does not match.
                RegexBuilder::new(&expr)
                    .size_limit(self.cfg.limits.regex_size)
                    .build()
                    .is_ok_and(|re| re.is_match(value))
            }
            None => false,
        })
    }

    /// Sends `r` to the query's `Addr:Port` and through its relays (gossip.md §13.5); nothing
    /// without a reply address (ruling M4b-Q106).
    fn reply(&mut self, q: &QueryRequest, r: QueryResponse) -> Result<(), SerfError> {
        let Some(to) = q.to else {
            return Ok(());
        };
        let max = self.cfg.limits.query_response_size;
        let msg = encode_serf(&SerfMsg::QueryResponse(r));
        if msg.len() > max {
            return Err(SerfError::ResponseTooLarge {
                len: msg.len(),
                max,
            });
        }
        let targets = self.relay_targets(q.relay_factor);
        let header = RelayHeader {
            dest_addr: RelayAddr {
                ip: ip_bytes(to),
                port: i64::from(to.port()),
                zone: String::new(),
            },
            dest_name: q.source_node.clone(),
        };
        let relay = encode_serf(&SerfMsg::Relay(header, msg.clone()));
        self.sends.push((to, msg));
        // ruling: M4b-Q76 — a relay over the limit is skipped; the direct response still goes.
        if relay.len() <= max {
            self.sends
                .extend(targets.into_iter().map(|to| (to, relay.clone())));
        } else if KeyOp::is_query(&q.name) && !targets.is_empty() {
            // unsu text
            tracing::warn!(
                query = q.name,
                from = q.source_node,
                bytes = relay.len(),
                max,
                "the answer to a key query is too long for a relay and goes directly only"
            );
        }
        Ok(())
    }

    /// `factor` random members that are alive, have Serf protocol max 5 or more and are not
    /// the local node, when at least `factor + 1` members of any status, the local node
    /// included, are known (gossip.md §13.5; ruling M4b-Q109: fewer go when fewer qualify).
    fn relay_targets(&self, factor: u8) -> Vec<SocketAddr> {
        let n = usize::from(factor);
        if n == 0 || self.members.len() <= n {
            return Vec::new();
        }
        let mut targets: Vec<SocketAddr> = self
            .members
            .values()
            .filter(|m| {
                m.status == MemberStatus::Alive
                    && m.name != self.name
                    && m.vsn.0.get(VSN_SERF_MAX) >= Some(&RELAY_MIN_PROTOCOL)
            })
            .map(|m| m.addr)
            .collect();
        shuffle(self.rng.as_ref(), &mut targets);
        targets.truncate(n);
        targets
    }

    /// Answers `q` (gossip.md §13.5): a response sent to the query's `Addr:Port` and relayed
    /// through `RelayFactor` members; a relay over `query_response_size` is skipped (ruling
    /// M4b-Q76). A query without a usable reply address is answered with nothing sent
    /// (ruling M4b-Q106).
    ///
    /// # Errors
    /// [`SerfError::DeadlinePassed`] from `q.deadline` on, [`SerfError::AlreadyResponded`]
    /// after a response was sent, and [`SerfError::ResponseTooLarge`] for an encoded response
    /// over `query_response_size`; nothing is sent.
    pub fn respond(
        &mut self,
        q: &QueryRequest,
        payload: &[u8],
        now: Duration,
    ) -> Result<(), SerfError> {
        // ruling: M4b-Q107 — the deadline is exclusive.
        if now >= q.deadline {
            return Err(SerfError::DeadlinePassed);
        }
        if q.responded.0.load(Ordering::Relaxed) {
            return Err(SerfError::AlreadyResponded);
        }
        let r = QueryResponse {
            ltime: q.ltime,
            id: q.id,
            from: self.name.clone(),
            flags: 0,
            payload: payload.to_vec(),
        };
        self.reply(q, r)?;
        q.responded.0.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// gossip.md §13.5 receiving responses: by `LTime` and `ID`, before the deadline, one ack
    /// and one response per node, and at most `query_responses` in all (ruling M4b-Q78).
    fn on_response(&mut self, r: QueryResponse, now: Duration) {
        let id = QueryId {
            ltime: r.ltime,
            id: r.id,
        };
        let cap = self.cfg.limits.query_responses;
        let conflict = self.conflict.as_ref().is_some_and(|c| c.id == id);
        // ruling: M4b-Q111 — conflict replies are filtered before they take a slot.
        let record = match conflict.then(|| self.conflict_record(&r)) {
            Some(None) => return,
            Some(Some(record)) => Some(record),
            None => None,
        };
        // ruling: M4b-Q107 — the deadline is exclusive.
        let Some(p) = self.pending.get_mut(&id).filter(|p| now < p.deadline) else {
            return;
        };
        if p.acks.len().saturating_add(p.responses.len()) >= cap {
            return;
        }
        let ack = r.flags & QUERY_FLAG_ACK != 0;
        let counted = if ack { &mut p.acks } else { &mut p.responses };
        if !counted.insert(r.from.clone()) {
            return;
        }
        // The conflict query is internal: its replies are counted, not shown.
        if let Some(record) = record {
            self.count_conflict(record);
            return;
        }
        let reply = if ack {
            QueryReply::Ack { from: r.from }
        } else {
            QueryReply::Response {
                from: r.from,
                payload: r.payload,
            }
        };
        self.replies.push_back((id, reply));
    }

    /// Forwards a relay's inner message to `DestAddr` (gossip.md §13.5) when it is a
    /// queryResponse, `DestAddr` passes the M4b-Q47 filter and a `relay_rate` token is left
    /// (rulings M4b-Q76, M4b-Q77).
    fn on_relay(&mut self, h: &RelayHeader, inner: Vec<u8>, now: Duration) {
        if !matches!(decode_serf(&inner), Ok(SerfMsg::QueryResponse(_))) {
            return;
        }
        let local = self.local_ip();
        let ip = ip_from(&h.dest_addr.ip).filter(|ip| usable(*ip, local));
        // ruling: M4b-Q76 — port 0 names no destination.
        let port = u16::try_from(h.dest_addr.port).ok().filter(|p| *p != 0);
        if let Some((ip, port)) = ip.zip(port)
            && self.relay_rate.take(now)
        {
            self.sends.push((SocketAddr::new(ip, port), inner));
        }
    }

    /// The local member's address, unspecified before memberlist reported it, for the
    /// M4b-Q47 filter.
    fn local_ip(&self) -> IpAddr {
        self.members
            .get(&self.name)
            .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |m| m.addr.ip())
    }

    /// The next ack or response to a local query, oldest first. Replies stay queued until
    /// polled, also after the query is done.
    pub fn poll_reply(&mut self) -> Option<(QueryId, QueryReply)> {
        self.replies.pop_front()
    }

    /// Whether the query `id` stopped collecting replies: its timeout ran in
    /// [`Serf::handle_timeout`], or it is unknown.
    #[must_use]
    pub fn query_done(&self, id: QueryId) -> bool {
        !self.pending.contains_key(&id)
    }

    /// The push/pull user state, `[2]` + the §12.4 body: the three clocks, every member's
    /// status time, the left members and the whole event buffer. A leaving member has no
    /// status time in it: the peer reads the time of a name that is not left as a join, and
    /// then the leave intent of the same time, which is still on its way, as an old one.
    #[must_use]
    pub fn local_state(&self) -> Vec<u8> {
        let left = self
            .members
            .values()
            .filter(|m| m.status == MemberStatus::Left);
        encode_serf(&SerfMsg::PushPull(SerfPushPull {
            ltime: self.member_clock.time(),
            status_ltimes: self
                .members
                .values()
                .filter(|m| m.status != MemberStatus::Leaving)
                .map(|m| (m.name.clone(), m.status_ltime))
                .collect(),
            left_members: left.map(|m| m.name.clone()).collect(),
            event_ltime: self.event_clock.time(),
            events: self.event_buffer.clone(),
            query_ltime: self.query_clock.time(),
        }))
    }

    /// Marks the running join as one that ignores old events (gossip.md §12.4 step 4; ruling
    /// M4b-Q81: the `Pool` sets it for one join at a time).
    pub fn set_join_ignore_old(&mut self, on: bool) {
        self.join_ignore_old = on;
    }

    /// The mark of [`Serf::set_join_ignore_old`].
    pub(crate) fn join_ignore_old(&self) -> bool {
        self.join_ignore_old
    }

    /// Merges a peer's push/pull state at once: [`begin_state_merge`] with the join's
    /// ignore-old mark, then every [`Serf::state_merge_step`]. A state that is refused is
    /// ignored (gossip.md §12.4).
    pub fn merge_remote_state(&mut self, state: &[u8], join: bool, now: Duration) {
        let Ok(mut m) = begin_state_merge(state, join, self.join_ignore_old, &self.cfg.limits)
        else {
            return;
        };
        while !self.state_merge_step(&mut m, now) {}
    }

    /// Applies up to 4096 entries of `m` in the order of gossip.md §12.4; the first step also
    /// witnesses the clocks (step 1) and, for a join that ignores old events, raises the
    /// minimum accepted event time (step 4, which only the replay of step 5 reads). Merged
    /// intents are not queued; replayed events that are accepted are (ruling M4b-Q104).
    /// Returns true once the merge is complete.
    pub fn state_merge_step(&mut self, m: &mut StateMerge, now: Duration) -> bool {
        if let Some(c) = m.clocks.take() {
            // ruling: M4b-Q105 — each clock moves by at most 2^32 per state.
            self.member_clock.catch_up(c.member);
            self.event_clock.catch_up(c.event);
            self.query_clock.catch_up(c.query);
            if c.ignore_old {
                // ruling: M4b-Q105 — never above the event clock.
                let min = c.event.min(self.event_clock.time());
                self.event_min_time = self.event_min_time.max(min);
            }
            m.bounds = (self.member_clock.time(), self.event_clock.time());
        }
        let (member, event) = m.bounds;
        let mut queued = false;
        // ruling: M4b-Q105 — a time above its clock's bound is skipped.
        for w in m.work.by_ref().take(STATE_BATCH) {
            match w {
                Work::Leave(l) if l.ltime <= member => {
                    self.on_leave_intent(&l, now);
                }
                Work::Join(j) if j.ltime <= member => {
                    self.on_join_intent(&j, now);
                }
                // ruling: M4b-Q104 — replay is the §13.4 receive handler; every accepted event
                // is delivered, and queued only with an `event_rate` token.
                Work::Event(e) if e.ltime <= event && self.on_user_event(&e, None) => {
                    let msg = encode_serf(&SerfMsg::UserEvent(e));
                    if msg.len() <= self.cfg.limits.user_event_size && self.event_rate.take(now) {
                        self.events.push(None, msg);
                        queued = true;
                    }
                }
                _ => {}
            }
        }
        if queued {
            let max = self.queue_max();
            self.events.prune(max);
        }
        m.work.as_slice().is_empty()
    }

    /// Queues a received intent for rebroadcast, then prunes the intent queue when it passed
    /// the depth of gossip.md §11.1, so a flood of intents for unknown names cannot grow it
    /// between queue checks.
    fn push_intent(&mut self, msg: Vec<u8>) {
        self.intents.push(None, msg);
        let max = self.queue_max();
        if self.intents.len() > max {
            self.intents.prune(max);
        }
    }

    /// The depth the Serf queues are pruned to (gossip.md §11.1).
    fn queue_max(&self) -> usize {
        self.members
            .len()
            .saturating_mul(2)
            .max(self.cfg.limits.queue_min_depth)
    }

    /// gossip.md §13.3 join intent; true when it is rebroadcast.
    fn on_join_intent(&mut self, j: &JoinIntent, now: Duration) -> bool {
        self.member_clock.witness(j.ltime);
        if j.node == self.name {
            return self.on_own_intent(j.ltime, false, now);
        }
        let Some(member) = self.members.get_mut(&j.node) else {
            return self.remember(&j.node, j.ltime, false, now);
        };
        if j.ltime <= member.status_ltime {
            return false;
        }
        member.status_ltime = j.ltime;
        if member.status == MemberStatus::Leaving {
            member.status = MemberStatus::Alive;
        }
        true
    }

    /// gossip.md §13.3 leave intent; true when it is rebroadcast.
    fn on_leave_intent(&mut self, l: &LeaveIntent, now: Duration) -> bool {
        self.member_clock.witness(l.ltime);
        if l.node == self.name {
            return self.on_own_intent(l.ltime, true, now);
        }
        let Some(member) = self.members.get_mut(&l.node) else {
            return self.remember(&l.node, l.ltime, true, now);
        };
        if l.ltime <= member.status_ltime {
            return false;
        }
        member.status_ltime = l.ltime;
        let at_once = match member.status {
            MemberStatus::Alive => {
                member.status = MemberStatus::Leaving;
                false
            }
            MemberStatus::Failed => {
                member.status = MemberStatus::Left;
                let ev = SerfEvent::MemberLeave(member.clone());
                self.out.push_back(ev);
                self.down_since.insert(l.node.clone(), now);
                true
            }
            MemberStatus::Left => true,
            MemberStatus::Leaving | MemberStatus::None => false,
        };
        if l.prune {
            if at_once {
                self.erase(&l.node);
            } else {
                let t = self.cfg.timings;
                let at = now
                    .saturating_add(t.broadcast_timeout)
                    .saturating_add(t.leave_propagate_delay);
                self.prunes.insert(l.node.clone(), at);
            }
        }
        true
    }

    /// An intent naming the local node (ruling M4b-Q103): a newer one only moves the status
    /// time, a leave while the node is alive is refuted with a join intent (gossip.md §13.3),
    /// and none is held, pruned or erased. True when it is rebroadcast.
    fn on_own_intent(&mut self, ltime: u64, leave: bool, now: Duration) -> bool {
        let known = self.members.get(&self.name).map(|m| m.status_ltime);
        if known.is_some_and(|t| ltime <= t) {
            return false;
        }
        if leave && self.lifecycle == Lifecycle::Alive {
            // At the clock top no refutation is sent: peers would drop it.
            let _ = self.join_intent(now);
            return false;
        }
        let Some(local) = self.members.get_mut(&self.name) else {
            return false;
        };
        local.status_ltime = ltime;
        true
    }

    /// The intent held for `node`, unless older than the recent intent timeout (§9.2).
    fn held(&self, node: &str, now: Duration) -> Option<&Recent> {
        let timeout = self.cfg.timings.recent_intent_timeout;
        self.recent
            .get(node)
            .filter(|r| now.saturating_sub(r.at) <= timeout)
    }

    /// Holds an intent for an unknown node when it is newer than the one held (gossip.md
    /// §13.1, §13.3); true when it is held.
    fn remember(&mut self, node: &str, ltime: u64, leave: bool, now: Duration) -> bool {
        if self.held(node, now).is_some_and(|r| r.ltime >= ltime) {
            return false;
        }
        if let Some(old) = self.recent.insert(
            node.to_owned(),
            Recent {
                ltime,
                leave,
                at: now,
            },
        ) {
            self.recent_order.remove(&(old.ltime, node.to_owned()));
        }
        self.recent_order.insert((ltime, node.to_owned()));
        // ruling: M4b-Q75 — at most `recent_intents`; the lowest LTime goes, then the lowest
        // name.
        let over = self.recent.len() > self.cfg.limits.recent_intents;
        if let Some((_, evicted)) = over.then(|| self.recent_order.pop_first()).flatten() {
            self.recent.remove(&evicted);
        }
        self.recent.contains_key(node)
    }

    /// Erases `name` from the table and reports it (gossip.md §13.3 Prune).
    fn erase(&mut self, name: &str) {
        self.prunes.remove(name);
        self.down_since.remove(name);
        // ruling: M4b-Q82 — the latency filter and cached coordinate go with the member.
        self.coords.remove(name);
        self.coord.forget(name);
        self.out
            .extend(self.members.remove(name).map(SerfEvent::MemberReap));
    }

    /// Up to `limit` bytes of queued messages at `overhead` each (gossip.md §11.1): join and
    /// leave intents, then queries, then user events (§11.2). The retransmit limit counts
    /// Serf members of any status (§11.1).
    pub fn broadcasts(&mut self, overhead: usize, limit: usize) -> Vec<Vec<u8>> {
        let n = self.members.len();
        let mut out = Vec::new();
        let mut left = limit;
        for q in [&mut self.intents, &mut self.queries, &mut self.events] {
            for m in q.pick(overhead, left, n) {
                left = left.saturating_sub(m.len().saturating_add(overhead));
                out.push(m);
            }
        }
        out
    }

    /// Sends the join intent after a successful join (gossip.md §13.3): `LTime` is the member
    /// clock, which then witnesses it; it is applied locally and queued. Nothing once a leave has
    /// begun: the others would take the node for alive again, and for failed when it goes.
    ///
    /// # Errors
    /// [`SerfError::ClockExhausted`] when the member clock is above `u64::MAX - 2^32`
    /// (ruling M4b-Q102); nothing changes.
    pub fn join_intent(&mut self, now: Duration) -> Result<(), SerfError> {
        if self.lifecycle != Lifecycle::Alive {
            return Ok(());
        }
        self.local_intent_allowed()?;
        let j = JoinIntent {
            ltime: self.member_clock.time(),
            node: self.name.clone(),
        };
        self.member_clock.witness(j.ltime);
        self.on_join_intent(&j, now);
        self.intents.push(None, encode_serf(&SerfMsg::Join(j)));
        Ok(())
    }

    /// Whether a local join or leave intent may still be sent at the member clock.
    fn local_intent_allowed(&self) -> Result<(), SerfError> {
        // ruling: M4b-Q102 — peers would drop a time this high, and the clock must not wrap.
        if self.member_clock.plausible(self.member_clock.time()) {
            Ok(())
        } else {
            Err(SerfError::ClockExhausted)
        }
    }

    /// Starts a graceful leave (gossip.md §13.3): the local node becomes leaving, and its
    /// leave intent at the member clock is applied locally and, when another member is
    /// alive, queued. Returns that broadcast to wait on (at most the broadcast timeout), or
    /// `None` when there is nothing to wait for. memberlist's leave and
    /// [`Serf::finish_leave`] follow.
    ///
    /// # Errors
    /// [`SerfError::ClockExhausted`] when the member clock is above `u64::MAX - 2^32`
    /// (ruling M4b-Q102); nothing changes.
    pub fn begin_leave(&mut self, now: Duration) -> Result<Option<BroadcastId>, SerfError> {
        self.local_intent_allowed()?;
        self.lifecycle = Lifecycle::Leaving;
        if let Some(local) = self.members.get_mut(&self.name) {
            local.status = MemberStatus::Leaving;
        }
        let node = self.name.clone();
        Ok(self.send_leave(node, false, now))
    }

    /// Ends a graceful leave after the leave propagate delay: the local node is left.
    pub fn finish_leave(&mut self) {
        self.lifecycle = Lifecycle::Left;
        if let Some(local) = self.members.get_mut(&self.name) {
            local.status = MemberStatus::Left;
        }
    }

    /// Forces `node` out (gossip.md §13.3 force-leave): a leave intent at the member clock,
    /// with `prune`, applied locally and queued as [`Serf::begin_leave`] does.
    ///
    /// # Errors
    /// [`SerfError::ForceLeaveSelf`] for the local node, which leaves with
    /// [`Serf::begin_leave`] (and is never pruned, ruling M4b-Q103), and
    /// [`SerfError::ClockExhausted`] when the member clock is above `u64::MAX - 2^32`;
    /// nothing changes.
    pub fn force_leave(
        &mut self,
        node: &str,
        prune: bool,
        now: Duration,
    ) -> Result<Option<BroadcastId>, SerfError> {
        if node == self.name {
            return Err(SerfError::ForceLeaveSelf);
        }
        self.local_intent_allowed()?;
        Ok(self.send_leave(node.to_owned(), prune, now))
    }

    fn send_leave(&mut self, node: String, prune: bool, now: Duration) -> Option<BroadcastId> {
        let l = LeaveIntent {
            ltime: self.member_clock.time(),
            node,
            prune,
        };
        self.member_clock.increment();
        // ruling: M4b-Q99 — another member alive before the intent is applied.
        let others = self
            .members
            .values()
            .any(|m| m.name != self.name && m.status == MemberStatus::Alive);
        self.on_leave_intent(&l, now);
        others.then(|| self.intents.push(None, encode_serf(&SerfMsg::Leave(l))))
    }

    /// Whether an intent from [`Serf::begin_leave`] or [`Serf::force_leave`] left the queue
    /// (gossip.md §11.1).
    #[must_use]
    pub fn broadcast_done(&self, id: BroadcastId) -> bool {
        self.intents.is_done(id)
    }

    /// Every member, in name order.
    pub fn members(&self) -> impl Iterator<Item = &SerfMember> {
        self.members.values()
    }

    /// The member `name`.
    #[must_use]
    pub fn member(&self, name: &str) -> Option<&SerfMember> {
        self.members.get(name)
    }

    /// The local coordinate (gossip.md §15).
    #[must_use]
    pub fn coordinate(&self) -> Coordinate {
        self.coord.get().clone()
    }

    /// The latest coordinate of `name`, the local one for the local node (gossip.md §15.6).
    #[must_use]
    pub fn coordinate_of(&self, name: &str) -> Option<Coordinate> {
        if name == self.name {
            return Some(self.coordinate());
        }
        self.coords.get(name).cloned()
    }

    /// The payload of an ack: the current local coordinate (gossip.md §15.3).
    #[must_use]
    pub fn ack_payload(&self) -> Vec<u8> {
        encode_ack_payload(self.coord.get())
    }

    /// A direct ack from `node` arrived after `rtt` with `payload` (gossip.md §15.3; ruling
    /// M4b-Q70). Only a member of the table, not the local node, is sampled and cached, so the
    /// cache and the latency filters hold at most one entry per member. A payload that does
    /// not decode or a sample the update rejects changes nothing (§15.3, §15.4).
    pub fn on_ping_complete(&mut self, node: &str, rtt: Duration, payload: &[u8]) {
        if node == self.name || !self.members.contains_key(node) {
            return;
        }
        let Some(c) = decode_ack_payload(payload) else {
            return;
        };
        if self.coord.update(node, &c, rtt).is_ok() {
            self.coords.insert(node.to_owned(), c);
        }
    }

    /// Sets the local tags and returns the meta to hand memberlist: `[0xff]` + the map
    /// (gossip.md §4, §12.2).
    ///
    /// # Errors
    /// [`TagsError::TooLong`] over 512 bytes (§8.7); the tags are then unchanged.
    pub fn set_tags(&mut self, tags: BTreeMap<String, String>) -> Result<Vec<u8>, TagsError> {
        let meta = encode_tags(&tags, META_LIMIT)?;
        self.cfg.tags = tags;
        Ok(meta)
    }

    /// The next event, oldest first.
    pub fn poll_event(&mut self) -> Option<SerfEvent> {
        self.out.pop_front()
    }

    /// The next snapshot line (gossip.md §14), oldest first: `alive` and `not-alive` for member
    /// joins, leaves and failures, the time of each delivered user event or query above the
    /// last one handed out, and, when none is waiting, the member clock minus 1 if above the
    /// last one handed out. Always `None` until [`Serf::restore`] turns snapshotting on.
    pub fn poll_snapshot(&mut self) -> Option<SnapshotRecord> {
        if !self.snapshotting {
            return None;
        }
        if let Some(r) = self.snap.pop_front() {
            return Some(r);
        }
        let clock = self.member_clock.time().saturating_sub(1);
        (clock > self.snap_written[0]).then(|| {
            self.snap_written[0] = clock;
            SnapshotRecord::Clock(clock)
        })
    }

    /// Queues the event (`i` 1) or query (`i` 2) clock line for `ltime` when above the last.
    fn snap_clock(&mut self, i: usize, ltime: u64) {
        if !self.snapshotting {
            return;
        }
        let Some(last) = self.snap_written.get_mut(i).filter(|last| ltime > **last) else {
            return;
        };
        *last = ltime;
        self.snap.push_back(if i == 1 {
            SnapshotRecord::EventClock(ltime)
        } else {
            SnapshotRecord::QueryClock(ltime)
        });
    }

    /// Restores a snapshot replay and turns snapshotting on (gossip.md §12.3, §14): the `Pool`
    /// calls it exactly when it opened a snapshot, and only then does
    /// [`Serf::poll_snapshot`] yield lines. Each clock catches up with its value, the minimum
    /// accepted event and query times become the resulting clocks, and the alive set without
    /// the local node, at most `max_state_entries` names, is the rejoin list.
    ///
    /// ruling: M4b-Q115 — a restored value `v` is applied as a push/pull state clock `v + 1`
    /// (M4b-Q105): nothing above `u64::MAX - 2^32`, otherwise at most `clock + 2^32`, so a
    /// corrupt file cannot cut the node off from Serf; `v` is recorded as last written.
    pub fn restore(&mut self, r: &Replay) {
        self.snapshotting = true;
        let [member, event, query] = &mut self.snap_written;
        restore_clock(&mut self.member_clock, r.clock, member);
        restore_clock(&mut self.event_clock, r.event_clock, event);
        restore_clock(&mut self.query_clock, r.query_clock, query);
        self.event_min_time = self.event_min_time.max(self.event_clock.time());
        self.query_min_time = self.query_min_time.max(self.query_clock.time());
        self.rejoin = r
            .alive
            .iter()
            .filter(|(name, _)| **name != self.name)
            .take(self.cfg.limits.max_state_entries)
            .map(|(name, addr)| (name.clone(), *addr))
            .collect();
    }

    /// The rejoin list of the restored snapshot, in random order (gossip.md §13.6).
    #[must_use]
    pub fn rejoin_list(&self) -> Vec<(String, SocketAddr)> {
        let mut list: Vec<_> = self.rejoin.iter().map(|(n, a)| (n.clone(), *a)).collect();
        shuffle(self.rng.as_ref(), &mut list);
        list
    }

    /// Best-effort datagrams to send (gossip.md §12.1), drained.
    pub fn take_sends(&mut self) -> Vec<(SocketAddr, Vec<u8>)> {
        std::mem::take(&mut self.sends)
    }

    /// Runs what is due at `now`: due prunes, query timeouts (gossip.md §13.5) and the
    /// conflict decision (§13.7), the queue check (§11.1 Pruning), the reap tick (§13.6),
    /// which also drops intents held past the recent intent timeout, and the reconnect tick.
    pub fn handle_timeout(&mut self, now: Duration) {
        self.pending.retain(|_, p| p.deadline > now);
        if let Some(c) = self.conflict.take_if(|c| !self.pending.contains_key(&c.id)) {
            // gossip.md §13.7: the node stays when `matching >= responses / 2 + 1`.
            // ruling: M4b-Q111 — the node stays below `conflict_min_responses` counted.
            let majority = c.responses.checked_div(2).unwrap_or(0).saturating_add(1);
            if c.responses >= self.cfg.limits.conflict_min_responses && c.matching < majority {
                self.actions.push_back(SerfAction::Shutdown);
            }
        }
        let due: Vec<String> = self
            .prunes
            .iter()
            .filter(|(_, at)| **at <= now)
            .map(|(name, _)| name.clone())
            .collect();
        for name in due {
            // ruling: M4b-Q100 — a member alive again at the deadline keeps its entry.
            if self.members.get(&name).map(|m| m.status) == Some(MemberStatus::Alive) {
                self.prunes.remove(&name);
            } else {
                self.erase(&name);
            }
        }
        let t = self.cfg.timings;
        if now >= self.next_queue_check {
            self.next_queue_check = now.saturating_add(t.queue_check_interval);
            let max = self.queue_max();
            for q in [&mut self.intents, &mut self.queries, &mut self.events] {
                q.prune(max);
            }
        }
        if now >= self.next_reap {
            self.next_reap = now.saturating_add(t.reap_interval);
            let timeout = t.recent_intent_timeout;
            self.recent
                .retain(|_, r| now.saturating_sub(r.at) <= timeout);
            self.recent_order
                .retain(|(_, name)| self.recent.contains_key(name));
            self.reap(now);
        }
        if now >= self.next_reconnect {
            self.next_reconnect = now.saturating_add(t.reconnect_interval);
            self.reconnect();
        }
    }

    /// gossip.md §13.6 reap: failed members down longer than the reconnect timeout and left
    /// ones down longer than the tombstone timeout are erased; the member's tag named by
    /// `reconnect_timeout_tag`, a Go duration, overrides both unless it is 0 or does not
    /// parse; it is clamped to the longer of the two (ruling M4b-Q112). The local node is
    /// never erased (ruling M4b-Q103).
    fn reap(&mut self, now: Duration) {
        let t = self.cfg.timings;
        let tag = self.cfg.reconnect_timeout_tag.as_ref();
        let cap = t.reconnect_timeout.max(t.tombstone_timeout);
        let due: Vec<String> = self
            .members
            .values()
            .filter(|m| m.name != self.name)
            .filter(|m| {
                let timeout = match m.status {
                    MemberStatus::Failed => t.reconnect_timeout,
                    MemberStatus::Left => t.tombstone_timeout,
                    _ => return false,
                };
                // ruling: M4b-Q112 — the override is at most the longer timeout.
                let timeout = tag
                    .and_then(|tag| m.tags.get(tag))
                    .and_then(|v| parse_go(v))
                    .filter(|d| !d.is_zero())
                    .map_or(timeout, |d| d.min(cap));
                self.down_since
                    .get(&m.name)
                    .is_some_and(|at| now.saturating_sub(*at) > timeout)
            })
            .map(|m| m.name.clone())
            .collect();
        for name in due {
            self.erase(&name);
        }
    }

    /// gossip.md §13.6 reconnect: with `p = failed / (members - failed - left)` (the divisor
    /// 1 when it would be 0), drawn from the Rng, one random failed member other than the
    /// local node becomes a [`SerfAction::Join`] to `name/ip:port`.
    fn reconnect(&mut self) {
        let n = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
        let failed: Vec<&SerfMember> = self
            .members
            .values()
            .filter(|m| m.status == MemberStatus::Failed && m.name != self.name)
            .collect();
        if failed.is_empty() {
            return;
        }
        let left = self
            .members
            .values()
            .filter(|m| m.status == MemberStatus::Left)
            .count();
        let others = n(self.members.len())
            .saturating_sub(n(failed.len()))
            .saturating_sub(n(left))
            .max(1);
        let rng = self.rng.as_ref();
        // `p` is `failed / others`: a draw below `others` that is under `failed`.
        if below(rng, others).is_none_or(|draw| draw >= n(failed.len())) {
            return;
        }
        let pick = below(rng, n(failed.len()))
            .and_then(|i| usize::try_from(i).ok())
            .and_then(|i| failed.get(i));
        if let Some(m) = pick {
            self.actions.push_back(SerfAction::Join {
                addr: format!("{}/{}", m.name, m.addr),
                ignore_old: self.cfg.ignore_old_events_on_reconnect,
            });
        }
    }

    /// The next time [`Serf::handle_timeout`] has work.
    #[must_use]
    pub fn poll_deadline(&self) -> Option<Duration> {
        self.prunes
            .values()
            .chain(self.pending.values().map(|p| &p.deadline))
            .copied()
            .chain([self.next_queue_check, self.next_reap, self.next_reconnect])
            .min()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use kiyome_testkit::SeededRng;

    use super::*;
    use crate::serf::config::SerfTimings;

    // Arbitrary test values; no protocol fact involved.
    const T: Duration = Duration::from_secs(1);

    fn serf() -> Serf {
        let timings = SerfTimings {
            broadcast_timeout: T,
            leave_propagate_delay: T,
            reap_interval: T,
            reconnect_interval: T,
            reconnect_timeout: T,
            tombstone_timeout: T,
            recent_intent_timeout: T,
            queue_check_interval: T,
            query_timeout_mult: 1,
        };
        let ml = Timings {
            gossip_interval: T,
            gossip_nodes: 1,
            probe_interval: T,
            probe_timeout: T,
            indirect_checks: 1,
            retransmit_mult: 1,
            suspicion_mult: 1,
            suspicion_max_mult: 1,
            awareness_max_mult: 1,
            tcp_timeout: T,
            push_pull_interval: T,
            gossip_to_the_dead: T,
            dead_node_reclaim: T,
            tcp_fallback_ping: false,
            handoff_queue_depth: 1,
        };
        let cfg = SerfConfig::new(BTreeMap::new(), timings).unwrap();
        Serf::new("n0".into(), cfg, &ml, Arc::new(SeededRng::new(1)), T)
    }

    // req: EVT-001
    #[test]
    fn local_event_at_the_clock_ceiling_is_refused() {
        // ruling: M4b-Q102 — no local event carries a time above `u64::MAX - 2^32`.
        let top = u64::MAX - (1 << 32);
        let mut s = serf();
        s.event_clock.witness(top - 1);
        s.user_event("e", b"", false, T).unwrap();
        assert_eq!(s.event_clock.time(), top + 1);
        assert_eq!(
            s.user_event("e", b"", false, T),
            Err(SerfError::ClockExhausted)
        );
        assert_eq!(s.event_clock.time(), top + 1);
    }

    // req: WIRE-002
    #[test]
    fn local_query_at_the_clock_ceiling_is_refused() {
        // ruling: M4b-Q102 — as for events.
        let top = u64::MAX - (1 << 32);
        let mut s = serf();
        let local = Member::new(
            "n0".into(),
            SocketAddr::from(([10, 0, 0, 1], 1)),
            Vec::new(),
            Vsn([1, 5, 2, 2, 5, 4]), // gossip.md §8.1 obs
            1,
            crate::wire::MemberState::Alive,
            T,
        );
        s.on_member_event(&MemberEvent::Join(local), T);
        s.query_clock.witness(top - 1);
        s.query("q", b"", QueryParams::default(), T).unwrap();
        assert_eq!(
            s.query("q", b"", QueryParams::default(), T),
            Err(SerfError::ClockExhausted)
        );
        assert_eq!(s.query_clock.time(), top + 1);
    }

    #[test]
    fn local_intents_at_the_clock_ceiling_are_refused() {
        // ruling: M4b-Q102 — as for events: no local join or leave intent above the top.
        let top = u64::MAX - (1 << 32);
        let mut s = serf();
        s.member_clock.witness(top - 1);
        s.join_intent(T).unwrap();
        assert_eq!(s.member_clock.time(), top + 1);
        let queued = s.intents.len();
        assert_eq!(s.join_intent(T), Err(SerfError::ClockExhausted));
        assert_eq!(s.begin_leave(T), Err(SerfError::ClockExhausted));
        assert_eq!(s.lifecycle, Lifecycle::Alive);
        assert_eq!(
            s.force_leave("n1", false, T),
            Err(SerfError::ClockExhausted)
        );
        assert_eq!(s.member_clock.time(), top + 1);
        assert_eq!(s.intents.len(), queued);
    }
}
