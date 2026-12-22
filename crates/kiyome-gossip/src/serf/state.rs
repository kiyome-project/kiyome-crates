//! The sans-I/O Serf: member status from memberlist events, join and leave intents, leave and
//! force-leave, user events, the push/pull state and the three Serf queues (gossip.md §11.1,
//! §11.2, §12.4, §13.1–§13.4).
//!
//! `now` is an argument from the caller's monotonic clock, as for the memberlist core.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use kiyome_core::Rng;

use super::clock::LamportClock;
use super::config::{META_LIMIT, SerfConfig, SerfLimits};
use super::messages::{
    EventEntry, EventSlot, JOIN, JoinIntent, LEAVE, LeaveIntent, SerfMsg, SerfPushPull,
    SerfWireError, USER_EVENT, UserEvent, decode_serf, decode_state, encode_serf,
};
use super::tags::{TagsError, decode_tags, encode_tags};
use crate::config::Timings;
use crate::members::{Member, MemberEvent};
use crate::queue::{BroadcastId, BroadcastQueue};
use crate::wire::Vsn;

/// A Serf member's status (gossip.md §13.1; the values are those of the `conflictResponse`
/// `Status` and Consul's API).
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
    fn from_memberlist(m: &Member) -> Self {
        Self {
            name: m.name.clone(),
            addr: m.addr,
            tags: decode_tags(&m.meta),
            status: MemberStatus::Alive,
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
}

/// A user event (gossip.md §12.2, §13.4).
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// The event clock is above `u64::MAX - 2^32`, where peers drop every time (ruling
    /// M4b-Q102).
    #[error("the event clock is exhausted")]
    ClockExhausted,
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
#[derive(Debug)]
pub struct Serf {
    name: String,
    /// Set only by `begin_leave` and `finish_leave` (ruling M4b-Q103).
    lifecycle: Lifecycle,
    cfg: SerfConfig,
    #[expect(
        dead_code,
        reason = "queries and reconnect draw from it (Tasks 21, 22)"
    )]
    rng: Arc<dyn Rng>,
    member_clock: LamportClock,
    event_clock: LamportClock,
    query_clock: LamportClock,
    /// The minimum accepted event time (gossip.md §13.4).
    event_min_time: u64,
    /// One slot per event time modulo its length (gossip.md §13.4).
    event_buffer: Vec<Option<EventSlot>>,
    event_rate: Rate,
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
    out: VecDeque<SerfEvent>,
    sends: Vec<(SocketAddr, Vec<u8>)>,
    next_queue_check: Duration,
    next_reap: Duration,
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
            rng,
            member_clock: clock,
            event_clock: clock,
            query_clock: clock,
            event_min_time: 0,
            event_buffer: vec![None; cfg.limits.event_buffer],
            event_rate: Rate::new(cfg.limits.event_rate),
            join_ignore_old: false,
            members: BTreeMap::new(),
            recent: BTreeMap::new(),
            recent_order: BTreeSet::new(),
            intents: BroadcastQueue::new(ml.retransmit_mult),
            queries: BroadcastQueue::new(ml.retransmit_mult),
            events: BroadcastQueue::new(ml.retransmit_mult),
            prunes: BTreeMap::new(),
            out: VecDeque::new(),
            sends: Vec::new(),
            next_queue_check: now.saturating_add(t.queue_check_interval),
            next_reap: now.saturating_add(t.reap_interval),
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
        self.out.push_back(ev);
    }

    /// Handles a Serf message, the bytes after the memberlist `user` type (gossip.md §12.1).
    /// An intent or user event accepted as new is rebroadcast with the received bytes
    /// (§11.2). The push/pull state is not a `user` message and does not decode here
    /// (ruling M4b-Q98).
    pub fn on_message(&mut self, msg: &[u8], now: Duration) {
        // ruling: M4b-Q101 — an intent over `intent_size` bytes, trailing bytes included,
        // could never be sent on; it is dropped before its decode.
        // ruling: M4b-Q74 — so is a user event over `user_event_size`.
        let limits = self.cfg.limits;
        match msg.first() {
            Some(&(JOIN | LEAVE)) if msg.len() > limits.intent_size => return,
            Some(&USER_EVENT) if msg.len() > limits.user_event_size => return,
            _ => {}
        }
        match decode_serf(msg) {
            // ruling: M4b-Q102 — an implausible time is dropped before it is witnessed.
            Ok(SerfMsg::Join(j)) if self.member_clock.plausible(j.ltime) => {
                if self.on_join_intent(&j, now) {
                    self.intents.push(None, msg.to_vec());
                }
            }
            Ok(SerfMsg::Leave(l)) if self.member_clock.plausible(l.ltime) => {
                if self.on_leave_intent(&l, now) {
                    self.intents.push(None, msg.to_vec());
                }
            }
            Ok(SerfMsg::UserEvent(e)) if self.on_user_event(&e, Some(now)) => {
                self.events.push(None, msg.to_vec());
            }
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
        // gossip.md §13.4: the buffer length (512) is both the slot count and the window.
        let window = u64::try_from(self.event_buffer.len()).unwrap_or(u64::MAX);
        let clock = self.event_clock.time();
        if clock > window && e.ltime < clock.saturating_sub(window) {
            return false;
        }
        let Some(slot) = e
            .ltime
            .checked_rem(window)
            .and_then(|i| usize::try_from(i).ok())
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

    /// The push/pull user state, `[2]` + the §12.4 body: the three clocks, every member's
    /// status time, the left members and the whole event buffer.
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
            self.join_intent(now);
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
    /// clock, which then witnesses it; it is applied locally and queued.
    pub fn join_intent(&mut self, now: Duration) {
        let j = JoinIntent {
            ltime: self.member_clock.time(),
            node: self.name.clone(),
        };
        self.member_clock.witness(j.ltime);
        self.on_join_intent(&j, now);
        self.intents.push(None, encode_serf(&SerfMsg::Join(j)));
    }

    /// Starts a graceful leave (gossip.md §13.3): the local node becomes leaving, and its
    /// leave intent at the member clock is applied locally and, when another member is
    /// alive, queued. Returns that broadcast to wait on (at most the broadcast timeout), or
    /// `None` when there is nothing to wait for. memberlist's leave and
    /// [`Serf::finish_leave`] follow.
    pub fn begin_leave(&mut self, now: Duration) -> Option<BroadcastId> {
        self.lifecycle = Lifecycle::Leaving;
        if let Some(local) = self.members.get_mut(&self.name) {
            local.status = MemberStatus::Leaving;
        }
        let node = self.name.clone();
        self.send_leave(node, false, now)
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
    /// [`Serf::begin_leave`] (and is never pruned, ruling M4b-Q103).
    pub fn force_leave(
        &mut self,
        node: &str,
        prune: bool,
        now: Duration,
    ) -> Result<Option<BroadcastId>, SerfError> {
        if node == self.name {
            return Err(SerfError::ForceLeaveSelf);
        }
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

    /// Best-effort datagrams to send (gossip.md §12.1), drained.
    pub fn take_sends(&mut self) -> Vec<(SocketAddr, Vec<u8>)> {
        std::mem::take(&mut self.sends)
    }

    /// Runs what is due at `now`: due prunes, the queue check (gossip.md §11.1 Pruning) and
    /// the reap tick, which drops intents held past the recent intent timeout (§13.6).
    pub fn handle_timeout(&mut self, now: Duration) {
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
        }
    }

    /// The next time [`Serf::handle_timeout`] has work.
    #[must_use]
    pub fn poll_deadline(&self) -> Option<Duration> {
        self.prunes
            .values()
            .copied()
            .chain([self.next_queue_check, self.next_reap])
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
}
