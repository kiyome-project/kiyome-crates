//! The sans-I/O Serf: member status from memberlist events, join and leave intents, leave and
//! force-leave, and the three Serf queues (gossip.md §11.1, §11.2, §13.1–§13.3).
//!
//! `now` is an argument from the caller's monotonic clock, as for the memberlist core.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use kiyome_core::Rng;

use super::clock::LamportClock;
use super::config::{META_LIMIT, SerfConfig};
use super::messages::{
    JOIN, JoinIntent, LEAVE, LeaveIntent, PUSH_PULL, SerfMsg, decode_serf, encode_serf,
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
}

/// A Serf call that is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SerfError {
    /// `force_leave` named the local node, which leaves with `begin_leave`.
    #[error("the local node cannot be forced out; leave it instead")]
    ForceLeaveSelf,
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
    #[expect(dead_code, reason = "user events use it (Task 20)")]
    event_clock: LamportClock,
    #[expect(dead_code, reason = "queries use it (Task 21)")]
    query_clock: LamportClock,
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
    /// An intent accepted as new is rebroadcast with the received bytes (§11.2).
    pub fn on_message(&mut self, msg: &[u8], now: Duration) {
        // ruling: M4b-Q98 — the push/pull state is never a gossip or stream `user` message
        // (§12.1), so it is dropped before its decode.
        // ruling: M4b-Q101 — an intent over `intent_size` bytes, trailing bytes included,
        // could never be sent on; it is dropped before its decode too.
        match msg.first() {
            Some(&PUSH_PULL) => return,
            Some(&(JOIN | LEAVE)) if msg.len() > self.cfg.limits.intent_size => return,
            _ => {}
        }
        let rebroadcast = match decode_serf(msg) {
            // ruling: M4b-Q102 — an implausible time is dropped before it is witnessed.
            Ok(SerfMsg::Join(j)) if self.member_clock.plausible(j.ltime) => {
                self.on_join_intent(&j, now)
            }
            Ok(SerfMsg::Leave(l)) if self.member_clock.plausible(l.ltime) => {
                self.on_leave_intent(&l, now)
            }
            _ => false,
        };
        if rebroadcast {
            self.intents.push(None, msg.to_vec());
        }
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
            let max = self
                .members
                .len()
                .saturating_mul(2)
                .max(self.cfg.limits.queue_min_depth);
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
