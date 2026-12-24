//! The memberlist [`Delegate`] that runs [`Serf`] (gossip.md §11.2, §12.1, §13.2, §13.7).

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use kiyome_core::Clock;

use super::state::{Serf, SerfMember};
use crate::memberlist::Delegate;
use crate::members::{Member, MemberEvent};

/// The product's check of the members a join would merge (gossip.md §10.10 merge step 2) and
/// of every remote `alive` (§10.6 alive hook, §13.8): each peer as a [`SerfMember`], tags
/// decoded. An `Err` refuses the join, or drops that one `alive`, with its reason.
///
/// In a join, a member that left has the status [`Left`](super::MemberStatus::Left): it may hold
/// the ID of one that came back under a new name. Every other peer has the status
/// [`Alive`](super::MemberStatus::Alive), also one that failed.
///
/// It must not block: a slow check stalls the merge or the packet path. For an `alive` it runs
/// under the memberlist core lock, so it must not call into the `Pool` or the `Memberlist`
/// (deadlock).
pub type MergeCheck = Arc<dyn Fn(&[SerfMember]) -> Result<(), String> + Send + Sync>;

/// Connects a [`Serf`] to memberlist. Memberlist callbacks carry no time, so it reads `now`
/// from `clock`, the clock the shell gives the core (ruling M4b-Q87).
///
/// Lock order (ruling M4b-Q92): the core calls in under its lock and this takes the Serf
/// lock, so code holding the Serf lock (inside [`SerfDelegate::with`]) never calls into
/// memberlist.
pub struct SerfDelegate {
    serf: Mutex<Serf>,
    clock: Arc<dyn Clock>,
    /// `(state, join, ignore_old)` for the pool loop (ruling M4b-Q84). Never held with the
    /// Serf lock.
    stash: Mutex<VecDeque<(Vec<u8>, bool, bool)>>,
    max_stashed: usize,
    merge_check: Option<MergeCheck>,
}

impl std::fmt::Debug for SerfDelegate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SerfDelegate")
            .field("serf", &self.serf)
            .field("max_stashed", &self.max_stashed)
            .finish_non_exhaustive()
    }
}

impl SerfDelegate {
    /// Runs `serf`, reading time from `clock`; at most `max_stashed` push/pull states wait
    /// for the pool loop (ruling M4b-Q84).
    #[must_use]
    pub fn new(serf: Serf, clock: Arc<dyn Clock>, max_stashed: usize) -> Self {
        Self {
            serf: Mutex::new(serf),
            clock,
            stash: Mutex::new(VecDeque::new()),
            max_stashed,
            merge_check: None,
        }
    }

    /// Runs `check` on the members of every join (gossip.md §10.10 merge step 2) and on every
    /// remote `alive` (§13.8), without the Serf lock (ruling M4b-Q92). For an `alive` it runs
    /// under the memberlist core lock, so it must not call into the `Pool` or the `Memberlist`
    /// (deadlock).
    #[must_use]
    pub fn with_merge_check(mut self, check: MergeCheck) -> Self {
        self.merge_check = Some(check);
        self
    }

    /// Runs `f` under the Serf lock. `f` must not call into memberlist (ruling M4b-Q92).
    pub fn with<R>(&self, f: impl FnOnce(&mut Serf) -> R) -> R {
        // A panic under the lock leaves Serf as consistent as any single call does.
        f(&mut self.serf.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// The push/pull states stashed by `merge_remote_state`, as `(state, join, ignore_old)`,
    /// drained. The pool loop merges each with [`begin_state_merge`](super::begin_state_merge)
    /// and [`Serf::state_merge_step`] under the Serf lock only (ruling M4b-Q84).
    pub fn take_state_merges(&self) -> Vec<(Vec<u8>, bool, bool)> {
        std::mem::take(&mut *self.stash.lock().unwrap_or_else(PoisonError::into_inner)).into()
    }

    /// How many push/pull states are stashed.
    #[must_use]
    pub fn stashed(&self) -> usize {
        self.stash
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// The oldest stashed push/pull state, as [`SerfDelegate::take_state_merges`] gives them;
    /// taking one at a time keeps the stash at `max_stashed` while it is merged.
    pub fn pop_state_merge(&self) -> Option<(Vec<u8>, bool, bool)> {
        self.stash
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
    }
}

impl Delegate for SerfDelegate {
    fn notify_msg(&self, msg: &[u8]) {
        let now = self.clock.monotonic();
        self.with(|s| s.on_message(msg, now));
    }

    fn broadcasts(&self, overhead: usize, limit: usize) -> Vec<Vec<u8>> {
        self.with(|s| s.broadcasts(overhead, limit))
    }

    fn local_state(&self, _join: bool) -> Vec<u8> {
        self.with(|s| s.local_state())
    }

    /// Stashes the state with the running join's ignore-old mark, at most `max_stashed`;
    /// when full, the state is dropped (ruling M4b-Q84).
    fn merge_remote_state(&self, state: &[u8], join: bool) {
        let ignore_old = self.with(|s| s.join_ignore_old());
        let mut stash = self.stash.lock().unwrap_or_else(PoisonError::into_inner);
        if stash.len() < self.max_stashed {
            stash.push_back((state.to_vec(), join, ignore_old));
        }
    }

    /// The merge check, on the peers as Serf members; never takes the Serf lock (ruling
    /// M4b-Q92). For a join the shell calls it without the core lock (ruling M4b-Q84);
    /// through [`Delegate::notify_alive`] it runs under the core lock.
    fn notify_merge(&self, peers: &[Member]) -> Result<(), String> {
        let Some(check) = &self.merge_check else {
            return Ok(());
        };
        let members: Vec<SerfMember> = peers.iter().map(SerfMember::from_memberlist).collect();
        check(&members)
    }

    /// The merge check on one member (gossip.md §13.8 single alive); called under the core
    /// lock, without the Serf lock (ruling M4b-Q92).
    fn notify_alive(&self, peer: &Member) -> Result<(), String> {
        self.notify_merge(std::slice::from_ref(peer))
    }

    /// Routes to [`Serf::on_conflict`] (gossip.md §13.7; ruling M4b-Q83).
    fn notify_conflict(&self, existing: &Member, other: &Member) {
        let now = self.clock.monotonic();
        self.with(|s| s.on_conflict(existing, other, now));
    }

    fn notify_event(&self, ev: &MemberEvent) {
        let now = self.clock.monotonic();
        self.with(|s| s.on_member_event(ev, now));
    }

    /// The local coordinate (gossip.md §15.3).
    fn ack_payload(&self) -> Vec<u8> {
        self.with(|s| s.ack_payload())
    }

    /// Routes to [`Serf::on_ping_complete`] (gossip.md §15.3, §15.6).
    fn notify_ping_complete(&self, node: &Member, rtt: Duration, payload: &[u8]) {
        self.with(|s| s.on_ping_complete(&node.name, rtt, payload));
    }

    fn take_sends(&self) -> Vec<(SocketAddr, Vec<u8>)> {
        self.with(Serf::take_sends)
    }
}
