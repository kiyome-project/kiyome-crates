//! The memberlist [`Delegate`] that runs [`Serf`] (gossip.md §11.2, §12.1, §13.2, §13.7).

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use kiyome_core::Clock;

use super::state::Serf;
use crate::memberlist::Delegate;
use crate::members::{Member, MemberEvent};

/// Connects a [`Serf`] to memberlist. Memberlist callbacks carry no time, so it reads `now`
/// from `clock`, the clock the shell gives the core (ruling M4b-Q87).
///
/// Lock order (ruling M4b-Q92): the core calls in under its lock and this takes the Serf
/// lock, so code holding the Serf lock (inside [`SerfDelegate::with`]) never calls into
/// memberlist.
#[derive(Debug)]
pub struct SerfDelegate {
    serf: Mutex<Serf>,
    clock: Arc<dyn Clock>,
    /// `(state, join, ignore_old)` for the pool loop (ruling M4b-Q84). Never held with the
    /// Serf lock.
    stash: Mutex<Vec<(Vec<u8>, bool, bool)>>,
    max_stashed: usize,
}

impl SerfDelegate {
    /// Runs `serf`, reading time from `clock`; at most `max_stashed` push/pull states wait
    /// for the pool loop (ruling M4b-Q84).
    #[must_use]
    pub fn new(serf: Serf, clock: Arc<dyn Clock>, max_stashed: usize) -> Self {
        Self {
            serf: Mutex::new(serf),
            clock,
            stash: Mutex::new(Vec::new()),
            max_stashed,
        }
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
        std::mem::take(&mut *self.stash.lock().unwrap_or_else(PoisonError::into_inner))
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
            stash.push((state.to_vec(), join, ignore_old));
        }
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
