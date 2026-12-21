//! The member table and its state-change rules (unsu `docs/protocol/gossip.md` §10.1,
//! §10.6–§10.8, §10.11).
//!
//! Sans-I/O: `now` is a `Duration` from the caller's monotonic epoch, randomness comes from
//! the injected [`Rng`], and every handler returns [`Effects`] for the core to act on. The
//! suspicion timers live here, because a `suspect` is a confirmation exactly when one runs
//! (§10.6); the core polls [`Members::next_suspicion_deadline`] and calls
//! [`Members::expire_suspicions`].

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use kiyome_core::Rng;

use crate::suspicion::{Suspicion, SuspicionParams};
pub use crate::wire::MemberState;
use crate::wire::{Alive, Dead, Msg, Suspect, Vsn, encode};

/// One member (gossip.md §10.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Node name.
    pub name: String,
    /// Address and port.
    pub addr: SocketAddr,
    /// Meta (the delegate's tags).
    pub meta: Vec<u8>,
    /// The six version bytes.
    pub vsn: Vsn,
    /// Incarnation.
    pub incarnation: u32,
    /// Alive, suspect, dead or left.
    pub state: MemberState,
    /// When `state` last changed, on the caller's monotonic clock.
    pub state_change: Duration,
}

/// A member event (gossip.md §10.6 "Events").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberEvent {
    /// The member became alive from dead, left or unknown.
    Join(Member),
    /// The member became dead or left.
    Leave(Member),
    /// The member's `Meta` changed.
    Update(Member),
}

/// What a handler asks the core to do. Pure data; the default is "nothing".
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Effects {
    /// A message to queue, named by the member it is about (gossip.md §11.1 Replacement).
    pub broadcast: Option<(String, Vec<u8>)>,
    /// Events for the delegate, in order.
    pub events: Vec<MemberEvent>,
    /// Change to the awareness score (gossip.md §10.4).
    pub awareness: i32,
    /// A suspicion timer started for this member.
    pub start_suspicion: Option<String>,
    /// A suspicion timer for this member was cancelled.
    pub cancel_suspicion: Option<String>,
    /// An address conflict: the existing entry and the claimant (gossip.md §10.11).
    pub conflict: Option<(Member, Member)>,
}

/// The product's settings the table needs (gossip.md §9.1 rows).
#[derive(Debug, Clone, Copy)]
pub struct MembersConfig {
    /// Suspicion multiplier.
    pub suspicion_mult: u32,
    /// Suspicion maximum multiplier.
    pub suspicion_max_mult: u32,
    /// Probe interval.
    pub probe_interval: Duration,
    /// Dead node reclaim time.
    pub dead_node_reclaim: Duration,
}

/// The member table, the local member included (gossip.md §10.1).
#[derive(Debug)]
pub struct Members {
    local: Member,
    left: bool,
    /// Other members by name.
    others: HashMap<String, Member>,
    /// Their names in random order.
    order: Vec<String>,
    timers: HashMap<String, Suspicion>,
    cfg: MembersConfig,
    rng: Arc<dyn Rng>,
}

impl Members {
    /// A table holding only `local` (the caller sets incarnation 1 and alive, gossip.md §10.1,
    /// §9.1). The effects announce it: its `alive` and a join event.
    #[must_use]
    pub fn new(local: Member, cfg: MembersConfig, rng: Arc<dyn Rng>) -> (Self, Effects) {
        let members = Self {
            local,
            left: false,
            others: HashMap::new(),
            order: Vec::new(),
            timers: HashMap::new(),
            cfg,
            rng,
        };
        let fx = Effects {
            broadcast: Some(members.alive_broadcast()),
            events: vec![MemberEvent::Join(members.local.clone())],
            ..Effects::default()
        };
        (members, fx)
    }

    /// The local member.
    #[must_use]
    pub fn local(&self) -> &Member {
        &self.local
    }

    /// A member by name, the local one included.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Member> {
        if name == self.local.name {
            return Some(&self.local);
        }
        self.others.get(name)
    }

    /// Every member: the local one, then the others in table order.
    pub fn iter(&self) -> impl Iterator<Item = &Member> {
        std::iter::once(&self.local).chain(self.order.iter().filter_map(|n| self.others.get(n)))
    }

    /// The member count `n` of gossip.md §10.1, dead and left members included.
    #[must_use]
    pub fn len(&self) -> usize {
        self.others.len().saturating_add(1)
    }

    /// Never true: the local member is always in the table.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        false
    }

    fn get_mut(&mut self, name: &str) -> Option<&mut Member> {
        if name == self.local.name {
            return Some(&mut self.local);
        }
        self.others.get_mut(name)
    }

    /// Handles an `alive` (gossip.md §10.6). `bootstrap` marks the local node's own
    /// announcement or update, which is applied instead of refuted.
    ///
    /// The `Addr` and `Vsn` checks of §8.8 and §10.6 apply here too, because push/pull node
    /// entries (§10.10) reach this without the `alive` decode.
    // TODO(Task 10): push/pull decode must drop a node entry whose raw `Vsn` is under six
    // bytes (gossip.md §8.8) before calling this: `Vsn` pads a short one with zeros, so a
    // three-byte `[1 5 2]` would pass `Vsn::valid` here.
    pub fn on_alive(&mut self, m: &Alive, now: Duration, bootstrap: bool) -> Effects {
        let is_local = m.node == self.local.name;
        if is_local && self.left {
            return Effects::default();
        }
        if !m.vsn.valid() {
            return Effects::default();
        }
        let ip = if let Ok(b) = <[u8; 4]>::try_from(m.addr.as_slice()) {
            IpAddr::from(b)
        } else if let Ok(b) = <[u8; 16]>::try_from(m.addr.as_slice()) {
            IpAddr::from(b)
        } else {
            return Effects::default(); // gossip.md §8.8: 4 or 16 bytes
        };
        let [_, _, local_cur, ..] = self.local.vsn.0;
        // ruling: gossip.md §8.1 says port 0 (or a local protocol below 2) means "the
        // receiver's own bind port"; the table knows only the local advertised port and uses
        // it; no protocol fact involved beyond §8.1.
        let port = if m.port == 0 || local_cur < 2 {
            self.local.addr.port()
        } else {
            m.port
        };
        let addr = SocketAddr::new(ip, port);

        let mut fx = Effects::default();
        let mut replaced = false;
        if let Some(old) = self.get(&m.node) {
            if old.addr != addr {
                let dead_for = now.saturating_sub(old.state_change);
                let reclaimable = old.state == MemberState::Left
                    || (old.state == MemberState::Dead && dead_for > self.cfg.dead_node_reclaim);
                if !reclaimable {
                    let claimant = Member {
                        name: m.node.clone(),
                        addr,
                        meta: m.meta.clone(),
                        vsn: m.vsn,
                        incarnation: m.incarnation,
                        state: MemberState::Alive,
                        state_change: now,
                    };
                    fx.conflict = Some((old.clone(), claimant));
                    return fx;
                }
                replaced = true;
            }
            if is_local {
                if m.incarnation < old.incarnation {
                    return fx;
                }
                if !bootstrap {
                    if m.incarnation == old.incarnation && m.meta == old.meta && m.vsn == old.vsn {
                        // ruling: §10.6 only says this echo is not refuted; applying it would
                        // re-queue our own unchanged alive, so it is a no-op; no protocol fact
                        // involved.
                        return fx;
                    }
                    return self.refute_effects(m.incarnation);
                }
            } else if !replaced && m.incarnation <= old.incarnation {
                return fx;
            }
        } else {
            // ruling: §10.1 adds a new member in the dead state and the alive handler flips
            // it, so a new member is applied at any incarnation (0 included); no protocol fact
            // involved.
            let member = Member {
                name: m.node.clone(),
                addr,
                meta: Vec::new(),
                vsn: m.vsn,
                incarnation: 0,
                state: MemberState::Dead,
                state_change: now,
            };
            self.insert(member);
        }

        if self.timers.remove(&m.node).is_some() {
            fx.cancel_suspicion = Some(m.node.clone());
        }
        fx.broadcast = Some((m.node.clone(), encode(&Msg::Alive(m.clone()))));
        let Some(member) = self.get_mut(&m.node) else {
            return fx;
        };
        let old_state = member.state;
        let meta_changed = member.meta != m.meta;
        member.vsn = m.vsn;
        member.incarnation = m.incarnation;
        member.meta.clone_from(&m.meta);
        member.addr = addr;
        if old_state != MemberState::Alive {
            member.state = MemberState::Alive;
            member.state_change = now;
        }
        // ruling: §10.6 lists join and update; a message that is both (a rejoin with new
        // Meta) emits only the join, which carries the new Meta; no protocol fact involved.
        if matches!(old_state, MemberState::Dead | MemberState::Left) {
            fx.events.push(MemberEvent::Join(member.clone()));
        } else if meta_changed {
            fx.events.push(MemberEvent::Update(member.clone()));
        }
        fx
    }

    /// Inserts at a random position (gossip.md §10.1): append, then swap with a random slot.
    fn insert(&mut self, member: Member) {
        self.order.push(member.name.clone());
        self.others.insert(member.name.clone(), member);
        let len = u64::try_from(self.order.len()).unwrap_or(u64::MAX);
        if let Some(j) =
            kiyome_core::rng::below(self.rng.as_ref(), len).and_then(|j| usize::try_from(j).ok())
        {
            let last = self.order.len().saturating_sub(1);
            self.order.swap(j, last);
        }
    }

    /// Handles a `suspect` (gossip.md §10.6, §10.5).
    pub fn on_suspect(&mut self, m: &Suspect, now: Duration) -> Effects {
        let mut fx = Effects::default();
        let Some(old) = self.get(&m.node) else {
            return fx;
        };
        let (inc, state) = (old.incarnation, old.state);
        if m.incarnation < inc {
            return fx;
        }
        if let Some(timer) = self.timers.get_mut(&m.node) {
            if timer.confirm(&m.from) {
                fx.broadcast = Some((m.node.clone(), encode(&Msg::Suspect(m.clone()))));
            }
            return fx;
        }
        if state != MemberState::Alive {
            return fx;
        }
        if m.node == self.local.name {
            return self.refute_effects(m.incarnation);
        }
        let params = SuspicionParams {
            n: self.len(),
            suspicion_mult: self.cfg.suspicion_mult,
            suspicion_max_mult: self.cfg.suspicion_max_mult,
            probe_interval: self.cfg.probe_interval,
        };
        self.timers
            .insert(m.node.clone(), Suspicion::new(&m.from, now, &params));
        if let Some(member) = self.get_mut(&m.node) {
            member.incarnation = m.incarnation;
            member.state = MemberState::Suspect;
            member.state_change = now;
        }
        fx.broadcast = Some((m.node.clone(), encode(&Msg::Suspect(m.clone()))));
        fx.start_suspicion = Some(m.node.clone());
        fx
    }

    /// Handles a `dead`; `From` equal to `Node` means the node left (gossip.md §10.6).
    pub fn on_dead(&mut self, m: &Dead, now: Duration) -> Effects {
        let mut fx = Effects::default();
        let Some(old) = self.get(&m.node) else {
            return fx;
        };
        if m.incarnation < old.incarnation
            || matches!(old.state, MemberState::Dead | MemberState::Left)
        {
            return fx;
        }
        if self.timers.remove(&m.node).is_some() {
            fx.cancel_suspicion = Some(m.node.clone());
        }
        if m.node == self.local.name && !self.left {
            return self.refute_effects(m.incarnation); // the local node has no timer
        }
        // ruling: §10.6 does not say whether a left local node also stores the state; it does
        // (left), so the table shows it as left; no protocol fact involved.
        fx.broadcast = Some((m.node.clone(), encode(&Msg::Dead(m.clone()))));
        if let Some(member) = self.get_mut(&m.node) {
            member.incarnation = m.incarnation;
            member.state = if m.from == m.node {
                MemberState::Left
            } else {
                MemberState::Dead
            };
            member.state_change = now;
            fx.events.push(MemberEvent::Leave(member.clone()));
        }
        fx
    }

    /// Takes the incarnation that refutes `against` (gossip.md §10.7): `i` = ours plus 1, or
    /// `against + 1` when `against >= i`. Wraps as Go's `uint32` (ruling
    /// M4b-Q12). Returns the local `alive` to broadcast; the caller adds awareness +1.
    pub fn refute(&mut self, against: u32) -> Alive {
        let mut inc = self.local.incarnation.wrapping_add(1);
        if against >= inc {
            inc = against.wrapping_add(1);
        }
        self.local.incarnation = inc;
        self.local_alive()
    }

    fn refute_effects(&mut self, against: u32) -> Effects {
        let alive = self.refute(against);
        Effects {
            broadcast: Some((alive.node.clone(), encode(&Msg::Alive(alive)))),
            awareness: 1, // gossip.md §10.4
            ..Effects::default()
        }
    }

    fn local_alive(&self) -> Alive {
        let ip = match self.local.addr.ip() {
            IpAddr::V4(v4) => v4.octets().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        Alive {
            incarnation: self.local.incarnation,
            node: self.local.name.clone(),
            addr: ip,
            port: self.local.addr.port(),
            meta: self.local.meta.clone(),
            vsn: self.local.vsn,
        }
    }

    fn alive_broadcast(&self) -> (String, Vec<u8>) {
        (
            self.local.name.clone(),
            encode(&Msg::Alive(self.local_alive())),
        )
    }

    /// Marks the local node as left and handles its own `dead` (gossip.md §10.8). The
    /// broadcast is the leave message whose completion the caller waits for.
    pub fn leave(&mut self, now: Duration) -> Effects {
        self.left = true;
        let own = Dead {
            incarnation: self.local.incarnation,
            node: self.local.name.clone(),
            from: self.local.name.clone(),
        };
        self.on_dead(&own, now)
    }

    /// Re-announces the local node with new `meta` at the next incarnation (gossip.md
    /// §10.8). Nothing once the node has left.
    pub fn set_meta(&mut self, meta: Vec<u8>, now: Duration) -> Effects {
        let mut alive = self.local_alive();
        alive.incarnation = alive.incarnation.wrapping_add(1); // ruling M4b-Q12
        alive.meta = meta;
        self.on_alive(&alive, now, true)
    }

    /// The earliest running suspicion deadline.
    #[must_use]
    pub fn next_suspicion_deadline(&self) -> Option<Duration> {
        self.timers
            .values()
            .map(|t| t.start().saturating_add(t.deadline()))
            .min()
    }

    /// Fires every suspicion timer due at `now`: a member still suspect from the same state
    /// change gets a `dead` from the local node (gossip.md §10.5).
    pub fn expire_suspicions(&mut self, now: Duration) -> Vec<Effects> {
        let due: Vec<(String, Duration)> = self
            .timers
            .iter()
            .filter(|(_, t)| t.start().saturating_add(t.deadline()) <= now)
            .map(|(n, t)| (n.clone(), t.start()))
            .collect();
        let mut out = Vec::new();
        for (name, start) in due {
            self.timers.remove(&name);
            let Some(m) = self.get(&name) else { continue };
            if m.state != MemberState::Suspect || m.state_change != start {
                continue;
            }
            let dead = Dead {
                incarnation: m.incarnation,
                node: name,
                from: self.local.name.clone(),
            };
            out.push(self.on_dead(&dead, now));
        }
        out
    }

    /// Drops dead and left members whose last state change is older than
    /// `gossip_to_the_dead` (gossip.md §10.2). The local member stays.
    pub fn reap(&mut self, now: Duration, gossip_to_the_dead: Duration) {
        self.others.retain(|_, m| {
            !(matches!(m.state, MemberState::Dead | MemberState::Left)
                && now.saturating_sub(m.state_change) > gossip_to_the_dead)
        });
        let others = &self.others;
        self.order.retain(|n| others.contains_key(n));
        self.timers.retain(|n, _| others.contains_key(n));
    }
}
