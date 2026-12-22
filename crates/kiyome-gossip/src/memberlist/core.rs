//! The sans-I/O memberlist core (unsu `docs/protocol/gossip.md` §8.2, §10.2–§10.5, §10.9,
//! §10.10, §11.2).
//!
//! Inputs are datagrams ([`Core::handle_packet`]), timeouts ([`Core::handle_timeout`]) and
//! stream ping results ([`Core::stream_ping_done`]), each with the caller's monotonic `now`.
//! Outputs are [`Transmit`]s and the next deadline. The core reads no clock and draws all
//! randomness from the injected [`Rng`] (ARC-2, ARC-7).

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use kiyome_core::Rng;
use kiyome_core::rng::{below, shuffle};

use super::Delegate;
use crate::awareness::Awareness;
use crate::config::{ConfigError, MemberlistConfig, Timings};
use crate::frame::{COMPOUND_HEADER, OVERHEAD, compound};
use crate::members::{
    Effects, Member, MemberEvent, MemberState, Members, MembersConfig, MembersError, canonical,
    ip_from,
};
use crate::queue::{BroadcastId, BroadcastQueue};
use crate::wire::{self, Ack, Alive, IndirectPing, Msg, Nack, Ping, Suspect, USER, encode};

/// Work for the shell.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Transmit {
    /// Send a datagram.
    Packet {
        /// Destination.
        to: SocketAddr,
        /// The sealed datagram.
        bytes: Vec<u8>,
    },
    /// Run a stream ping (gossip.md §8.6) until `deadline`, then report it with
    /// [`Core::stream_ping_done`]. The probe ends at the same deadline (§10.3 step 6), so the
    /// shell must report the result before it calls [`Core::handle_timeout`] at `deadline`; a
    /// later result is ignored.
    StreamPing {
        /// The probe target.
        to: SocketAddr,
        /// The probe's `SeqNo`.
        probe: u32,
        /// The probe deadline.
        deadline: Duration,
    },
    /// Run a periodic push/pull with `Join` false (gossip.md §10.10).
    PushPull {
        /// The peer.
        to: SocketAddr,
    },
}

/// The probe in flight (gossip.md §10.3).
#[derive(Debug)]
struct Probe {
    seq: u32,
    target: String,
    sent: Duration,
    /// End of the direct stage; `None` once the indirect probe went out.
    direct_until: Option<Duration>,
    deadline: Duration,
    expected_nacks: u32,
    nacks: u32,
    stream_ok: bool,
}

/// An `indirectPing` this node relays (gossip.md §10.3 relay side).
#[derive(Debug)]
struct Relay {
    seq: u32,
    requester_seq: u32,
    reply_to: SocketAddr,
    /// The requester named another address than the datagram source (ruling M4b-Q36).
    bare: bool,
    nack: bool,
    deadline: Duration,
}

/// The memberlist state machine of one node.
#[derive(Debug)]
pub struct Core {
    pub(super) cfg: MemberlistConfig,
    rng: Arc<dyn Rng>,
    pub(super) members: Members,
    queue: BroadcastQueue,
    awareness: Awareness,
    probe: Option<Probe>,
    probe_order: Vec<String>,
    probe_index: usize,
    relays: Vec<Relay>,
    /// The hand-off queues of gossip.md §8.2 step 4.
    high: VecDeque<Msg>,
    low: VecDeque<Msg>,
    events: Vec<MemberEvent>,
    out: VecDeque<Transmit>,
    pub(super) now: Duration,
    next_probe: Duration,
    next_gossip: Duration,
    next_push_pull: Duration,
}

impl Core {
    /// A core holding only the local member at incarnation 1, with its `alive` queued
    /// (gossip.md §9.1, §10.1). The probe, gossip and push/pull timers start after a random
    /// delay of up to one interval (§10.2, §10.9, §10.10).
    ///
    /// # Errors
    /// As [`MemberlistConfig::validate`]: the fields are public, so they are checked again.
    pub fn new(
        cfg: MemberlistConfig,
        rng: Arc<dyn Rng>,
        now: Duration,
    ) -> Result<Self, ConfigError> {
        cfg.validate()?;
        // ruling: M4b-Q47 — the advertise address is canonical, as every address `on_alive`
        // stores, so our own echoed alive is no conflict and `SourceAddr` carries 4 bytes.
        let mut cfg = cfg;
        cfg.advertise = canonical(cfg.advertise);
        let t = cfg.timings;
        let local = Member {
            name: cfg.name.clone(),
            addr: cfg.advertise,
            meta: cfg.meta.clone(),
            vsn: cfg.vsn,
            incarnation: 1, // gossip.md §9.1 first incarnation, §10.1
            state: MemberState::Alive,
            state_change: now,
        };
        let members_cfg = MembersConfig {
            suspicion_mult: t.suspicion_mult,
            suspicion_max_mult: t.suspicion_max_mult,
            probe_interval: t.probe_interval,
            dead_node_reclaim: t.dead_node_reclaim,
            max_meta: cfg.framing.limits.meta,
        };
        let (members, fx) = Members::new(local, members_cfg, rng.clone());
        let offset = |d: Duration| now.saturating_add(random_below(rng.as_ref(), d));
        let mut core = Self {
            next_probe: offset(t.probe_interval),
            next_gossip: offset(t.gossip_interval),
            next_push_pull: offset(t.push_pull_interval),
            queue: BroadcastQueue::new(t.retransmit_mult),
            awareness: Awareness::new(t.awareness_max_mult),
            cfg,
            rng,
            members,
            probe: None,
            probe_order: Vec::new(),
            probe_index: 0,
            relays: Vec::new(),
            high: VecDeque::new(),
            low: VecDeque::new(),
            events: Vec::new(),
            out: VecDeque::new(),
            now,
        };
        // The local join event waits for the first call that has a delegate.
        core.apply_queued(fx);
        Ok(core)
    }

    /// The local member.
    #[must_use]
    pub fn local(&self) -> &Member {
        self.members.local()
    }

    /// Every member: the local one, then the others in table order.
    pub fn members(&self) -> impl Iterator<Item = &Member> {
        self.members.iter()
    }

    /// Up to 4096 members from position `cursor` of [`Core::members`], and the cursor of the
    /// next page (`None` after the last). The shell copies the table page by page and
    /// releases the core lock between pages (ruling M4b-Q84).
    #[must_use]
    pub fn member_page(&self, cursor: usize) -> (Vec<Member>, Option<usize>) {
        // ruling: M4b-Q84 — pages of 4096 members.
        self.members.page(cursor, 4096)
    }

    /// The health awareness score (gossip.md §10.4).
    #[must_use]
    pub fn awareness_score(&self) -> u32 {
        self.awareness.score()
    }

    /// Handles one datagram (gossip.md §8.2). Pings, indirect pings, acks and nacks are
    /// handled at once; alive goes to the high hand-off queue and suspect, dead and user to the
    /// low one, which [`Core::handle_timeout`] drains. A datagram that does not open is
    /// dropped; a part that does not decode is ignored.
    pub fn handle_packet(&mut self, d: &dyn Delegate, from: SocketAddr, buf: &[u8], now: Duration) {
        self.now = now;
        // ruling: M4b-Q47 — canonical, as the stored addresses and `SourceAddr` are, so a reply
        // to the source itself is recognised as one.
        let from = canonical(from);
        self.deliver_events(d);
        if let Ok(parts) = self.cfg.framing.open_packet(buf) {
            self.handle_parts(d, from, parts, now);
        }
        self.flush_sends(d);
    }

    fn handle_parts(
        &mut self,
        d: &dyn Delegate,
        from: SocketAddr,
        parts: Vec<Vec<u8>>,
        now: Duration,
    ) {
        let depth = self.cfg.timings.handoff_queue_depth;
        let mut replies = 0usize;
        for part in parts {
            // gossip.md §8.2 step 4: anything else is ignored.
            // ruling: M4b-Q44 — a part that frames but does not decode (§8.8 alive checks
            // included) is ignored alone and its siblings are handled.
            let Ok(msg) = wire::decode(&part) else {
                continue;
            };
            // ruling: M4b-Q46 — at most `Limits::max_replies_per_packet` pings plus indirect
            // pings per datagram; the rest of those are ignored, other parts still apply.
            if matches!(msg, Msg::Ping(_) | Msg::IndirectPing(_)) {
                if replies >= self.cfg.framing.limits.max_replies_per_packet {
                    continue;
                }
                replies = replies.saturating_add(1);
            }
            match msg {
                Msg::Ping(p) => self.on_ping(d, from, &p),
                Msg::IndirectPing(p) => self.on_indirect_ping(from, p, now),
                Msg::Ack(a) => self.on_ack(d, &a, now),
                Msg::Nack(n) => self.on_nack(&n),
                // ruling: M4b-Q62 — an alive that cannot fit one datagram could not be gossiped.
                Msg::Alive(ref a) if !self.alive_fits(a) => {}
                Msg::Alive(_) => hand_off(&mut self.high, depth, msg),
                Msg::Suspect(_) | Msg::Dead(_) | Msg::User(_) => {
                    hand_off(&mut self.low, depth, msg);
                }
                Msg::Err(_) => {}
            }
        }
    }

    /// Runs everything due at `now`: the hand-off queues, the probe stages, relays, suspicion
    /// timers, and the probe, gossip and push/pull ticks.
    pub fn handle_timeout(&mut self, d: &dyn Delegate, now: Duration) {
        self.now = now;
        self.deliver_events(d);
        self.drain_hand_off(d, now);
        self.advance_probe(d, now);
        self.expire_relays(now);
        for fx in self.members.expire_suspicions(now) {
            self.apply(d, fx);
        }
        let t = self.cfg.timings;
        if now >= self.next_probe {
            self.next_probe = next_tick(self.next_probe, t.probe_interval, now);
            // ruling: M4b-Q39 — a tick while a probe is still in flight (its deadline is scaled
            // by awareness, §10.3 step 1) starts no second probe.
            if self.probe.is_none() {
                self.start_probe(d, now);
            }
        }
        if now >= self.next_gossip {
            self.next_gossip = next_tick(self.next_gossip, t.gossip_interval, now);
            self.gossip(d, now);
        }
        if now >= self.next_push_pull {
            // gossip.md §10.10: the next interval is scaled by the member count now.
            self.next_push_pull = now.saturating_add(self.push_pull_interval());
            self.push_pull();
        }
        self.flush_sends(d);
    }

    /// Sends `msg` to `to` as a bare `user` datagram, `[8]` + `msg`, sealed alone without
    /// compound or piggybacked broadcasts (gossip.md §12.1, §12.5 obs). Dropped when `to` is
    /// unusable (ruling M4b-Q47), its port is 0 (as `SourcePort` 0, ruling M4b-Q41) or the
    /// sealed datagram exceeds the budget (ruling M4b-Q62).
    pub fn send_user(&mut self, to: SocketAddr, msg: &[u8]) {
        let to = canonical(to);
        // ruling: M4b-Q41 — port 0, like `SourcePort` 0, names no destination.
        if self.usable(to.ip()) && to.port() != 0 {
            self.push_packet(to, &[&[USER][..], msg].concat());
        }
    }

    /// Sends what the delegate queued with [`Delegate::take_sends`], each as
    /// [`Core::send_user`] does (ruling M4b-Q73).
    pub fn flush_sends(&mut self, d: &dyn Delegate) {
        for (to, msg) in d.take_sends() {
            self.send_user(to, &msg);
        }
    }

    /// The next time [`Core::handle_timeout`] has work. Re-poll after every call: any handler
    /// can start, shorten or cancel a timer.
    #[must_use]
    pub fn poll_deadline(&self) -> Option<Duration> {
        if !self.high.is_empty() || !self.low.is_empty() || !self.events.is_empty() {
            return Some(self.now);
        }
        let probe = self
            .probe
            .as_ref()
            .map(|p| p.direct_until.map_or(p.deadline, |t| t.min(p.deadline)));
        [
            Some(self.next_probe),
            Some(self.next_gossip),
            Some(self.next_push_pull),
            probe,
            self.relays.iter().map(|r| r.deadline).min(),
            self.members.next_suspicion_deadline(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// The entries the queue and the member table examined or moved, for linearity tests. Any
    /// loop over either in the handler and merge paths must charge it (see
    /// [`crate::members::Members::work`]).
    #[doc(hidden)]
    #[must_use]
    pub fn work(&self) -> u64 {
        self.queue.work().saturating_add(self.members.work())
    }

    /// The next transmit, oldest first.
    pub fn poll_transmit(&mut self) -> Option<Transmit> {
        self.out.pop_front()
    }

    /// The result of a [`Transmit::StreamPing`]. A success saves the probe if no ack arrives
    /// by its deadline (gossip.md §10.3 step 6); results for another probe are ignored.
    pub fn stream_ping_done(&mut self, probe: u32, ok: bool, now: Duration) {
        self.now = now;
        if let Some(p) = self.probe.as_mut().filter(|p| p.seq == probe) {
            p.stream_ok |= ok;
        }
    }

    /// Leaves the pool (gossip.md §10.8): marks the local node left and queues its own `dead`.
    /// Returns that broadcast for the caller to wait on with [`Core::broadcast_done`], or `None`
    /// when no other member is alive and there is nothing to wait for.
    pub fn leave(&mut self, d: &dyn Delegate, now: Duration) -> Option<BroadcastId> {
        self.now = now;
        let fx = self.members.leave(now);
        self.apply(d, fx).filter(|_| self.others_alive())
    }

    /// Re-announces the local node with `meta` at the next incarnation (gossip.md §10.8).
    /// Returns the `alive` broadcast to wait on, as [`Core::leave`] does.
    ///
    /// # Errors
    /// [`MembersError::MetaTooLong`] for `meta` over the limit (§8.7).
    pub fn set_meta(
        &mut self,
        d: &dyn Delegate,
        meta: Vec<u8>,
        now: Duration,
    ) -> Result<Option<BroadcastId>, MembersError> {
        self.now = now;
        let fx = self.members.set_meta(meta, now)?;
        Ok(self.apply(d, fx).filter(|_| self.others_alive()))
    }

    /// Whether a broadcast left the queue: sent the retransmit limit times, or replaced by a
    /// newer message about the same member (gossip.md §11.1).
    #[must_use]
    pub fn broadcast_done(&self, id: BroadcastId) -> bool {
        self.queue.is_done(id)
    }

    fn others_alive(&self) -> bool {
        self.members
            .iter()
            .any(|m| m.name != self.cfg.name && m.state == MemberState::Alive)
    }

    pub(super) fn deliver_events(&mut self, d: &dyn Delegate) {
        for ev in std::mem::take(&mut self.events) {
            d.notify_event(&ev);
        }
    }

    /// Queues the broadcast and applies the awareness change; events wait.
    fn apply_queued(&mut self, fx: Effects) -> Option<BroadcastId> {
        let id = fx
            .broadcast
            .map(|(name, msg)| self.queue.push(Some(name), msg));
        self.awareness.apply(fx.awareness);
        self.events.extend(fx.events);
        id
    }

    pub(super) fn apply(&mut self, d: &dyn Delegate, mut fx: Effects) -> Option<BroadcastId> {
        if let Some((existing, other)) = fx.conflict.take() {
            d.notify_conflict(&existing, &other);
        }
        let id = self.apply_queued(fx);
        self.deliver_events(d);
        id
    }

    /// gossip.md §8.2 step 4: the high queue first, newest first within a queue.
    fn drain_hand_off(&mut self, d: &dyn Delegate, now: Duration) {
        while let Some(msg) = self.high.pop_back().or_else(|| self.low.pop_back()) {
            let fx = match msg {
                Msg::Alive(m) => self
                    .members
                    .on_alive_with(&m, now, false, |p| d.notify_alive(p)),
                Msg::Suspect(m) => self.members.on_suspect(&m, now),
                Msg::Dead(m) => self.members.on_dead(&m, now),
                Msg::User(m) => {
                    d.notify_msg(&m);
                    continue;
                }
                _ => continue,
            };
            self.apply(d, fx);
        }
    }

    /// gossip.md §10.3 "Handling a ping".
    fn on_ping(&mut self, d: &dyn Delegate, from: SocketAddr, p: &Ping) {
        if !p.node.is_empty() && p.node != self.cfg.name {
            return;
        }
        let mut ack = Ack {
            seq_no: p.seq_no,
            payload: d.ack_payload(),
        };
        let mut bytes = encode(&Msg::Ack(ack.clone()));
        // ruling: M4b-Q48 — a payload that would push the ack over the budget is dropped.
        if !self.fits(bytes.len()) {
            ack.payload.clear();
            bytes = encode(&Msg::Ack(ack));
        }
        let to = self.reply_to(p.source_addr.as_deref(), p.source_port, from);
        self.reply(d, to, to != from, &bytes);
    }

    /// Sends a reply to a ping. `bare` (the reply goes to a `SourceAddr:SourcePort` other than
    /// the datagram source) sends it without broadcasts.
    // ruling: M4b-Q36 — a plaintext sender can name a third address (§8.3), so a reply there
    // carries no piggyback and reflects no more than the reply itself.
    fn reply(&mut self, d: &dyn Delegate, to: SocketAddr, bare: bool, msg: &[u8]) {
        if bare {
            self.push_packet(to, msg);
        } else {
            self.send(d, to, msg);
        }
    }

    /// gossip.md §10.3 relay side: ping the target with a fresh `SeqNo`.
    fn on_indirect_ping(&mut self, from: SocketAddr, p: IndirectPing, now: Duration) {
        // ruling: M4b-Q42 — a Target that is not 4 or 16 bytes cannot be pinged and is dropped;
        // ruling: M4b-Q47 — so is an unusable one.
        let Some(ip) = ip_from(&p.target).filter(|ip| self.usable(*ip)) else {
            return;
        };
        // ruling: M4b-Q34, M4b-Q46 — at most `Limits::max_relays` relays are outstanding; at
        // the cap, expired ones are pruned by time, then a new one past the cap is dropped.
        let max = self.cfg.framing.limits.max_relays;
        if self.relays.len() >= max {
            self.expire_relays(now);
            if self.relays.len() >= max {
                return;
            }
        }
        // ruling: M4b-Q43 (as M4b-Q27) — Port 0, or a local protocol below 2, is the own
        // (advertised) port.
        let [_, _, local_cur, ..] = self.cfg.vsn.0;
        let port = if p.port == 0 || local_cur < 2 {
            self.cfg.advertise.port()
        } else {
            p.port
        };
        let seq = self.next_seq();
        let ping = encode(&self.ping(seq, p.node));
        // ruling: M4b-Q62 — a relay ping that cannot fit one datagram is not relayed at all.
        if !self.fits(ping.len()) {
            return;
        }
        // ruling: M4b-Q36 — the ping to a requested Target goes bare.
        self.push_packet(SocketAddr::new(ip, port), &ping);
        let reply_to = self.reply_to(p.source_addr.as_deref(), p.source_port, from);
        self.relays.push(Relay {
            seq,
            requester_seq: p.seq_no,
            reply_to,
            bare: reply_to != from,
            nack: p.nack,
            deadline: now.saturating_add(self.cfg.timings.probe_timeout),
        });
    }

    fn on_ack(&mut self, d: &dyn Delegate, a: &Ack, now: Duration) {
        if let Some(i) = self.relays.iter().position(|r| r.seq == a.seq_no) {
            let r = self.relays.remove(i);
            let ack = Msg::Ack(Ack {
                seq_no: r.requester_seq,
                payload: Vec::new(),
            });
            self.reply(d, r.reply_to, r.bare, &encode(&ack));
            return;
        }
        let Some(p) = self.probe.take_if(|p| p.seq == a.seq_no) else {
            return;
        };
        self.awareness.apply(-1); // gossip.md §10.4: completed by an ack
        // ruling: M4b-Q70 — only a direct ack within the probe timeout is an RTT sample.
        if p.direct_until.is_some_and(|t| now <= t)
            && !a.payload.is_empty()
            && let Some(m) = self.members.get(&p.target)
        {
            d.notify_ping_complete(m, now.saturating_sub(p.sent), &a.payload);
        }
    }

    fn on_nack(&mut self, n: &Nack) {
        if let Some(p) = self.probe.as_mut().filter(|p| p.seq == n.seq_no) {
            p.nacks = p.nacks.saturating_add(1);
        }
    }

    /// A fresh `SeqNo`.
    // ruling: M4b-Q35 (revised) — drawn from the injected Rng instead of counted from 1
    // (§10.3 step 2); a value still outstanding is skipped by stepping past it (wrapping, as
    // M4b-Q12), which ends because at most `max_relays + 1` values are outstanding.
    fn next_seq(&self) -> u32 {
        let mut seq = u32::try_from(self.rng.next_u64() >> 32).unwrap_or(0);
        while self.probe.as_ref().is_some_and(|p| p.seq == seq)
            || self.relays.iter().any(|r| r.seq == seq)
        {
            seq = seq.wrapping_add(1);
        }
        seq
    }

    /// `SourceAddr:SourcePort` when both are present (gossip.md §8.3, §10.3), else `from`.
    // ruling: M4b-Q41 — a SourceAddr that is not 4 or 16 bytes, or SourcePort 0 (which Go's
    // omitempty never sends), falls back to the datagram source; M4b-Q47 — so does an
    // unusable SourceAddr.
    fn reply_to(&self, addr: Option<&[u8]>, port: Option<u16>, from: SocketAddr) -> SocketAddr {
        addr.and_then(ip_from)
            .filter(|ip| self.usable(*ip))
            .zip(port.filter(|p| *p != 0))
            .map_or(from, |(ip, port)| SocketAddr::new(ip, port))
    }

    fn usable(&self, ip: IpAddr) -> bool {
        usable(ip, self.cfg.advertise.ip())
    }

    fn ping(&self, seq_no: u32, node: String) -> Msg {
        Msg::Ping(Ping {
            seq_no,
            node,
            source_addr: Some(ip_bytes(self.cfg.advertise)),
            source_port: Some(self.cfg.advertise.port()),
            source_node: Some(self.cfg.name.clone()),
        })
    }

    /// The next member of the round-robin pass (gossip.md §10.2). At the end of a pass the
    /// list is rebuilt: stale dead and left members are reaped and the rest reshuffled.
    fn next_target(&mut self, now: Duration) -> Option<Member> {
        let mut rebuilt = false;
        loop {
            let Some(name) = self.probe_order.get(self.probe_index).cloned() else {
                if rebuilt {
                    return None;
                }
                rebuilt = true;
                self.members.reap(now, self.cfg.timings.gossip_to_the_dead);
                let local = &self.cfg.name;
                self.probe_order = self
                    .members
                    .iter()
                    .filter(|m| &m.name != local)
                    .map(|m| m.name.clone())
                    .collect();
                shuffle(self.rng.as_ref(), &mut self.probe_order);
                self.probe_index = 0;
                continue;
            };
            self.probe_index = self.probe_index.saturating_add(1);
            if let Some(m) = self.members.get(&name)
                && name != self.cfg.name
                && matches!(m.state, MemberState::Alive | MemberState::Suspect)
            {
                return Some(m.clone());
            }
        }
    }

    /// gossip.md §10.3 steps 1 and 2.
    fn start_probe(&mut self, d: &dyn Delegate, now: Duration) {
        let Some(target) = self.next_target(now) else {
            return;
        };
        let seq = self.next_seq();
        let ping = encode(&self.ping(seq, target.name.clone()));
        if target.state == MemberState::Alive {
            self.send(d, target.addr, &ping);
        } else {
            // gossip.md §10.3 step 2, §11.2: ping plus suspect, without extras.
            let suspect = encode(&Msg::Suspect(Suspect {
                incarnation: target.incarnation,
                node: target.name.clone(),
                from: self.cfg.name.clone(),
            }));
            // ruling: M4b-Q89, M4b-Q62 — a compound over the budget, judged uncompressed
            // (§11.2 packs before compressing), gives way to the ping alone.
            let parts = ping.len().saturating_add(suspect.len());
            if self.fits(parts.saturating_add(COMPOUND_HEADER + 2 * OVERHEAD)) {
                for c in compound(&[ping, suspect]) {
                    self.push_packet(target.addr, &c);
                }
            } else {
                self.push_packet(target.addr, &ping);
            }
        }
        let t = self.cfg.timings;
        self.probe = Some(Probe {
            seq,
            target: target.name,
            sent: now,
            direct_until: Some(now.saturating_add(t.probe_timeout)),
            deadline: now.saturating_add(self.awareness.scale(t.probe_interval)),
            expected_nacks: 0,
            nacks: 0,
            stream_ok: false,
        });
    }

    fn advance_probe(&mut self, d: &dyn Delegate, now: Duration) {
        if self
            .probe
            .as_ref()
            .and_then(|p| p.direct_until)
            .is_some_and(|t| now >= t)
        {
            self.indirect_probe(d);
        }
        if let Some(p) = self.probe.take_if(|p| now >= p.deadline) {
            self.finish_probe(d, p, now);
        }
    }

    /// gossip.md §10.3 step 5.
    fn indirect_probe(&mut self, d: &dyn Delegate) {
        let Some(p) = self.probe.as_mut() else {
            return;
        };
        p.direct_until = None;
        let (seq, deadline) = (p.seq, p.deadline);
        let Some(target) = self.members.get(&p.target).cloned() else {
            return;
        };
        let mut peers: Vec<Member> = self
            .members
            .iter()
            .filter(|m| {
                m.name != self.cfg.name && m.name != target.name && m.state == MemberState::Alive
            })
            .cloned()
            .collect();
        shuffle(self.rng.as_ref(), &mut peers);
        peers.truncate(self.cfg.timings.indirect_checks);
        let mut expected = 0u32;
        for peer in &peers {
            let [_, peer_max, ..] = peer.vsn.0;
            let nack = peer_max >= 4; // gossip.md §10.3 step 5
            expected = expected.saturating_add(u32::from(nack));
            let msg = Msg::IndirectPing(IndirectPing {
                seq_no: seq,
                target: ip_bytes(target.addr),
                port: target.addr.port(),
                node: target.name.clone(),
                nack,
                source_addr: Some(ip_bytes(self.cfg.advertise)),
                source_port: Some(self.cfg.advertise.port()),
                source_node: Some(self.cfg.name.clone()),
            });
            self.send(d, peer.addr, &encode(&msg));
        }
        if let Some(p) = self.probe.as_mut() {
            p.expected_nacks = expected;
        }
        let [_, target_max, ..] = target.vsn.0;
        if self.cfg.timings.tcp_fallback_ping && target_max >= 3 {
            self.out.push_back(Transmit::StreamPing {
                to: target.addr,
                probe: seq,
                deadline,
            });
        }
    }

    /// gossip.md §10.3 steps 6 and 7, §10.4.
    fn finish_probe(&mut self, d: &dyn Delegate, p: Probe, now: Duration) {
        if p.stream_ok {
            self.awareness.apply(-1);
            return;
        }
        let missing = if p.expected_nacks == 0 {
            1
        } else {
            p.expected_nacks.saturating_sub(p.nacks)
        };
        self.awareness
            .apply(i32::try_from(missing).unwrap_or(i32::MAX));
        let Some(m) = self.members.get(&p.target) else {
            return;
        };
        let suspect = Suspect {
            incarnation: m.incarnation,
            node: p.target,
            from: self.cfg.name.clone(),
        };
        let fx = self.members.on_suspect(&suspect, now);
        self.apply(d, fx);
    }

    /// A relay whose target did not answer within the probe timeout sends `nackResp` when
    /// asked to (gossip.md §10.3 relay side). It always goes alone: §11.2 lists no extras for
    /// it, which also meets ruling M4b-Q36.
    fn expire_relays(&mut self, now: Duration) {
        let (due, keep) = std::mem::take(&mut self.relays)
            .into_iter()
            .partition::<Vec<_>, _>(|r| r.deadline <= now);
        self.relays = keep;
        for r in due.into_iter().filter(|r| r.nack) {
            let nack = encode(&Msg::Nack(Nack {
                seq_no: r.requester_seq,
            }));
            self.push_packet(r.reply_to, &nack);
        }
    }

    /// gossip.md §10.9.
    fn gossip(&mut self, d: &dyn Delegate, now: Duration) {
        let limit = self
            .cfg
            .framing
            .limits
            .udp_budget
            .saturating_sub(COMPOUND_HEADER.saturating_add(self.cfg.framing.packet_overhead()));
        for to in self.gossip_targets(now) {
            let msgs = self.extras(d, limit);
            match msgs.as_slice() {
                [] => return,
                [one] => self.push_packet(to, &one.clone()),
                _ => {
                    for c in compound(&msgs) {
                        self.push_packet(to, &c);
                    }
                }
            }
        }
    }

    /// Up to `gossip_nodes` members that are not local and are alive, suspect, or dead within
    /// the gossip-to-the-dead window (gossip.md §10.9).
    fn gossip_targets(&self, now: Duration) -> Vec<SocketAddr> {
        let Timings {
            gossip_nodes: k,
            gossip_to_the_dead,
            ..
        } = self.cfg.timings;
        let qualifies = |m: &Member| {
            m.name != self.cfg.name
                && match m.state {
                    MemberState::Alive | MemberState::Suspect => true,
                    MemberState::Dead => now.saturating_sub(m.state_change) < gossip_to_the_dead,
                    MemberState::Left => false,
                }
        };
        let mut all: Vec<&Member> = self.members.iter().collect();
        let mut out: Vec<&Member> = Vec::new();
        if all.len() < k.saturating_mul(3) {
            shuffle(self.rng.as_ref(), &mut all);
            out.extend(all.into_iter().filter(|m| qualifies(m)).take(k));
        } else {
            let n = u64::try_from(all.len()).unwrap_or(u64::MAX);
            for _ in 0..all.len().saturating_mul(3) {
                if out.len() >= k {
                    break;
                }
                let Some(m) = below(self.rng.as_ref(), n)
                    .and_then(|i| usize::try_from(i).ok())
                    .and_then(|i| all.get(i).copied())
                else {
                    break;
                };
                if qualifies(m) && !out.iter().any(|o| o.name == m.name) {
                    out.push(m);
                }
            }
        }
        out.into_iter().map(|m| m.addr).collect()
    }

    /// gossip.md §10.10: one random alive member that is not local.
    fn push_pull(&mut self) {
        let local = &self.cfg.name;
        let peers: Vec<SocketAddr> = self
            .members
            .iter()
            .filter(|m| &m.name != local && m.state == MemberState::Alive)
            .map(|m| m.addr)
            .collect();
        let n = u64::try_from(peers.len()).unwrap_or(u64::MAX);
        if let Some(&to) = below(self.rng.as_ref(), n)
            .and_then(|i| usize::try_from(i).ok())
            .and_then(|i| peers.get(i))
        {
            self.out.push_back(Transmit::PushPull { to });
        }
    }

    /// gossip.md §10.10: the interval, times `ceil(log2 n - log2 32) + 1` above 32 members.
    fn push_pull_interval(&self) -> Duration {
        let n = u128::try_from(self.members.len()).unwrap_or(u128::MAX);
        // ceil(log2(n / 32)) is the smallest m with 32 x 2^m >= n.
        let mut mult = 1u32;
        while 32u128.checked_shl(mult - 1).is_some_and(|v| v < n) {
            mult = mult.saturating_add(1);
        }
        self.cfg.timings.push_pull_interval.saturating_mul(mult)
    }

    /// The messages to send with `limit` bytes free: memberlist's queue first, then, when more
    /// than 3 bytes remain, the delegate's at `overhead + 1`, each as `[8][message]` (gossip.md
    /// §11.2).
    fn extras(&mut self, d: &dyn Delegate, limit: usize) -> Vec<Vec<u8>> {
        let mut out = self.queue.pick(OVERHEAD, limit, self.members.len());
        let used = out.iter().fold(0usize, |u, m| {
            u.saturating_add(m.len()).saturating_add(OVERHEAD)
        });
        let mut free = limit.saturating_sub(used);
        if free > 3 {
            for m in d.broadcasts(OVERHEAD + 1, free) {
                let cost = m.len().saturating_add(OVERHEAD + 1);
                // ruling: M4b-Q38 — a delegate message that does not fit the bytes left is
                // dropped, so a datagram never exceeds the budget.
                if cost > free {
                    continue;
                }
                free -= cost;
                out.push([&[USER][..], &m].concat());
            }
        }
        out
    }

    /// Sends a single message with piggybacked extras (gossip.md §11.2).
    fn send(&mut self, d: &dyn Delegate, to: SocketAddr, msg: &[u8]) {
        // gossip.md §11.2: budget - message length - 2 - label [- encryption];
        // ruling: M4b-Q37 — also the message's own 2-byte part length, which the formula
        // leaves out, so the datagram stays within the budget.
        let limit = self.cfg.framing.limits.udp_budget.saturating_sub(
            msg.len()
                .saturating_add(COMPOUND_HEADER + OVERHEAD)
                .saturating_add(self.cfg.framing.packet_overhead()),
        );
        let extras = self.extras(d, limit);
        if extras.is_empty() {
            self.push_packet(to, msg);
            return;
        }
        let parts: Vec<Vec<u8>> = std::iter::once(msg.to_vec()).chain(extras).collect();
        for c in compound(&parts) {
            self.push_packet(to, &c);
        }
    }

    fn push_packet(&mut self, to: SocketAddr, msg: &[u8]) {
        // A seal failure (encryption) drops the datagram, as a lost packet would be.
        // ruling: M4b-Q62 — so does a sealed datagram over the budget, as a ping naming a
        // target whose name is too long beside our own.
        if let Ok(bytes) = self.cfg.framing.seal_packet(msg)
            && bytes.len() <= self.cfg.framing.limits.udp_budget
        {
            self.out.push_back(Transmit::Packet { to, bytes });
        }
    }

    /// Whether `len` bytes fit one datagram: within the budget with the label and encryption
    /// cost (gossip.md §11.2).
    fn fits(&self, len: usize) -> bool {
        let f = &self.cfg.framing;
        len.saturating_add(f.packet_overhead()) <= f.limits.udp_budget
    }

    /// ruling: M4b-Q62 — whether `a` could be gossiped: its encoded body fits one datagram as
    /// a compound part, with the compound header and its part length (gossip.md §11.2 gossip
    /// tick).
    pub(super) fn alive_fits(&self, a: &Alive) -> bool {
        let len = encode(&Msg::Alive(a.clone())).len();
        self.fits(len.saturating_add(COMPOUND_HEADER + OVERHEAD))
    }
}

/// Appends to a hand-off queue; a full queue drops the new arrival (gossip.md §8.2 step 4).
fn hand_off(q: &mut VecDeque<Msg>, depth: usize, msg: Msg) {
    if q.len() < depth {
        q.push_back(msg);
    }
}

/// The tick after `prev`.
// ruling: M4b-Q40 — ticks missed by a late call are skipped, not run in a burst.
fn next_tick(prev: Duration, interval: Duration, now: Duration) -> Duration {
    let next = prev.saturating_add(interval);
    if next > now {
        next
    } else {
        now.saturating_add(interval)
    }
}

/// A uniform delay in `[0, d)`, zero for a zero `d`.
fn random_below(rng: &dyn Rng, d: Duration) -> Duration {
    let nanos = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
    Duration::from_nanos(below(rng, nanos).unwrap_or(0))
}

/// ruling: M4b-Q47 — not unspecified, multicast or broadcast; loopback only when the
/// local advertise address `local` is loopback.
pub(crate) fn usable(ip: IpAddr, local: IpAddr) -> bool {
    let broadcast = matches!(ip, IpAddr::V4(v4) if v4.is_broadcast());
    !ip.is_unspecified()
        && !ip.is_multicast()
        && !broadcast
        && (!ip.is_loopback() || local.is_loopback())
}

pub(crate) fn ip_bytes(a: SocketAddr) -> Vec<u8> {
    match a.ip() {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}
