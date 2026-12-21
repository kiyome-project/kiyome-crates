//! Shared helpers for the memberlist core tests: the §9.1 LAN timings, a recording delegate and
//! a switchboard that moves `Transmit::Packet` bytes between cores at zero latency.

#![allow(dead_code)] // each test binary uses a part

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kiyome_core::Clock;
use kiyome_gossip::Limits;
use kiyome_gossip::frame::Framing;
use kiyome_gossip::memberlist::{Core, Delegate, MemberlistConfig, Timings, Transmit};
use kiyome_gossip::members::{Member, MemberEvent, MemberState};
use kiyome_gossip::wire::{self, Ack, Alive, Msg, Vsn};
use kiyome_testkit::{FakeClock, SeededRng};

pub const MS: Duration = Duration::from_millis(1);
pub const S: Duration = Duration::from_secs(1);
/// `Vsn` of every Consul 2.1.1 member (gossip.md §8.1 obs).
pub const VSN: Vsn = Vsn([1, 5, 2, 2, 5, 4]);
pub const PORT: u16 = 7000;

/// The LAN column of gossip.md §9.1, row by row.
#[must_use]
pub fn test_lan() -> Timings {
    Timings {
        gossip_interval: Duration::from_millis(200), // §9.1 Gossip interval, LAN (obs)
        gossip_nodes: 3,                             // §9.1 Gossip nodes per tick, LAN (obs)
        probe_interval: S,                           // §9.1 Probe interval, LAN (obs)
        probe_timeout: Duration::from_millis(500),   // §9.1 Probe timeout, LAN (obs)
        indirect_checks: 3,                          // §9.1 Indirect probe peers (lib)
        retransmit_mult: 4,                          // §9.1 Retransmit multiplier, LAN (obs)
        suspicion_mult: 4,                           // §9.1 Suspicion multiplier, LAN (obs)
        suspicion_max_mult: 6,                       // §9.1 Suspicion maximum multiplier (lib)
        awareness_max_mult: 8,                       // §9.1 Awareness maximum multiplier (lib)
        tcp_timeout: Duration::from_secs(10),        // §9.1 TCP stream timeout, LAN
        push_pull_interval: Duration::from_secs(30), // §9.1 Push/pull interval, LAN (obs)
        gossip_to_the_dead: Duration::from_secs(30), // §9.1 Gossip-to-the-dead window, LAN (lib)
        dead_node_reclaim: Duration::from_secs(30),  // §9.1 Dead node reclaim time (c1.16)
        tcp_fallback_ping: true,                     // §9.1 TCP fallback ping (lib)
        handoff_queue_depth: 1024,                   // §9.1 Hand-off queue depth (lib)
    }
}

/// No label, no keys, compression on (gossip.md §9.1 Compression, lib).
#[must_use]
pub fn plain() -> Framing {
    Framing {
        label: None,
        keyring: None,
        verify_incoming: true,
        verify_outgoing: true,
        compression: true,
        limits: Limits::default(),
    }
}

#[must_use]
pub fn addr(last: u8) -> SocketAddr {
    SocketAddr::from(([10, 0, 0, last], PORT))
}

#[must_use]
pub fn ip_bytes(a: SocketAddr) -> Vec<u8> {
    match a.ip() {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

#[must_use]
pub fn config(name: &str, a: SocketAddr, framing: Framing) -> MemberlistConfig {
    MemberlistConfig::new(name.into(), a, test_lan(), framing, VSN, Vec::new()).unwrap()
}

/// Records every delegate call; `payload` and `broadcasts` are what it offers.
#[derive(Debug, Default)]
pub struct Recorder {
    pub payload: Vec<u8>,
    /// Offered on every call, whatever the limit, so the core must trim.
    pub broadcasts: Vec<Vec<u8>>,
    pub broadcast_calls: Mutex<Vec<(usize, usize)>>,
    pub events: Mutex<Vec<MemberEvent>>,
    pub msgs: Mutex<Vec<Vec<u8>>>,
    pub pings: Mutex<Vec<(String, Duration, Vec<u8>)>>,
    pub conflicts: Mutex<Vec<(Member, Member)>>,
    /// Offered as the push/pull user state.
    pub local_state: Vec<u8>,
    /// When set, `notify_merge` rejects with this reason.
    pub reject: Option<String>,
    pub merge_checks: Mutex<Vec<Vec<Member>>>,
    pub merges: Mutex<Vec<(Vec<u8>, bool)>>,
}

impl Delegate for Recorder {
    fn notify_msg(&self, msg: &[u8]) {
        self.msgs.lock().unwrap().push(msg.to_vec());
    }
    fn broadcasts(&self, overhead: usize, limit: usize) -> Vec<Vec<u8>> {
        self.broadcast_calls.lock().unwrap().push((overhead, limit));
        self.broadcasts.clone()
    }
    fn ack_payload(&self) -> Vec<u8> {
        self.payload.clone()
    }
    fn notify_ping_complete(&self, node: &Member, rtt: Duration, payload: &[u8]) {
        self.pings
            .lock()
            .unwrap()
            .push((node.name.clone(), rtt, payload.to_vec()));
    }
    fn notify_conflict(&self, existing: &Member, other: &Member) {
        self.conflicts
            .lock()
            .unwrap()
            .push((existing.clone(), other.clone()));
    }
    fn notify_event(&self, ev: &MemberEvent) {
        self.events.lock().unwrap().push(ev.clone());
    }
    fn local_state(&self, _join: bool) -> Vec<u8> {
        self.local_state.clone()
    }
    fn merge_remote_state(&self, state: &[u8], join: bool) {
        self.merges.lock().unwrap().push((state.to_vec(), join));
    }
    fn notify_merge(&self, peers: &[Member]) -> Result<(), String> {
        self.merge_checks.lock().unwrap().push(peers.to_vec());
        self.reject.clone().map_or(Ok(()), Err)
    }
}

/// The leaf messages of a datagram that decode.
#[must_use]
pub fn leaves(f: &Framing, bytes: &[u8]) -> Vec<Msg> {
    f.open_packet(bytes)
        .unwrap()
        .iter()
        .filter_map(|l| wire::decode(l).ok())
        .collect()
}

#[must_use]
pub fn packet(f: &Framing, msg: &Msg) -> Vec<u8> {
    f.seal_packet(&wire::encode(msg)).unwrap()
}

#[must_use]
pub fn alive_msg(name: &str, a: SocketAddr, vsn: Vsn, meta: &[u8]) -> Msg {
    Msg::Alive(Alive {
        incarnation: 1,
        node: name.into(),
        addr: ip_bytes(a),
        port: a.port(),
        meta: meta.to_vec(),
        vsn,
    })
}

pub struct Node {
    pub core: Core,
    pub d: Recorder,
}

/// One transmit, when and by which node.
#[derive(Debug, Clone)]
pub struct Sent {
    pub at: Duration,
    pub from: usize,
    pub t: Transmit,
}

/// A switchboard. Packets between cores arrive at once; a packet to an address in `fakes`
/// has every ping in it acked with an empty payload; other packets vanish.
pub struct Pool {
    pub clock: FakeClock,
    pub framing: Framing,
    pub nodes: Vec<Node>,
    pub down: BTreeSet<usize>,
    pub fakes: BTreeSet<SocketAddr>,
    pub log: Vec<Sent>,
}

impl Pool {
    /// `n` cores named `n0`, `n1`, … at `addr(1)`, `addr(2)`, …
    #[must_use]
    pub fn new(n: u8, seed: u64) -> Self {
        Self::with(n, seed, &plain(), |_| {})
    }

    /// As [`Pool::new`], with `framing` for every node and `tweak` applied to each config.
    #[must_use]
    pub fn with(
        n: u8,
        seed: u64,
        framing: &Framing,
        mut tweak: impl FnMut(&mut MemberlistConfig),
    ) -> Self {
        let clock = FakeClock::default();
        let nodes = (0..n)
            .map(|i| {
                let mut cfg = config(&format!("n{i}"), addr(i + 1), framing.clone());
                tweak(&mut cfg);
                let rng = Arc::new(SeededRng::new(seed.wrapping_add(u64::from(i))));
                Node {
                    core: Core::new(cfg, rng, clock.monotonic()).unwrap(),
                    d: Recorder::default(),
                }
            })
            .collect();
        Self {
            clock,
            framing: framing.clone(),
            nodes,
            down: BTreeSet::new(),
            fakes: BTreeSet::new(),
            log: Vec::new(),
        }
    }

    #[must_use]
    pub fn now(&self) -> Duration {
        self.clock.monotonic()
    }

    /// Hands `bytes` to node `to` as if sent from `from`.
    pub fn deliver(&mut self, to: usize, from: SocketAddr, bytes: &[u8]) {
        let now = self.now();
        let node = &mut self.nodes[to];
        node.core.handle_packet(&node.d, from, bytes, now);
    }

    /// Delivers `msg` to node `to` from `from`.
    pub fn send(&mut self, to: usize, from: SocketAddr, msg: &Msg) {
        let bytes = packet(&self.framing, msg);
        self.deliver(to, from, &bytes);
    }

    /// Makes `name` at `a` known to node `to`; with `acks` its pings are answered.
    pub fn introduce(&mut self, to: usize, name: &str, a: SocketAddr, vsn: Vsn, acks: bool) {
        if acks {
            self.fakes.insert(a);
        }
        self.send(to, a, &alive_msg(name, a, vsn, b""));
    }

    /// Every node learns every other node's `alive`.
    pub fn join_all(&mut self) {
        let alives: Vec<(SocketAddr, Msg)> = self
            .nodes
            .iter()
            .map(|n| {
                let l = n.core.local();
                (l.addr, alive_msg(&l.name, l.addr, l.vsn, &l.meta))
            })
            .collect();
        for to in 0..self.nodes.len() {
            for (i, (from, msg)) in alives.iter().enumerate() {
                if i != to {
                    self.send(to, *from, msg);
                }
            }
        }
    }

    fn index_of(&self, a: SocketAddr) -> Option<usize> {
        self.nodes.iter().position(|n| n.core.local().addr == a)
    }

    /// Delivers transmits until none are left.
    pub fn flush(&mut self) {
        let now = self.now();
        loop {
            let mut moved = false;
            for i in 0..self.nodes.len() {
                while let Some(t) = self.nodes[i].core.poll_transmit() {
                    moved = true;
                    self.log.push(Sent {
                        at: now,
                        from: i,
                        t: t.clone(),
                    });
                    let Transmit::Packet { to, bytes } = t else {
                        continue;
                    };
                    if self.down.contains(&i) {
                        continue;
                    }
                    let from = self.nodes[i].core.local().addr;
                    if let Some(j) = self.index_of(to) {
                        if !self.down.contains(&j) {
                            self.deliver(j, from, &bytes);
                        }
                    } else if self.fakes.contains(&to) {
                        for m in leaves(&self.framing, &bytes) {
                            if let Msg::Ping(p) = m {
                                let ack = Msg::Ack(Ack {
                                    seq_no: p.seq_no,
                                    payload: Vec::new(),
                                });
                                self.send(i, to, &ack);
                            }
                        }
                    }
                }
            }
            if !moved {
                return;
            }
        }
    }

    /// Delivers pending transmits, then moves to the next deadline at or before `until` and
    /// runs the due cores. False when no deadline is due by `until`. Transmits of that step
    /// stay pending, so a caller sees the state right after the timeout.
    pub fn step(&mut self, until: Duration) -> bool {
        self.flush();
        let next = self
            .nodes
            .iter()
            .enumerate()
            .filter(|(i, _)| !self.down.contains(i))
            .filter_map(|(_, n)| n.core.poll_deadline())
            .min();
        let Some(t) = next.filter(|t| *t <= until) else {
            return false;
        };
        let now = self.now();
        if t > now {
            self.clock.advance(t.saturating_sub(now));
        }
        let now = self.now();
        for (i, n) in self.nodes.iter_mut().enumerate() {
            if !self.down.contains(&i) && n.core.poll_deadline().is_some_and(|d| d <= now) {
                n.core.handle_timeout(&n.d, now);
            }
        }
        true
    }

    pub fn run_until(&mut self, until: Duration) {
        while self.step(until) {}
        self.flush();
        let now = self.now();
        if until > now {
            self.clock.advance(until.saturating_sub(now));
        }
    }

    pub fn run_for(&mut self, d: Duration) {
        self.run_until(self.now() + d);
    }

    /// Packets in the log, opened: `(at, from, to, leaves)`.
    #[must_use]
    pub fn packets(&self) -> Vec<(Duration, usize, SocketAddr, Vec<Msg>)> {
        self.log
            .iter()
            .filter_map(|s| match &s.t {
                Transmit::Packet { to, bytes } => {
                    Some((s.at, s.from, *to, leaves(&self.framing, bytes)))
                }
                _ => None,
            })
            .collect()
    }

    /// Node `i`'s view of `name`.
    #[must_use]
    pub fn state(&self, i: usize, name: &str) -> Option<MemberState> {
        self.nodes[i]
            .core
            .members()
            .find(|m| m.name == name)
            .map(|m| m.state)
    }
}
