//! Shared helpers for the gossip tests: the §9.1 LAN and §9.2 Serf timings, a recording delegate,
//! a switchboard (`Board`) that moves `Transmit::Packet` bytes between cores at zero latency, and
//! turmoil clusters of the async shell and of the `Pool` with a fixed one-tick link latency.

#![allow(dead_code)] // each test binary uses a part

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use kiyome_core::{Clock, Env, SystemClock};
use kiyome_gossip::internals::frame::Framing;
use kiyome_gossip::internals::members::{Member, MemberEvent, MemberState};
use kiyome_gossip::internals::wire::{self, Ack, Alive, Msg, Vsn};
use kiyome_gossip::internals::{Core, Transmit};
use kiyome_gossip::{
    Delegate, MemberStatus, Memberlist, MemberlistConfig, MergeCheck, Pool, PoolConfig, SerfConfig,
    SerfEvent, SerfLimits, SerfMember, SerfTimings, Timings, Transport, TurmoilTransport,
};
use kiyome_testkit::{FakeClock, SeededRng, SeqIdGen};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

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

/// The Serf column of gossip.md §9.2, row by row.
#[must_use]
pub fn test_serf() -> SerfTimings {
    const MIN: Duration = Duration::from_secs(60);
    const HOUR: Duration = Duration::from_secs(3600);
    SerfTimings {
        broadcast_timeout: 5 * S,       // §9.2 Broadcast timeout (lib)
        leave_propagate_delay: 3 * S,   // §9.2 Leave propagate delay (c1.16)
        reap_interval: 15 * S,          // §9.2 Reap interval (lib)
        reconnect_interval: 30 * S,     // §9.2 Reconnect interval (obs)
        reconnect_timeout: 72 * HOUR,   // §9.2 Reconnect timeout (c1.16)
        tombstone_timeout: 24 * HOUR,   // §9.2 Tombstone timeout (lib)
        recent_intent_timeout: 5 * MIN, // §9.2 Recent intent timeout (lib)
        queue_check_interval: 30 * S,   // §9.2 Queue check interval (lib)
        query_timeout_mult: 16,         // §9.2 Query timeout multiplier (lib)
    }
}

/// No label, no keys, compression on (gossip.md §9.1 Compression, lib).
#[must_use]
pub fn plain() -> Framing {
    Framing::new()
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
    /// `notify_alive` refuses alives about this member.
    pub refuse_alive: Option<String>,
    pub merges: Mutex<Vec<(Vec<u8>, bool)>>,
    /// When set, every `user` message is queued back to this address for `take_sends`.
    pub echo_to: Mutex<Option<SocketAddr>>,
    pub sends: Mutex<Vec<(SocketAddr, Vec<u8>)>>,
}

impl Delegate for Recorder {
    fn notify_msg(&self, msg: &[u8]) {
        self.msgs.lock().unwrap().push(msg.to_vec());
        if let Some(to) = *self.echo_to.lock().unwrap() {
            self.sends.lock().unwrap().push((to, msg.to_vec()));
        }
    }
    fn take_sends(&self) -> Vec<(SocketAddr, Vec<u8>)> {
        std::mem::take(&mut self.sends.lock().unwrap())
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
    fn notify_alive(&self, peer: &Member) -> Result<(), String> {
        match &self.refuse_alive {
            Some(name) if *name == peer.name => Err("refused".into()),
            _ => Ok(()),
        }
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

pub struct Node<D: Delegate = Recorder> {
    pub core: Core,
    pub d: D,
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
pub struct Board<D: Delegate = Recorder> {
    pub clock: FakeClock,
    pub framing: Framing,
    pub nodes: Vec<Node<D>>,
    pub down: BTreeSet<usize>,
    pub fakes: BTreeSet<SocketAddr>,
    pub log: Vec<Sent>,
}

impl Board<Recorder> {
    /// `n` cores named `n0`, `n1`, … at `addr(1)`, `addr(2)`, …
    #[must_use]
    pub fn new(n: u8, seed: u64) -> Self {
        Self::with(n, seed, &plain(), |_| {})
    }

    /// As [`Board::new`], with `framing` for every node and `tweak` applied to each config.
    #[must_use]
    pub fn with(
        n: u8,
        seed: u64,
        framing: &Framing,
        tweak: impl FnMut(&mut MemberlistConfig),
    ) -> Self {
        Self::build(n, seed, framing, tweak, |_, _| Recorder::default())
    }
}

impl<D: Delegate> Board<D> {
    /// As [`Board::with`], with node `i`'s delegate from `make(i, clock)`.
    #[must_use]
    pub fn build(
        n: u8,
        seed: u64,
        framing: &Framing,
        mut tweak: impl FnMut(&mut MemberlistConfig),
        mut make: impl FnMut(u8, &FakeClock) -> D,
    ) -> Self {
        let clock = FakeClock::default();
        let nodes = (0..n)
            .map(|i| {
                let mut cfg = config(&format!("n{i}"), addr(i + 1), framing.clone());
                tweak(&mut cfg);
                let rng = Arc::new(SeededRng::new(seed.wrapping_add(u64::from(i))));
                Node {
                    core: Core::new(cfg, rng, clock.monotonic()).unwrap(),
                    d: make(i, &clock),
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

// ---- turmoil clusters of the async shell ----

/// One simulation step, and the fixed link latency (as in `kiyome-rpc/tests/support`).
pub const TICK: Duration = Duration::from_millis(1);

/// The crate's [`TurmoilTransport`], with switches the tests flip (ruling M4d-Q9).
#[derive(Debug, Clone, Default)]
pub struct KnobTransport {
    /// Drops every datagram this host sends.
    pub drop_udp: Arc<AtomicBool>,
    /// Holds every write on accepted streams while set.
    pub stall_accepted: Arc<AtomicBool>,
    /// Holds every datagram send while set.
    pub stall_udp: Arc<AtomicBool>,
    /// Datagrams received so far.
    pub received: Arc<AtomicUsize>,
    /// Keeps what it receives, if set.
    pub recording: Arc<Mutex<Option<Vec<Vec<u8>>>>>,
}

/// A turmoil stream whose writes wait while its switch is set.
#[derive(Debug)]
pub struct SimStream {
    inner: turmoil::net::TcpStream,
    stall: Option<Arc<AtomicBool>>,
    pause: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl AsyncRead for SimStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for SimStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        while this
            .stall
            .as_ref()
            .is_some_and(|s| s.load(Ordering::SeqCst))
        {
            let p = this
                .pause
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(TICK)));
            ready!(p.as_mut().poll(cx));
            this.pause = None;
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Transport for KnobTransport {
    type Udp = turmoil::net::UdpSocket;
    type Stream = SimStream;
    type Listener = turmoil::net::TcpListener;

    async fn send_to(&self, s: &Self::Udp, buf: &[u8], to: SocketAddr) -> io::Result<usize> {
        if self.drop_udp.load(Ordering::SeqCst) {
            return Ok(buf.len());
        }
        while self.stall_udp.load(Ordering::SeqCst) {
            tokio::time::sleep(TICK).await;
        }
        TurmoilTransport.send_to(s, buf, to).await
    }

    async fn recv_from(&self, s: &Self::Udp, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let got = TurmoilTransport.recv_from(s, buf).await;
        self.received.fetch_add(1, Ordering::SeqCst);
        if let (Ok((n, _)), Some(kept)) = (&got, &mut *self.recording.lock().unwrap()) {
            kept.push(buf[..*n].to_vec());
        }
        got
    }

    async fn accept(&self, l: &Self::Listener) -> io::Result<(Self::Stream, SocketAddr)> {
        let (inner, peer) = TurmoilTransport.accept(l).await?;
        let stream = SimStream {
            inner,
            stall: Some(self.stall_accepted.clone()),
            pause: None,
        };
        Ok((stream, peer))
    }

    async fn connect(&self, to: SocketAddr) -> io::Result<Self::Stream> {
        let inner = TurmoilTransport.connect(to).await?;
        Ok(SimStream {
            inner,
            stall: None,
            pause: None,
        })
    }

    fn resolve(&self, host: &str) -> impl Future<Output = io::Result<Vec<IpAddr>>> + Send {
        TurmoilTransport.resolve(host)
    }

    fn udp_local_addr(&self, s: &Self::Udp) -> io::Result<SocketAddr> {
        TurmoilTransport.udp_local_addr(s)
    }

    fn listener_local_addr(&self, l: &Self::Listener) -> io::Result<SocketAddr> {
        TurmoilTransport.listener_local_addr(l)
    }
}

/// tokio's count of live tasks on the current runtime (each turmoil host has its own).
pub fn alive_tasks() -> usize {
    tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks()
}

pub type Ml = Memberlist<KnobTransport>;
type Job = Box<dyn FnOnce(Arc<Ml>) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

/// One state change a host saw: when, which member, its state, address and incarnation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    pub at: Duration,
    pub name: String,
    pub state: MemberState,
    pub addr: SocketAddr,
    pub incarnation: u32,
}

/// What a member host shares with the test.
#[derive(Clone)]
pub struct Peer {
    pub name: String,
    pub host: String,
    pub transport: KnobTransport,
    pub delegate: Arc<Recorder>,
    /// The member list, refreshed every tick.
    pub view: Arc<Mutex<Vec<Member>>>,
    /// Every change of a member's state, address or incarnation, in order.
    pub history: Arc<Mutex<Vec<Seen>>>,
    /// Live tasks on the host before `start` and after `shutdown`.
    pub tasks_before: Arc<AtomicUsize>,
    pub tasks_after: Arc<AtomicUsize>,
    /// The token the member was started with.
    pub stop: CancellationToken,
    /// `None` shuts the member down.
    jobs: mpsc::UnboundedSender<Option<Job>>,
    rx: Arc<Mutex<Option<mpsc::UnboundedReceiver<Option<Job>>>>>,
}

impl Peer {
    /// The state of `name` in this member's view.
    pub fn state_of(&self, name: &str) -> Option<MemberState> {
        self.member(name).map(|m| m.state)
    }

    pub fn member(&self, name: &str) -> Option<Member> {
        self.view
            .lock()
            .unwrap()
            .iter()
            .find(|m| m.name == name)
            .cloned()
    }

    /// Names listed as alive.
    pub fn alive(&self) -> BTreeSet<String> {
        self.view
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m.state == MemberState::Alive)
            .map(|m| m.name.clone())
            .collect()
    }

    /// The first time this host saw `name` in `state`.
    pub fn first_seen(&self, name: &str, state: MemberState) -> Option<Duration> {
        self.history
            .lock()
            .unwrap()
            .iter()
            .find(|s| s.name == name && s.state == state)
            .map(|s| s.at)
    }

    fn record(&self, members: Vec<Member>, last: &mut HashMap<String, Seen>) {
        let at = turmoil::sim_elapsed().unwrap_or_default();
        let mut history = self.history.lock().unwrap();
        for m in &members {
            let seen = Seen {
                at,
                name: m.name.clone(),
                state: m.state,
                addr: m.addr,
                incarnation: m.incarnation,
            };
            let changed = last.get(&m.name).is_none_or(|l| {
                (l.state, l.addr, l.incarnation) != (seen.state, seen.addr, seen.incarnation)
            });
            if changed {
                history.push(seen.clone());
                last.insert(m.name.clone(), seen);
            }
        }
        *self.view.lock().unwrap() = members;
    }
}

/// How one member starts.
#[derive(Debug, Clone)]
pub struct Spec {
    pub name: String,
    pub host: String,
    pub framing: Framing,
    pub timings: Timings,
    pub meta: Vec<u8>,
    pub seed: u64,
    /// The delegate's push/pull state.
    pub local_state: Vec<u8>,
}

impl Spec {
    /// Member `name` on host `name`, plain framing, the §9.1 LAN timings.
    pub fn new(name: &str) -> Self {
        Self {
            name: name.into(),
            host: name.into(),
            framing: plain(),
            timings: test_lan(),
            meta: Vec::new(),
            seed: 0,
            local_state: Vec::new(),
        }
    }
}

/// A turmoil simulation of members, stepped by the test.
pub struct Cluster<'a> {
    pub sim: turmoil::Sim<'a>,
    pub peers: Vec<Peer>,
    tick: Duration,
}

impl Cluster<'_> {
    /// An empty cluster stepping `tick` at a time, with every link `tick` long.
    pub fn new(tick: Duration) -> Self {
        let sim = turmoil::Builder::new()
            .simulation_duration(Duration::from_secs(3600))
            .tick_duration(tick)
            .min_message_latency(tick)
            .max_message_latency(tick)
            .udp_capacity(4096)
            .tcp_capacity(4096)
            .build();
        Self {
            sim,
            peers: Vec::new(),
            tick,
        }
    }

    /// `n` plain members `n0`, `n1`, … on hosts of the same names.
    pub fn plain(n: usize, tick: Duration) -> Self {
        let mut c = Self::new(tick);
        for i in 0..n {
            c.add(Spec {
                seed: i as u64,
                ..Spec::new(&format!("n{i}"))
            });
        }
        c
    }

    /// Adds a member host; it starts at the next step. Returns its index.
    pub fn add(&mut self, spec: Spec) -> usize {
        let (jobs, rx) = mpsc::unbounded_channel();
        let peer = Peer {
            name: spec.name.clone(),
            host: spec.host.clone(),
            transport: KnobTransport::default(),
            delegate: Arc::new(Recorder {
                local_state: spec.local_state.clone(),
                ..Recorder::default()
            }),
            view: Arc::default(),
            history: Arc::default(),
            tasks_before: Arc::default(),
            tasks_after: Arc::default(),
            stop: CancellationToken::new(),
            jobs,
            rx: Arc::new(Mutex::new(Some(rx))),
        };
        let shared = peer.clone();
        let (tick, host) = (self.tick, spec.host.clone());
        self.sim.host(host.as_str(), move || {
            let (p, spec) = (shared.clone(), spec.clone());
            async move {
                let advertise = SocketAddr::new(turmoil::lookup(spec.host.as_str()), PORT);
                let udp = turmoil::net::UdpSocket::bind(("0.0.0.0", PORT)).await?;
                let listener = turmoil::net::TcpListener::bind(("0.0.0.0", PORT)).await?;
                let cfg = MemberlistConfig::new(
                    spec.name.clone(),
                    advertise,
                    spec.timings,
                    spec.framing.clone(),
                    VSN,
                    spec.meta.clone(),
                )?;
                let env = Env::new(
                    Arc::new(SystemClock::new()),
                    Arc::new(SeededRng::new(spec.seed)),
                    Arc::new(SeqIdGen::default()),
                );
                p.tasks_before.store(alive_tasks(), Ordering::SeqCst);
                let ml = Memberlist::start(
                    p.transport.clone(),
                    udp,
                    listener,
                    cfg,
                    env,
                    p.delegate.clone(),
                    p.stop.clone(),
                )
                .await?;
                let ml = Arc::new(ml);
                let mut rx = p.rx.lock().unwrap().take().expect("a host starts once");
                let jobs = async {
                    while let Some(Some(job)) = rx.recv().await {
                        job(ml.clone()).await;
                    }
                };
                let monitor = async {
                    let mut last = HashMap::new();
                    loop {
                        p.record(ml.members(), &mut last);
                        tokio::time::sleep(tick).await;
                    }
                };
                tokio::select! {
                    () = jobs => {}
                    () = monitor => {}
                }
                let ml = Arc::into_inner(ml).expect("no job holds the member");
                ml.shutdown().await;
                p.tasks_after.store(alive_tasks(), Ordering::SeqCst);
                Ok(())
            }
        });
        self.peers.push(peer);
        self.peers.len() - 1
    }

    /// Simulated time so far.
    pub fn now(&self) -> Duration {
        self.sim.elapsed()
    }

    pub fn step(&mut self) {
        self.sim.step().unwrap();
    }

    pub fn run_for(&mut self, d: Duration) {
        let end = self.now() + d;
        while self.now() < end {
            self.step();
        }
    }

    /// Steps until `pred` holds or `limit` of simulated time passes; returns the time it
    /// first held.
    pub fn run_until(&mut self, limit: Duration, pred: impl Fn(&Self) -> bool) -> Option<Duration> {
        let end = self.now() + limit;
        loop {
            if pred(self) {
                return Some(self.now());
            }
            if self.now() >= end {
                return None;
            }
            self.step();
        }
    }

    /// Runs `f` on member `i`'s host and steps until it returns.
    pub fn call<R, F, Fut>(&mut self, i: usize, f: F) -> R
    where
        R: Send + 'static,
        F: FnOnce(Arc<Ml>) -> Fut + Send + 'static,
        Fut: Future<Output = R> + Send + 'static,
    {
        let (tx, mut rx) = oneshot::channel();
        let job: Job = Box::new(move |ml| {
            Box::pin(async move {
                let _ = tx.send(f(ml).await);
            })
        });
        self.peers[i].jobs.send(Some(job)).unwrap();
        loop {
            match rx.try_recv() {
                Ok(r) => return r,
                Err(oneshot::error::TryRecvError::Empty) => self.step(),
                Err(e) => panic!("member {i} dropped the call: {e}"),
            }
        }
    }

    /// Joins member `i` to `addrs`.
    pub fn join(&mut self, i: usize, addrs: &[&str]) -> Result<usize, kiyome_gossip::JoinError> {
        let addrs: Vec<String> = addrs.iter().map(|a| (*a).to_owned()).collect();
        self.call(i, move |ml| async move { ml.join(&addrs).await })
    }

    /// Joins every member but the first to the first one's host.
    pub fn join_all_to_first(&mut self) {
        let seed = self.peers[0].host.clone();
        for i in 1..self.peers.len() {
            self.join(i, &[seed.as_str()]).unwrap();
        }
    }

    /// Shuts member `i` down without leaving, and steps until it is gone.
    pub fn shutdown(&mut self, i: usize) {
        self.peers[i].jobs.send(None).unwrap();
        let host = self.peers[i].host.clone();
        while self.sim.is_host_running(host.as_str()) {
            self.step();
        }
    }

    /// Whether every member in `who` lists exactly `names`, all alive.
    pub fn all_alive(&self, who: &[usize], names: &BTreeSet<String>) -> bool {
        who.iter().all(|&i| {
            let view = self.peers[i].view.lock().unwrap();
            view.len() == names.len()
                && view
                    .iter()
                    .all(|m| m.state == MemberState::Alive && names.contains(&m.name))
        })
    }

    /// The names of members `who`.
    pub fn names(&self, who: &[usize]) -> BTreeSet<String> {
        who.iter().map(|&i| self.peers[i].name.clone()).collect()
    }
}

// ---- turmoil clusters of the Pool ----

pub type P = Pool<KnobTransport>;
type PoolJob = Box<dyn FnOnce(Arc<P>) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;
type Jobs = mpsc::UnboundedSender<Option<PoolJob>>;

/// `{k: v}` from pairs.
#[must_use]
pub fn tags(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

/// How one pool starts.
#[derive(Clone)]
pub struct PoolSpec {
    pub name: String,
    pub host: String,
    pub seed: u64,
    pub tags: BTreeMap<String, String>,
    pub serf: SerfTimings,
    pub limits: SerfLimits,
    pub snapshot: Option<PathBuf>,
    pub keyring: Option<PathBuf>,
    pub merge_check: Option<MergeCheck>,
    pub key_queries: bool,
    /// `verify_incoming` and `verify_outgoing`.
    pub verify: (bool, bool),
    /// Read at each start, so a restart can have another value.
    pub rejoin_after_leave: Arc<AtomicBool>,
    /// Every query that applies here is answered with this payload.
    pub respond: Option<Vec<u8>>,
    /// At the end, drop the pool instead of calling `shutdown`.
    pub drop_pool: bool,
}

impl PoolSpec {
    /// Pool `name` on host `name`: plain framing, the §9.1 LAN and §9.2 Serf timings.
    pub fn new(name: &str) -> Self {
        Self {
            name: name.into(),
            host: name.into(),
            seed: 0,
            tags: BTreeMap::new(),
            serf: test_serf(),
            limits: SerfLimits::default(),
            snapshot: None,
            keyring: None,
            merge_check: None,
            key_queries: false,
            verify: (true, true),
            rejoin_after_leave: Arc::default(),
            respond: None,
            drop_pool: false,
        }
    }
}

/// What a pool host shares with the test.
#[derive(Clone)]
pub struct PoolPeer {
    pub name: String,
    pub host: String,
    pub transport: KnobTransport,
    /// Every event read from the stream, with the time it was read.
    pub events: Arc<Mutex<Vec<(Duration, SerfEvent)>>>,
    /// While false, the event stream is not read.
    pub drain: Arc<AtomicBool>,
    /// The stream returned `None`.
    pub stream_ended: Arc<AtomicBool>,
    /// `members()`, refreshed every tick.
    pub view: Arc<Mutex<Vec<SerfMember>>>,
    pub tasks_before: Arc<AtomicUsize>,
    pub tasks_after: Arc<AtomicUsize>,
    /// The UDP and TCP ports bound again after the pool ended.
    pub rebound: Arc<AtomicBool>,
    jobs: Arc<Mutex<Jobs>>,
    rx: Arc<Mutex<Option<mpsc::UnboundedReceiver<Option<PoolJob>>>>>,
}

impl PoolPeer {
    pub fn member(&self, name: &str) -> Option<SerfMember> {
        self.view
            .lock()
            .unwrap()
            .iter()
            .find(|m| m.name == name)
            .cloned()
    }

    pub fn status_of(&self, name: &str) -> Option<MemberStatus> {
        self.member(name).map(|m| m.status)
    }

    /// The events read so far that `f` selects.
    pub fn events_where(&self, f: impl Fn(&SerfEvent) -> bool) -> Vec<(Duration, SerfEvent)> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, e)| f(e))
            .cloned()
            .collect()
    }

    fn start(
        &self,
        spec: &PoolSpec,
        tick: Duration,
    ) -> impl Future<Output = turmoil::Result> + use<> {
        let (p, spec) = (self.clone(), spec.clone());
        async move {
            let advertise = SocketAddr::new(turmoil::lookup(spec.host.as_str()), PORT);
            let udp = turmoil::net::UdpSocket::bind(("0.0.0.0", PORT)).await?;
            let listener = turmoil::net::TcpListener::bind(("0.0.0.0", PORT)).await?;
            let ml = MemberlistConfig::new(
                spec.name.clone(),
                advertise,
                test_lan(),
                plain().with_verify(spec.verify.0, spec.verify.1),
                VSN,
                Vec::new(),
            )?;
            let mut serf_cfg = SerfConfig::new(spec.tags.clone(), spec.serf)?;
            serf_cfg.limits = spec.limits;
            let mut cfg = PoolConfig::new(ml, serf_cfg);
            cfg.snapshot_path = spec.snapshot.clone();
            cfg.keyring_path = spec.keyring.clone();
            cfg.merge_check = spec.merge_check.clone();
            cfg.key_queries = spec.key_queries;
            cfg.rejoin_after_leave = spec.rejoin_after_leave.load(Ordering::SeqCst);
            let env = Env::new(
                Arc::new(SystemClock::new()),
                Arc::new(SeededRng::new(spec.seed)),
                Arc::new(SeqIdGen::default()),
            );
            p.tasks_before.store(alive_tasks(), Ordering::SeqCst);
            let (pool, mut stream) = Pool::start(
                p.transport.clone(),
                udp,
                listener,
                cfg,
                env,
                CancellationToken::new(),
            )
            .await?;
            let pool = Arc::new(pool);
            let mut rx = p.rx.lock().unwrap().take().expect("one receiver per start");
            let jobs = async {
                while let Some(Some(job)) = rx.recv().await {
                    job(pool.clone()).await;
                }
            };
            let events = async {
                loop {
                    if !p.drain.load(Ordering::SeqCst) {
                        tokio::time::sleep(tick).await;
                        continue;
                    }
                    let Some(ev) = stream.recv().await else {
                        break;
                    };
                    if let (Some(payload), SerfEvent::Query(q)) = (&spec.respond, &ev) {
                        let _ = pool.respond(q, payload);
                    }
                    let at = turmoil::sim_elapsed().unwrap_or_default();
                    p.events.lock().unwrap().push((at, ev));
                }
                p.stream_ended.store(true, Ordering::SeqCst);
                std::future::pending::<()>().await;
            };
            let monitor = async {
                loop {
                    *p.view.lock().unwrap() = pool.members();
                    tokio::time::sleep(tick).await;
                }
            };
            tokio::select! {
                () = jobs => {}
                () = events => {}
                () = monitor => {}
            }
            let pool = Arc::into_inner(pool).expect("no job holds the pool");
            if spec.drop_pool {
                drop(pool);
                // The snapshot closes in `spawn_blocking`, in real time: bound by wall clock.
                let since = std::time::Instant::now();
                while alive_tasks() != p.tasks_before.load(Ordering::SeqCst)
                    && since.elapsed() < Duration::from_secs(10)
                {
                    tokio::time::sleep(tick).await;
                }
            } else {
                pool.shutdown().await;
            }
            p.tasks_after.store(alive_tasks(), Ordering::SeqCst);
            // The stream ends once the pool stopped, after the events it still holds.
            let drained = async { while stream.recv().await.is_some() {} };
            let ended = tokio::time::timeout(S, drained).await.is_ok();
            p.stream_ended.store(ended, Ordering::SeqCst);
            let udp = turmoil::net::UdpSocket::bind(("0.0.0.0", PORT)).await;
            let tcp = turmoil::net::TcpListener::bind(("0.0.0.0", PORT)).await;
            p.rebound
                .store(udp.is_ok() && tcp.is_ok(), Ordering::SeqCst);
            Ok(())
        }
    }
}

/// A turmoil simulation of pools, stepped by the test.
pub struct PoolCluster<'a> {
    pub sim: turmoil::Sim<'a>,
    pub peers: Vec<PoolPeer>,
    tick: Duration,
}

impl PoolCluster<'_> {
    /// An empty cluster stepping `tick` at a time, with every link `tick` long.
    pub fn new(tick: Duration) -> Self {
        Self {
            sim: Cluster::new(tick).sim,
            peers: Vec::new(),
            tick,
        }
    }

    /// `n` pools `n0`, `n1`, … with `tweak` applied to each spec.
    pub fn with(n: usize, tick: Duration, mut tweak: impl FnMut(&mut PoolSpec)) -> Self {
        let mut c = Self::new(tick);
        for i in 0..n {
            let mut spec = PoolSpec {
                seed: i as u64,
                ..PoolSpec::new(&format!("n{i}"))
            };
            tweak(&mut spec);
            c.add(spec);
        }
        c
    }

    /// Adds a pool host; it starts at the next step. Returns its index.
    pub fn add(&mut self, spec: PoolSpec) -> usize {
        let (jobs, rx) = mpsc::unbounded_channel();
        let peer = PoolPeer {
            name: spec.name.clone(),
            host: spec.host.clone(),
            transport: KnobTransport::default(),
            events: Arc::default(),
            drain: Arc::new(AtomicBool::new(true)),
            stream_ended: Arc::default(),
            view: Arc::default(),
            tasks_before: Arc::default(),
            tasks_after: Arc::default(),
            rebound: Arc::default(),
            jobs: Arc::new(Mutex::new(jobs)),
            rx: Arc::new(Mutex::new(Some(rx))),
        };
        let (shared, tick, host) = (peer.clone(), self.tick, spec.host.clone());
        self.sim
            .host(host.as_str(), move || shared.start(&spec, tick));
        self.peers.push(peer);
        self.peers.len() - 1
    }

    /// Simulated time so far.
    pub fn now(&self) -> Duration {
        self.sim.elapsed()
    }

    pub fn step(&mut self) {
        self.sim.step().unwrap();
    }

    pub fn run_for(&mut self, d: Duration) {
        let end = self.now() + d;
        while self.now() < end {
            self.step();
        }
    }

    /// Steps until `pred` holds or `limit` of simulated time passes; returns the time it
    /// first held.
    pub fn run_until(&mut self, limit: Duration, pred: impl Fn(&Self) -> bool) -> Option<Duration> {
        let end = self.now() + limit;
        loop {
            if pred(self) {
                return Some(self.now());
            }
            if self.now() >= end {
                return None;
            }
            self.step();
        }
    }

    /// Runs `f` on pool `i`'s host and steps until it returns.
    pub fn call<R, F, Fut>(&mut self, i: usize, f: F) -> R
    where
        R: Send + 'static,
        F: FnOnce(Arc<P>) -> Fut + Send + 'static,
        Fut: Future<Output = R> + Send + 'static,
    {
        let (tx, mut rx) = oneshot::channel();
        let job: PoolJob = Box::new(move |p| {
            Box::pin(async move {
                let _ = tx.send(f(p).await);
            })
        });
        self.peers[i].jobs.lock().unwrap().send(Some(job)).unwrap();
        loop {
            match rx.try_recv() {
                Ok(r) => return r,
                Err(oneshot::error::TryRecvError::Empty) => self.step(),
                Err(e) => panic!("pool {i} dropped the call: {e}"),
            }
        }
    }

    /// Joins pool `i` to `addrs`.
    pub fn join(&mut self, i: usize, addrs: &[&str]) -> Result<usize, kiyome_gossip::JoinError> {
        let addrs: Vec<String> = addrs.iter().map(|a| (*a).to_owned()).collect();
        self.call(i, move |p| async move { p.join(&addrs).await })
    }

    /// Joins every pool but the first to the first one's host.
    pub fn join_all_to_first(&mut self) {
        let seed = self.peers[0].host.clone();
        for i in 1..self.peers.len() {
            self.join(i, &[seed.as_str()]).unwrap();
        }
    }

    /// Restarts pool `i`'s host without a shutdown, as after a crash.
    pub fn restart(&mut self, i: usize) {
        let (jobs, rx) = mpsc::unbounded_channel();
        *self.peers[i].jobs.lock().unwrap() = jobs;
        *self.peers[i].rx.lock().unwrap() = Some(rx);
        let host = self.peers[i].host.clone();
        self.sim.bounce(host.as_str());
    }

    /// Ends pool `i` (shutdown, or drop with `drop_pool`) and steps until its host is done.
    pub fn shutdown(&mut self, i: usize) {
        self.peers[i].jobs.lock().unwrap().send(None).unwrap();
        let host = self.peers[i].host.clone();
        while self.sim.is_host_running(host.as_str()) {
            self.step();
        }
    }

    /// Whether every pool in `who` lists exactly `names`, all alive.
    pub fn all_alive(&self, who: &[usize], names: &BTreeSet<String>) -> bool {
        who.iter().all(|&i| {
            let view = self.peers[i].view.lock().unwrap();
            view.len() == names.len()
                && view
                    .iter()
                    .all(|m| m.status == MemberStatus::Alive && names.contains(&m.name))
        })
    }

    /// The names of pools `who`.
    pub fn names(&self, who: &[usize]) -> BTreeSet<String> {
        who.iter().map(|&i| self.peers[i].name.clone()).collect()
    }
}
