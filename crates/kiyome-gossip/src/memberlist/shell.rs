//! The async shell around [`Core`] (ARC-2): it owns the sockets, runs the core under one mutex
//! that is never held across I/O, sleeps through the injected clock until
//! [`Core::poll_deadline`], and runs streams in tasks (unsu `docs/protocol/gossip.md` §8.6,
//! §10.3, §10.8, §10.10).

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use kiyome_core::{Clock, Env};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::{CancellationToken, DropGuard};
use tokio_util::task::TaskTracker;

use super::core::ip_bytes;
use super::pushpull::node_state;
use super::{
    Core, Delegate, MergeError, PushPull, StreamRequest, Transmit, decode_push_pull_reply,
    decode_stream_request, encode_push_pull, merge_peers, parse_join_addr, stream_reply_for_error,
    verify_push_pull,
};
use crate::config::{ConfigError, MemberlistConfig, Timings};
use crate::frame::Framing;
use crate::keyring::KeyringHandle;
use crate::members::{Member, MemberState, MembersError, ip_from};
use crate::queue::BroadcastId;
use crate::transport::Transport;
use crate::wire::{self, Msg, Ping, encode};

/// First wait after a failed accept or receive, doubling up to [`BACKOFF_MAX`].
// ruling: M4b-Q55.
const BACKOFF_MIN: Duration = Duration::from_millis(5);
const BACKOFF_MAX: Duration = Duration::from_secs(1);

/// Why [`Memberlist::start`] refused.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StartError {
    /// A socket is not bound on the advertised port (ruling M4b-Q27).
    #[error("the {socket} socket is bound to port {bound}, not the advertised port {advertised}")]
    Port {
        /// `udp` or `tcp`.
        socket: &'static str,
        /// Its port.
        bound: u16,
        /// The advertised port.
        advertised: u16,
    },
    /// The configuration is invalid.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// A socket could not report its address.
    #[error("socket address: {0}")]
    Io(#[from] io::Error),
}

/// Why [`Memberlist::join`] failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum JoinError {
    /// No exchange succeeded: each address with its error text (`remote error: …` for an
    /// `err` reply, gossip.md §8.6).
    #[error("no join address succeeded: {}", list(.0))]
    NoneSucceeded(Vec<(String, String)>),
    /// The member was stopped; nothing was tried.
    #[error("the member stopped")]
    Stopped,
    /// From `Pool::join` only: memberlist joined, but the Serf member clock is above
    /// `u64::MAX - 2^32`, so the join intent was not sent (ruling M4b-Q102). The node is a
    /// member but cannot send intents, so a leave is refused too; `Pool::shutdown` is the way
    /// out.
    #[error("joined, but the member clock is exhausted and no join intent was sent")]
    ClockExhausted,
}

/// `<addr>: <error>; <addr>: <error>`.
fn list(errs: &[(String, String)]) -> String {
    errs.iter()
        .map(|(a, e)| format!("{a}: {e}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Why [`Memberlist::leave`] returned before its broadcast went out.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LeaveError {
    /// The leave broadcast was still queued when the timeout passed (gossip.md §10.8).
    #[error("timed out waiting for the leave broadcast")]
    Timeout,
    /// The member was stopped while waiting; the leave was applied.
    #[error("the member stopped while waiting for the leave broadcast")]
    Stopped,
}

/// Why [`Memberlist::update_meta`] failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MetaError {
    /// The meta is over the limit (gossip.md §8.7); nothing changed.
    #[error("meta has {len} bytes, at most {max} are allowed")]
    TooLong {
        /// Its length.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// The update was applied, and its broadcast was still queued at the timeout (§10.8).
    #[error("timed out waiting for the meta update broadcast")]
    Timeout,
    /// The member was stopped while waiting; the update was applied.
    #[error("the member stopped while waiting for the meta update broadcast")]
    Stopped,
}

/// How waiting for a broadcast ended.
enum Waited {
    Done,
    Timeout,
    Stopped,
}

/// A running memberlist pool member over transport `T`.
#[derive(Debug)]
pub struct Memberlist<T: Transport> {
    s: Arc<Shared<T>>,
    keyring: KeyringHandle,
    /// Dropping the member stops its tasks.
    _stop: DropGuard,
}

struct Shared<T: Transport> {
    t: T,
    udp: T::Udp,
    core: Mutex<Core>,
    delegate: Arc<dyn Delegate>,
    clock: Arc<dyn Clock>,
    /// The core's framing; the keyring is shared with it.
    framing: Framing,
    timings: Timings,
    advertise: SocketAddr,
    name: String,
    /// Wakes the timer loop after the core changed outside it.
    wake: Notify,
    streams: Arc<Semaphore>,
    /// Inbound streams reading and decoding their body (ruling M4b-Q59).
    decodes: Semaphore,
    push_pulls: Arc<Semaphore>,
    tasks: TaskTracker,
    stop: CancellationToken,
}

impl<T: Transport> std::fmt::Debug for Shared<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// `f`, or `None` once `d` passed on `clock`.
async fn within<F: Future>(clock: &dyn Clock, d: Duration, f: F) -> Option<F::Output> {
    tokio::select! {
        biased;
        r = f => Some(r),
        () = clock.sleep(d) => None,
    }
}

impl<T: Transport> Memberlist<T> {
    /// Starts a member on `udp` and `listener`, both bound on `cfg.advertise`'s port (ruling
    /// M4b-Q27), and spawns the UDP receive loop, the accept loop and the timer loop. They run
    /// until [`Memberlist::shutdown`], `stop`, or the member is dropped.
    ///
    /// Bind both sockets in the advertise address's family; an IPv4-mapped advertise address
    /// counts as IPv4. The core stores and announces every address canonically (ruling
    /// M4b-Q47), so it sends to IPv4 peers at IPv4 addresses, which an IPv6-only socket cannot
    /// reach.
    ///
    /// Set the UDP socket's receive buffer (`SO_RCVBUF`) to 2 MiB before passing it, as the
    /// reference requests (gossip.md §8.7): the receive loop sends each datagram's replies
    /// before it reads the next (ruling M4b-Q58), so a burst waits in that buffer.
    ///
    /// # Errors
    /// [`StartError::Port`] for a socket on another port, [`StartError::Config`] for an invalid
    /// `cfg`, [`StartError::Io`] when a socket cannot report its address.
    // async in the interface (Task 11 brief): a start may come to await I/O.
    #[allow(clippy::unused_async, clippy::unused_async_trait_impl)]
    pub async fn start(
        t: T,
        udp: T::Udp,
        listener: T::Listener,
        cfg: MemberlistConfig,
        env: Env,
        delegate: Arc<dyn Delegate>,
        stop: CancellationToken,
    ) -> Result<Self, StartError> {
        let advertised = cfg.advertise.port();
        for (socket, bound) in [
            ("udp", t.udp_local_addr(&udp)?.port()),
            ("tcp", t.listener_local_addr(&listener)?.port()),
        ] {
            if bound != advertised {
                return Err(StartError::Port {
                    socket,
                    bound,
                    advertised,
                });
            }
        }
        let mut cfg = cfg;
        // An empty keyring keeps encryption off (gossip.md §8.2 step 2) and lets keys be
        // installed later.
        let keyring = cfg
            .framing
            .keyring
            .get_or_insert_with(KeyringHandle::default)
            .clone();
        let framing = cfg.framing.clone();
        let (max_streams, max_decodes, max_push_pulls) = (
            framing.limits.max_inbound_streams,
            framing.limits.stream_decodes,
            framing.limits.push_pulls,
        );
        let (timings, name) = (cfg.timings, cfg.name.clone());
        let core = Core::new(cfg, env.rng().clone(), env.clock().monotonic())?;
        // ruling: M4b-Q47 — canonical, as the core announces it, so the stream ping's
        // SourceAddr is the UDP ping's.
        let advertise = core.local().addr;
        let stop = stop.child_token();
        let s = Arc::new(Shared {
            t,
            udp,
            core: Mutex::new(core),
            delegate,
            clock: env.clock().clone(),
            framing,
            timings,
            advertise,
            name,
            wake: Notify::new(),
            // ruling: M4b-Q11 — all inbound streams together.
            streams: Arc::new(Semaphore::new(max_streams.min(Semaphore::MAX_PERMITS))),
            decodes: Semaphore::new(max_decodes.min(Semaphore::MAX_PERMITS)),
            push_pulls: Arc::new(Semaphore::new(max_push_pulls.min(Semaphore::MAX_PERMITS))),
            tasks: TaskTracker::new(),
            stop: stop.clone(),
        });
        // The local join event goes to the delegate now, not at the first timeout (ruling
        // M4b-Q122).
        s.core(|c, d, _| c.deliver_events(d));
        s.spawn(Arc::clone(&s).timer_loop());
        s.spawn(Arc::clone(&s).udp_loop());
        s.spawn(Arc::clone(&s).accept_loop(listener));
        Ok(Self {
            s,
            keyring,
            _stop: stop.drop_guard(),
        })
    }
}

impl<T: Transport> Memberlist<T> {
    /// Joins through each address `[name/]host[:port]` (gossip.md §10.10; the default port is
    /// the advertised one, ruling M4b-Q27): a host resolves to every address it has, and each
    /// gets a push/pull with `Join` true. Returns how many exchanges succeeded.
    ///
    /// With a `name/` prefix the peer's reply must list that name as alive at the address
    /// dialled, or the exchange fails before anything is merged (ruling M4b-Q57).
    ///
    /// The peer replies, then merges (§10.10), so when that check or our merge fails, the
    /// peer has already merged our state: a failed join can still leave this node known there.
    ///
    /// # Errors
    /// [`JoinError::NoneSucceeded`] when no exchange succeeded, a failed merge included, and
    /// [`JoinError::Stopped`] once the member was stopped.
    pub async fn join(&self, addrs: &[String]) -> Result<usize, JoinError> {
        if self.s.stop.is_cancelled() {
            return Err(JoinError::Stopped);
        }
        let mut ok = 0usize;
        let mut errs = Vec::new();
        for a in addrs {
            match self.join_one(a).await {
                Ok(n) => ok = ok.saturating_add(n),
                Err(e) => errs.extend(e.into_iter().map(|e| (a.clone(), e))),
            }
        }
        if ok == 0 {
            return Err(JoinError::NoneSucceeded(errs));
        }
        Ok(ok)
    }

    /// One join exchange with `to` (gossip.md §10.10); with `name`, the reply must list it as
    /// alive at `to` (ruling M4b-Q57). For names that a join address cannot carry, such as one
    /// holding `/`.
    pub(crate) async fn join_addr(&self, name: Option<&str>, to: SocketAddr) -> Result<(), String> {
        if self.s.stop.is_cancelled() {
            return Err(JoinError::Stopped.to_string());
        }
        self.s.push_pull(to, true, name).await
    }

    /// The exchanges with every address of one join address: the count that succeeded, or
    /// every error when none did.
    async fn join_one(&self, a: &str) -> Result<usize, Vec<String>> {
        let (name, host, port) =
            parse_join_addr(a, self.s.advertise.port()).map_err(|e| vec![e.to_string()])?;
        let mut ips = match host.parse::<IpAddr>() {
            Ok(ip) => vec![ip],
            Err(_) => within(
                &*self.s.clock,
                self.s.timings.tcp_timeout,
                self.s.t.resolve(&host),
            )
            .await
            .ok_or_else(|| vec![format!("resolve {host}: timed out")])?
            .map_err(|e| vec![format!("resolve {host}: {e}")])?,
        };
        let mut seen = std::collections::HashSet::new();
        ips.retain(|ip| seen.insert(*ip));
        if ips.is_empty() {
            return Err(vec![format!("{host} has no address")]);
        }
        let (mut ok, mut errs) = (0usize, Vec::new());
        for ip in ips {
            match self
                .s
                .push_pull(SocketAddr::new(ip, port), true, name.as_deref())
                .await
            {
                Ok(()) => ok = ok.saturating_add(1),
                Err(e) => errs.push(e),
            }
        }
        if ok == 0 { Err(errs) } else { Ok(ok) }
    }

    /// Leaves the pool (gossip.md §10.8): marks this node left, queues its own `dead`, and,
    /// when another member is alive, waits until that broadcast has left the queue or
    /// `timeout` passed. The member keeps running until [`Memberlist::shutdown`].
    ///
    /// # Errors
    /// [`LeaveError::Timeout`] when the broadcast was still queued at the timeout,
    /// [`LeaveError::Stopped`] when the member stopped first.
    pub async fn leave(&self, timeout: Duration) -> Result<(), LeaveError> {
        let id = self.s.update(|c, d, now| c.leave(d, now));
        match self.s.wait_broadcast(id, timeout).await {
            Waited::Done => Ok(()),
            Waited::Timeout => Err(LeaveError::Timeout),
            Waited::Stopped => Err(LeaveError::Stopped),
        }
    }

    /// Re-announces this node with `meta` at the next incarnation and waits as
    /// [`Memberlist::leave`] does (gossip.md §10.8).
    ///
    /// # Errors
    /// [`MetaError::TooLong`] for `meta` over the limit; [`MetaError::Timeout`] and
    /// [`MetaError::Stopped`] as for leave.
    pub async fn update_meta(&self, meta: Vec<u8>, timeout: Duration) -> Result<(), MetaError> {
        let id = self
            .s
            .update(|c, d, now| c.set_meta(d, meta, now))
            .map_err(|MembersError::MetaTooLong { len, max }| MetaError::TooLong { len, max })?;
        match self.s.wait_broadcast(id, timeout).await {
            Waited::Done => Ok(()),
            Waited::Timeout => Err(MetaError::Timeout),
            Waited::Stopped => Err(MetaError::Stopped),
        }
    }

    /// Every member: the local one, then the others. Above 4096 members it is copied page by
    /// page, not as a snapshot, and may miss or repeat a member (ruling M4b-Q84).
    #[must_use]
    pub fn members(&self) -> Vec<Member> {
        self.s.pages()
    }

    /// The local member.
    #[must_use]
    pub fn local(&self) -> Member {
        self.s.core(|c, _, _| c.local().clone())
    }

    /// Sends `msg` to `to` as one bare best-effort `user` datagram, `[8]` + `msg`, sealed alone
    /// (gossip.md §12.1); a filtered address or an oversized datagram is dropped silently.
    pub fn send_best_effort(&self, to: SocketAddr, msg: &[u8]) {
        self.s.update(|c, _, _| c.send_user(to, msg));
    }

    /// The live keyring (gossip.md §8.5).
    #[must_use]
    pub fn keyring(&self) -> KeyringHandle {
        self.keyring.clone()
    }

    /// Stops every task of this member and waits for them to end. Leaves nothing; call
    /// [`Memberlist::leave`] first for a graceful exit.
    pub async fn shutdown(self) {
        self.s.stop.cancel();
        self.s.tasks.close();
        self.s.tasks.wait().await;
    }
}

impl<T: Transport> Shared<T> {
    /// Runs `f` on the core with the current time, read under the lock so the core sees it
    /// grow. Never held across I/O.
    fn core<R>(&self, f: impl FnOnce(&mut Core, &dyn Delegate, Duration) -> R) -> R {
        let mut core = self.core.lock().unwrap_or_else(PoisonError::into_inner);
        let now = self.clock.monotonic();
        f(&mut core, self.delegate.as_ref(), now)
    }

    /// Every member, copied page by page with the lock released between pages (ruling
    /// M4b-Q84).
    fn pages(&self) -> Vec<Member> {
        let (mut all, mut cursor) = (Vec::new(), Some(0));
        while let Some(at) = cursor {
            let (page, next) = self.core(|c, _, _| c.member_page(at));
            all.extend(page);
            cursor = next;
        }
        all
    }

    /// This node's side of a push/pull: the members from [`Shared::pages`], then the
    /// delegate's state, without the lock (gossip.md §10.10, ruling M4b-Q84).
    fn local_push_pull(&self, join: bool) -> PushPull {
        PushPull {
            join,
            nodes: self.pages().iter().map(node_state).collect(),
            user_state: self.delegate.local_state(join),
        }
    }

    /// As [`Shared::core`], then wakes the timer loop for the transmits and deadline.
    fn update<R>(&self, f: impl FnOnce(&mut Core, &dyn Delegate, Duration) -> R) -> R {
        let r = self.core(f);
        self.wake.notify_one();
        r
    }

    /// Spawns `f` on the tracker; it ends at the stop token.
    fn spawn(&self, f: impl Future<Output = ()> + Send + 'static) {
        let stop = self.stop.clone();
        self.tasks.spawn(async move {
            tokio::select! {
                () = stop.cancelled() => {}
                () = f => {}
            }
        });
    }

    /// Sleeps `d` on the clock; false when stopped first.
    async fn pause(&self, d: Duration) -> bool {
        tokio::select! {
            biased;
            () = self.stop.cancelled() => false,
            () = self.clock.sleep(d) => true,
        }
    }

    /// Runs the core's timers and sends what it hands out, then sleeps until its next deadline
    /// or a wake.
    async fn timer_loop(self: Arc<Self>) {
        loop {
            let (out, deadline) = self.core(|c, d, now| {
                if c.poll_deadline().is_some_and(|t| t <= now) {
                    c.handle_timeout(d, now);
                }
                (drain(c), c.poll_deadline())
            });
            for t in out {
                self.dispatch(t).await;
            }
            // The sends took time: sleep to the deadline, not for the wait computed before them.
            // The core always has a probe, gossip and push/pull timer, so `deadline` is set.
            let wait = deadline.map_or(self.timings.probe_interval, |t| {
                t.saturating_sub(self.clock.monotonic())
            });
            tokio::select! {
                () = self.stop.cancelled() => return,
                () = self.wake.notified() => {}
                () = self.clock.sleep(wait) => {}
            }
        }
    }

    async fn dispatch(self: &Arc<Self>, t: Transmit) {
        match t {
            Transmit::Packet { to, bytes } => {
                // A failed send is a lost datagram (gossip.md §10.3 step 4 covers probes).
                let _ = self.t.send_to(&self.udp, &bytes, to).await;
            }
            Transmit::StreamPing {
                to,
                probe,
                deadline,
            } => {
                // gossip.md §10.3 step 2: `Node` is the target's name.
                let node = self.core(|c, _, _| {
                    c.members()
                        .find(|m| m.addr == to)
                        .map(|m| m.name.clone())
                        .unwrap_or_default()
                });
                let s = Arc::clone(self);
                self.spawn(async move { s.stream_ping(to, node, probe, deadline).await });
            }
            Transmit::PushPull { to } => {
                let s = Arc::clone(self);
                self.spawn(async move {
                    // A failed periodic exchange is retried at the next interval.
                    let _ = s.push_pull(to, false, None).await;
                });
            }
        }
    }

    /// Receives datagrams into a buffer one byte over the limit, so one that does not fit is
    /// seen and dropped whole, not cut and parsed (gossip.md §8.7). The transmits a datagram
    /// produced are taken under the same lock and sent before the next datagram is read, so a
    /// flood backs up in the kernel buffer, not in the core (ruling M4b-Q58).
    async fn udp_loop(self: Arc<Self>) {
        let max = self.framing.limits.udp_receive_buffer;
        let mut buf = vec![0u8; max.saturating_add(1)];
        let mut backoff = BACKOFF_MIN;
        loop {
            let got = tokio::select! {
                biased;
                () = self.stop.cancelled() => return,
                r = self.t.recv_from(&self.udp, &mut buf) => r,
            };
            let Ok((n, from)) = got else {
                if !self.pause(backoff).await {
                    return;
                }
                backoff = backoff.saturating_mul(2).min(BACKOFF_MAX);
                continue;
            };
            backoff = BACKOFF_MIN;
            let Some(packet) = buf.get(..n).filter(|_| n <= max) else {
                continue;
            };
            let out = self.update(|c, d, now| {
                c.handle_packet(d, from, packet, now);
                drain(c)
            });
            for t in out {
                self.dispatch(t).await;
            }
        }
    }

    /// Accepts streams within the stream cap and serves each in a task.
    async fn accept_loop(self: Arc<Self>, listener: T::Listener) {
        let mut backoff = BACKOFF_MIN;
        loop {
            let accepted = tokio::select! {
                biased;
                () = self.stop.cancelled() => return,
                a = self.t.accept(&listener) => a,
            };
            let Ok((stream, _)) = accepted else {
                if !self.pause(backoff).await {
                    return;
                }
                backoff = backoff.saturating_mul(2).min(BACKOFF_MAX);
                continue;
            };
            backoff = BACKOFF_MIN;
            let at = self.clock.monotonic();
            // ruling: M4b-Q11 — past the cap the stream is closed at once.
            let Ok(slot) = Arc::clone(&self.streams).try_acquire_owned() else {
                continue;
            };
            let s = Arc::clone(&self);
            self.spawn(async move {
                s.serve(stream, at).await;
                drop(slot);
            });
        }
    }

    /// Serves one inbound stream (gossip.md §8.6): the request and reply under a deadline of
    /// `tcp_timeout` from accept, then, for a push/pull, the merge (§10.10: reply, then merge).
    async fn serve(&self, stream: T::Stream, accepted: Duration) {
        let left = self
            .timings
            .tcp_timeout
            .saturating_sub(self.clock.monotonic().saturating_sub(accepted));
        let mut r = BufReader::new(stream);
        if let Some(Some((pp, _permit))) = within(&*self.clock, left, self.answer(&mut r)).await {
            drop(r);
            let join = pp.join;
            // A failed merge only loses this exchange; the reply is already sent.
            let _ = self.merge(pp, join).await;
        }
    }

    /// Reads a request and writes its reply. Returns a push/pull to merge, with its slot of
    /// the push/pull cap.
    ///
    /// After the label, the body is read, decompressed and decoded under one of
    /// `Limits::stream_decodes` permits; a stream waits for one within its deadline (ruling
    /// M4b-Q59). While it holds the permit the body must keep up `Limits::stream_body_rate`
    /// after the grace, or the stream is closed (ruling M4b-Q60).
    async fn answer(
        &self,
        r: &mut BufReader<T::Stream>,
    ) -> Option<(PushPull, OwnedSemaphorePermit)> {
        let limits = &self.framing.limits;
        let read = match self.framing.read_stream_label(r).await {
            Ok(kind) => {
                let _decode = self.decodes.acquire().await.ok()?;
                let mut body = MinRate::new(r, &*self.clock, limits);
                self.framing
                    .read_stream_body(&mut body, kind)
                    .await
                    .and_then(|m| decode_stream_request(&m, limits))
            }
            Err(e) => Err(e),
        };
        let req = match read {
            Ok(req) => req,
            Err(e) => {
                // ruling: M4b-Q51 — answered errors get the `err` reply (§8.6).
                if e.answered() {
                    self.write(r, &stream_reply_for_error(&e.to_string())).await;
                }
                return None;
            }
        };
        // gossip.md §8.6: at most `Limits::push_pulls` (128) at once; the next is dropped.
        // Taken before the reply and held through the merge (ruling M4b-Q59).
        let permit = match req {
            StreamRequest::PushPull(_) => {
                Some(Arc::clone(&self.push_pulls).try_acquire_owned().ok()?)
            }
            _ => None,
        };
        let reply = match &req {
            // ruling: M4b-Q84 — built and encoded without the lock.
            StreamRequest::PushPull(pp) => Some(encode_push_pull(&self.local_push_pull(pp.join))),
            // ruling: M4b-Q73 — what a stream `user` message made the delegate queue goes out
            // now.
            _ => self.update(|c, d, _| {
                let reply = c.stream_reply(d, &req);
                c.flush_sends(d);
                reply
            }),
        };
        if let Some(reply) = reply {
            self.write(r, &reply).await;
        }
        match (req, permit) {
            (StreamRequest::PushPull(pp), Some(p)) => Some((pp, p)),
            _ => None,
        }
    }

    /// Seals and writes a stream reply; a failure only loses it.
    async fn write(&self, r: &mut BufReader<T::Stream>, msg: &[u8]) {
        if let Ok(bytes) = self.framing.seal_stream_reply(msg) {
            let _ = r.write_all(&bytes).await;
            let _ = r.flush().await;
        }
    }

    /// One push/pull with `to` as the initiator (gossip.md §10.10): the exchange under
    /// `tcp_timeout`, then the merge with our own `join` flag (ruling M4b-Q54).
    async fn push_pull(
        &self,
        to: SocketAddr,
        join: bool,
        expect: Option<&str>,
    ) -> Result<(), String> {
        let remote = within(
            &*self.clock,
            self.timings.tcp_timeout,
            self.exchange(to, join),
        )
        .await
        .ok_or_else(|| format!("push/pull with {to} timed out"))??;
        if let Some(name) = expect
            && !lists_alive(&remote, name, to)
        {
            return Err(format!(
                "{to} does not list {name} as alive at that address"
            ));
        }
        self.merge(remote, join).await.map_err(|e| e.to_string())
    }

    async fn exchange(&self, to: SocketAddr, join: bool) -> Result<PushPull, String> {
        let s = self.t.connect(to).await.map_err(|e| e.to_string())?;
        let mut s = BufReader::new(s);
        let pp = self.local_push_pull(join);
        let req = self
            .framing
            .seal_stream(&encode_push_pull(&pp))
            .map_err(|e| e.to_string())?;
        s.write_all(&req).await.map_err(|e| e.to_string())?;
        s.flush().await.map_err(|e| e.to_string())?;
        let msg = self
            .framing
            .read_stream_reply(&mut s)
            .await
            .map_err(|e| e.to_string())?;
        decode_push_pull_reply(&msg, &self.framing.limits).map_err(|e| e.to_string())
    }

    /// Verifies all or nothing without the lock, against the members copied page by page,
    /// then applies the entries in batches with the lock released between them (gossip.md
    /// §10.10; rulings M4b-Q52, M4b-Q84).
    async fn merge(&self, remote: PushPull, join: bool) -> Result<(), MergeError> {
        let local = self.pages();
        verify_push_pull(&local, &remote.nodes)?;
        // ruling: M4b-Q52 — the peer list is built only for the delegate's join check.
        if join && let Some(me) = local.first() {
            let peers = merge_peers(me, &remote.nodes, self.clock.monotonic());
            self.delegate
                .notify_merge(&peers)
                .map_err(MergeError::Rejected)?;
        }
        drop(local);
        let mut m = self.core(|c, _, _| c.begin_merge(remote, join));
        while !self.update(|c, d, now| c.merge_step(d, &mut m, now)) {
            tokio::task::yield_now().await;
        }
        Ok(())
    }

    /// A stream ping until the probe deadline (gossip.md §8.6, §10.3 step 5); a success is
    /// reported at once, before the timer loop reaches the deadline.
    async fn stream_ping(&self, to: SocketAddr, node: String, probe: u32, deadline: Duration) {
        let left = deadline.saturating_sub(self.clock.monotonic());
        if within(&*self.clock, left, self.ping(to, node, probe)).await == Some(true) {
            self.update(|c, _, now| c.stream_ping_done(probe, true, now));
        }
    }

    async fn ping(&self, to: SocketAddr, node: String, probe: u32) -> bool {
        let ping = Msg::Ping(Ping {
            seq_no: probe,
            node,
            source_addr: Some(ip_bytes(self.advertise)),
            source_port: Some(self.advertise.port()),
            source_node: Some(self.name.clone()),
        });
        let Ok(req) = self.framing.seal_stream(&encode(&ping)) else {
            return false;
        };
        let Ok(s) = self.t.connect(to).await else {
            return false;
        };
        let mut s = BufReader::new(s);
        if s.write_all(&req).await.is_err() || s.flush().await.is_err() {
            return false;
        }
        let reply = self.framing.read_stream_reply(&mut s).await;
        matches!(reply.map(|m| wire::decode(&m)), Ok(Ok(Msg::Ack(a))) if a.seq_no == probe)
    }

    /// Waits until broadcast `id` left the queue or `timeout` passed, checking every gossip
    /// interval, when broadcasts are sent (gossip.md §10.8, §10.9). `Done` for `None`.
    async fn wait_broadcast(&self, id: Option<BroadcastId>, timeout: Duration) -> Waited {
        let Some(id) = id else {
            return Waited::Done;
        };
        let end = self.clock.monotonic().saturating_add(timeout);
        loop {
            if self.core(|c, _, _| c.broadcast_done(id)) {
                return Waited::Done;
            }
            let left = end.saturating_sub(self.clock.monotonic());
            if left.is_zero() {
                return Waited::Timeout;
            }
            if !self.pause(self.timings.gossip_interval.min(left)).await {
                return Waited::Stopped;
            }
        }
    }
}

/// A reader that fails with `TimedOut` once the bytes read fall behind
/// `(elapsed - grace) x rate`, on the injected clock (ruling M4b-Q60). Checked at every poll;
/// while the inner reader waits, a timer fires when the bytes so far stop being enough.
struct MinRate<'a, R> {
    inner: &'a mut R,
    clock: &'a dyn Clock,
    start: Duration,
    read: u64,
    rate: u64,
    grace: Duration,
    /// The armed timer and the time it fires at.
    timer: Option<(Duration, kiyome_core::Sleep)>,
}

impl<'a, R> MinRate<'a, R> {
    fn new(inner: &'a mut R, clock: &'a dyn Clock, limits: &crate::Limits) -> Self {
        Self {
            inner,
            clock,
            start: clock.monotonic(),
            read: 0,
            rate: u64::try_from(limits.stream_body_rate).unwrap_or(u64::MAX),
            grace: limits.stream_body_grace,
            timer: None,
        }
    }

    /// The time by which the bytes read so far stop meeting the rate; `None` with no rate.
    fn due(&self) -> Option<Duration> {
        let nanos = u128::from(self.read)
            .saturating_mul(1_000_000_000)
            .checked_div(u128::from(self.rate))?;
        let allowed = Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX));
        Some(
            self.start
                .saturating_add(self.grace)
                .saturating_add(allowed),
        )
    }
}

impl<R: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for MinRate<'_, R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        use std::task::Poll;
        let this = &mut *self;
        let before = buf.filled().len();
        let polled = std::pin::Pin::new(&mut *this.inner).poll_read(cx, buf);
        let got = buf.filled().len().saturating_sub(before);
        this.read = this
            .read
            .saturating_add(u64::try_from(got).unwrap_or(u64::MAX));
        let Some(due) = this.due() else {
            return polled;
        };
        let slow = || io::Error::new(io::ErrorKind::TimedOut, "stream body below the least rate");
        let now = this.clock.monotonic();
        if now >= due {
            return Poll::Ready(Err(slow()));
        }
        if polled.is_ready() {
            return polled;
        }
        if this.timer.as_ref().is_none_or(|(at, _)| *at != due) {
            this.timer = Some((due, this.clock.sleep(due.saturating_sub(now))));
        }
        if let Some((_, sleep)) = this.timer.as_mut()
            && sleep.as_mut().poll(cx).is_ready()
        {
            this.timer = None;
            return Poll::Ready(Err(slow()));
        }
        Poll::Pending
    }
}

/// Every transmit the core holds, oldest first.
fn drain(c: &mut Core) -> Vec<Transmit> {
    std::iter::from_fn(|| c.poll_transmit()).collect()
}

/// Whether a push/pull lists `name` as alive at `to` (the `name/` prefix of a join address,
/// gossip.md §10.10).
// ruling: M4b-Q57 — checked against the reply before anything is merged.
fn lists_alive(pp: &PushPull, name: &str, to: SocketAddr) -> bool {
    pp.nodes.iter().any(|n| {
        n.name == name
            && n.state == MemberState::Alive as i64
            && n.port == to.port()
            && ip_from(&n.addr) == Some(to.ip().to_canonical())
    })
}
