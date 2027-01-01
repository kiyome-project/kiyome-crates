//! The product-facing pool: [`Serf`] over a [`Memberlist`], with the snapshot file, the
//! keyring file and Vivaldi coordinates (gossip.md §8.5, §12–§15).
//!
//! The Serf loop sleeps until [`Serf::poll_deadline`] or until a memberlist callback changed
//! Serf, then runs Serf's timers and drains everything Serf produced: events into the
//! [`EventStream`], actions (reconnect joins, the conflict shutdown), snapshot records, query
//! replies and stashed push/pull states. Lock order (ruling M4b-Q92): the core lock, then the
//! Serf lock; the pool never holds the Serf lock across a memberlist call or an `.await`.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use kiyome_core::{Clock, Env};
use tokio::sync::{Notify, Semaphore, mpsc};
use tokio_util::sync::{CancellationToken, DropGuard};
use tokio_util::task::TaskTracker;
use zeroize::Zeroizing;

use crate::config::MemberlistConfig;
use crate::coordinate::Coordinate;
use crate::frame::Framing;
use crate::keyring::{
    KeyringError, KeyringFileError, KeyringHandle, SecretKey, read_keyring_file, write_keyring_file,
};
use crate::memberlist::{Delegate, JoinError, LeaveError, Memberlist, MetaError, StartError};
use crate::members::{Member, MemberEvent};
use crate::queue::BroadcastId;
use crate::serf::{
    KeyOp, KeyReply, KeyReport, MAX_KEYS, MemberStatus, MergeCheck, QueryId, QueryParams,
    QueryReply, QueryRequest, Serf, SerfAction, SerfConfig, SerfConfigError, SerfDelegate,
    SerfError, SerfEvent, SerfLimits, SerfMember, SerfTimings, Snapshot, SnapshotRecord, TagsError,
    begin_state_merge,
};
use crate::transport::Transport;

/// How often buffered snapshot records are written (gossip.md §14: at most every 500 ms).
const FLUSH: Duration = Duration::from_millis(500); // gossip.md §14

/// The configuration of one pool. Build it with [`PoolConfig::new`].
#[derive(Clone)]
#[non_exhaustive]
pub struct PoolConfig {
    /// memberlist; its `meta` is replaced by the encoded Serf tags.
    pub memberlist: MemberlistConfig,
    /// Serf.
    pub serf: SerfConfig,
    /// The snapshot file (gossip.md §14); `None` keeps no snapshot.
    pub snapshot_path: Option<PathBuf>,
    /// The keyring file (gossip.md §8.5): loaded at start, rewritten by every
    /// [`PoolKeyring`] change; `None` keeps no file.
    pub keyring_path: Option<PathBuf>,
    /// Checks the members of every join (gossip.md §10.10 merge step 2) and every remote
    /// `alive` (§13.8). For an `alive` it is called under the memberlist core lock, so it must
    /// not call into the [`Pool`] or the `Memberlist` (deadlock).
    pub merge_check: Option<MergeCheck>,
    /// Answers the keyring queries of other members, and so lets any member that has a key list
    /// and change the keyring here ([`Pool::key_op`]). Off, they are only passed on.
    ///
    /// With `verify_incoming` or `verify_outgoing` of the framing off, each is refused with
    /// [`KeyringError::Unverified`], an own one before it is sent: without the first anybody could
    /// change the keys, also without having one, and without the second they would go out in
    /// plaintext. Consul makes no such difference.
    ///
    /// The time of a change is in the snapshot before it is made. Without
    /// [`snapshot_path`](Self::snapshot_path) whoever recorded a change can have it made once more
    /// after a restart.
    pub key_queries: bool,
    /// Joins the members of the snapshot at start also when the node left on purpose before
    /// (gossip.md §14). What counts is the value at this start, not the one at the leave.
    pub rejoin_after_leave: bool,
}

impl std::fmt::Debug for PoolConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PoolConfig")
            .field("memberlist", &self.memberlist)
            .field("serf", &self.serf)
            .field("snapshot_path", &self.snapshot_path)
            .field("keyring_path", &self.keyring_path)
            .field("merge_check", &self.merge_check.is_some())
            .field("key_queries", &self.key_queries)
            .field("rejoin_after_leave", &self.rejoin_after_leave)
            .finish()
    }
}

impl PoolConfig {
    /// `memberlist` and `serf`, without a snapshot, a keyring file or a merge check.
    #[must_use]
    pub fn new(memberlist: MemberlistConfig, serf: SerfConfig) -> Self {
        Self {
            memberlist,
            serf,
            snapshot_path: None,
            keyring_path: None,
            merge_check: None,
            key_queries: false,
            rejoin_after_leave: false,
        }
    }
}

/// Why a [`Pool`] call failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PoolError {
    /// memberlist did not start.
    #[error(transparent)]
    Start(#[from] StartError),
    /// The Serf configuration is invalid.
    #[error(transparent)]
    Config(#[from] SerfConfigError),
    /// Serf refused the call.
    #[error(transparent)]
    Serf(#[from] SerfError),
    /// The tags do not fit the meta (gossip.md §8.7).
    #[error(transparent)]
    Tags(#[from] TagsError),
    /// The tags' meta is over memberlist's meta limit (`MetaError::TooLong`, gossip.md §8.7);
    /// the Serf tags are set (ruling M4b-Q126).
    #[error(transparent)]
    Meta(#[from] MetaError),
    /// memberlist's leave failed.
    #[error(transparent)]
    Leave(#[from] LeaveError),
    /// The keyring refused the change (gossip.md §8.5).
    #[error(transparent)]
    Keyring(#[from] KeyringError),
    /// The keyring file could not be loaded.
    #[error(transparent)]
    KeyringFile(#[from] KeyringFileError),
    /// A snapshot or keyring file operation failed.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// The pool stopped: shut down, or the minority of a name conflict (ruling M4b-Q88).
    #[error("the pool stopped")]
    Stopped,
}

/// The pool's events, oldest first (ruling M4b-Q80): it holds `SerfLimits::event_stream`
/// events; when it is full, new events are dropped and counted by [`Pool::dropped_events`].
/// [`Pool::members`] stays the source of truth.
#[derive(Debug)]
pub struct EventStream {
    rx: mpsc::Receiver<SerfEvent>,
}

impl EventStream {
    /// The next event; `None` once the pool stopped and every held event was read.
    pub async fn recv(&mut self) -> Option<SerfEvent> {
        self.rx.recv().await
    }
}

/// The replies to one [`Pool::query`] (gossip.md §13.5).
#[derive(Debug)]
pub struct QueryHandle {
    rx: mpsc::Receiver<QueryReply>,
}

impl QueryHandle {
    /// The next ack or response; `None` after the query's timeout, or once the pool stopped.
    pub async fn next(&mut self) -> Option<QueryReply> {
        self.rx.recv().await
    }
}

/// The pool's keyring (gossip.md §8.5). Each change applies to the ring at once and then
/// rewrites the keyring file, when one is configured, in `spawn_blocking`; changes run one at a
/// time, so the file follows the ring's order (ruling M4b-Q127).
///
/// At start, a missing keyring file loads nothing and nothing is written: the product writes
/// the first file. Keys in `MemberlistConfig::framing` stay ahead of the file's keys, so a
/// product that wants the file's primary to survive a rotation passes no framing key when the
/// file exists (ruling M4b-Q127).
///
/// Installing a key on a pool that had none turns encryption on for this node only; peers
/// without the key then drop its datagrams.
#[derive(Debug, Clone)]
pub struct PoolKeyring {
    ring: KeyringHandle,
    path: Option<PathBuf>,
    /// `verify_incoming` and `verify_outgoing`.
    verify: (bool, bool),
    /// Held across a change and its file write, so the file follows the ring's order.
    write: Arc<tokio::sync::Mutex<()>>,
}

fn verify_flags(f: &Framing) -> (bool, bool) {
    (f.verify_incoming, f.verify_outgoing)
}

impl PoolKeyring {
    /// Adds `key`; it becomes primary only when the keyring was empty.
    ///
    /// # Errors
    /// [`PoolError::Io`] when the file cannot be written; the key stays installed.
    pub async fn install(&self, key: SecretKey) -> Result<(), PoolError> {
        self.change(|r| {
            r.install(key);
            Ok(())
        })
        .await
    }

    /// Makes a present key primary.
    ///
    /// # Errors
    /// [`PoolError::Keyring`] for an absent key; [`PoolError::Io`] as for install.
    pub async fn use_key(&self, key: &SecretKey) -> Result<(), PoolError> {
        self.change(|r| r.use_key(key)).await
    }

    /// Removes a key that is not primary; an unknown key is ignored.
    ///
    /// # Errors
    /// [`PoolError::Keyring`] for the primary key; [`PoolError::Io`] as for install.
    pub async fn remove(&self, key: &SecretKey) -> Result<(), PoolError> {
        self.change(|r| r.remove(key)).await
    }

    /// The keys, primary first.
    #[must_use]
    pub fn list(&self) -> Vec<SecretKey> {
        self.ring.list()
    }

    /// Whether keyring queries are safe here, to ask and to answer.
    // ruling: M13-Q19a (unsu)
    fn allows_queries(&self) -> Result<(), KeyringError> {
        match self.verify {
            (false, _) => Err(KeyringError::Unverified("encrypt_verify_incoming")),
            (_, false) => Err(KeyringError::Unverified("encrypt_verify_outgoing")),
            // Also for an install: a key would cut this node off from the others.
            _ if self.ring.read().keys().is_empty() => Err(KeyringError::Empty),
            _ => Ok(()),
        }
    }

    /// Does what the keyring query `q` asks; a change is in the file before this returns.
    async fn answer(&self, q: &QueryRequest) -> KeyReply {
        if let Err(e) = self.allows_queries() {
            return KeyReply::refused_by(&e);
        }
        let op = match KeyOp::read(&q.name, &q.payload) {
            Some(Ok(op)) => op,
            Some(Err(why)) => return KeyReply::refused(why),
            None => return KeyReply::default(),
        };
        let done = match op {
            KeyOp::List => return KeyReply::list(self.list()),
            KeyOp::Install(key) => {
                let install = |r: &KeyringHandle| {
                    let keys = r.list();
                    if keys.len() >= MAX_KEYS && !keys.contains(&key) {
                        return Err(KeyringError::Full);
                    }
                    r.install(key);
                    Ok(())
                };
                self.change(install).await
            }
            KeyOp::Use(key) => self.use_key(&key).await,
            KeyOp::Remove(key) => self.remove(&key).await,
        };
        match done {
            Ok(()) => KeyReply::done(),
            Err(PoolError::Keyring(e)) => KeyReply::refused_by(&e),
            // unsu text
            Err(e) => KeyReply::refused(format!(
                "the keyring is changed, but its file was not written: {e}"
            )),
        }
    }

    async fn change(
        &self,
        f: impl FnOnce(&KeyringHandle) -> Result<(), KeyringError>,
    ) -> Result<(), PoolError> {
        let write = Arc::clone(&self.write).lock_owned().await;
        f(&self.ring)?;
        if let Some(path) = self.path.clone() {
            let ring = self.ring.read().clone();
            // The guard moves into the write, so a dropped future still holds the lock until
            // the file is written, and the next change writes after it.
            blocking(move || {
                let _write = write;
                write_keyring_file(&path, &ring)
            })
            .await?;
        }
        Ok(())
    }
}

/// A running Serf pool member over transport `T` (gossip.md §12–§15). Dropping it stops its
/// tasks; [`Pool::shutdown`] also waits for them.
#[derive(Debug)]
pub struct Pool<T: Transport> {
    s: Arc<Shared<T>>,
    _stop: DropGuard,
}

struct Shared<T: Transport> {
    ml: Memberlist<T>,
    serf: Arc<SerfDelegate>,
    /// Woken by every memberlist callback that can change Serf, and by every pool call.
    wake: Arc<Notify>,
    clock: Arc<dyn Clock>,
    name: String,
    timings: SerfTimings,
    limits: SerfLimits,
    gossip_interval: Duration,
    ignore_old_on_join: bool,
    keyring: PoolKeyring,
    /// `None` without a snapshot, and once it is closed.
    snapshot: Arc<Mutex<Option<Snapshot>>>,
    snapshotting: bool,
    /// Joins run one at a time, so the ignore-old mark belongs to one join (ruling M4b-Q81).
    joins: tokio::sync::Mutex<()>,
    /// `set_tags` calls run one at a time (ruling M4b-Q126).
    tags: tokio::sync::Mutex<()>,
    /// A reconnect join is running; at most one at a time.
    reconnecting: AtomicBool,
    stopped: AtomicBool,
    dropped: AtomicU64,
    /// The running local queries.
    routes: Mutex<Routes>,
    /// To [`Shared::answer_keys`]; without `key_queries` nothing is sent.
    keys: mpsc::Sender<QueryRequest>,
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

/// The running local queries' reply channels.
#[derive(Default)]
struct Routes {
    map: BTreeMap<QueryId, mpsc::Sender<QueryReply>>,
    /// Set when the Serf loop ended; no new route is added.
    closed: bool,
}

/// Clears the join ignore-old mark when dropped, so a join whose future is dropped does not
/// leave it set (ruling M4b-Q128).
struct IgnoreOld<'a>(&'a SerfDelegate);

impl Drop for IgnoreOld<'_> {
    fn drop(&mut self) {
        self.0.with(|s| s.set_join_ignore_old(false));
    }
}

/// Forwards memberlist's callbacks to the [`SerfDelegate`] and wakes the Serf loop after each
/// one that can change Serf, so everything it produced is drained.
struct Waking {
    serf: Arc<SerfDelegate>,
    wake: Arc<Notify>,
}

impl Waking {
    fn woke(&self) {
        self.wake.notify_one();
    }
}

impl Delegate for Waking {
    fn notify_msg(&self, msg: &[u8]) {
        self.serf.notify_msg(msg);
        self.woke();
    }
    fn broadcasts(&self, overhead: usize, limit: usize) -> Vec<Vec<u8>> {
        self.serf.broadcasts(overhead, limit)
    }
    fn local_state(&self, join: bool) -> Vec<u8> {
        self.serf.local_state(join)
    }
    fn merge_remote_state(&self, state: &[u8], join: bool) {
        self.serf.merge_remote_state(state, join);
        self.woke();
    }
    fn ack_payload(&self) -> Vec<u8> {
        self.serf.ack_payload()
    }
    fn notify_ping_complete(&self, node: &Member, rtt: Duration, payload: &[u8]) {
        self.serf.notify_ping_complete(node, rtt, payload);
    }
    fn notify_merge(&self, peers: &[Member]) -> Result<(), String> {
        self.serf.notify_merge(peers)
    }
    fn notify_alive(&self, peer: &Member) -> Result<(), String> {
        self.serf.notify_alive(peer)
    }
    fn notify_conflict(&self, existing: &Member, other: &Member) {
        self.serf.notify_conflict(existing, other);
        self.woke();
    }
    fn notify_event(&self, ev: &MemberEvent) {
        self.serf.notify_event(ev);
        self.woke();
    }
    fn take_sends(&self) -> Vec<(SocketAddr, Vec<u8>)> {
        self.serf.take_sends()
    }
}

/// Runs Serf's timers when one is due.
fn tick(s: &mut Serf, now: Duration) {
    if s.poll_deadline().is_some_and(|t| t <= now) {
        s.handle_timeout(now);
    }
}

/// A finished `spawn_blocking` task's result; a panic or cancellation is an I/O error.
async fn blocking<R: Send + 'static>(
    f: impl FnOnce() -> io::Result<R> + Send + 'static,
) -> io::Result<R> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(io::Error::other)?
}

/// What the members `silent` answer, until all have or `answers` ends.
async fn key_report(mut answers: QueryHandle, mut silent: BTreeSet<String>) -> KeyReport {
    let mut report = KeyReport {
        nodes: silent.len(),
        ..KeyReport::default()
    };
    while !silent.is_empty() {
        match answers.next().await {
            Some(QueryReply::Response { from, payload }) => {
                let payload = Zeroizing::new(payload);
                // Only a member that was asked counts, and once.
                if silent.remove(&from) {
                    report.replies.insert(from, KeyReply::read(&payload));
                }
            }
            Some(QueryReply::Ack { .. }) => {}
            None => break,
        }
    }
    report.silent = silent.into_iter().collect();
    report
}

/// Adds the keys of the file at `path` after those of `cfg`; a missing file holds none.
async fn load_keyring(path: PathBuf, cfg: &mut MemberlistConfig) -> Result<(), PoolError> {
    match blocking(move || Ok(read_keyring_file(&path))).await? {
        Ok(file) => {
            let ring = cfg
                .framing
                .keyring
                .get_or_insert_with(KeyringHandle::default);
            for k in file.keys() {
                ring.install(k.clone());
            }
        }
        Err(KeyringFileError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

impl<T: Transport> Pool<T> {
    /// Starts a pool member on `udp` and `listener` (as [`Memberlist::start`]):
    /// 1. checks `cfg.serf` and loads the keyring file, whose keys follow those of
    ///    `cfg.memberlist.framing`, so a configured key stays primary (gossip.md §8.5);
    /// 2. opens the snapshot and restores it (gossip.md §14), in `spawn_blocking`;
    /// 3. starts memberlist with the encoded tags as its meta and the Serf delegate;
    /// 4. spawns the Serf loop, and a task that joins the snapshot's alive members in random
    ///    order until one join succeeds, without ignoring old events (§13.6, ruling M4b-Q81).
    ///
    /// Everything runs until [`Pool::shutdown`], `stop`, the pool is dropped, or a lost name
    /// conflict (ruling M4b-Q88).
    ///
    /// # Errors
    /// [`PoolError::Config`] and [`PoolError::Tags`] for an invalid Serf config,
    /// [`PoolError::KeyringFile`] for a keyring file that exists and does not load,
    /// [`PoolError::Io`] for a snapshot that does not open (`InvalidData` over
    /// `SerfLimits::snapshot_size`, ruling M4b-Q114), [`PoolError::Start`] as memberlist's.
    pub async fn start(
        t: T,
        udp: T::Udp,
        listener: T::Listener,
        cfg: PoolConfig,
        env: Env,
        stop: CancellationToken,
    ) -> Result<(Self, EventStream), PoolError> {
        let PoolConfig {
            mut memberlist,
            serf: serf_cfg,
            snapshot_path,
            keyring_path,
            merge_check,
            key_queries,
            rejoin_after_leave,
        } = cfg;
        // A zero interval would make the Serf loop spin; checked before the snapshot opens.
        serf_cfg.validate()?;
        if let Some(path) = keyring_path.clone() {
            load_keyring(path, &mut memberlist).await?;
        }
        let (clock, rng) = (env.clock().clone(), env.rng().clone());
        let limits = serf_cfg.limits;
        let mut serf = Serf::new(
            memberlist.name.clone(),
            serf_cfg.clone(),
            &memberlist.timings,
            rng,
            clock.monotonic(),
        );
        memberlist.meta = serf.set_tags(serf_cfg.tags.clone())?;
        if key_queries {
            serf.answer_key_queries();
        }
        let snapshot = match snapshot_path {
            Some(path) => {
                let open = move || Snapshot::open_with(&path, &limits, rejoin_after_leave);
                let (snap, replay) = blocking(open).await?;
                serf.restore(&replay);
                Some(snap)
            }
            None => None,
        };
        let snapshotting = snapshot.is_some();
        let mut d = SerfDelegate::new(serf, clock.clone(), memberlist.framing.limits.push_pulls);
        if let Some(check) = merge_check {
            d = d.with_merge_check(check);
        }
        let (d, wake) = (Arc::new(d), Arc::new(Notify::new()));
        let waking = Arc::new(Waking {
            serf: d.clone(),
            wake: wake.clone(),
        });
        let (name, gossip_interval) = (memberlist.name.clone(), memberlist.timings.gossip_interval);
        let verify = verify_flags(&memberlist.framing);
        let stop = stop.child_token();
        let ml = Memberlist::start(t, udp, listener, memberlist, env, waking, stop.clone()).await?;
        let keyring = PoolKeyring {
            ring: ml.keyring(),
            path: keyring_path,
            verify,
            write: Arc::default(),
        };
        // As many as the query rate lets in at once; what a flood brings on top gets no answer.
        let waiting = usize::try_from(limits.query_rate).unwrap_or(1);
        let (keys, asked) = mpsc::channel(waiting.clamp(1, Semaphore::MAX_PERMITS));
        let s = Arc::new(Shared {
            ml,
            serf: d,
            wake,
            clock,
            name,
            timings: serf_cfg.timings,
            limits,
            gossip_interval,
            ignore_old_on_join: serf_cfg.ignore_old_events_on_join,
            keyring,
            snapshot: Arc::new(Mutex::new(snapshot)),
            snapshotting,
            joins: tokio::sync::Mutex::new(()),
            tags: tokio::sync::Mutex::new(()),
            reconnecting: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            dropped: AtomicU64::new(0),
            routes: Mutex::default(),
            keys,
            tasks: TaskTracker::new(),
            stop: stop.clone(),
        });
        let (tx, rx) = mpsc::channel(limits.event_stream.clamp(1, Semaphore::MAX_PERMITS));
        // Not cut at the stop token: it closes the snapshot after its last pass.
        s.tasks.spawn(Arc::clone(&s).run(tx));
        if key_queries {
            let k = Arc::clone(&s);
            s.spawn(async move { k.answer_keys(asked).await });
        }
        // The snapshot rejoin runs in the background (ruling M4b-Q124).
        let rejoin = s.serf.with(|s| s.rejoin_list());
        if !rejoin.is_empty() {
            let r = Arc::clone(&s);
            s.spawn(async move { r.rejoin(rejoin).await });
        }
        Ok((
            Self {
                s,
                _stop: stop.drop_guard(),
            },
            EventStream { rx },
        ))
    }

    /// Joins through each address `[name/]host[:port]`, as [`Memberlist::join`], one join at a
    /// time; the push/pull states it merges ignore old events when
    /// `SerfConfig::ignore_old_events_on_join` is set (gossip.md §12.4 step 4, ruling M4b-Q81).
    /// After a success the join intent is sent (§13.3). The mark is cleared when the join
    /// ends, also when this future is dropped (ruling M4b-Q128).
    ///
    /// # Errors
    /// As [`Memberlist::join`]; [`JoinError::Stopped`] once the pool stopped (ruling M4b-Q123),
    /// and [`JoinError::ClockExhausted`] when memberlist joined but the member clock is above
    /// `u64::MAX - 2^32` (ruling M4b-Q102), so no join intent was sent.
    pub async fn join(&self, addrs: &[String]) -> Result<usize, JoinError> {
        if self.s.is_stopped() {
            return Err(JoinError::Stopped);
        }
        let _one = self.s.joins.lock().await;
        let _mark = self.s.mark_ignore_old(self.s.ignore_old_on_join);
        let r = self.s.ml.join(addrs).await;
        // ruling: M4b-Q129 — only a product join sends the join intent.
        let sent = self.s.joined(r.is_ok(), true);
        let n = r?;
        sent.map_err(|_| JoinError::ClockExhausted)?;
        Ok(n)
    }

    /// Leaves the pool gracefully (gossip.md §13.3, ruling M4b-Q31): the node becomes leaving
    /// and its snapshot records `leave` (synced); the leave intent goes out, waited for up to
    /// the broadcast timeout; memberlist leaves with the same wait; after the leave propagate
    /// delay the node is left. A wait that times out is not an error. The pool keeps running
    /// until [`Pool::shutdown`].
    ///
    /// Not cancel-safe: a dropped future leaves the node leaving (or memberlist left) without
    /// the rest of the steps; call it again to finish.
    ///
    /// # Errors
    /// [`PoolError::Stopped`] when the pool stopped before, [`PoolError::Serf`] with
    /// [`SerfError::ClockExhausted`] when the member clock is above `u64::MAX - 2^32` (nothing
    /// changes; ruling M4b-Q102), [`PoolError::Leave`] when it stops
    /// during memberlist's leave, and [`PoolError::Io`] when the snapshot `leave` failed (the
    /// leave still completes, and the next compaction writes it, ruling M4b-Q117).
    pub async fn leave(&self) -> Result<(), PoolError> {
        self.s.live()?;
        let id = self.s.with_serf(Serf::begin_leave)?;
        let written = if self.s.snapshotting {
            let snap = Arc::clone(&self.s.snapshot);
            blocking(move || {
                let mut snap = snap.lock().unwrap_or_else(PoisonError::into_inner);
                snap.as_mut().map_or(Ok(()), Snapshot::leave)
            })
            .await
        } else {
            Ok(())
        };
        let timeout = self.s.timings.broadcast_timeout;
        self.s.wait_intent(id).await;
        match self.s.ml.leave(timeout).await {
            Ok(()) | Err(LeaveError::Timeout) => {}
            Err(e) => return Err(PoolError::Leave(e)),
        }
        self.s.pause(self.s.timings.leave_propagate_delay).await;
        self.s.with_serf(|s, _| s.finish_leave());
        written?;
        Ok(())
    }

    /// Forces `node` out (gossip.md §13.3 force-leave), with `prune` erasing it, and waits up
    /// to the broadcast timeout for the intent to go out; that wait timing out is not an
    /// error.
    ///
    /// # Errors
    /// [`PoolError::Serf`] for the local node or when the member clock is above
    /// `u64::MAX - 2^32` ([`SerfError::ClockExhausted`], ruling M4b-Q102; nothing is sent),
    /// [`PoolError::Stopped`] once the pool stopped.
    pub async fn force_leave(&self, node: &str, prune: bool) -> Result<(), PoolError> {
        self.s.live()?;
        let id = self.s.with_serf(|s, now| s.force_leave(node, prune, now))?;
        self.s.wait_intent(id).await;
        Ok(())
    }

    /// Every Serf member, in name order.
    #[must_use]
    pub fn members(&self) -> Vec<SerfMember> {
        self.s.serf.with(|s| s.members().cloned().collect())
    }

    /// The local member.
    #[must_use]
    pub fn local_member(&self) -> SerfMember {
        let name = &self.s.name;
        self.s
            .serf
            .with(|s| s.member(name).cloned())
            .unwrap_or_else(|| SerfMember::from_memberlist(&self.s.ml.local()))
    }

    /// Sets the local tags and announces them as memberlist meta, waiting up to the broadcast
    /// timeout (gossip.md §4, §10.8). A broadcast still queued at the timeout is not an error:
    /// gossip keeps retransmitting it. Concurrent calls apply one at a time (ruling M4b-Q126).
    ///
    /// # Errors
    /// [`PoolError::Tags`] over 512 bytes (nothing changes), [`PoolError::Meta`] for a meta
    /// over memberlist's limit (the Serf tags are set), [`PoolError::Stopped`].
    pub async fn set_tags(&self, tags: BTreeMap<String, String>) -> Result<(), PoolError> {
        self.s.live()?;
        let _one = self.s.tags.lock().await;
        let meta = self.s.with_serf(|s, _| s.set_tags(tags))?;
        let timeout = self.s.timings.broadcast_timeout;
        match self.s.ml.update_meta(meta, timeout).await {
            // ruling: M4b-Q126 — as the leave waits (§13.3).
            Ok(()) | Err(MetaError::Timeout) => Ok(()),
            Err(MetaError::Stopped) => Err(PoolError::Stopped),
            Err(e) => Err(PoolError::Meta(e)),
        }
    }

    /// Sends a user event (gossip.md §13.4); it is also delivered here.
    ///
    /// # Errors
    /// [`PoolError::Serf`] with [`SerfError::EventTooLarge`] when the name plus payload, or the
    /// encoded message, exceeds `SerfLimits::user_event_size`, or [`SerfError::ClockExhausted`]
    /// when the event clock is above `u64::MAX - 2^32`; [`PoolError::Stopped`].
    pub fn user_event(&self, name: &str, payload: &[u8], coalesce: bool) -> Result<(), PoolError> {
        self.s.live()?;
        Ok(self
            .s
            .with_serf(|s, now| s.user_event(name, payload, coalesce, now))?)
    }

    /// Sends a query (gossip.md §13.5); its acks and responses arrive through the handle
    /// until the timeout. Each query holds up to `SerfLimits::query_responses` replies until
    /// then, so the caller bounds how many run at once.
    ///
    /// # Errors
    /// [`PoolError::Serf`] with [`SerfError::ProtocolTooOld`] below Serf protocol 4,
    /// [`SerfError::ClockExhausted`] when the query clock is above `u64::MAX - 2^32`, or
    /// [`SerfError::QueryTooLarge`] for an encoded query over `SerfLimits::query_size`;
    /// [`PoolError::Keyring`] for a keyring query without a key or without both verification flags
    /// ([`PoolConfig::key_queries`]); [`PoolError::Stopped`] once the pool stopped (nothing is sent
    /// then).
    pub fn query(
        &self,
        name: &str,
        payload: &[u8],
        params: QueryParams,
    ) -> Result<QueryHandle, PoolError> {
        Ok(self.ask(name, payload, params, |_| ())?.0)
    }

    /// Lists or changes the keys of every member by a keyring query (gossip.md §8.5; unsu
    /// `docs/protocol/agent-operations.md` §8) and waits until all that are alive now have
    /// answered, or for `timeout`, by default that of a query (§13.5). `relay` members pass on
    /// each answer as well, if it fits with its header: one that does not is logged. With a ring of
    /// 16 keys of 32 bytes a list passes no relay from a node whose name is over 48 bytes.
    ///
    /// Members need [`PoolConfig::key_queries`], this one too: one that does not answer is in
    /// [`KeyReport::silent`]. A change is made by whoever gets the query, also after the timeout
    /// or when this future is dropped. One that changes to a key this node lacks is in `silent`
    /// too, as its answer is sealed with that key. To change the key: install it, use it, and remove the old
    /// one, each only once all members have done the step before; a member that misses one can
    /// stay out of the pool.
    ///
    /// # Errors
    /// As [`Pool::query`]; [`PoolError::Keyring`] also for the use of a key that this node lacks,
    /// which would cut it off from the others; [`PoolError::Stopped`] also when the pool stops
    /// meanwhile.
    // ruling: M13 plan (unsu), Task 1: from 10 living members on the default is twice as long, as
    // for every query; the recorded pools had 3 and 4.
    pub async fn key_op(
        &self,
        op: KeyOp,
        relay: u8,
        timeout: Option<Duration>,
    ) -> Result<KeyReport, PoolError> {
        let params = QueryParams {
            relay_factor: relay,
            timeout,
            ..QueryParams::default()
        };
        self.s.keyring.allows_queries()?;
        if let KeyOp::Use(key) = &op
            && !self.s.keyring.list().contains(key)
        {
            return Err(KeyringError::NotFound.into());
        }
        let alive = |s: &Serf| -> BTreeSet<String> {
            let alive = s.members().filter(|m| m.status == MemberStatus::Alive);
            alive.map(|m| m.name.clone()).collect()
        };
        let (answers, asked) = self.ask(op.query(), &op.payload(), params, alive)?;
        let report = key_report(answers, asked).await;
        // Only a pool that stopped ends the answers early.
        if !report.silent.is_empty() && self.s.is_stopped() {
            return Err(PoolError::Stopped);
        }
        Ok(report)
    }

    /// As [`Pool::query`]; `also` reads Serf in the same moment.
    fn ask<R>(
        &self,
        name: &str,
        payload: &[u8],
        params: QueryParams,
        also: impl FnOnce(&Serf) -> R,
    ) -> Result<(QueryHandle, R), PoolError> {
        self.s.live()?;
        if KeyOp::is_query(name) {
            self.s.keyring.allows_queries()?;
        }
        let cap = self
            .s
            .limits
            .query_responses
            .clamp(1, Semaphore::MAX_PERMITS);
        let (tx, rx) = mpsc::channel(cap);
        let also = self.s.with_serf(|s, now| {
            // Under the Serf lock, so no reply to `id` is drained before the route exists.
            let mut routes = self.s.routes();
            if routes.closed {
                return Err(PoolError::Stopped);
            }
            let id = s.query(name, payload, params, now)?;
            routes.map.insert(id, tx);
            Ok(also(s))
        })?;
        Ok((QueryHandle { rx }, also))
    }

    /// Answers a query from the event stream (gossip.md §13.5), sent best-effort.
    ///
    /// # Errors
    /// [`PoolError::Serf`] with [`SerfError::DeadlinePassed`] from `q.deadline` on,
    /// [`SerfError::AlreadyResponded`] after a response was sent, or
    /// [`SerfError::ResponseTooLarge`] for an encoded response over
    /// `SerfLimits::query_response_size`; [`PoolError::Stopped`].
    pub fn respond(&self, q: &QueryRequest, payload: &[u8]) -> Result<(), PoolError> {
        self.s.live()?;
        Ok(self.s.with_serf(|s, now| s.respond(q, payload, now))?)
    }

    /// The local network coordinate (gossip.md §15).
    #[must_use]
    pub fn coordinate(&self) -> Coordinate {
        self.s.serf.with(|s| s.coordinate())
    }

    /// The latest coordinate of `name` (gossip.md §15.6).
    #[must_use]
    pub fn coordinate_of(&self, name: &str) -> Option<Coordinate> {
        self.s.serf.with(|s| s.coordinate_of(name))
    }

    /// The keyring (gossip.md §8.5).
    #[must_use]
    pub fn keyring(&self) -> PoolKeyring {
        self.s.keyring.clone()
    }

    /// Events dropped because the event stream was full (ruling M4b-Q80).
    #[must_use]
    pub fn dropped_events(&self) -> u64 {
        self.s.dropped.load(Ordering::Relaxed)
    }

    /// Stops every task, closes the snapshot and waits for all of it. Leaves nothing; call
    /// [`Pool::leave`] first for a graceful exit.
    pub async fn shutdown(self) {
        let Self { s, _stop } = self;
        s.stop.cancel();
        s.tasks.close();
        s.tasks.wait().await;
        if let Some(shared) = Arc::into_inner(s) {
            shared.ml.shutdown().await;
        }
    }
}

impl<T: Transport> Shared<T> {
    /// As [`Shared::step`], then wakes the Serf loop to drain the rest.
    fn with_serf<R>(&self, f: impl FnOnce(&mut Serf, Duration) -> R) -> R {
        let r = self.step(f);
        self.wake.notify_one();
        r
    }

    /// Runs `f` on Serf with the current time, then sends the best-effort datagrams it queued
    /// through memberlist, after the Serf lock is released (ruling M4b-Q92).
    fn step<R>(&self, f: impl FnOnce(&mut Serf, Duration) -> R) -> R {
        let now = self.clock.monotonic();
        let (r, sends) = self.serf.with(|s| (f(s, now), s.take_sends()));
        for (to, msg) in sends {
            self.ml.send_best_effort(to, &msg);
        }
        r
    }

    fn routes(&self) -> std::sync::MutexGuard<'_, Routes> {
        self.routes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst) || self.stop.is_cancelled()
    }

    fn live(&self) -> Result<(), PoolError> {
        if self.is_stopped() {
            return Err(PoolError::Stopped);
        }
        Ok(())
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

    /// Sets the join ignore-old mark until the returned guard is dropped (rulings M4b-Q81,
    /// M4b-Q128).
    fn mark_ignore_old(&self, on: bool) -> IgnoreOld<'_> {
        self.serf.with(|s| s.set_join_ignore_old(on));
        IgnoreOld(&self.serf)
    }

    /// Clears the ignore-old mark after a join, and with `intent` sends the join intent after
    /// a success (gossip.md §13.3; rulings M4b-Q81, M4b-Q129).
    fn joined(&self, ok: bool, intent: bool) -> Result<(), SerfError> {
        self.with_serf(|s, now| {
            s.set_join_ignore_old(false);
            if ok && intent {
                s.join_intent(now)?;
            }
            Ok(())
        })
    }

    /// One serialized join exchange with `to`, named `name` (reconnect and rejoin; rulings
    /// M4b-Q125, M4b-Q129: no join intent).
    async fn join_to(&self, name: &str, to: SocketAddr, ignore_old: bool) -> bool {
        let _one = self.joins.lock().await;
        let _mark = self.mark_ignore_old(ignore_old);
        let ok = self.ml.join_addr(Some(name), to).await.is_ok();
        // No intent is asked for, so nothing is refused.
        let _ = self.joined(ok, false);
        ok
    }

    /// gossip.md §13.6 rejoin: the snapshot's alive members in random order until one join
    /// succeeds, never ignoring old events (ruling M4b-Q81).
    async fn rejoin(&self, list: Vec<(String, SocketAddr)>) {
        for (name, to) in list {
            if self.join_to(&name, to, false).await {
                return;
            }
        }
    }

    /// gossip.md §13.6 reconnect to `name/ip:port`, split at the last `/` because member
    /// names come from the network; at most one runs at a time.
    fn reconnect(self: &Arc<Self>, addr: &str, ignore_old: bool) {
        let Some((name, to)) = addr
            .rsplit_once('/')
            .and_then(|(name, to)| Some((name.to_owned(), to.parse::<SocketAddr>().ok()?)))
        else {
            return;
        };
        if self.reconnecting.swap(true, Ordering::SeqCst) {
            return;
        }
        let s = Arc::clone(self);
        self.spawn(async move {
            s.join_to(&name, to, ignore_old).await;
            s.reconnecting.store(false, Ordering::SeqCst);
        });
    }

    /// Answers the keyring queries one after the other, as each changes the ring and its file.
    async fn answer_keys(&self, mut asked: mpsc::Receiver<QueryRequest>) {
        while let Some(q) = asked.recv().await {
            if KeyOp::is_use(&q.name) {
                self.query_sent(&q).await;
            }
            let reply = match self.note_change(&q).await {
                Ok(()) => self.keyring.answer(&q).await,
                // unsu text
                Err(e) => KeyReply::refused(format!(
                    "nothing is changed, as the snapshot could not be written: {e}"
                )),
            };
            let send = |r: &KeyReply| self.with_serf(|s, now| s.answer_key(&q, &r.payload(), now));
            if let Err(SerfError::ResponseTooLarge { .. }) = send(&reply) {
                // unsu text
                let n = reply.keys.len();
                let why = format!("the list of {n} keys does not fit an answer");
                let _ = send(&KeyReply::refused(why));
            }
        }
    }

    /// Has the time of `q` in the snapshot before it changes the keyring: else the same query, sent
    /// again after a restart, would do it once more.
    async fn note_change(&self, q: &QueryRequest) -> io::Result<()> {
        let refused = self.keyring.allows_queries().is_err();
        if !self.snapshotting || refused || !KeyOp::is_change(&q.name) {
            return Ok(());
        }
        let (snap, ltime) = (Arc::clone(&self.snapshot), q.ltime);
        blocking(move || {
            let mut snap = snap.lock().unwrap_or_else(PoisonError::into_inner);
            let closed = || Err(io::Error::other("the pool stops"));
            snap.as_mut().map_or_else(closed, |s| s.sync_query(ltime))
        })
        .await
    }

    /// Waits until an own query `q` went out, at most half of its time. A node that uses a new
    /// key before that seals the query with it, and a member without the key cannot refuse.
    async fn query_sent(&self, q: &QueryRequest) {
        let now = self.clock.monotonic();
        let end = now.saturating_add(q.deadline.saturating_sub(now) / 2);
        while self.serf.with(|s| s.query_waits(q)) {
            let left = end.saturating_sub(self.clock.monotonic());
            if left.is_zero() || !self.pause(self.gossip_interval.min(left)).await {
                return;
            }
        }
    }

    /// Waits until the intent `id` went out or the broadcast timeout passed, checking every
    /// gossip interval (gossip.md §13.3); returns early when the pool stops.
    async fn wait_intent(&self, id: Option<BroadcastId>) {
        let Some(id) = id else {
            return;
        };
        let end = self
            .clock
            .monotonic()
            .saturating_add(self.timings.broadcast_timeout);
        while !self.serf.with(|s| s.broadcast_done(id)) {
            let left = end.saturating_sub(self.clock.monotonic());
            if left.is_zero() || !self.pause(self.gossip_interval.min(left)).await {
                return;
            }
        }
    }

    /// The Serf loop. It ends at the stop token or on a lost name conflict, then closes the
    /// snapshot, ends the event stream and every query handle.
    async fn run(self: Arc<Self>, tx: mpsc::Sender<SerfEvent>) {
        let mut records = Vec::new();
        let mut ticked = None;
        loop {
            self.step(tick);
            if !self.drain(&tx, &mut records) || !self.merge_stashed(&tx, &mut records).await {
                break;
            }
            self.write_snapshot(std::mem::take(&mut records), &mut ticked)
                .await;
            let now = self.clock.monotonic();
            let mut wait = self
                .serf
                .with(|s| s.poll_deadline())
                .map_or(FLUSH, |t| t.saturating_sub(now));
            if self.snapshotting {
                wait = wait.min(FLUSH);
            }
            tokio::select! {
                biased;
                () = self.stop.cancelled() => break,
                () = self.wake.notified() => {}
                () = self.clock.sleep(wait) => {}
            }
        }
        if self.snapshotting {
            let snap = Arc::clone(&self.snapshot);
            // A failed close loses at most the last 500 ms of records.
            let _ = blocking(move || {
                let snap = snap.lock().unwrap_or_else(PoisonError::into_inner).take();
                snap.map_or(Ok(()), |mut snap| {
                    for r in records {
                        snap.record(r);
                    }
                    snap.close()
                })
            })
            .await;
        }
        let mut routes = self.routes();
        routes.closed = true;
        routes.map.clear();
    }

    /// Drains what Serf produced: events into the stream (dropped and counted when it is full,
    /// ruling M4b-Q80), actions, snapshot records into `records`, and query replies to their
    /// handles; a handle whose query is done is closed. False on a lost name conflict, which
    /// stops the pool (ruling M4b-Q88), and once the stop token is cancelled.
    fn drain(
        self: &Arc<Self>,
        tx: &mpsc::Sender<SerfEvent>,
        records: &mut Vec<SnapshotRecord>,
    ) -> bool {
        let routes: Vec<QueryId> = self.routes().map.keys().copied().collect();
        let (events, actions, replies, done) = self.serf.with(|s| {
            records.extend(std::iter::from_fn(|| s.poll_snapshot()));
            while let Some(q) = s.poll_key_request() {
                let _ = self.keys.try_send(q);
            }
            let events: Vec<SerfEvent> = std::iter::from_fn(|| s.poll_event()).collect();
            let actions: Vec<SerfAction> = std::iter::from_fn(|| s.poll_action()).collect();
            let replies: Vec<(QueryId, QueryReply)> =
                std::iter::from_fn(|| s.poll_reply()).collect();
            // Read after the replies, so every reply of a done query is forwarded first.
            let done: Vec<QueryId> = routes.into_iter().filter(|id| s.query_done(*id)).collect();
            (events, actions, replies, done)
        });
        for ev in events {
            if tx.try_send(ev).is_err() {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
        {
            let mut routes = self.routes();
            for (id, reply) in replies {
                if let Some(r) = routes.map.get(&id) {
                    // At most `query_responses` per query fit; a closed handle drops them.
                    let _ = r.try_send(reply);
                }
            }
            for id in done {
                routes.map.remove(&id);
            }
        }
        for a in actions {
            match a {
                SerfAction::Join { addr, ignore_old } => self.reconnect(&addr, ignore_old),
                SerfAction::Shutdown => {
                    // ruling: M4b-Q88 — memberlist stops without a leave.
                    self.stopped.store(true, Ordering::SeqCst);
                    self.stop.cancel();
                    return false;
                }
            }
        }
        // Checked after every merge step too, so a long merge ends at shutdown.
        !self.stop.is_cancelled()
    }

    /// Merges the stashed push/pull states one at a time, oldest first, each taken from the
    /// stash only when its turn comes: each is decoded without a lock,
    /// then applied in steps of 4096 entries under the Serf lock only, draining after each
    /// step (ruling M4b-Q84); due Serf timers run before each step, so a long merge does not
    /// hold them. False as [`Shared::drain`], so it ends at the stop token.
    async fn merge_stashed(
        self: &Arc<Self>,
        tx: &mpsc::Sender<SerfEvent>,
        records: &mut Vec<SnapshotRecord>,
    ) -> bool {
        // Only the states stashed before this pass, so a stream of merges cannot hold the loop.
        for _ in 0..self.serf.stashed() {
            let Some((state, join, ignore_old)) = self.serf.pop_state_merge() else {
                break;
            };
            // gossip.md §12.4: a state that does not decode is ignored.
            let Ok(mut m) = begin_state_merge(&state, join, ignore_old, &self.limits) else {
                continue;
            };
            drop(state);
            loop {
                let done = self.step(|s, now| {
                    tick(s, now);
                    s.state_merge_step(&mut m, now)
                });
                if !self.drain(tx, records) {
                    return false;
                }
                if done {
                    break;
                }
                tokio::task::yield_now().await;
            }
        }
        true
    }

    /// Records and ticks the snapshot in `spawn_blocking`, outside every lock (gossip.md §14).
    /// Without records it runs only once [`FLUSH`] passed since `ticked`, the last tick that
    /// left nothing buffered; while records are buffered, every pass ticks, so they are
    /// written about every 500 ms.
    async fn write_snapshot(&self, records: Vec<SnapshotRecord>, ticked: &mut Option<Duration>) {
        let now = self.clock.monotonic();
        let due = ticked.is_none_or(|t| now >= t.saturating_add(FLUSH));
        if !self.snapshotting || (records.is_empty() && !due) {
            return;
        }
        let alive = self.serf.with(|s| {
            s.members()
                .filter(|m| m.status == MemberStatus::Alive)
                .count()
        });
        let snap = Arc::clone(&self.snapshot);
        // Snapshot I/O errors are retried by the next tick's compaction (gossip.md §14).
        let flushed = blocking(move || {
            let mut snap = snap.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(snap) = snap.as_mut() else {
                return Ok(true);
            };
            for r in records {
                snap.record(r);
            }
            let _ = snap.tick(now, alive);
            Ok(snap.is_flushed())
        })
        .await;
        *ticked = flushed.unwrap_or(false).then_some(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Timings;
    use crate::frame::Framing;
    use crate::transport::TokioTransport;
    use crate::wire::Vsn;

    // Arbitrary test values; no protocol fact involved. The TCP timeout is long, so a join to
    // a silent listener is still in flight when the test drops it.
    const T: Duration = Duration::from_secs(30);

    fn timings() -> Timings {
        Timings {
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
        }
    }

    fn serf_timings() -> SerfTimings {
        SerfTimings {
            broadcast_timeout: T,
            leave_propagate_delay: T,
            reap_interval: T,
            reconnect_interval: T,
            reconnect_timeout: T,
            tombstone_timeout: T,
            recent_intent_timeout: T,
            queue_check_interval: T,
            query_timeout_mult: 1,
        }
    }

    /// Pool `a` on a free loopback port.
    async fn start() -> Pool<TokioTransport> {
        let (udp, listener, port) = loop {
            let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = TokioTransport.udp_local_addr(&udp).unwrap().port();
            if let Ok(l) = tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
                break (udp, l, port);
            }
        };
        let advertise = SocketAddr::from(([127, 0, 0, 1], port));
        let vsn = Vsn([1, 5, 2, 2, 5, 4]); // gossip.md §8.1 obs
        let ml = MemberlistConfig::new(
            "a".into(),
            advertise,
            timings(),
            Framing::new(),
            vsn,
            vec![],
        )
        .unwrap();
        let mut serf = SerfConfig::new(BTreeMap::new(), serf_timings()).unwrap();
        serf.ignore_old_events_on_join = true;
        let cfg = PoolConfig::new(ml, serf);
        let env = Env::system().unwrap();
        let stop = CancellationToken::new();
        let started = Pool::start(TokioTransport, udp, listener, cfg, env, stop).await;
        started.unwrap().0
    }

    // req: WIRE-002
    #[tokio::test]
    async fn dropped_join_clears_the_ignore_old_mark() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = silent.local_addr().unwrap().to_string();
        let pool = start().await;
        let mark = |p: &Pool<TokioTransport>| p.s.serf.with(|s| s.join_ignore_old());
        let addrs = [to];
        let mut join = Box::pin(pool.join(&addrs));
        tokio::select! {
            r = &mut join => panic!("the join to a silent listener ended: {r:?}"),
            () = tokio::time::sleep(Duration::from_millis(200)) => {}
        }
        assert!(mark(&pool), "the mark is set while the join runs");
        drop(join);
        // ruling: M4b-Q128 — a dropped join clears the mark, and frees the join lock.
        assert!(!mark(&pool));
        assert!(pool.join(&["127.0.0.1:1".to_owned()]).await.is_err());
        assert!(!mark(&pool));
        pool.shutdown().await;
    }

    // req: SEC-002
    #[tokio::test]
    async fn an_answer_of_a_stranger_does_not_count() {
        let (tx, rx) = mpsc::channel(8);
        let answer = |from: &str, r: &KeyReply| QueryReply::Response {
            from: from.to_owned(),
            payload: r.payload().to_vec(),
        };
        for reply in [
            answer("stranger", &KeyReply::done()),
            QueryReply::Ack { from: "b".into() },
            answer("a", &KeyReply::refused("no")),
            answer("a", &KeyReply::done()),
        ] {
            tx.send(reply).await.unwrap();
        }
        drop(tx);
        let asked = ["a", "b"].map(str::to_owned).into();
        let got = key_report(QueryHandle { rx }, asked).await;
        assert_eq!((got.nodes, got.silent), (2, vec!["b".to_owned()]));
        let one = BTreeMap::from([("a".to_owned(), KeyReply::refused("no"))]);
        assert_eq!(got.replies, one);
    }

    // req: SEC-002
    #[tokio::test]
    async fn a_pool_that_stops_ends_the_wait_for_key_answers() {
        // Without `key_queries` not even this member answers.
        let pool = start().await;
        let key = SecretKey::try_from(vec![1; 32]).unwrap();
        pool.keyring().install(key).await.unwrap();
        let wait = pool.key_op(KeyOp::List, 0, Some(T));
        let stop = async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            pool.s.stop.cancel();
        };
        let both = async { tokio::join!(wait, stop) };
        let (got, ()) = tokio::time::timeout(T / 2, both).await.unwrap();
        assert!(matches!(got, Err(PoolError::Stopped)), "{got:?}");
        pool.shutdown().await;
    }
}
