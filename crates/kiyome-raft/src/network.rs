//! Raft RPC over byte streams (RFT-002).
//!
//! Each RPC opens a connection, sends one length-prefixed postcard frame (an
//! [`Envelope`]: the request and the node it is for) and reads one response
//! frame. The stream type is abstracted by [`Connector`], so the same code runs
//! over tokio TCP, over turmoil's simulated network in tests, and later over an
//! `kiyome-rpc` stream.
//!
//! The request frame changed in 0.10: it was a bare [`Request`] and is now an
//! [`Envelope`], whose first byte is [`ENVELOPE_TAG`]. A bare frame starts with
//! a variant index of 0, 1 or 2 and is always refused; there is no fallback, so
//! every node of a cluster must upgrade together. Responses are unchanged.

use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use openraft::error::{
    Fatal, InstallSnapshotError, NetworkError, RPCError, RaftError, RemoteError, ReplicationClosed,
    StreamingError, Unreachable,
};
use openraft::network::snapshot_transport::{Chunked, SnapshotTransport};
use openraft::network::{Backoff, RPCOption, RaftNetwork, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    SnapshotResponse, VoteRequest, VoteResponse,
};
use openraft::storage::Snapshot;
use openraft::{
    AsyncRuntime, BasicNode, LogId, OptionalSend, Raft, RaftLogId, RaftTypeConfig, Vote,
};
use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

#[cfg(feature = "pre-vote")]
use crate::elections;

/// Largest accepted frame (snapshots are sent in chunks below this).
pub const MAX_FRAME: u32 = 64 * 1024 * 1024;

/// The size to which a new client fills its first frame with entries: one that is too large for a
/// slow link is lost, and with it a heartbeat interval without contact.
const FIRST_BATCH: u32 = 256 * 1024;

/// Opens streams to peers.
pub trait Connector: Clone + Send + Sync + 'static {
    /// The stream type.
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// Connects to `addr`.
    fn connect(&self, addr: &str) -> impl Future<Output = io::Result<Self::Stream>> + Send;
}

/// Plain TCP via tokio, with `TCP_NODELAY`: Nagle's algorithm would hold small frames back until the
/// peer's delayed ACK. The accepting side is the product's, which should set it there too.
#[derive(Debug, Clone, Copy, Default)]
pub struct TcpConnector;

impl Connector for TcpConnector {
    type Stream = tokio::net::TcpStream;

    async fn connect(&self, addr: &str) -> io::Result<Self::Stream> {
        let stream = tokio::net::TcpStream::connect(addr).await?;
        // A failure is not fatal: the connection is only slower.
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }
}

/// Writes one length-prefixed frame.
///
/// # Errors
/// Fails on I/O or encoding errors.
pub async fn write_frame<W, T>(writer: &mut W, value: &T) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    write_frame_limited(writer, value, MAX_FRAME).await
}

async fn write_frame_limited<W, T>(writer: &mut W, value: &T, max: u32) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let bytes = postcard::to_stdvec(value).map_err(io::Error::other)?;
    let len = u32::try_from(bytes.len())
        .ok()
        .filter(|&n| n <= max)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    writer.write_u32(len).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await
}

/// The encoded size of `value`: the payload length [`write_frame`] would send.
///
/// # Errors
/// Fails on encoding errors.
pub fn frame_len<T: Serialize>(value: &T) -> io::Result<usize> {
    postcard::serialize_with_flavor(value, postcard::ser_flavors::Size::default())
        .map_err(io::Error::other)
}

/// Reads one length-prefixed frame. The payload must decode exactly, with no bytes left over.
///
/// # Errors
/// Fails on I/O errors, oversized frames, invalid encoding or trailing bytes.
pub async fn read_frame<R, T>(reader: &mut R) -> io::Result<T>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    read_frame_limited(reader, MAX_FRAME).await
}

async fn read_frame_limited<R, T>(reader: &mut R, max: u32) -> io::Result<T>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let len = checked_len(reader.read_u32().await?, max)?;
    let buf = read_payload(reader, len).await?;
    let (value, rest) = postcard::take_from_bytes(&buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if !rest.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing bytes in frame",
        ));
    }
    Ok(value)
}

/// Initial payload capacity; the buffer grows only with bytes that arrive.
const INITIAL_CAPACITY: usize = 16 * 1024;

fn initial_capacity(len: usize) -> usize {
    len.min(INITIAL_CAPACITY)
}

async fn read_payload<R: AsyncRead + Unpin>(reader: &mut R, len: usize) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(initial_capacity(len));
    fill(reader, len, &mut buf).await?;
    Ok(buf)
}

/// Reads exactly `len` bytes into `buf`, allocating only as data arrives.
async fn fill<R: AsyncRead + Unpin>(
    reader: &mut R,
    len: usize,
    buf: &mut Vec<u8>,
) -> io::Result<()> {
    reader.take(len as u64).read_to_end(buf).await?;
    if buf.len() < len {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

/// Validates an incoming frame length against `max`.
fn checked_len(len: u32, max: u32) -> io::Result<usize> {
    if len > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    usize::try_from(len).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame too large"))
}

/// A Raft RPC request.
#[derive(Debug, Serialize, Deserialize)]
#[serde(bound = "")]
pub enum Request<C: RaftTypeConfig> {
    /// `AppendEntries` (also heartbeats).
    Append(AppendEntriesRequest<C>),
    /// `RequestVote`.
    Vote(VoteRequest<C::NodeId>),
    /// One chunk of an `InstallSnapshot` stream.
    Snapshot(InstallSnapshotRequest<C>),
    #[cfg(feature = "pre-vote")]
    /// Would the node vote for the sender? Holds the vote request that would follow. Only
    /// `elections` sends it; a build without the feature `pre-vote` closes the connection on it.
    PreVote(VoteRequest<C::NodeId>),
}

/// The first byte of every [`Envelope`] frame, counted in its length (ruling: M4d-Q74).
///
/// A 0.9 bare [`Request`] frame starts with its variant index, 0, 1 or 2, so it never decodes
/// as an `Envelope`.
pub const ENVELOPE_TAG: u8 = 16;

/// A request frame: the request and the id of the node it is for (ruling: M4d-Q70).
///
/// New in 0.10, replacing the bare [`Request`] frame. It encodes as [`ENVELOPE_TAG`], then
/// `target`, then `request`; decoding fails on any other first byte. [`serve`] has no fallback
/// for bare frames, so all nodes of a cluster must upgrade together.
#[derive(Debug)]
pub struct Envelope<C: RaftTypeConfig> {
    /// The node the request is for.
    pub target: C::NodeId,
    /// The request.
    pub request: Request<C>,
}

/// [`ENVELOPE_TAG`] on the wire; decoding checks it before reading the rest of the frame.
struct Tag;

impl Serialize for Tag {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ENVELOPE_TAG.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Tag {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if u8::deserialize(deserializer)? == ENVELOPE_TAG {
            Ok(Self)
        } else {
            Err(D::Error::custom("not an envelope frame"))
        }
    }
}

impl<C: RaftTypeConfig> Serialize for Envelope<C> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        (Tag, &self.target, &self.request).serialize(serializer)
    }
}

impl<'de, C: RaftTypeConfig> Deserialize<'de> for Envelope<C> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let (Tag, target, request) = <(Tag, C::NodeId, Request<C>)>::deserialize(deserializer)?;
        Ok(Self { target, request })
    }
}

/// A Raft RPC response.
#[derive(Debug, Serialize, Deserialize)]
#[serde(bound = "")]
pub enum Response<C: RaftTypeConfig> {
    /// Reply to [`Request::Append`].
    Append(Result<AppendEntriesResponse<C::NodeId>, RaftError<C::NodeId>>),
    /// Reply to [`Request::Vote`].
    Vote(Result<VoteResponse<C::NodeId>, RaftError<C::NodeId>>),
    /// Reply to [`Request::Snapshot`].
    Snapshot(
        Result<InstallSnapshotResponse<C::NodeId>, RaftError<C::NodeId, InstallSnapshotError>>,
    ),
    #[cfg(feature = "pre-vote")]
    /// Reply to [`Request::PreVote`].
    PreVote(Result<bool, Fatal<C::NodeId>>),
}

/// Refuses `envelope` unless it is for node `me` (ruling: M4d-Q70).
///
/// # Errors
/// [`io::ErrorKind::InvalidData`] ("frame for another node") when `envelope.target` is not
/// `me`: the same refusal [`serve`] gives. A server that answers frames itself checks each one
/// before running any Raft method.
pub fn check_target<C: RaftTypeConfig>(envelope: &Envelope<C>, me: &C::NodeId) -> io::Result<()> {
    if envelope.target == *me {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame for another node",
        ))
    }
}

/// Serves one connection: reads a request, hands it to `raft`, writes the response.
///
/// # Errors
/// Fails on I/O errors; Raft errors are sent to the peer. A frame for another node is
/// answered with nothing and fails with [`io::ErrorKind::InvalidData`] (ruling: M4d-Q70).
pub async fn serve<C, S>(raft: &Raft<C>, stream: S) -> io::Result<()>
where
    C: RaftTypeConfig,
    S: AsyncRead + AsyncWrite + Unpin,
{
    serve_with(raft, stream, |_| {}).await
}

/// [`serve`], calling `on_reply` with the response before it is written (ruling: M4d-Q73).
///
/// `on_reply` runs only for a frame addressed to this node, after its Raft method ran; the
/// response's variant names the request's kind. It is never called for a refused frame. A
/// peer that has its answer can rely on `on_reply` having run.
///
/// # Errors
/// As [`serve`].
pub async fn serve_with<C, S, F>(raft: &Raft<C>, mut stream: S, on_reply: F) -> io::Result<()>
where
    C: RaftTypeConfig,
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(&Response<C>),
{
    let envelope: Envelope<C> = read_frame(&mut stream).await?;
    check_target(&envelope, &raft.metrics().borrow().id)?;
    let response = respond(raft, envelope.request).await;
    on_reply(&response);
    write_frame(&mut stream, &response).await
}

/// Runs the Raft method of `request`; for a server that reads its frames itself, after
/// [`check_target`].
///
/// Before each snapshot chunk Raft gets an empty append with the chunk's vote, which is what a
/// leader's first heartbeat holds (ruling: M4d-Q114). openraft 0.9.26 sends a node no heartbeat
/// while a snapshot to it is in flight, and only the last chunk refreshes the node's election
/// timer: without the append, a voter calls an election once a transfer outlasts its timer. The
/// append changes the node's vote, as the last chunk does, and nothing else. A chunk of a leader
/// that was replaced is refused by its vote, with the higher vote in the answer. The next chunk
/// must arrive within the shortest election wait.
///
/// # The install after the last chunk
///
/// It may outlast that timer too, so the node calls no election from the last chunk until the
/// install has ended, also if this future is dropped before. Then another such append starts the
/// timer anew: a node whose leader died meanwhile calls its election within its normal wait. The
/// append also renews the leader's lease, even a dead leader's: for up to one lease after the
/// install the node refuses its vote to other candidates. A vote request or an append that arrives
/// during the install is answered after it, by openraft itself.
///
/// This uses openraft's switch `Raft::runtime_config().elect()`, which cannot be read or counted.
/// So nothing else may set it on a node that uses `respond`: at the end it is what
/// [`Config::enable_elect`](openraft::Config::enable_elect) says. `Raft::trigger().elect()` ignores
/// the switch and calls an election at any time. `elections` pauses during an
/// install by itself.
pub async fn respond<C: RaftTypeConfig>(raft: &Raft<C>, request: Request<C>) -> Response<C> {
    match request {
        Request::Append(rpc) => Response::Append(raft.append_entries(rpc).await),
        Request::Vote(rpc) => Response::Vote(raft.vote(rpc).await),
        #[cfg(feature = "pre-vote")]
        Request::PreVote(rpc) => elections::answer(raft, &rpc).await,
        Request::Snapshot(rpc) => {
            hear(raft, rpc.vote.clone()).await;
            if !rpc.done {
                return Response::Snapshot(raft.install_snapshot(rpc).await);
            }
            // openraft goes on with the install when this future is dropped; so must this.
            let installed = C::AsyncRuntime::spawn(install(raft.clone(), rpc)).await;
            installed.unwrap_or(Response::Snapshot(Err(RaftError::Fatal(Fatal::Panicked))))
        }
    }
}

/// An empty append of the leader with `vote`: it refreshes the election timer.
fn heartbeat<C: RaftTypeConfig>(vote: Vote<C::NodeId>) -> AppendEntriesRequest<C> {
    AppendEntriesRequest {
        vote,
        prev_log_id: None,
        entries: Vec::new(),
        leader_commit: None,
    }
}

/// Lets `raft` hear the leader whose `vote` a snapshot chunk has.
async fn hear<C: RaftTypeConfig>(raft: &Raft<C>, vote: Vote<C::NodeId>) {
    // Its result is not needed: what refuses it refuses the chunk too.
    let _ = raft.append_entries(heartbeat(vote)).await;
}

/// Lets a node call elections again when it is dropped, so also after a panic.
struct NoElections<'a, C: RaftTypeConfig>(&'a Raft<C>);

impl<C: RaftTypeConfig> Drop for NoElections<'_, C> {
    fn drop(&mut self) {
        let configured = self.0.config().enable_elect;
        self.0.runtime_config().elect(configured);
    }
}

/// Takes the last chunk and installs the snapshot, without an election meanwhile.
async fn install<C: RaftTypeConfig>(raft: Raft<C>, rpc: InstallSnapshotRequest<C>) -> Response<C> {
    let vote = rpc.vote.clone();
    let _guard = NoElections(&raft);
    let again = Duration::from_millis(raft.config().heartbeat_interval);
    let mut install = pin!(raft.install_snapshot(rpc));
    let result = loop {
        // Again and again: an install that ended just before this one began switches them on. The
        // interval is shorter than any election wait.
        raft.runtime_config().elect(false);
        if let Ok(result) = C::AsyncRuntime::timeout(again, install.as_mut()).await {
            break result;
        }
    };
    hear(&raft, vote).await;
    Response::Snapshot(result)
}

/// Creates per-peer [`StreamNetwork`] clients.
#[derive(Debug, Clone)]
pub struct StreamNetworkFactory<C, K> {
    connector: K,
    max_frame: u32,
    transfers: Arc<Transfers>,
    _types: PhantomData<fn() -> C>,
}

/// How long a node that has got a snapshot chunk may leave all of them unanswered before it no longer
/// counts as one that installs. During the install of the last one it answers nothing.
const HANGS: Duration = Duration::from_mins(10);

/// Whether nodes take a snapshot from this one, for `elections`.
#[derive(Debug, Default)]
struct Transfers {
    /// The chunks that a node has got and not yet answered, for no longer than [`HANGS`].
    waiting: AtomicUsize,
    /// Whether there was one since the last look.
    any: AtomicBool,
}

/// One of [`Transfers::waiting`].
struct Waiting<'a>(&'a Transfers);

impl<'a> Waiting<'a> {
    fn new(transfers: &'a Transfers) -> Self {
        transfers.waiting.fetch_add(1, Ordering::Relaxed);
        transfers.any.store(true, Ordering::Relaxed);
        Self(transfers)
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.waiting.fetch_sub(1, Ordering::Relaxed);
    }
}

impl<C, K> StreamNetworkFactory<C, K> {
    /// A factory using `connector`.
    pub fn new(connector: K) -> Self {
        Self {
            connector,
            max_frame: MAX_FRAME,
            transfers: Arc::default(),
            _types: PhantomData,
        }
    }

    #[cfg(feature = "pre-vote")]
    /// Whether a client of this factory or of a clone of it had a snapshot chunk at its peer since
    /// the last call.
    pub(crate) fn sent_snapshot(&self) -> bool {
        self.transfers.any.swap(false, Ordering::Relaxed)
            || self.transfers.waiting.load(Ordering::Relaxed) > 0
    }

    /// Bounds the `AppendEntries` frames the clients send (ruling: M4c-Q7, M4c-Q29). A value
    /// above [`MAX_FRAME`] is clamped to it, as the receiving side refuses larger frames. The
    /// bound does not apply to snapshot chunks.
    ///
    /// An entry that is larger by itself is sent alone, in a frame of up to [`MAX_FRAME`]: a
    /// receiver with a lower limit of its own must take every entry that can be in the log. A peer
    /// that needs an entry over [`MAX_FRAME`] counts as unreachable.
    ///
    /// Each request has openraft's `heartbeat_interval` to cross the link. A new client fills its
    /// first one with entries up to 256 KiB, or up to the limit if that is less. After one that did
    /// not cross, the next to that peer is at most half as large, down to one entry; after each
    /// answer it may be twice as large as the one answered. A single entry that is too large for
    /// the interval never arrives.
    #[must_use]
    pub fn with_max_frame(self, max: u32) -> Self {
        Self {
            max_frame: max.min(MAX_FRAME),
            ..self
        }
    }
}

impl<C, K> RaftNetworkFactory<C> for StreamNetworkFactory<C, K>
where
    C: RaftTypeConfig<Node = BasicNode>,
    K: Connector,
{
    type Network = StreamNetwork<C, K>;

    async fn new_client(&mut self, target: C::NodeId, node: &BasicNode) -> Self::Network {
        StreamNetwork {
            connector: self.connector.clone(),
            max_frame: self.max_frame,
            batch: usize::try_from(self.max_frame.min(FIRST_BATCH)).unwrap_or(usize::MAX),
            target,
            addr: node.addr.clone(),
            sent_chunk: false,
            unanswered: None,
            transfers: Arc::clone(&self.transfers),
            _types: PhantomData,
        }
    }
}

/// The client side of the Raft network for one peer.
#[derive(Debug)]
pub struct StreamNetwork<C: RaftTypeConfig, K> {
    connector: K,
    max_frame: u32,
    /// The size to which the next frame with entries is filled: at most `max_frame`, less at first
    /// and on a link too slow for that.
    batch: usize,
    target: C::NodeId,
    addr: String,
    /// Whether the last request was a snapshot chunk, for `backoff`.
    sent_chunk: bool,
    /// When the peer got the first snapshot chunk after the last one that it answered.
    unanswered: Option<Instant>,
    transfers: Arc<Transfers>,
    _types: PhantomData<fn() -> C>,
}

/// The `leader_commit` of a part that ends at `last` (ruling: M4c-Q7).
fn capped<NID: openraft::NodeId>(
    commit: Option<&LogId<NID>>,
    last: &LogId<NID>,
) -> Option<LogId<NID>> {
    commit.cloned().min(Some(last.clone()))
}

/// Why a call failed before a response arrived.
enum CallError {
    /// The peer refused the connection, or closed it without an answer that can be read. openraft
    /// 0.9.26 pauses before it dials again (see `backoff`) only after this kind, so any other makes
    /// it dial a peer that refuses without a pause (ruling: M4d-Q116).
    Unreachable(io::Error),
    /// The call timed out: it has waited already.
    Network(io::Error),
}

impl<C, K> StreamNetwork<C, K>
where
    C: RaftTypeConfig,
    K: Connector,
{
    async fn call(
        &mut self,
        request: Request<C>,
        option: &RPCOption,
    ) -> Result<Response<C>, CallError> {
        self.sent_chunk = matches!(request, Request::Snapshot(_));
        let exchange = async {
            let connected = self.connector.connect(&self.addr).await;
            if connected.is_err() {
                self.unanswered = None; // It does not run, so it does not hang.
            }
            let mut stream = connected?;
            let envelope = Envelope {
                target: self.target.clone(),
                request,
            };
            write_frame(&mut stream, &envelope).await?;
            let mut answer = pin!(read_frame(&mut stream));
            if !self.sent_chunk {
                return answer.await;
            }
            let since = *self.unanswered.get_or_insert_with(Instant::now);
            let left = HANGS.saturating_sub(since.elapsed());
            let waiting = (!left.is_zero()).then(|| Waiting::new(&self.transfers));
            let in_time = tokio::time::timeout(left, answer.as_mut()).await;
            drop(waiting);
            let answer = match in_time {
                Ok(answer) => answer?,
                Err(_) => answer.await?,
            };
            self.unanswered = None;
            Ok(answer)
        };
        match tokio::time::timeout(option.hard_ttl(), exchange).await {
            Ok(response) => response.map_err(CallError::Unreachable),
            Err(_) => Err(CallError::Network(io::Error::new(
                io::ErrorKind::TimedOut,
                "rpc timed out",
            ))),
        }
    }

    #[cfg(feature = "pre-vote")]
    /// Whether the peer would grant `question` its vote, or why it did not say.
    pub(crate) async fn pre_vote(
        &mut self,
        question: VoteRequest<C::NodeId>,
        ttl: Duration,
    ) -> io::Result<bool> {
        let request = Request::PreVote(question);
        match self.call(request, &RPCOption::new(ttl)).await {
            Ok(Response::PreVote(answer)) => answer.map_err(io::Error::other),
            Ok(_) => Err(unexpected()),
            Err(CallError::Unreachable(e) | CallError::Network(e)) => Err(e),
        }
    }

    fn rpc_error<E>(e: CallError) -> RPCError<C::NodeId, C::Node, E>
    where
        E: std::error::Error,
    {
        match e {
            CallError::Unreachable(e) => RPCError::Unreachable(Unreachable::new(&e)),
            CallError::Network(e) => RPCError::Network(NetworkError::new(&e)),
        }
    }

    /// Keeps the longest prefix of `rpc.entries` whose frame fits in `batch`, but at least one
    /// entry (ruling: M4c-Q7). Returns the size of that frame, 0 without entries, and the last log
    /// id kept when entries were cut.
    ///
    /// # Errors
    /// Fails when the first entry alone is over [`MAX_FRAME`].
    fn fit(
        &self,
        rpc: &mut AppendEntriesRequest<C>,
    ) -> io::Result<(usize, Option<LogId<C::NodeId>>)> {
        let header = Envelope::<C> {
            target: self.target.clone(),
            request: Request::Append(AppendEntriesRequest {
                vote: rpc.vote.clone(),
                prev_log_id: rpc.prev_log_id.clone(),
                leader_commit: None,
                entries: Vec::new(),
            }),
        };
        // postcard writes fields back to back: a part's frame is `header` (tag and target
        // included) with the empty list's length and the `None` commit swapped for the part's.
        // Exact for any leader and target id.
        let fixed = frame_len(&header)?
            .saturating_sub(frame_len(&0_usize)?)
            .saturating_sub(frame_len(&None::<LogId<C::NodeId>>)?);
        let all = rpc.entries.len();
        let (mut entries_len, mut keep, mut size) = (0_usize, 0, 0);
        for (i, entry) in rpc.entries.iter().enumerate() {
            let count = i + 1;
            entries_len = entries_len.saturating_add(frame_len(entry)?);
            // A cut part carries `min(leader_commit, last)`; a whole request goes out unchanged.
            let commit = if count == all {
                rpc.leader_commit.clone()
            } else {
                capped(rpc.leader_commit.as_ref(), entry.get_log_id())
            };
            let used = fixed
                .saturating_add(frame_len(&count)?)
                .saturating_add(entries_len)
                .saturating_add(frame_len(&commit)?);
            if count > 1 && used > self.batch {
                break;
            }
            (keep, size) = (count, used);
        }
        if u32::try_from(size).map_or(true, |n| n > MAX_FRAME) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "entry too large",
            ));
        }
        rpc.entries.truncate(keep);
        let cut = rpc.entries.last().filter(|_| keep < all);
        let last = cut.map(|e| e.get_log_id().clone());
        if let Some(last) = &last {
            rpc.leader_commit = capped(rpc.leader_commit.as_ref(), last);
        }
        Ok((size, last))
    }

    fn unexpected<E: std::error::Error>() -> RPCError<C::NodeId, C::Node, E> {
        RPCError::Network(NetworkError::new(&unexpected()))
    }
}

fn unexpected() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "unexpected response type")
}

impl<C, K> RaftNetwork<C> for StreamNetwork<C, K>
where
    C: RaftTypeConfig,
    K: Connector,
{
    /// 50 ms, doubling up to 500 ms; after a snapshot chunk 50 ms, then 500 ms (ruling: M4d-Q116).
    ///
    /// openraft holds back heartbeats too in a pause, so the first one is short: one dropped
    /// connection costs no election at openraft's default timers. Only a success ends the pauses:
    /// a timeout after a dropped connection takes the next, longer one, so with short election
    /// timers a slow follower can still call an election.
    ///
    /// openraft gives up on a chunk after 5 failures and reads the whole snapshot again for the
    /// next transfer, so the pauses in a transfer grow at once.
    // shortcut: a transfer survives 4 pauses, 1.55 s; a peer that stays up but is unreachable for
    // longer gets the snapshot from its start again. Resume transfers when large ones suffer.
    fn backoff(&self) -> Backoff {
        let growth = if self.sent_chunk { 10 } else { 2 };
        let first = Duration::from_millis(50);
        Backoff::new(std::iter::successors(Some(first), move |pause| {
            Some((*pause * growth).min(Duration::from_millis(500)))
        }))
    }

    async fn append_entries(
        &mut self,
        mut rpc: AppendEntriesRequest<C>,
        option: RPCOption,
    ) -> Result<AppendEntriesResponse<C::NodeId>, RPCError<C::NodeId, C::Node, RaftError<C::NodeId>>>
    {
        // Any other error makes openraft try again at once, for ever.
        let (size, part) = self
            .fit(&mut rpc)
            .map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))?;
        let batch = self.batch;
        let max = usize::try_from(self.max_frame).unwrap_or(usize::MAX);
        if size > 0 {
            // Before the call: openraft's own timeout, of the same length, can drop it.
            self.batch = (size / 2).min(max);
        }
        let answer = self.call(Request::Append(rpc), &option).await;
        match &answer {
            Ok(_) if size > 0 => self.batch = batch.max(size.saturating_mul(2)).min(max),
            Err(CallError::Network(_)) => {}
            _ => self.batch = batch,
        }
        match answer {
            // openraft sends the rest after a partial success (ruling: M4c-Q7).
            Ok(Response::Append(Ok(AppendEntriesResponse::Success))) if part.is_some() => {
                Ok(AppendEntriesResponse::PartialSuccess(part))
            }
            Ok(Response::Append(Ok(resp))) => Ok(resp),
            Ok(Response::Append(Err(e))) => Err(RPCError::RemoteError(RemoteError::new(
                self.target.clone(),
                e,
            ))),
            Ok(_) => Err(Self::unexpected()),
            Err(e) => Err(Self::rpc_error(e)),
        }
    }

    /// Sends the snapshot in chunks, as openraft does by default.
    ///
    /// A snapshot that this node cannot read, or not to its end, makes only this peer
    /// [`Unreachable`]; openraft would stop Raft. The transfer starts again from the first byte
    /// after a pause of 550 ms, in which the peer hears its leader, until the snapshot is readable
    /// or there is a newer one. With a peer that does not answer the pause takes about a second. If
    /// the peer answers with a higher vote, so does this.
    ///
    /// A state machine whose `get_current_snapshot` fails still stops Raft: openraft calls it
    /// before this.
    async fn full_snapshot(
        &mut self,
        vote: Vote<C::NodeId>,
        snapshot: Snapshot<C>,
        cancel: impl Future<Output = ReplicationClosed> + OptionalSend + 'static,
        option: RPCOption,
    ) -> Result<SnapshotResponse<C::NodeId>, StreamingError<C, Fatal<C::NodeId>>> {
        let sent = Chunked::send_snapshot(self, vote.clone(), snapshot, cancel, option).await;
        let Err(StreamingError::StorageError(e)) = sent else {
            return sent;
        };
        // Each transfer starts openraft's own pauses anew, at the 50 ms of `backoff`. It sends no
        // heartbeat between transfers, and the shortest election wait is 450 ms by default.
        // `cancel` is spent, so a leader that steps down now can still send the second one: within
        // 500 ms, thanks to the limit of the first.
        let half = Duration::from_millis(250);
        for _ in 0..2 {
            let answer = self
                .append_entries(heartbeat(vote.clone()), RPCOption::new(half))
                .await;
            // openraft takes any other vote for an installed snapshot.
            if let Ok(AppendEntriesResponse::HigherVote(higher)) = answer
                && higher > vote
            {
                return Ok(SnapshotResponse::new(higher));
            }
            tokio::time::sleep(half).await;
        }
        Err(StreamingError::Unreachable(Unreachable::new(&e)))
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<C>,
        option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<C::NodeId>,
        RPCError<C::NodeId, C::Node, RaftError<C::NodeId, InstallSnapshotError>>,
    > {
        match self.call(Request::Snapshot(rpc), &option).await {
            Ok(Response::Snapshot(Ok(resp))) => Ok(resp),
            Ok(Response::Snapshot(Err(e))) => Err(RPCError::RemoteError(RemoteError::new(
                self.target.clone(),
                e,
            ))),
            Ok(_) => Err(Self::unexpected()),
            Err(e) => Err(Self::rpc_error(e)),
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<C::NodeId>,
        option: RPCOption,
    ) -> Result<VoteResponse<C::NodeId>, RPCError<C::NodeId, C::Node, RaftError<C::NodeId>>> {
        match self.call(Request::Vote(rpc), &option).await {
            Ok(Response::Vote(Ok(resp))) => Ok(resp),
            Ok(Response::Vote(Err(e))) => Err(RPCError::RemoteError(RemoteError::new(
                self.target.clone(),
                e,
            ))),
            Ok(_) => Err(Self::unexpected()),
            Err(e) => Err(Self::rpc_error(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use openraft::storage::SnapshotMeta;
    use openraft::{BasicNode, CommittedLeaderId, Entry, EntryPayload, LogId};

    use super::*;
    use crate::kv::{KvConfig, KvRequest};

    #[cfg(feature = "pre-vote")]
    const TTL: Duration = Duration::from_secs(1);

    type Responder = Arc<dyn Fn(Envelope<KvConfig>) -> Option<Response<KvConfig>> + Send + Sync>;

    /// Connects to an in-process peer that answers with `respond` (or hangs on `None`).
    #[derive(Clone)]
    struct Fake {
        respond: Responder,
        refuse: bool,
    }

    impl Connector for Fake {
        type Stream = tokio::io::DuplexStream;

        fn connect(&self, _addr: &str) -> impl Future<Output = io::Result<Self::Stream>> + Send {
            let fake = self.clone();
            async move {
                if fake.refuse {
                    return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "refused"));
                }
                let (client, mut server) = tokio::io::duplex(1 << 16);
                tokio::spawn(async move {
                    let envelope: Envelope<KvConfig> = read_frame(&mut server).await.unwrap();
                    match (fake.respond)(envelope) {
                        Some(response) => write_frame(&mut server, &response).await.unwrap(),
                        None => std::future::pending().await,
                    }
                });
                Ok(client)
            }
        }
    }

    async fn network(respond: Responder, refuse: bool) -> StreamNetwork<KvConfig, Fake> {
        let mut factory = StreamNetworkFactory::<KvConfig, _>::new(Fake { respond, refuse });
        factory.new_client(2, &BasicNode::new("peer")).await
    }

    fn append() -> AppendEntriesRequest<KvConfig> {
        AppendEntriesRequest {
            vote: Vote::new(1, 1),
            prev_log_id: None,
            entries: vec![],
            leader_commit: None,
        }
    }

    fn snapshot() -> InstallSnapshotRequest<KvConfig> {
        InstallSnapshotRequest {
            vote: Vote::new(1, 1),
            meta: SnapshotMeta::default(),
            offset: 0,
            data: vec![],
            done: true,
        }
    }

    fn option() -> RPCOption {
        RPCOption::new(Duration::from_secs(1))
    }

    fn fatal<E>() -> RaftError<u64, E> {
        RaftError::Fatal(Fatal::Stopped)
    }

    #[tokio::test]
    async fn successful_responses_are_returned() {
        let mut net = network(
            Arc::new(|req| {
                Some(match req.request {
                    Request::Append(_) => Response::Append(Ok(AppendEntriesResponse::Success)),
                    Request::Vote(_) => {
                        Response::Vote(Ok(VoteResponse::new(Vote::new(1, 2), None, true)))
                    }
                    Request::Snapshot(_) => Response::Snapshot(Ok(InstallSnapshotResponse {
                        vote: Vote::new(1, 2),
                    })),
                    #[cfg(feature = "pre-vote")]
                    Request::PreVote(_) => Response::PreVote(Ok(true)),
                })
            }),
            false,
        )
        .await;
        assert!(matches!(
            net.append_entries(append(), option()).await,
            Ok(AppendEntriesResponse::Success)
        ));
        assert!(
            net.vote(VoteRequest::new(Vote::new(1, 1), None), option())
                .await
                .unwrap()
                .vote_granted
        );
        assert_eq!(
            net.install_snapshot(snapshot(), option())
                .await
                .unwrap()
                .vote,
            Vote::new(1, 2)
        );
        #[cfg(feature = "pre-vote")]
        {
            let question = VoteRequest::new(Vote::new(1, 1), None);
            assert!(net.pre_vote(question, TTL).await.unwrap());
        }
    }

    #[cfg(feature = "pre-vote")]
    // req: RFT-004
    #[tokio::test(start_paused = true)]
    async fn a_peer_that_answers_no_chunk_for_long_takes_no_snapshot() {
        const MINUTE: Duration = Duration::from_mins(1);
        let hangs = Arc::new(AtomicBool::new(true));
        let hanging = Arc::clone(&hangs);
        let respond: Responder = Arc::new(move |_| {
            let answer = Response::Snapshot(Ok(InstallSnapshotResponse {
                vote: Vote::new(1, 1),
            }));
            (!hanging.load(Ordering::Relaxed)).then_some(answer)
        });
        let refuse = false;
        let mut factory = StreamNetworkFactory::<KvConfig, _>::new(Fake { respond, refuse });
        // One long wait, and one retry after the other.
        for ttl in [60 * MINUTE, MINUTE / 60] {
            hangs.store(true, Ordering::Relaxed);
            let mut net = factory.new_client(2, &BasicNode::new("peer")).await;
            let send = async {
                loop {
                    let _ = net.install_snapshot(snapshot(), RPCOption::new(ttl)).await;
                }
            };
            let look = async {
                let mut looks = Vec::new();
                for _ in 0..12 {
                    tokio::time::sleep(MINUTE).await;
                    looks.push(factory.sent_snapshot());
                }
                looks
            };
            tokio::select! {
                () = send => {}
                looks = look => {
                    assert_eq!(looks[..9], [true; 9], "{ttl:?}");
                    assert_eq!(looks[10..], [false; 2], "{ttl:?}");
                }
            }
            // It answers, then installs for long.
            hangs.store(false, Ordering::Relaxed);
            net.install_snapshot(snapshot(), option()).await.unwrap();
            hangs.store(true, Ordering::Relaxed);
            net.install_snapshot(snapshot(), option())
                .await
                .unwrap_err();
            assert!(factory.sent_snapshot());
            // It stops, and starts again.
            tokio::time::sleep(10 * MINUTE).await;
            net.connector.refuse = true;
            net.install_snapshot(snapshot(), option())
                .await
                .unwrap_err();
            net.connector.refuse = false;
            assert!(!factory.sent_snapshot());
            net.install_snapshot(snapshot(), option())
                .await
                .unwrap_err();
            assert!(factory.sent_snapshot());
        }
    }

    #[cfg(feature = "pre-vote")]
    // req: RFT-004
    #[test]
    fn the_question_moves_no_older_frame() {
        let first = |bytes: Result<Vec<u8>, _>| *bytes.unwrap().first().unwrap();
        let vote = || VoteRequest::new(Vote::new(1, 1), None);
        let requests: [Request<KvConfig>; 4] = [
            Request::Append(append()),
            Request::Vote(vote()),
            Request::Snapshot(snapshot()),
            Request::PreVote(vote()),
        ];
        assert_eq!(
            requests.map(|r| first(postcard::to_stdvec(&r))),
            [0, 1, 2, 3]
        );
        let responses: [Response<KvConfig>; 4] = [
            Response::Append(Err(fatal())),
            Response::Vote(Err(fatal())),
            Response::Snapshot(Err(fatal())),
            Response::PreVote(Ok(true)),
        ];
        assert_eq!(
            responses.map(|r| first(postcard::to_stdvec(&r))),
            [0, 1, 2, 3]
        );
    }

    // req: RFT-002
    #[tokio::test]
    async fn frames_name_the_target() {
        let targets = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&targets);
        let fake = Fake {
            respond: Arc::new(move |req| {
                seen.lock().unwrap().push(req.target);
                Some(Response::Vote(Err(fatal())))
            }),
            refuse: false,
        };
        let mut factory = StreamNetworkFactory::<KvConfig, _>::new(fake);
        let mut net = factory.new_client(u64::MAX, &BasicNode::new("peer")).await;
        let _ = net.append_entries(append(), option()).await;
        let _ = net
            .vote(VoteRequest::new(Vote::new(1, 1), None), option())
            .await;
        let _ = net.install_snapshot(snapshot(), option()).await;
        assert_eq!(*targets.lock().unwrap(), [u64::MAX; 3]);
    }

    #[tokio::test]
    async fn remote_errors_carry_the_target() {
        let mut net = network(
            Arc::new(|req| {
                Some(match req.request {
                    Request::Append(_) => Response::Append(Err(fatal())),
                    Request::Vote(_) => Response::Vote(Err(fatal())),
                    Request::Snapshot(_) => Response::Snapshot(Err(fatal())),
                    #[cfg(feature = "pre-vote")]
                    Request::PreVote(_) => Response::PreVote(Err(Fatal::Stopped)),
                })
            }),
            false,
        )
        .await;
        let err = net.append_entries(append(), option()).await.unwrap_err();
        assert!(
            format!("{err:?}").starts_with("RemoteError(RemoteError { target: 2,"),
            "{err:?}"
        );
        assert!(matches!(
            net.vote(VoteRequest::new(Vote::new(1, 1), None), option())
                .await,
            Err(RPCError::RemoteError(_))
        ));
        assert!(matches!(
            net.install_snapshot(snapshot(), option()).await,
            Err(RPCError::RemoteError(_))
        ));
        #[cfg(feature = "pre-vote")]
        {
            let question = VoteRequest::new(Vote::new(1, 1), None);
            assert!(net.pre_vote(question, TTL).await.is_err());
        }
    }

    #[tokio::test]
    async fn mismatched_responses_are_network_errors() {
        let mut net = network(
            Arc::new(|req| {
                Some(match req.request {
                    Request::Vote(_) => Response::Append(Ok(AppendEntriesResponse::Success)),
                    _ => Response::Vote(Err(fatal())),
                })
            }),
            false,
        )
        .await;
        assert!(matches!(
            net.append_entries(append(), option()).await,
            Err(RPCError::Network(_))
        ));
        assert!(matches!(
            net.vote(VoteRequest::new(Vote::new(1, 1), None), option())
                .await,
            Err(RPCError::Network(_))
        ));
        assert!(matches!(
            net.install_snapshot(snapshot(), option()).await,
            Err(RPCError::Network(_))
        ));
        #[cfg(feature = "pre-vote")]
        {
            let question = VoteRequest::new(Vote::new(1, 1), None);
            let err = net.pre_vote(question, TTL).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
    }

    #[tokio::test]
    async fn refused_connections_are_unreachable() {
        let mut net = network(Arc::new(|_| None), true).await;
        assert!(matches!(
            net.append_entries(append(), option()).await,
            Err(RPCError::Unreachable(_))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn silent_peers_time_out() {
        let mut net = network(Arc::new(|_| None), false).await;
        let err = net
            .vote(VoteRequest::new(Vote::new(1, 1), None), option())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err}");
        // openraft need not pause: the call has waited already (ruling: M4d-Q116).
        assert!(matches!(err, RPCError::Network(_)), "{err:?}");
        assert!(matches!(
            net.append_entries(append(), option()).await,
            Err(RPCError::Network(_))
        ));
        assert!(matches!(
            net.install_snapshot(snapshot(), option()).await,
            Err(RPCError::Network(_))
        ));
    }

    #[tokio::test]
    async fn pauses_double_up_to_half_a_second() {
        let net = network(Arc::new(|_| None), true).await;
        let pauses: Vec<_> = net.backoff().take(6).map(|d| d.as_millis()).collect();
        assert_eq!(pauses, [50, 100, 200, 400, 500, 500]);
    }

    #[tokio::test]
    async fn pauses_are_longer_after_a_snapshot_chunk() {
        let mut net = network(Arc::new(|_| None), true).await;
        let pauses = |net: &StreamNetwork<_, _>| -> Vec<_> {
            net.backoff().take(4).map(|d| d.as_millis()).collect()
        };
        net.install_snapshot(snapshot(), option())
            .await
            .unwrap_err();
        assert_eq!(pauses(&net), [50, 500, 500, 500]);
        net.append_entries(append(), option()).await.unwrap_err();
        assert_eq!(pauses(&net), [50, 100, 200, 400]);
    }

    /// Connects to a peer that reads this many bytes of the request, then closes.
    #[derive(Clone)]
    struct Closes(usize);

    impl Connector for Closes {
        type Stream = tokio::io::DuplexStream;

        async fn connect(&self, _addr: &str) -> io::Result<Self::Stream> {
            // Smaller than any request, so the write waits for the reader.
            let (client, mut server) = tokio::io::duplex(4);
            let mut read = vec![0; self.0];
            tokio::spawn(async move { server.read_exact(&mut read).await });
            Ok(client)
        }
    }

    // req: RFT-002
    #[tokio::test]
    async fn peers_that_close_without_an_answer_are_unreachable() {
        let request = Envelope::<KvConfig> {
            target: 2,
            request: Request::Append(append()),
        };
        let frame = 4 + frame_len(&request).unwrap();
        for (read, kind) in [
            (5, io::ErrorKind::BrokenPipe),
            (frame, io::ErrorKind::UnexpectedEof),
        ] {
            let mut factory = StreamNetworkFactory::<KvConfig, _>::new(Closes(read));
            let mut net = factory.new_client(2, &BasicNode::new("peer")).await;
            let err = net.append_entries(append(), option()).await.unwrap_err();
            assert!(matches!(err, RPCError::Unreachable(_)), "{err:?}");
            let kind = io::Error::from(kind).to_string();
            assert!(err.to_string().contains(&kind), "{err}: not {kind}");
        }
        // The other two requests, cut while they are written.
        let mut factory = StreamNetworkFactory::<KvConfig, _>::new(Closes(5));
        let mut net = factory.new_client(2, &BasicNode::new("peer")).await;
        let vote = VoteRequest::new(Vote::new(1, 1), None);
        assert!(matches!(
            net.vote(vote, option()).await,
            Err(RPCError::Unreachable(_))
        ));
        assert!(matches!(
            net.install_snapshot(snapshot(), option()).await,
            Err(RPCError::Unreachable(_))
        ));
    }

    #[tokio::test]
    async fn frames_round_trip_and_enforce_limits() {
        let (mut a, mut b) = tokio::io::duplex(1 << 16);
        write_frame(&mut a, &("hello", 42_u32)).await.unwrap();
        assert_eq!(
            read_frame::<_, (String, u32)>(&mut b).await.unwrap(),
            ("hello".into(), 42)
        );

        let err = write_frame_limited(&mut a, &vec![0_u8; 64], 8)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        write_frame(&mut a, &vec![0_u8; 64]).await.unwrap();
        let err = read_frame_limited::<_, Vec<u8>>(&mut b, 8)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_u32(1).await.unwrap();
        a.write_all(&[0xff]).await.unwrap();
        let err = read_frame::<_, String>(&mut b).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // A frame is read exactly: one with bytes after the value is refused.
        write_frame(&mut a, &7_u8).await.unwrap();
        assert_eq!(read_frame::<_, u8>(&mut b).await.unwrap(), 7);
        write_frame(&mut a, &(7_u8, 8_u8)).await.unwrap();
        let err = read_frame::<_, u8>(&mut b).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    // req: RFT-002
    #[test]
    fn initial_capacity_is_bounded() {
        assert_eq!(initial_capacity(64 << 20), INITIAL_CAPACITY);
        assert_eq!(initial_capacity(10), 10);
    }

    /// Serves `data`, then EOF, and records the largest read window offered.
    struct ProbeReader {
        max_window: usize,
        data: &'static [u8],
    }

    impl AsyncRead for ProbeReader {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            self.max_window = self.max_window.max(buf.remaining());
            let n = self.data.len().min(buf.remaining());
            buf.put_slice(&self.data[..n]);
            self.data = &self.data[n..];
            std::task::Poll::Ready(Ok(()))
        }
    }

    // req: RFT-002
    #[tokio::test]
    async fn read_payload_offers_only_a_small_read_window() {
        let mut probe = ProbeReader {
            max_window: 0,
            data: &[1, 2, 3],
        };
        let err = read_payload(&mut probe, 64 << 20).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert!(probe.max_window <= INITIAL_CAPACITY, "{}", probe.max_window);
    }

    // req: RFT-002
    #[tokio::test]
    async fn read_payload_reports_eof_and_reads_full_frames() {
        let mut input: &[u8] = &[1, 2, 3];
        let err = read_payload(&mut input, 64 << 20).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        let data = vec![7_u8; 40_000];
        let mut input = data.as_slice();
        assert_eq!(read_payload(&mut input, 40_000).await.unwrap(), data);
    }

    #[test]
    fn frame_limit_is_64_mib_inclusive() {
        assert_eq!(checked_len(67_108_864, MAX_FRAME).unwrap(), 67_108_864);
        assert!(checked_len(67_108_865, MAX_FRAME).is_err());
        assert_eq!(checked_len(8, 8).unwrap(), 8);
        assert!(checked_len(9, 8).is_err());
    }

    type Sent = Arc<std::sync::Mutex<Vec<(usize, AppendEntriesRequest<KvConfig>)>>>;

    /// A peer behind `max` that records each `AppendEntries` frame (encoded size, request).
    async fn recording(
        max: u32,
        reply: fn() -> AppendEntriesResponse<u64>,
    ) -> (StreamNetwork<KvConfig, Fake>, Sent) {
        recording_to(2, max, reply).await
    }

    /// [`recording`] for a client of node `target`.
    async fn recording_to(
        target: u64,
        max: u32,
        reply: fn() -> AppendEntriesResponse<u64>,
    ) -> (StreamNetwork<KvConfig, Fake>, Sent) {
        let sent = Sent::default();
        let log = Arc::clone(&sent);
        let respond: Responder = Arc::new(move |req| {
            let len = postcard::to_stdvec(&req).unwrap().len();
            match req.request {
                Request::Append(rpc) => log.lock().unwrap().push((len, rpc)),
                _ => unreachable!("only AppendEntries is sent"),
            }
            Some(Response::Append(Ok(reply())))
        });
        let fake = Fake {
            respond,
            refuse: false,
        };
        let mut factory = StreamNetworkFactory::<KvConfig, _>::new(fake).with_max_frame(max);
        (
            factory.new_client(target, &BasicNode::new("peer")).await,
            sent,
        )
    }

    fn log_id(index: u64) -> LogId<u64> {
        LogId::new(CommittedLeaderId::new(1, 1), index)
    }

    /// `n` entries from index 1 whose value is `value` bytes long.
    fn entries(n: u64, value: usize) -> Vec<Entry<KvConfig>> {
        (1..=n)
            .map(|i| Entry {
                log_id: log_id(i),
                payload: EntryPayload::Normal(KvRequest::Set {
                    key: "k".into(),
                    value: "x".repeat(value),
                }),
            })
            .collect()
    }

    fn append_of(entries: Vec<Entry<KvConfig>>) -> AppendEntriesRequest<KvConfig> {
        AppendEntriesRequest {
            vote: Vote::new(1, 1),
            prev_log_id: Some(log_id(0)),
            entries,
            leader_commit: Some(log_id(10)),
        }
    }

    // req: RFT-002
    #[tokio::test]
    async fn append_over_the_frame_limit_sends_the_first_part() {
        let (mut net, sent) = recording(400, || AppendEntriesResponse::Success).await;
        let all = entries(10, 92);
        assert!(all.iter().all(|e| frame_len(e).unwrap() == 100));
        let resp = net.append_entries(append_of(all), option()).await.unwrap();

        let sent = sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        let (len, part) = &sent[0];
        assert!(*len <= 400, "{len}");
        assert!(
            (1..10).contains(&part.entries.len()),
            "{}",
            part.entries.len()
        );
        assert_eq!(part.prev_log_id, Some(log_id(0)));
        let id = part.entries.last().unwrap().log_id;
        assert_eq!(resp, AppendEntriesResponse::PartialSuccess(Some(id)));
        assert!(part.leader_commit <= Some(id), "{:?}", part.leader_commit);
    }

    // req: RFT-002
    #[tokio::test]
    async fn part_answered_conflict_returns_conflict() {
        let (mut net, sent) = recording(400, || AppendEntriesResponse::Conflict).await;
        let resp = net.append_entries(append_of(entries(10, 92)), option());
        assert_eq!(resp.await.unwrap(), AppendEntriesResponse::Conflict);
        assert_eq!(sent.lock().unwrap().len(), 1);
    }

    // req: RFT-002
    #[tokio::test]
    async fn an_entry_over_the_limit_is_sent_alone() {
        let first = Some(log_id(1));
        for (n, want) in [
            (1, AppendEntriesResponse::Success),
            (3, AppendEntriesResponse::PartialSuccess(first)),
        ] {
            let (mut net, sent) = recording(400, || AppendEntriesResponse::Success).await;
            let resp = net.append_entries(append_of(entries(n, 500)), option());
            assert_eq!(resp.await.unwrap(), want);
            let sent = sent.lock().unwrap();
            assert_eq!(sent.len(), 1);
            assert!(sent[0].0 > 400, "{}", sent[0].0);
            assert_eq!(sent[0].1.entries.len(), 1);
        }
    }

    /// Only after `Unreachable` does openraft pause before it tries again.
    // req: RFT-002
    #[tokio::test]
    async fn an_entry_over_the_hard_cap_makes_the_peer_unreachable() {
        let max = MAX_FRAME as usize;
        for limit in [400, MAX_FRAME] {
            let (mut net, sent) = recording(limit, || AppendEntriesResponse::Success).await;
            let rpc = |value| append_of(entries(1, value));
            let around = part_len(2, &rpc(max - 100), 1) - (max - 100);
            assert!(net.fit(&mut rpc(max - around)).is_ok());
            assert!(net.fit(&mut rpc(max - around + 1)).is_err());

            let resp = net.append_entries(rpc(max), option()).await;
            assert!(matches!(resp, Err(RPCError::Unreachable(_))), "{resp:?}");
            assert!(sent.lock().unwrap().is_empty());
        }
    }

    // req: RFT-002
    #[tokio::test(start_paused = true)]
    async fn a_timeout_halves_the_next_part_and_an_answer_doubles_it() {
        let ttl = Duration::from_millis(100);
        // openraft's own deadline has the same length: it can drop the call before `call` gives up.
        for deadline in [ttl, ttl / 2] {
            let link = Arc::new(AtomicUsize::new(1000));
            let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
            let respond: Responder = Arc::new({
                let (link, sent) = (Arc::clone(&link), Arc::clone(&sent));
                move |req| {
                    let len = frame_len(&req).unwrap();
                    match req.request {
                        Request::Append(rpc) => sent.lock().unwrap().push(rpc.entries.len()),
                        _ => unreachable!("only AppendEntries is sent"),
                    }
                    (len <= link.load(Ordering::Relaxed))
                        .then_some(Response::Append(Ok(AppendEntriesResponse::Success)))
                }
            });
            let fake = Fake {
                respond,
                refuse: false,
            };
            let mut factory = StreamNetworkFactory::<KvConfig, _>::new(fake).with_max_frame(4000);
            let mut net = factory.new_client(2, &BasicNode::new("peer")).await;
            // How many of 50 entries of 100 bytes each call sent.
            let mut calls = async |n: usize, entry_count: u64| {
                for _ in 0..n {
                    let rpc = append_of(entries(entry_count, 92));
                    let call = net.append_entries(rpc, RPCOption::new(ttl));
                    let _ = tokio::time::timeout(deadline, call).await;
                }
                std::mem::take(&mut *sent.lock().unwrap())
            };
            assert_eq!(calls(5, 50).await, [39, 19, 9, 18, 8]);

            // Never below one entry. A heartbeat changes nothing, lost or answered.
            link.store(10, Ordering::Relaxed);
            assert_eq!(calls(6, 50).await, [16, 7, 3, 1, 1, 1]);
            assert_eq!(calls(3, 0).await, [0, 0, 0]);
            link.store(usize::MAX, Ordering::Relaxed);
            assert_eq!(calls(3, 0).await, [0, 0, 0]);
            assert_eq!(calls(8, 50).await, [1, 2, 4, 8, 16, 32, 39, 39]);

            // Nor does a refused connection: it says nothing about the link.
            net.connector.refuse = true;
            let refused = net.append_entries(append_of(entries(50, 92)), option());
            assert!(matches!(refused.await, Err(RPCError::Unreachable(_))));
            net.connector.refuse = false;
            let answered = net.append_entries(append_of(entries(50, 92)), option());
            answered.await.unwrap();

            // Half of an entry over the limit can still be over it.
            link.store(10, Ordering::Relaxed);
            for value in [20_000, 92] {
                let call = net.append_entries(append_of(entries(50, value)), RPCOption::new(ttl));
                let _ = tokio::time::timeout(deadline, call).await;
            }
            assert_eq!(*sent.lock().unwrap(), [39, 1, 39]);
        }
    }

    /// A link whose speed is not known yet gets a small frame first.
    // req: RFT-002
    #[tokio::test]
    async fn the_first_frame_is_small_and_answers_raise_it_to_the_limit() {
        const KIB: usize = 1 << 10;
        for (max, limits) in [
            (1024, [256, 512, 1024, 1024]),
            (300, [256, 300, 300, 300]),
            (100, [100, 100, 100, 100]),
        ] {
            let max = u32::try_from(max * KIB).unwrap();
            let (mut net, sent) = recording(max, || AppendEntriesResponse::Success).await;
            for limit in limits {
                let rpc = append_of(entries(1200, KIB));
                net.append_entries(rpc, option()).await.unwrap();
                let (len, _) = sent.lock().unwrap().pop().unwrap();
                let limit = limit * KIB;
                // A frame lacks less than an entry, the next one up to three.
                assert!((limit - 8 * KIB..=limit).contains(&len), "{len}, {limit}");
            }
        }
    }

    // req: RFT-002
    #[tokio::test]
    async fn heartbeat_is_one_frame() {
        let (mut net, sent) = recording(400, || AppendEntriesResponse::Success).await;
        let resp = net.append_entries(append_of(vec![]), option()).await;
        assert_eq!(resp.unwrap(), AppendEntriesResponse::Success);
        assert_eq!(sent.lock().unwrap().len(), 1);
    }

    // req: RFT-002
    #[tokio::test]
    async fn append_that_fits_is_sent_whole() {
        let (mut net, sent) = recording(400, || AppendEntriesResponse::Success).await;
        let resp = net
            .append_entries(append_of(entries(3, 92)), option())
            .await;
        assert_eq!(resp.unwrap(), AppendEntriesResponse::Success);
        let sent = sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].1.entries.len(), 3);
        assert_eq!(sent[0].1.leader_commit, Some(log_id(10)));
    }

    /// Term-1 entries led by node `u64::MAX` at high indexes, committed under term 2 by node 1:
    /// `min(leader_commit, last)` encodes 17 bytes longer than `leader_commit`.
    fn old_term_append(n: u64) -> AppendEntriesRequest<KvConfig> {
        let old = |i| LogId::new(CommittedLeaderId::new(1, u64::MAX), (1 << 60) + i);
        AppendEntriesRequest {
            vote: Vote::new(2, 1),
            prev_log_id: Some(old(0)),
            entries: (1..=n)
                .map(|i| Entry {
                    log_id: old(i),
                    payload: EntryPayload::Blank,
                })
                .collect(),
            leader_commit: Some(LogId::new(CommittedLeaderId::new(2, 1), 1)),
        }
    }

    /// The real frame to `target` of the first `k` entries of `rpc`, as M4c-Q7 says they are sent.
    fn part_len(target: u64, rpc: &AppendEntriesRequest<KvConfig>, k: usize) -> usize {
        let mut part = rpc.clone();
        part.entries.truncate(k);
        if k < rpc.entries.len() {
            part.leader_commit = part.leader_commit.min(Some(part.entries[k - 1].log_id));
        }
        let envelope = Envelope::<KvConfig> {
            target,
            request: Request::Append(part),
        };
        postcard::to_stdvec(&envelope).unwrap().len()
    }

    /// Sends `rpc` to `target` under `max`: the response, and each written frame's (size, entry
    /// count).
    async fn send_under(
        target: u64,
        rpc: &AppendEntriesRequest<KvConfig>,
        max: usize,
    ) -> (Option<AppendEntriesResponse<u64>>, Vec<(usize, usize)>) {
        let max = u32::try_from(max).unwrap();
        let (mut net, sent) = recording_to(target, max, || AppendEntriesResponse::Success).await;
        let resp = net.append_entries(rpc.clone(), option()).await.ok();
        let sent = sent.lock().unwrap();
        (
            resp,
            sent.iter().map(|(n, p)| (*n, p.entries.len())).collect(),
        )
    }

    // req: RFT-002
    #[tokio::test]
    async fn frames_never_exceed_the_limit_for_any_leader_and_target_id() {
        let rpc = old_term_append(10);
        // A 1-byte and a 10-byte target varint.
        for target in [2, u64::MAX] {
            let lens: Vec<usize> = (1..=10).map(|k| part_len(target, &rpc, k)).collect();
            for max in lens[0]..=lens[9] + 1 {
                let fit = lens.iter().take_while(|&&n| n <= max).count();
                let want_resp = match fit {
                    10 => AppendEntriesResponse::Success,
                    k => AppendEntriesResponse::PartialSuccess(Some(rpc.entries[k - 1].log_id)),
                };
                assert_eq!(
                    send_under(target, &rpc, max).await,
                    (Some(want_resp), vec![(lens[fit - 1], fit)]),
                    "target {target} max {max}"
                );
            }

            // Only the first entry fits, in a frame of exactly `max`.
            let (resp, sent) = send_under(target, &rpc, lens[0]).await;
            assert_eq!(sent, [(lens[0], 1)]);
            let first = rpc.entries[0].log_id;
            assert_eq!(
                resp,
                Some(AppendEntriesResponse::PartialSuccess(Some(first)))
            );
            // The exact boundary: five entries in a frame of exactly `max`.
            assert_eq!(send_under(target, &rpc, lens[4]).await.1, [(lens[4], 5)]);
        }
    }

    // req: RFT-002
    #[test]
    fn max_frame_defaults_to_max_frame() {
        let factory = StreamNetworkFactory::<KvConfig, _>::new(TcpConnector);
        assert_eq!(factory.max_frame, MAX_FRAME);
    }

    #[test]
    fn max_frame_is_clamped_to_max_frame() {
        let factory =
            StreamNetworkFactory::<KvConfig, _>::new(TcpConnector).with_max_frame(MAX_FRAME + 1);
        assert_eq!(factory.max_frame, MAX_FRAME);
    }

    #[tokio::test]
    async fn tcp_connector_reaches_a_listener() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let value: String = read_frame(&mut stream).await.unwrap();
            write_frame(&mut stream, &value.to_uppercase())
                .await
                .unwrap();
        });
        let mut stream = TcpConnector.connect(&addr).await.unwrap();
        assert!(stream.nodelay().unwrap());
        write_frame(&mut stream, &"ping").await.unwrap();
        assert_eq!(read_frame::<_, String>(&mut stream).await.unwrap(), "PING");
        server.await.unwrap();
    }
}
