//! The msgpack-RPC server over yamux (unsu `docs/protocol/rpc.md` §2 and §3).
//!
//! The error rules come from unsu `rpc.md` §9.2:
//! - An endpoint's error ([`ErrorReply::from`]) is answered and the stream stays open (§3.1).
//! - An error of the RPC layer ([`ErrorReply::end`]) is answered, then the stream is
//!   half-closed (kind 1).
//! - A header that does not decode ([`RequestHeader`]) or is over
//!   [`SessionConfig::max_header`] gets no reply and a FIN (kind 2). One that is not complete
//!   within [`SessionConfig::header_deadline`] ends the same way.
//! - A body that does not arrive within [`SessionConfig::body_deadline`] is answered with the
//!   deadline's text, then the stream is half-closed (kind 1).
//! - A reply not written within [`SessionConfig::write_deadline`] is cut: the stream is
//!   dropped, a reset (or a FIN if the client had already half-closed).

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::ops::Deref;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinError, JoinSet};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use tokio_util::sync::CancellationToken;

use crate::codec::{EMPTY_MAP, READ_CHUNK, ReadError, RequestHeader, ResponseHeader, ValueReader};
use crate::net::BoxIo;

/// A call's outcome: `Ok` is the product-encoded body, `Err` the error reply.
pub type Reply = Result<Vec<u8>, ErrorReply>;

/// A call's outcome whose body may hold a charge until it is written ([`Router::call_charged`]).
pub type ChargedReply = Result<Body, ErrorReply>;

/// An error reply: the `Error` text in the response header and the empty map as the body
/// (`rpc.md` §3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ErrorReply {
    /// The `Error` text.
    pub text: String,
    /// `true`: after the reply the stream is half-closed and serves no further call, as for an
    /// error of the RPC layer (`rpc.md` §9.2 kind 1). `false`: the stream stays open, as for an
    /// endpoint's error (§3.1).
    pub end_stream: bool,
}

impl ErrorReply {
    /// An error of the RPC layer: replies `text`, then half-closes the stream.
    pub fn end(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            end_stream: true,
        }
    }
}

/// An endpoint's error: the stream stays open.
impl From<String> for ErrorReply {
    fn from(text: String) -> Self {
        Self {
            text,
            end_stream: false,
        }
    }
}

/// An endpoint's error: the stream stays open.
impl From<&str> for ErrorReply {
    fn from(text: &str) -> Self {
        text.to_owned().into()
    }
}

/// How long a request body may take after its header (ruling M4c-Q4, `rpc.md` §9.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodyDeadline {
    /// The time from the end of the header to the end of the body.
    pub after: Duration,
    /// The `Error` text replied when it passes; the stream is then half-closed.
    pub text: String,
}

/// Raw msgpack bytes and the permits charged for them.
///
/// A request body holds the budget permits it was read with (ruling: M4c-Q88). They stay counted
/// against [`SessionConfig::budget`] (or the session's own) until the body is released or
/// dropped, so a router that holds a large body for long should release it once decoded.
///
/// A reply body ([`Router::call_charged`]) holds what the router gave it ([`Body::hold`],
/// [`HeldReply::into_charged`](crate::HeldReply::into_charged)) until the session has written it
/// (ruling: M4d-Q4).
pub struct Body {
    bytes: Vec<u8>,
    charge: Vec<OwnedSemaphorePermit>,
}

impl Body {
    /// A body that holds no permits.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self::held(bytes, None)
    }

    /// A body that holds `charge`.
    pub(crate) fn held(bytes: Vec<u8>, charge: Option<OwnedSemaphorePermit>) -> Self {
        Self {
            bytes,
            charge: charge.into_iter().collect(),
        }
    }

    /// The bytes and the charge apart, so the charge can outlive the bytes' move.
    pub(crate) fn split(self) -> (Vec<u8>, Vec<OwnedSemaphorePermit>) {
        (self.bytes, self.charge)
    }

    /// Adds `permit` to the charge, released with the others. Permits of any semaphore may be
    /// held: a product may hold slot permits (1 each) beside byte permits. Hold a semaphore of
    /// your own, not the read [`budget`](SessionConfig::budget): a read the budget cannot cover
    /// fails at once with [`ReadError::OverBudget`], so a waiting reply that holds budget permits
    /// makes the reads of every stream that shares the budget fail until it is written.
    pub fn hold(&mut self, permit: OwnedSemaphorePermit) {
        self.charge.push(permit);
    }

    /// Returns every permit it holds; the bytes stay.
    pub fn release(&mut self) {
        self.charge.clear();
    }

    /// The permits it holds, summed whatever their semaphore: a request body's length until
    /// released, 0 without a budget.
    #[must_use]
    pub fn charged(&self) -> usize {
        self.charge
            .iter()
            .map(OwnedSemaphorePermit::num_permits)
            .sum()
    }

    /// The bytes; the permits are released.
    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        self.bytes
    }
}

impl Deref for Body {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

/// Its length and charge, not its bytes.
impl fmt::Debug for Body {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Body")
            .field("len", &self.bytes.len())
            .field("charged", &self.charged())
            .finish_non_exhaustive()
    }
}

/// The product's method table and handlers.
///
/// The session calls [`call_charged`](Router::call_charged), whose default forwards to
/// [`call_body`](Router::call_body), whose default forwards to [`call`](Router::call), so a
/// router written for `call` or `call_body` alone keeps working (rulings: M4c-Q107, M4d-Q4).
pub trait Router: Clone + Send + Sync + 'static {
    /// Answers one call; the compatibility path, planned for removal once both products
    /// implement [`call_body`](Router::call_body). `body` is the raw msgpack request body.
    ///
    /// Reached through the default `call_body`, which keeps the body's budget charge until this
    /// call's future ends or is dropped, as in `v0.7.0`. Bytes that `call` moves into a spawned
    /// task escape the charge. Cancel-safety is as for `call_body`.
    fn call(
        &self,
        method: String,
        body: Vec<u8>,
        peer: SocketAddr,
    ) -> impl Future<Output = Reply> + Send;

    /// Answers one call; reached through the default [`call_charged`](Router::call_charged).
    /// `body` is the raw msgpack request body, with its budget charge. The default calls
    /// [`call`](Router::call) with the bytes and holds the charge until that call ends (ruling:
    /// M4c-Q107).
    ///
    /// The returned future may be dropped at any `.await`: the session drops it when the client
    /// resets the stream during the call (ruling: M4c-Q89), so keep state that must survive (a
    /// lock, a write in progress) out of it or make it cancel-safe. A reset is not seen, and the
    /// call runs to its end, once the stream's read during the call has stopped: after the
    /// client's FIN, once `max_header` bytes are buffered, or after a read error (ruling:
    /// M4c-Q103). A [`Body`] moved out of the call (into a spawned task, say) keeps its charge
    /// until it is released or dropped, even after the call itself was dropped.
    // ruling: M4c-Q107
    fn call_body(
        &self,
        method: String,
        body: Body,
        peer: SocketAddr,
    ) -> impl Future<Output = Reply> + Send {
        let (bytes, charge) = body.split();
        let call = self.call(method, bytes, peer);
        async move {
            let reply = call.await;
            drop(charge);
            reply
        }
    }

    /// Answers one call; the session always calls this. As [`call_body`](Router::call_body), but
    /// the reply is a [`Body`] whose charge the session keeps until the reply's write ends:
    /// written, failed, or cut by [`SessionConfig::write_deadline`]. The default calls
    /// `call_body` and wraps its bytes uncharged (ruling: M4d-Q4). Cancel-safety is as for
    /// `call_body`.
    fn call_charged(
        &self,
        method: String,
        body: Body,
        peer: SocketAddr,
    ) -> impl Future<Output = ChargedReply> + Send {
        let call = self.call_body(method, body, peer);
        async move { call.await.map(Body::new) }
    }
}

/// Serves a stream that [`StreamByte::Peek`] maps its first byte to; gets that byte, the
/// stream after it, the session's peer and the session's drain token: a clone of
/// [`SessionConfig::draining`], or a token never cancelled when the session has none (ruling:
/// M4d-Q39).
///
/// The stream counts toward [`SessionConfig::max_streams`] until the future ends, and keeps a
/// draining session up like a call in progress: end the future once the token is cancelled, or
/// the listener's drain cuts it. Its reads are outside the session's budget, and no
/// `body_deadline` applies: the handler sets its own limits. When the future ends, the stream is
/// reported with `closed: None` and dropped (a yamux reset unless the handler closed it); a
/// panic is reported as [`StreamClosed::Panicked`].
pub type StreamHandler = Arc<
    dyn Fn(u8, BoxIo, SocketAddr, CancellationToken) -> Pin<Box<dyn Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

/// How each stream of a session starts (ruling: M4d-Q2). The first byte is awaited like a
/// request header: an idle stream is never cut, and a draining session half-closes it.
#[non_exhaustive]
#[derive(Clone, Default)]
pub enum StreamByte {
    /// The stream starts with its first request header (`rpc.md` §2).
    #[default]
    None,
    /// Every stream starts with this byte, read and dropped. Another first byte closes the
    /// stream with a FIN and no reply ([`StreamClosed::StreamByte`]).
    Required(u8),
    /// A first byte in the map hands the stream, with that byte, to its [`StreamHandler`]. Any
    /// other byte starts a msgpack-RPC stream, as the first byte of its request header.
    Peek(BTreeMap<u8, StreamHandler>),
}

/// The bytes, not the handlers.
impl fmt::Debug for StreamByte {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Required(b) => f.debug_tuple("Required").field(b).finish(),
            Self::Peek(handlers) => f
                .debug_tuple("Peek")
                .field(&handlers.keys().collect::<Vec<_>>())
                .finish(),
        }
    }
}

/// The most streams a session may allow at once: 65536, or fewer where a window of
/// `streams × 256 KiB` would not fit a `usize` (16383 on 32-bit).
const SESSION_MAX_STREAMS: usize = {
    let fits = usize::MAX / yamux::DEFAULT_CREDIT as usize;
    if fits < 65_536 { fits } else { 65_536 }
};

/// Limits, codec options and the stream report from the product (M4-Q2, M4-Q4, M4-Q5).
///
/// Memory per session: each stream's reader buffers up to one value plus one 8 KiB read, and while
/// it reads a value it also holds the copy it returns, so a read needs up to about twice the value
/// (up to `2 × (max_value + 8 KiB)` in all). The body's charge then goes to the router with the
/// [`Body`] and stays counted until the router releases or drops it (ruling: M4c-Q88). During a
/// router call the reader's whole buffer is capped at `max_header` bytes (the unread bytes it held
/// when the call started count too), charged like any read (ruling: M4c-Q103). yamux buffers up to
/// a 256 KiB window per stream. A call's `ServiceMethod` is held outside the budget: decoded while
/// the body arrives, the router's copy and the reply header, up to `3 × max_header` per stream.
/// `max_session_bytes` caps the readers' part for the whole session, so a session buffers at most
/// about `max_session_bytes + max_streams × (256 KiB + 8 KiB + 3 × max_header)`, plus the replies
/// being written. A reply is held once while it is written, with the charge its router gave it, for
/// at most [`write_deadline`](SessionConfig::write_deadline). With `write_deadline: None` a reply
/// waits for its reader without limit, and replies of [`Router::call`] and [`Router::call_body`]
/// hold no charge, so no budget bounds them: set it wherever clients are not trusted. Its header
/// and up to the first 64 KiB of its body are also copied, outside any charge, for the write: up
/// to `max_streams × (64 KiB + max_header)` per session. With a shared `budget` of B bytes, sessions
/// together buffer at most about `B + sessions × max_streams × (256 KiB + 8 KiB + 3 × max_header)`
/// plus those replies. A budget counts the buffers' lengths, not their capacity: the memory
/// allocated may be up to about twice the budget.
#[derive(Clone)]
pub struct SessionConfig {
    /// The largest msgpack value (header or body) a stream may send. Default 4 MiB.
    pub max_value: usize,
    /// The largest request header, the read bound of the header (or `max_value` when that is
    /// smaller): a larger header closes its stream with [`ReadError::TooLarge`] and no reply as
    /// soon as it announces its size, before it is buffered (`rpc.md` §9.2 kind 2). Its
    /// `ServiceMethod` is held while the body arrives, given to the router and echoed in the
    /// reply, outside the budget. Default 64 KiB.
    pub max_header: usize,
    /// The most streams open at once, 1 to 65536 (16383 on 32-bit); anything else is refused
    /// with [`SessionError::Config`]. A client that opens more ends the **whole session**: yamux
    /// 0.14.1 answers the extra stream with a go-away, and [`serve_session`] then returns
    /// `Ok(())` as for a client close. A stream the client resets during a router call ends at
    /// once and drops the call (ruling: M4c-Q89). One whose read during that call stopped (after
    /// the client's FIN, `max_header` pipelined bytes or a read error; ruling: M4c-Q103) no
    /// longer sees a reset and keeps its slot until its call returns, so a client that resets
    /// such streams and opens new ones can go over the limit too. Default 256.
    pub max_streams: usize,
    /// The bytes all streams of a session may buffer together. A stream whose read the budget
    /// cannot cover is closed with [`ReadError::OverBudget`] (it does not wait). At least
    /// `2 × (max_value + 8 KiB)`, what one stream can need (see above), so a lone stream is never
    /// refused; less is refused with [`SessionError::Config`]. Default 64 MiB.
    pub max_session_bytes: usize,
    /// A budget shared by sessions, say all of a listener's, used instead of each session's own
    /// `max_session_bytes`: total reader memory is then this one number, not `max_conns ×
    /// max_session_bytes`. One permit per byte; give it at least `2 × (max_value + 8 KiB)`.
    /// Shared, the streams of one session can exhaust it for all. Default: `None`.
    pub budget: Option<Arc<Semaphore>>,
    /// Ends the session once no stream has been open for this long; `None` never does. A stream
    /// that is open counts as activity even when idle. Set it above the clients' own idle
    /// timeout (such as [`PoolConfig::idle_timeout`](crate::PoolConfig::idle_timeout)): a call
    /// sent while the server ends the session fails. Default: `None`.
    pub idle_timeout: Option<Duration>,
    /// The time from the first byte of a request header to its end. When it passes, the stream is
    /// half-closed without a reply, as for a header that does not decode, and reported as
    /// [`StreamClosed::HeaderDeadline`] (ruling: M4d-Q115). An idle stream is never cut by it,
    /// not before its first header, nor after its [stream byte](StreamByte::Required), nor
    /// between two calls. The clock of a header that began to arrive during the call before it
    /// starts after that call's reply. Default: `None`, no bound.
    pub header_deadline: Option<Duration>,
    /// The time a request body may take after its header. When it passes, the stream replies
    /// the deadline's text with the request's `Seq` and the empty map as the body, then is
    /// half-closed. A stream idle before a header is never cut by it. Default: `None`.
    pub body_deadline: Option<BodyDeadline>,
    /// Drains the session once cancelled, as when the listener stops (pass
    /// [`Conn::draining`](crate::Conn::draining); ruling: M4c-Q5). A stream waiting for a request
    /// header is half-closed at once, a stream in a call right after its reply. A stream that has
    /// its header but not yet its body counts as in a call: it waits up to
    /// [`body_deadline`](Self::body_deadline), or for ever without one, until the listener's
    /// drain cuts it. A stream opened after that is reset unread. The session ends once no call
    /// is in progress. Used without the listener, a draining session sets no time limit of its
    /// own: not on a router call, and not in the final close on a peer that does not read.
    /// Default: `None`.
    pub draining: Option<CancellationToken>,
    /// Encoder options for response headers. Default: [`kiyome_codec::Options::default`].
    pub header_options: kiyome_codec::Options,
    /// Called inline on the session task each time a stream ends, except for streams cut off
    /// by the session's end (on a multi-thread runtime a stream may still report
    /// [`StreamClosed::Cancelled`] when the client's session ends during its call). Must be
    /// cheap, must not block and must not panic: a panic ends the
    /// session (it unwinds out of [`serve_session`]). Default: none.
    pub report: Option<Arc<dyn Fn(StreamReport) + Send + Sync>>,
    /// How each stream starts: with its request header, a required byte, or a byte that may
    /// pick a [`StreamHandler`] (ruling: M4d-Q2). Default: [`StreamByte::None`].
    pub stream_byte: StreamByte,
    /// Bounds each reply as a whole (all its writes and the flush, one deadline per reply, not
    /// per write), and the FIN that ends the stream, so a client that does not read cannot hold
    /// a reply and its charge for ever. A reply larger than the deadline times the client's read
    /// rate is cut. When it passes, the stream is dropped and reported as
    /// [`StreamClosed::WriteDeadline`]: yamux sends a reset, or a FIN if the client had already
    /// half-closed; the client gets a cut reply either way. The session's other streams go on.
    /// Default: `None`, no bound (ruling: M4d-Q5). With `None` a reply waits for its reader
    /// without limit, and replies of [`Router::call`] and [`Router::call_body`] hold no charge,
    /// so no budget bounds them: set it wherever clients are not trusted.
    pub write_deadline: Option<Duration>,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            max_value: 4 << 20,
            max_header: 64 << 10,
            max_streams: 256,
            max_session_bytes: 64 << 20,
            budget: None,
            idle_timeout: None,
            header_deadline: None,
            body_deadline: None,
            draining: None,
            header_options: kiyome_codec::Options::default(),
            report: None,
            stream_byte: StreamByte::None,
            write_deadline: None,
        }
    }
}

impl fmt::Debug for SessionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionConfig")
            .field("max_value", &self.max_value)
            .field("max_header", &self.max_header)
            .field("max_streams", &self.max_streams)
            .field("max_session_bytes", &self.max_session_bytes)
            .field("budget", &self.budget)
            .field("idle_timeout", &self.idle_timeout)
            .field("header_deadline", &self.header_deadline)
            .field("body_deadline", &self.body_deadline)
            .field("draining", &self.draining)
            .field("header_options", &self.header_options)
            .field("report", &self.report.is_some())
            .field("stream_byte", &self.stream_byte)
            .field("write_deadline", &self.write_deadline)
            .finish()
    }
}

/// How one stream of a session ended.
#[derive(Debug)]
#[non_exhaustive]
pub struct StreamReport {
    /// The session's peer.
    pub peer: SocketAddr,
    /// The yamux stream ID.
    pub stream: u32,
    /// `None`: the stream ended between calls, closed by the client or drained
    /// ([`SessionConfig::draining`]).
    pub closed: Option<StreamClosed>,
}

/// Why a stream was closed by the server.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StreamClosed {
    /// Reading a header or body failed: too large, over the budget, truncated, malformed or I/O.
    #[error("read: {0}")]
    Read(ReadError),
    /// A header that does not decode as a [`RequestHeader`]: not a map, or a `Seq` or
    /// `ServiceMethod` of another type. No reply was sent (`rpc.md` §9.2 kind 2).
    #[error("request header: {0}")]
    Header(kiyome_codec::Error),
    /// A request header was not complete within [`SessionConfig::header_deadline`]. No reply was
    /// sent; the stream was half-closed.
    #[error("the request header did not arrive within the header deadline")]
    HeaderDeadline,
    /// An error reply that ends the stream was sent: [`ErrorReply::end`] or the
    /// [`BodyDeadline`]. Its text (`rpc.md` §9.2 kind 1).
    #[error("ended by the error reply: {0}")]
    Ended(String),
    /// The response header could not be encoded.
    #[error("response header: {0}")]
    Encode(kiyome_codec::Error),
    /// Writing the reply failed.
    #[error("write: {0}")]
    Write(io::Error),
    /// The client reset the stream while its call ran, and the call was dropped (ruling:
    /// M4c-Q89). On a multi-thread runtime this is also how the end of the client's session
    /// during a call can be reported.
    #[error("cancelled: the client reset the stream during the call")]
    Cancelled,
    /// The router panicked: the payload when it is a string, else "non-string panic payload".
    #[error("router panicked: {0}")]
    Panicked(String),
    /// Under [`StreamByte::Required`], the stream started with this other byte. No reply was
    /// sent; the stream was half-closed.
    #[error("unexpected stream byte {0:#04x}")]
    StreamByte(u8),
    /// A reply, or the FIN that ends a stream on any path, was not written within
    /// [`SessionConfig::write_deadline`]. The stream was dropped: a reset, or a FIN if the client
    /// had already half-closed; the reply is cut either way.
    #[error("the reply was not written within the write deadline")]
    WriteDeadline,
}

/// Why a session ended other than by the client closing it.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SessionError {
    /// The [`SessionConfig`] is out of range; nothing was read.
    #[error("session config: {0}")]
    Config(&'static str),
    /// The yamux session failed.
    #[error("yamux: {0}")]
    Mux(String),
}

/// Serves one yamux session of msgpack-RPC streams, after the listener consumed the session's
/// type byte (`rpc.md` §1, §2).
///
/// Each inbound stream is a msgpack-RPC stream, after the stream byte that
/// [`SessionConfig::stream_byte`] asks for, or handed to a [`StreamHandler`]. A stream answers its
/// calls in order, one at a time; concurrency comes from streams (M4-Q3). An error closes only its
/// stream, by the rules of the [module docs](self). A client's reset during a call drops the
/// router's future at its current `.await` and ends the stream with [`StreamClosed::Cancelled`]; a
/// FIN does not, and the reply is still written (ruling: M4c-Q89). A reset is not seen once the
/// stream's read during the call has stopped: after a FIN, once `max_header` bytes are buffered, or
/// after a read error (ruling: M4c-Q103); that call runs to its end. A [`Body`] the router moved
/// out of the call keeps its charge until released or dropped ([`Router::call_body`]); a reply
/// keeps its charge until it is written or cut by [`SessionConfig::write_deadline`]. Opening more
/// than `max_streams` streams ends the session, and so does `idle_timeout` without an open stream;
/// both return `Ok(())`. A drained session ([`SessionConfig::draining`]) closes its yamux
/// connection and returns `Ok(())`. When the session returns normally, every stream task has ended.
/// When the future is dropped (the listener cuts a session), its stream tasks are aborted and
/// finish dropping shortly after.
///
/// # Errors
/// [`SessionError::Config`] for an out-of-range config; [`SessionError::Mux`] when the yamux
/// session fails (a protocol error or an I/O error).
pub async fn serve_session<R: Router>(
    io: BoxIo,
    peer: SocketAddr,
    router: R,
    cfg: SessionConfig,
) -> Result<(), SessionError> {
    if !(1..=SESSION_MAX_STREAMS).contains(&cfg.max_streams) {
        return Err(SessionError::Config(
            "max_streams must be 1 to 65536 (16383 on 32-bit)",
        ));
    }
    if cfg.max_session_bytes < cfg.max_value.saturating_add(READ_CHUNK).saturating_mul(2) {
        return Err(SessionError::Config(
            "max_session_bytes must be at least 2 x (max_value + 8 KiB)",
        ));
    }
    let mut mux = yamux::Config::default();
    // yamux asserts window >= streams x 256 KiB in each setter, so lift the window, set the
    // streams, then set the smallest window allowed: the session's unread data stays within
    // max_streams x 256 KiB.
    mux.set_max_connection_receive_window(None);
    mux.set_max_num_streams(cfg.max_streams);
    mux.set_max_connection_receive_window(Some(
        cfg.max_streams
            .saturating_mul(yamux::DEFAULT_CREDIT as usize),
    ));
    let mut conn = yamux::Connection::new(io.compat(), mux, yamux::Mode::Server);
    let budget = cfg.budget.clone().unwrap_or_else(|| {
        Arc::new(Semaphore::new(
            cfg.max_session_bytes.min(Semaphore::MAX_PERMITS),
        ))
    });
    let draining = cfg.draining.clone().unwrap_or_default();
    let mut streams = JoinSet::new();
    let mut ids = HashMap::new();
    let end = loop {
        // ruling: M4c-Q5: a draining session ends once no call is in progress.
        if draining.is_cancelled() && streams.is_empty() {
            // Closing sends what the streams left queued (the last reply and its FIN).
            break poll_fn(|cx| conn.poll_close(cx))
                .await
                .map_err(|e| SessionError::Mux(e.to_string()));
        }
        // Polling the connection also moves every stream's frames.
        tokio::select! {
            next = poll_fn(|cx| conn.poll_next_inbound(cx)) => match next {
                // Dropped unread: yamux resets it.
                Some(Ok(stream)) if draining.is_cancelled() => drop(stream),
                Some(Ok(stream)) => {
                    let id = stream.id().val();
                    let budget = Arc::clone(&budget);
                    let task = serve_stream(stream.compat(), peer, router.clone(), &cfg, budget);
                    ids.insert(streams.spawn(task).id(), id);
                }
                Some(Err(e)) => break Err(SessionError::Mux(e.to_string())),
                None => break Ok(()),
            },
            Some(joined) = streams.join_next_with_id(), if !streams.is_empty() => {
                ended(joined, &mut ids, peer, &cfg);
            }
            // Started anew each turn, so it runs from the last stream's end (or the start).
            () = tokio::time::sleep(cfg.idle_timeout.unwrap_or_default()),
                if streams.is_empty() && cfg.idle_timeout.is_some() => break Ok(()),
            () = draining.cancelled(), if !draining.is_cancelled() => {}
        }
    };
    streams.abort_all();
    while let Some(joined) = streams.join_next_with_id().await {
        ended(joined, &mut ids, peer, &cfg);
    }
    end
}

/// Reports a stream task that ended; one cut off by the session's end is not reported.
fn ended(
    joined: Result<(tokio::task::Id, Option<StreamClosed>), JoinError>,
    ids: &mut HashMap<tokio::task::Id, u32>,
    peer: SocketAddr,
    cfg: &SessionConfig,
) {
    let (task, closed) = match joined {
        Ok((task, closed)) => (task, closed),
        Err(e) if e.is_panic() => {
            let task = e.id();
            let payload = e.into_panic();
            let text = payload
                .downcast_ref::<&str>()
                .map(|s| (*s).to_owned())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "non-string panic payload".to_owned());
            (task, Some(StreamClosed::Panicked(text)))
        }
        Err(e) => {
            ids.remove(&e.id());
            return;
        }
    };
    let stream = ids.remove(&task).unwrap_or_default();
    if let Some(report) = &cfg.report {
        report(StreamReport {
            peer,
            stream,
            closed,
        });
    }
}

/// Answers the calls of one stream in order until it ends; returns why the server closed it.
fn serve_stream<R: Router>(
    mut io: Compat<yamux::Stream>,
    peer: SocketAddr,
    router: R,
    cfg: &SessionConfig,
    budget: Arc<Semaphore>,
) -> impl Future<Output = Option<StreamClosed>> + Send + 'static {
    let (max_value, max_header, options) = (cfg.max_value, cfg.max_header, cfg.header_options);
    let (header_deadline, deadline) = (cfg.header_deadline, cfg.body_deadline.clone());
    let draining = cfg.draining.clone().unwrap_or_default();
    let kind = cfg.stream_byte.clone();
    let write_deadline = cfg.write_deadline;
    async move {
        let prefix = match stream_byte(&mut io, &kind, &draining).await {
            Ok(First::Rpc(prefix)) => prefix,
            Ok(First::Handler(byte, handler)) => {
                handler(byte, Box::new(io), peer, draining).await;
                return None;
            }
            Err(closed) => return fin(&mut io, write_deadline, closed).await,
        };
        let mut values = ValueReader::new(io, max_value)
            .with_budget(budget)
            .with_prefix(prefix.as_slice());
        let closed = loop {
            let header = async {
                if header_deadline.is_some() {
                    // An idle stream has no deadline: it starts with the header's first byte.
                    values.fill(1).await?;
                }
                let header = within(header_deadline, values.next_within(max_header));
                header.await.transpose()
            };
            // ruling: M4c-Q5: a stream waiting for a header has no call in progress.
            let next = tokio::select! {
                next = header => next,
                () = draining.cancelled() => break None,
            };
            let raw = match next {
                Ok(Some(Some(raw))) => raw,
                Ok(Some(None)) => break None,
                Ok(None) => break Some(StreamClosed::HeaderDeadline),
                Err(e) => break Some(StreamClosed::Read(e)),
            };
            let head = match kiyome_codec::from_slice::<RequestHeader>(&raw) {
                Ok(head) => head,
                Err(e) => break Some(StreamClosed::Header(e)),
            };
            // Not held while the body arrives: the reader stops counting it at its next read.
            drop(raw);
            let body = match &deadline {
                Some(d) => tokio::time::timeout(d.after, values.next())
                    .await
                    .map_err(|_| ErrorReply::end(d.text.clone())),
                None => Ok(values.next().await),
            };
            let reply = match body {
                Ok(Ok(Some(bytes))) => {
                    // ruling: M4c-Q88: the router holds the body's charge.
                    let charge = values.take_charge(bytes.len());
                    let body = Body::held(bytes, charge);
                    let call = router.call_charged(head.service_method.clone(), body, peer);
                    match watch(&mut values, max_header, call).await {
                        Some(reply) => reply,
                        None => break Some(StreamClosed::Cancelled),
                    }
                }
                Ok(Ok(None)) => break Some(StreamClosed::Read(ReadError::Truncated)),
                Ok(Err(e)) => break Some(StreamClosed::Read(e)),
                Err(late) => Err(late),
            };
            let (error, body, end) = match reply {
                Ok(body) => (String::new(), body, false),
                // rpc.md §3.1: the error text in the header, an empty map as the body.
                Err(e) => (e.text, Body::new(EMPTY_MAP.to_vec()), e.end_stream),
            };
            let head = ResponseHeader {
                error,
                seq: head.seq,
                service_method: head.service_method,
            };
            let mut out = match kiyome_codec::to_vec_with(&head, options) {
                Ok(out) => out,
                Err(e) => break Some(StreamClosed::Encode(e)),
            };
            // rpc.md §3: the header, the body, then flush. The header and the body's first
            // ONE_WRITE bytes go out in one write, the rest from the body itself, so the body is
            // held once (ruling: M4d-Q6), with its charge until the write ends (M4d-Q4). The bytes
            // on the wire are the same as for one write of the whole reply.
            let (first, rest) = body.split_at(body.len().min(ONE_WRITE));
            out.extend_from_slice(first);
            let io = values.get_mut();
            let written = within(write_deadline, async {
                io.write_all(&out).await?;
                io.write_all(rest).await?;
                io.flush().await
            });
            match written.await {
                Some(Ok(())) => {}
                Some(Err(e)) => break Some(StreamClosed::Write(e)),
                None => break Some(StreamClosed::WriteDeadline),
            }
            drop(body);
            if end {
                break Some(StreamClosed::Ended(head.error));
            }
            if draining.is_cancelled() {
                break None;
            }
        };
        // F1: a stream cut by the write deadline is dropped: a reset, or a FIN if the client
        // had already half-closed; the reply is cut either way.
        if matches!(closed, Some(StreamClosed::WriteDeadline)) {
            return closed;
        }
        fin(values.get_mut(), write_deadline, closed).await
    }
}

/// Half-closes the stream with a FIN (`rpc.md` §9.2: no RST), within `deadline`. A FIN that
/// does not go out in time is reported as [`StreamClosed::WriteDeadline`], whatever ended the
/// stream; the stream is then dropped, and the client sees it end mid-reply (ruling: M4d-Q5).
async fn fin(
    io: &mut (impl AsyncWrite + Unpin),
    deadline: Option<Duration>,
    closed: Option<StreamClosed>,
) -> Option<StreamClosed> {
    match within(deadline, io.shutdown()).await {
        Some(_) => closed,
        None => Some(StreamClosed::WriteDeadline),
    }
}

/// The most of a reply's body copied behind its header to leave in the same write.
const ONE_WRITE: usize = 64 << 10;

/// Runs a read or write within `deadline`, if any; `None` once it passes (ruling: M4d-Q5).
async fn within<T>(deadline: Option<Duration>, io: impl Future<Output = T>) -> Option<T> {
    match deadline {
        Some(d) => tokio::time::timeout(d, io).await.ok(),
        None => Some(io.await),
    }
}

/// How a stream goes on after its stream byte.
enum First {
    /// msgpack-RPC; the byte read, if it is the header's first.
    Rpc(Option<u8>),
    /// To this handler, with the byte.
    Handler(u8, StreamHandler),
}

/// Reads the stream byte `kind` asks for; `Err` ends the stream with that report.
async fn stream_byte(
    io: &mut Compat<yamux::Stream>,
    kind: &StreamByte,
    draining: &CancellationToken,
) -> Result<First, Option<StreamClosed>> {
    if matches!(kind, StreamByte::None) {
        return Ok(First::Rpc(None));
    }
    // ruling: M4d-Q2: awaited like a header: no deadline, and a drain half-closes the stream.
    let read = tokio::select! {
        read = io.read_u8() => read,
        () = draining.cancelled() => return Err(None),
    };
    let byte = match read {
        Ok(byte) => byte,
        // Closed (or reset) before its first byte: ended between calls.
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Err(None),
        Err(e) => return Err(Some(StreamClosed::Read(e.into()))),
    };
    match kind {
        StreamByte::Peek(handlers) => Ok(handlers.get(&byte).map_or(First::Rpc(Some(byte)), |h| {
            First::Handler(byte, Arc::clone(h))
        })),
        StreamByte::Required(b) if *b == byte => Ok(First::Rpc(None)),
        _ => Err(Some(StreamClosed::StreamByte(byte))),
    }
}

/// Runs a router call while reading the stream to see a reset (ruling: M4c-Q89); `None` when
/// the client reset it and the call was dropped. The read does not scan values: it buffers at
/// most `limit` bytes, a pipelined next header, then stops until the reply (ruling: M4c-Q103).
async fn watch<T>(
    values: &mut ValueReader<Compat<yamux::Stream>>,
    limit: usize,
    call: impl Future<Output = T>,
) -> Option<T> {
    let mut call = pin!(call);
    let mut reading = true;
    loop {
        tokio::select! {
            // A reply that is ready wins over a reset seen in the same poll.
            biased;
            reply = &mut call => return Some(reply),
            filled = values.fill(limit), if reading => match filled {
                // yamux 0.14.1 reads a reset as EOF, like a FIN: only `is_closed` tells them apart.
                Ok(true) if values.get_mut().get_ref().is_closed() => return None,
                // A FIN, a full buffer or a read error (left for the next read to meet again).
                _ => reading = false,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll};

    use super::*;

    /// Accepts nothing: every write, flush and shutdown waits.
    struct Stuck;

    impl AsyncWrite for Stuck {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    // req: ARC-6
    #[tokio::test(start_paused = true)]
    async fn fin_that_times_out_is_a_write_deadline_on_every_path() {
        let deadline = Some(Duration::from_secs(5));
        // The paths: a wrong stream byte, an ending error reply, and an end between calls.
        for closed in [
            Some(StreamClosed::StreamByte(0x82)),
            Some(StreamClosed::Ended("x".to_owned())),
            None,
        ] {
            let start = tokio::time::Instant::now();
            let got = fin(&mut Stuck, deadline, closed).await;
            assert!(matches!(got, Some(StreamClosed::WriteDeadline)), "{got:?}");
            assert_eq!(start.elapsed(), Duration::from_secs(5));
        }
        // A FIN that goes out keeps the stream's own report.
        let got = fin(
            &mut Vec::new(),
            deadline,
            Some(StreamClosed::StreamByte(0x82)),
        )
        .await;
        assert!(
            matches!(got, Some(StreamClosed::StreamByte(0x82))),
            "{got:?}"
        );
    }
}
