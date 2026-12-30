//! The client side: a raw dial that writes a connection's preamble, and a pool of msgpack-RPC
//! yamux sessions, one per address (unsu `docs/protocol/rpc.md` §1 to §3 and §8.4, ADR-0015).

use std::collections::HashMap;
use std::collections::VecDeque;
use std::fmt;
use std::future::poll_fn;
use std::io;
use std::ops::Deref;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

use crate::codec::{ReadError, RequestHeader, ResponseHeader, ValueReader};
use crate::listener::lock;
use crate::net::{BoxIo, Net};
use crate::server::Body;

/// What a dialled connection starts with (`rpc.md` §1, §8.4).
#[derive(Debug, Clone)]
pub struct Preamble {
    /// TLS before the type byte; `None` for a plain connection.
    pub tls: Option<ClientTls>,
    /// The type byte: the first byte of a plain connection, or the inner byte after a TLS
    /// upgrade. Not written on native TLS, where the negotiated ALPN name stands for it.
    pub byte: u8,
}

/// Client TLS for a [`Preamble`].
#[derive(Debug, Clone)]
pub struct ClientTls {
    /// The upgrade byte written before the handshake. `None` is native TLS: the handshake
    /// starts the connection, and the ALPN name in `config` picks the route.
    pub byte: Option<u8>,
    /// Roots, the client certificate and, for native TLS, the ALPN name.
    pub config: Arc<rustls::ClientConfig>,
    /// The name the server's certificate must carry; also sent as SNI.
    pub server_name: ServerName<'static>,
}

/// Native TLS ended with no ALPN name although the client offered some: the server would not
/// know the route. Carried in the [`io::Error`] (kind `InvalidData`) that [`dial`] returns.
#[derive(Debug, thiserror::Error)]
#[error("native TLS: the server chose no ALPN name")]
pub struct NoAlpn;

/// Connects to `addr` and writes the preamble, all within `timeout`: the plain byte; or the
/// upgrade byte, the TLS handshake and the inner byte; or, for native TLS, the handshake only.
/// Nothing else is written, so the stream is the product's: a raw stream such as Raft or a
/// snapshot, or a session for [`Pool`].
///
/// # Errors
/// The connect, write or handshake error, [`NoAlpn`] when native TLS offered ALPN names and the
/// server chose none, or [`io::ErrorKind::TimedOut`] after `timeout`.
pub async fn dial<N: Net>(
    net: &N,
    addr: &str,
    p: &Preamble,
    timeout: Duration,
) -> io::Result<BoxIo> {
    let preamble = async {
        let mut s = net.connect(addr).await?;
        let Some(tls) = &p.tls else {
            s.write_all(&[p.byte]).await?;
            s.flush().await?;
            return Ok(Box::new(s) as BoxIo);
        };
        if let Some(b) = tls.byte {
            s.write_all(&[b]).await?;
        }
        let mut s = TlsConnector::from(Arc::clone(&tls.config))
            .connect(tls.server_name.clone(), s)
            .await?;
        if tls.byte.is_some() {
            s.write_all(&[p.byte]).await?;
        } else if !tls.config.alpn_protocols.is_empty() && s.get_ref().1.alpn_protocol().is_none() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, NoAlpn));
        }
        s.flush().await?;
        Ok(Box::new(s) as BoxIo)
    };
    tokio::time::timeout(timeout, preamble)
        .await
        .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "dial timed out")))
}

/// The most streams a [`Pool`] session holds. yamux 0.14.1's client keeps at most 512 streams
/// (more ends the session), and a dropped stream counts until its reset is sent; 256 leaves
/// room for those.
const POOL_MAX_STREAMS: u32 = 256;

/// Pool settings, from the product (M4-Q2, M4-Q4).
#[derive(Debug, Clone)]
pub struct PoolConfig {
    /// How each session's connection starts; its type byte selects the yamux route.
    pub preamble: Preamble,
    /// The largest reply value (header or body) read. unsu: 64 MiB (M4-Q4).
    pub max_value: usize,
    /// The largest reply header read (or `max_value` when that is smaller): a larger one fails
    /// the call with [`ReadError::TooLarge`] as soon as it announces its size. Default 64 KiB,
    /// the server's request header limit (ruling: M4c-Q106).
    pub max_header: usize,
    /// The most streams a session holds, busy or idle, clamped to 1..=256. Calls beyond it wait
    /// for a stream within their timeout. Keep it at or below the server's limit: a server
    /// may end the whole session when a client opens more.
    pub max_streams: usize,
    /// Bounds the dial of a session (connect, preamble and TLS handshake).
    pub connect_timeout: Duration,
    /// Bounds a whole call: waiting for a stream, dialling, sending and the reply.
    pub call_timeout: Duration,
    /// A session that no call used for this long is closed; the next call dials again.
    pub idle_timeout: Duration,
    /// Encoder options for request headers.
    pub header_options: kiyome_codec::Options,
    /// Bytes that replies may hold, shared by every session's streams: one permit per byte, as
    /// [`ValueReader::with_budget`] counts them. While a reply is read it needs up to about twice
    /// its size (the reader's buffer and the returned copy); a [`HeldReply`] then holds its size
    /// until it is dropped. A reply the budget cannot cover fails at once with
    /// [`ReadError::OverBudget`]. Idle streams hold no charge: a stream with bytes buffered past
    /// its reply is dropped, so a closed session releases nothing more when it drops its idle
    /// streams (ruling: M4c-Q106). The yamux window of each stream (up to 256 KiB of received
    /// bytes) sits outside the budget. `None`: no bound.
    pub reply_budget: Option<Arc<Semaphore>>,
    /// Written once as the first byte of each stream the pool opens, for a server whose
    /// [`SessionConfig::stream_byte`](crate::SessionConfig::stream_byte) asks for it (ruling:
    /// M4d-Q2). `None`: the stream starts with its first request header.
    pub stream_byte: Option<u8>,
}

/// Why a call failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CallError {
    /// The reply's `Error` text, unchanged (`rpc.md` §3.1). A product's own error prefix is
    /// the product's to add or strip.
    #[error("{0}")]
    Remote(String),
    /// No reply within `call_timeout`.
    #[error("RPC call timed out")]
    Timeout,
    /// Dialling, the session or the stream failed, or the server closed the stream without an
    /// answer, as it does with a request it refuses.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// A reply value was too large or malformed; the stream is dropped.
    #[error("RPC reply: {0}")]
    Read(ReadError),
    /// The request header could not be encoded, or the reply header could not be decoded.
    #[error("RPC header: {0}")]
    Header(kiyome_codec::Error),
    /// The reply carried another call's `Seq`.
    #[error("reply Seq {got} to call Seq {sent}")]
    Seq {
        /// The call's `Seq`.
        sent: u64,
        /// The reply's `Seq`.
        got: u64,
    },
}

/// One yamux session per address; each call takes an idle stream or opens one, so concurrent
/// calls run on separate streams and sequential calls share one (M4-Q3, `rpc.md` §2).
///
/// The reply is read while the request is written: an answer or a FIN that comes before the whole
/// request is out ends the call at once (ruling: M4d-Q115).
///
/// A stream whose call failed or timed out, or whose request was not fully written, is dropped
/// and never reused; nor is an idle stream that the server has ended. A FIN that arrives only after
/// a call took the stream still fails that call: the pool does not send a request twice.
///
/// A session is dialled again when its connection has ended (once more for a call that finds out
/// while it opens its stream, before anything of its request is sent), when it was idle for
/// `idle_timeout`, or when a call timed out without a single byte arriving on the session since
/// its request was sent (a dead peer or a broken path, which TCP may not report for minutes).
pub struct Pool<N: Net> {
    net: N,
    cfg: PoolConfig,
    // shortcut: an address's slot stays after its session ends; fine for a product's fixed set
    // of servers, prune if addresses churn.
    slots: Mutex<HashMap<String, Slot>>,
}

impl<N: Net> fmt::Debug for Pool<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pool")
            .field("cfg", &self.cfg)
            .field("addresses", &lock(&self.slots).len())
            .finish_non_exhaustive()
    }
}

/// An address's session; the lock is held while dialling, so concurrent calls dial once.
type Slot = Arc<tokio::sync::Mutex<Option<Arc<Session>>>>;

impl PoolConfig {
    /// A config with `preamble` and the defaults: 4 MiB values, 256 streams, a 5 s connect, a
    /// 30 s call, a 60 s idle timeout, [`kiyome_codec::Options::default`] headers and no stream
    /// byte.
    // ruling: the defaults are this crate's; a product sets its own (unsu: 64 MiB values, M4-Q4).
    #[must_use]
    pub fn new(preamble: Preamble) -> Self {
        Self {
            preamble,
            max_value: 4 << 20,
            // ruling: M4c-Q106: SessionConfig::max_header's default.
            max_header: 64 << 10,
            max_streams: POOL_MAX_STREAMS as usize,
            connect_timeout: Duration::from_secs(5),
            call_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(60),
            header_options: kiyome_codec::Options::default(),
            reply_budget: None,
            stream_byte: None,
        }
    }
}

/// A reply body that stays charged to [`PoolConfig::reply_budget`] until it is dropped.
///
/// Like [`Body`] it reads as a byte slice and has `into_vec` and `charged`. It has no `release`:
/// the pool's reply is handed on or dropped whole; `into_vec` ends the charge, and `into_charged`
/// hands it on.
pub struct HeldReply {
    body: Vec<u8>,
    charge: Option<OwnedSemaphorePermit>,
}

/// The body's length, never its bytes: a reply may carry secrets.
impl fmt::Debug for HeldReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeldReply")
            .field("len", &self.body.len())
            .field("charged", &self.charged())
            .finish_non_exhaustive()
    }
}

impl HeldReply {
    /// The bytes of the budget this reply holds; 0 without a budget.
    #[must_use]
    pub fn charged(&self) -> usize {
        self.charge
            .as_ref()
            .map_or(0, OwnedSemaphorePermit::num_permits)
    }

    /// The body; its charge is released.
    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        self.body
    }

    /// The body with its charge, as a [`Body`] a router can reply with
    /// ([`Router::call_charged`](crate::Router::call_charged)): the charge then stays until the
    /// session has written it (ruling: M4d-Q4).
    #[must_use]
    pub fn into_charged(self) -> Body {
        Body::held(self.body, self.charge)
    }
}

impl Deref for HeldReply {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.body
    }
}

impl<N: Net> Pool<N> {
    /// An empty pool; sessions are dialled on first use.
    pub fn new(net: N, cfg: PoolConfig) -> Self {
        Self {
            net,
            cfg,
            slots: Mutex::default(),
        }
    }

    /// Calls `method` on `addr` with the msgpack `body` and returns the reply body.
    ///
    /// # Errors
    /// See [`CallError`].
    pub async fn call(&self, addr: &str, method: &str, body: &[u8]) -> Result<Vec<u8>, CallError> {
        self.call_held(addr, method, body)
            .await
            .map(HeldReply::into_vec)
    }

    /// As [`call`](Pool::call), but the reply keeps its charge to
    /// [`PoolConfig::reply_budget`] until it is dropped.
    ///
    /// # Errors
    /// See [`CallError`].
    pub async fn call_held(
        &self,
        addr: &str,
        method: &str,
        body: &[u8],
    ) -> Result<HeldReply, CallError> {
        self.call_noting_sent(addr, method, body, &AtomicBool::new(false))
            .await
    }

    /// As [`call_held`](Pool::call_held), and sets `sent` just before the first byte of the request
    /// goes out. While it is not set the server has got nothing of the request, so another one can
    /// be asked, also after a timeout or when the caller dropped the call.
    ///
    /// # Errors
    /// See [`CallError`].
    pub async fn call_noting_sent(
        &self,
        addr: &str,
        method: &str,
        body: &[u8],
        sent: &AtomicBool,
    ) -> Result<HeldReply, CallError> {
        let mut on = None;
        let call = tokio::time::timeout(
            self.cfg.call_timeout,
            self.attempt(addr, method, body, sent, &mut on),
        );
        let Ok(reply) = call.await else {
            if let Some((session, received)) = on {
                session.kill_if_silent(received);
            }
            return Err(CallError::Timeout);
        };
        reply
    }

    /// One call; once the request goes out, `sent` is set and `on` records the session and its byte
    /// count.
    async fn attempt(
        &self,
        addr: &str,
        method: &str,
        body: &[u8],
        sent: &AtomicBool,
        on: &mut Option<(Arc<Session>, u64)>,
    ) -> Result<HeldReply, CallError> {
        let (mut session, mut permit) = self.checkout(addr).await?;
        let mut stream = if let Ok(stream) = session.stream(&self.cfg).await {
            stream
        } else {
            // The session ended since the checkout. Nothing of the request is out yet, so this
            // cannot send it twice; from here on a failure is the call's.
            (session, permit) = self.checkout(addr).await?;
            session.stream(&self.cfg).await?
        };
        // rpc.md §2: one Seq counter for the whole session.
        let seq = session.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let head = RequestHeader {
            seq,
            service_method: method.to_owned(),
        };
        let mut out =
            kiyome_codec::to_vec_with(&head, self.cfg.header_options).map_err(CallError::Header)?;
        out.extend_from_slice(body);
        *on = Some((Arc::clone(&session), session.received()));
        sent.store(true, Ordering::Release);
        // rpc.md §3: the header and body values back to back, then flush. The reads below write
        // them.
        stream.get_mut().start(out);
        // ruling: M4c-Q106: the header is bounded, and its raw bytes are gone before the body.
        let head: ResponseHeader = {
            let raw = value(&mut stream, self.cfg.max_header).await?;
            kiyome_codec::from_slice(&raw).map_err(CallError::Header)?
        };
        if head.seq != seq {
            return Err(CallError::Seq {
                sent: seq,
                got: head.seq,
            });
        }
        let body = value(&mut stream, self.cfg.max_value).await?;
        // Moves the body's charge to the reply and releases the header's, so an idle stream
        // holds none.
        let charge = stream.take_charge(body.len());
        // An endpoint's error leaves the stream in step (rpc.md §3.1), so it is reused too; behind
        // an error of the RPC layer comes a FIN (§9.2 kind 1), which `take_idle` sees. A stream
        // with bytes past its reply is not reused, and is reset (ruling: M4c-Q106), nor is one
        // whose request was cut short by its answer (ruling: M4d-Q115).
        if stream.is_drained() && stream.get_mut().is_written() {
            session.put_back(stream, permit);
        }
        if head.error.is_empty() {
            Ok(HeldReply { body, charge })
        } else {
            Err(CallError::Remote(head.error))
        }
    }

    /// A live session for `addr`, dialled if needed, and a permit for one of its streams.
    async fn checkout(
        &self,
        addr: &str,
    ) -> Result<(Arc<Session>, OwnedSemaphorePermit), CallError> {
        let slot = Arc::clone(lock(&self.slots).entry(addr.to_owned()).or_default());
        let mut slot = slot.lock().await;
        loop {
            if let Some(s) = slot.as_ref().filter(|s| s.live()) {
                // Fails only when the session ends while this call waits: dial again.
                if let Ok(permit) = Arc::clone(&s.shared.permits).acquire_owned().await {
                    s.shared.touch();
                    return Ok((Arc::clone(s), permit));
                }
                continue;
            }
            let io = dial(
                &self.net,
                addr,
                &self.cfg.preamble,
                self.cfg.connect_timeout,
            )
            .await?;
            *slot = Some(Arc::new(Session::start(io, &self.cfg)));
        }
    }
}

/// Reads one reply value of at most `limit` bytes.
async fn value(stream: &mut Stream, limit: usize) -> Result<Vec<u8>, CallError> {
    match stream.next_within(limit).await {
        Ok(Some(v)) => Ok(v),
        Ok(None) => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "stream closed before the reply",
        )
        .into()),
        Err(ReadError::Io(e)) => Err(e.into()),
        Err(e) => Err(CallError::Read(e)),
    }
}

/// A stream that writes its request while its reply is read, so the reader sees an answer or a
/// FIN that comes first and, by reading no more, stops the writing (ruling: M4d-Q115).
struct Exchange<S> {
    io: S,
    /// The request, and how much of it is written; empty once all of it is flushed.
    request: Vec<u8>,
    written: usize,
}

impl<S: AsyncWrite + Unpin> Exchange<S> {
    fn new(io: S) -> Self {
        Self {
            io,
            request: Vec::new(),
            written: 0,
        }
    }

    /// Sets the next request; reads write it.
    fn start(&mut self, request: Vec<u8>) {
        self.request = request;
        self.written = 0;
    }

    fn is_written(&self) -> bool {
        self.written == self.request.len()
    }

    /// Writes as much of the request as the stream takes now; ready once it is flushed.
    fn poll_request(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.request.is_empty() {
            return Poll::Ready(Ok(()));
        }
        while let Some(rest) = self.request.get(self.written..).filter(|r| !r.is_empty()) {
            match ready!(Pin::new(&mut self.io).poll_write(cx, rest))? {
                0 => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                n => self.written += n,
            }
        }
        ready!(Pin::new(&mut self.io).poll_flush(cx))?;
        self.start(Vec::new());
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Exchange<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let request = self.poll_request(cx);
        let before = buf.filled().len();
        let read = Pin::new(&mut self.io).poll_read(cx, buf);
        match request {
            // An answer that arrived before the stream failed still counts.
            Poll::Ready(Err(e)) if buf.filled().len() == before => Poll::Ready(Err(e)),
            _ => read,
        }
    }
}

type Stream = ValueReader<Exchange<Compat<yamux::Stream>>>;
type Conn = yamux::Connection<Compat<Counted>>;
type Opener = oneshot::Sender<yamux::Stream>;

/// One client session: its connection runs on a driver task.
struct Session {
    opens: mpsc::UnboundedSender<Opener>,
    seq: AtomicU64,
    shared: Arc<Shared>,
    driver: JoinHandle<()>,
}

/// What the session shares with its driver and its connection.
struct Shared {
    /// One permit per stream, busy or idle; closed once the session ends.
    permits: Arc<Semaphore>,
    /// Idle streams; only while the session is live.
    idle: Mutex<Vec<Stream>>,
    streams: u32,
    /// When a call last took or returned a stream.
    last: Mutex<Instant>,
    /// Bytes read from the connection.
    received: AtomicU64,
}

impl Shared {
    fn touch(&self) {
        *lock(&self.last) = Instant::now();
    }

    /// Ends the session if no call used it for `idle`; a busy session counts as used now.
    fn close_if_idle(&self, idle: Duration) -> bool {
        let last = *lock(&self.last);
        if last.checked_add(idle).is_some_and(|t| t > Instant::now()) {
            return false;
        }
        // Holding every permit means no call is running, and none can start.
        if let Ok(all) = self.permits.try_acquire_many(self.streams) {
            self.close();
            drop(all);
            return true;
        }
        self.touch();
        false
    }

    /// Ends the session and drops its idle streams. They hold no charge (ruling: M4c-Q106), so
    /// this frees streams, not budget. A stream returned after this is dropped by `put_back`.
    fn close(&self) {
        self.permits.close();
        lock(&self.idle).clear();
    }
}

impl Session {
    fn start(io: BoxIo, cfg: &PoolConfig) -> Self {
        let streams = u32::try_from(cfg.max_streams)
            .unwrap_or(POOL_MAX_STREAMS)
            .clamp(1, POOL_MAX_STREAMS);
        let shared = Arc::new(Shared {
            permits: Arc::new(Semaphore::new(streams as usize)),
            idle: Mutex::default(),
            streams,
            last: Mutex::new(Instant::now()),
            received: AtomicU64::new(0),
        });
        let io = Counted {
            io,
            shared: Arc::clone(&shared),
        };
        let conn =
            yamux::Connection::new(io.compat(), yamux::Config::default(), yamux::Mode::Client);
        let (opens, rx) = mpsc::unbounded_channel();
        let driver = tokio::spawn(drive(
            conn,
            rx,
            Arc::clone(&shared),
            cfg.idle_timeout,
            cfg.connect_timeout,
        ));
        Self {
            opens,
            seq: AtomicU64::new(0),
            shared,
            driver,
        }
    }

    fn live(&self) -> bool {
        !self.shared.permits.is_closed()
    }

    fn received(&self) -> u64 {
        self.shared.received.load(Ordering::Relaxed)
    }

    /// An idle stream, or a new one; fails only when the session has ended.
    async fn stream(&self, cfg: &PoolConfig) -> Result<Stream, CallError> {
        match poll_fn(|cx| Poll::Ready(self.take_idle(cx))).await {
            Some(stream) => Ok(stream),
            None => self.open(cfg).await,
        }
    }

    /// Opens a stream. yamux sends its SYN with the first data, so an unused one costs nothing
    /// on the wire.
    async fn open(&self, cfg: &PoolConfig) -> Result<Stream, CallError> {
        let (tx, rx) = oneshot::channel();
        let closed = || io::Error::new(io::ErrorKind::ConnectionAborted, "RPC session closed");
        self.opens.send(tx).map_err(|_| closed())?;
        let mut stream = rx.await.map_err(|_| closed())?.compat();
        if let Some(byte) = cfg.stream_byte {
            // Not flushed: written before the first request, which flushes both; whether they
            // share a yamux frame is yamux's.
            stream.write_all(&[byte]).await?;
        }
        let reader = ValueReader::new(Exchange::new(stream), cfg.max_value);
        Ok(match &cfg.reply_budget {
            Some(budget) => reader.with_budget(Arc::clone(budget)),
            None => reader,
        })
    }

    /// Takes an idle stream that is still open and silent. One that the server ended, or that
    /// received bytes no call asked for, is dropped.
    fn take_idle(&self, cx: &mut Context<'_>) -> Option<Stream> {
        let mut idle = lock(&self.shared.idle);
        while let Some(mut stream) = idle.pop() {
            let read = Pin::new(stream.get_mut()).poll_read(cx, &mut ReadBuf::new(&mut [0]));
            if read.is_pending() {
                return Some(stream);
            }
        }
        None
    }

    /// Returns a stream after a complete call; the stream is idle before its permit is free.
    fn put_back(&self, stream: Stream, permit: OwnedSemaphorePermit) {
        let mut idle = lock(&self.shared.idle);
        // Checked under the lock that `Shared::close` clears under.
        if self.live() {
            idle.push(stream);
        }
        drop(idle);
        self.shared.touch();
        drop(permit);
    }

    /// Ends the session if nothing arrived on it since the byte count was `received`.
    fn kill_if_silent(&self, received: u64) {
        if self.received() == received {
            self.shared.close();
            self.driver.abort();
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.shared.close();
        self.driver.abort();
    }
}

/// Runs the session's connection until it ends or is idle for `idle`, opening streams on
/// request. The session is closed (its permits too) when this returns.
async fn drive(
    mut conn: Conn,
    mut opens: mpsc::UnboundedReceiver<Opener>,
    shared: Arc<Shared>,
    idle: Duration,
    close_within: Duration,
) {
    let mut waiting = VecDeque::new();
    loop {
        let quiet = lock(&shared.last).checked_add(idle);
        let idle_check = async {
            match quiet {
                Some(t) => tokio::time::sleep_until(t).await,
                None => std::future::pending().await,
            }
        };
        let ended = tokio::select! {
            () = poll_fn(|cx| step(&mut conn, &mut opens, &mut waiting, cx)) => true,
            () = idle_check => false,
        };
        if ended {
            break;
        }
        if shared.close_if_idle(idle) {
            // A go-away, so the server sees a clean end; bounded in case the peer is gone.
            let _ = tokio::time::timeout(close_within, poll_fn(|cx| conn.poll_close(cx))).await;
            break;
        }
    }
    shared.close();
}

/// Moves the connection; ready once it has ended (or its session was dropped).
fn step(
    conn: &mut Conn,
    opens: &mut mpsc::UnboundedReceiver<Opener>,
    waiting: &mut VecDeque<Opener>,
    cx: &mut Context<'_>,
) -> Poll<()> {
    while let Poll::Ready(open) = opens.poll_recv(cx) {
        match open {
            Some(open) => waiting.push_back(open),
            None => return Poll::Ready(()),
        }
    }
    while !waiting.is_empty() {
        match conn.poll_new_outbound(cx) {
            Poll::Ready(Ok(stream)) => {
                if let Some(open) = waiting.pop_front() {
                    // A caller that gave up drops the stream unused.
                    let _ = open.send(stream);
                }
            }
            Poll::Ready(Err(_)) => return Poll::Ready(()),
            Poll::Pending => break,
        }
    }
    loop {
        match conn.poll_next_inbound(cx) {
            // Server-opened streams are not served (M4-Q2): dropping one resets it.
            Poll::Ready(Some(Ok(_))) => {}
            Poll::Ready(_) => return Poll::Ready(()),
            Poll::Pending => return Poll::Pending,
        }
    }
}

/// The connection, counting the bytes read for [`Session::kill_if_silent`].
struct Counted {
    io: BoxIo,
    shared: Arc<Shared>,
}

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let read = Pin::new(&mut self.io).poll_read(cx, buf);
        let n = buf.filled().len().saturating_sub(before);
        self.shared.received.fetch_add(n as u64, Ordering::Relaxed);
        read
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::atomic::AtomicUsize;

    use tokio::io::{AsyncReadExt, BufWriter, DuplexStream};
    use tokio::sync::Notify;

    use super::*;
    use crate::{Reply, Router, SessionConfig, serve_session};

    /// A server behind [`Net`] that counts its connections and its calls. `Test.Die` ends the
    /// connection without an answer.
    #[derive(Clone, Default)]
    struct Server {
        dials: Arc<AtomicUsize>,
        calls: Arc<AtomicUsize>,
        dead: Arc<Notify>,
    }

    impl Net for Server {
        type Stream = DuplexStream;
        type Listener = ();

        async fn accept(&self, (): &()) -> io::Result<(DuplexStream, SocketAddr)> {
            std::future::pending().await
        }

        fn connect(&self, _: &str) -> impl Future<Output = io::Result<DuplexStream>> + Send {
            self.dials.fetch_add(1, Ordering::SeqCst);
            let (io, mut peer) = tokio::io::duplex(1 << 16);
            let server = self.clone();
            tokio::spawn(async move {
                peer.read_u8().await.unwrap();
                let dead = Arc::clone(&server.dead);
                let addr = SocketAddr::from(([127, 0, 0, 1], 1));
                tokio::select! {
                    _ = serve_session(Box::new(peer), addr, server, SessionConfig::default()) => {}
                    () = dead.notified() => {}
                }
            });
            std::future::ready(Ok(io))
        }
    }

    impl Router for Server {
        async fn call(&self, method: String, body: Vec<u8>, _: SocketAddr) -> Reply {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if method == "Test.Die" {
                self.dead.notify_one();
                std::future::pending::<()>().await;
            }
            Ok(body)
        }
    }

    impl Server {
        /// A pool with a session to `a` that ends when its first stream is asked for: as if its
        /// connection had ended just after the call took it.
        async fn pool_with_an_ending_session(&self) -> Pool<Self> {
            let preamble = Preamble { tls: None, byte: 1 };
            let pool = Pool::new(self.clone(), PoolConfig::new(preamble));
            let shared = Arc::new(Shared {
                permits: Arc::new(Semaphore::new(1)),
                idle: Mutex::default(),
                streams: 1,
                last: Mutex::new(Instant::now()),
                received: AtomicU64::new(0),
            });
            let (opens, mut rx) = mpsc::unbounded_channel();
            let session = Session {
                opens,
                seq: AtomicU64::new(0),
                shared: Arc::clone(&shared),
                driver: tokio::spawn(async move {
                    let open: Option<Opener> = rx.recv().await;
                    shared.close();
                    drop(open);
                }),
            };
            let slot = Arc::clone(lock(&pool.slots).entry("a".into()).or_default());
            *slot.lock().await = Some(Arc::new(session));
            pool
        }

        fn seen(&self) -> (usize, usize) {
            let count = |n: &AtomicUsize| n.load(Ordering::SeqCst);
            (count(&self.dials), count(&self.calls))
        }
    }

    // req: ARC-6 (nothing of the request was sent, so it is no second one)
    #[tokio::test(start_paused = true)]
    async fn a_session_that_ends_before_the_stream_opens_is_dialled_again() {
        let server = Server::default();
        let pool = server.pool_with_an_ending_session().await;
        let reply = pool.call("a", "Test.Echo", b"\x01").await;
        assert_eq!(reply.unwrap(), b"\x01");
        assert_eq!(server.seen(), (1, 1));
    }

    // req: ARC-6
    #[tokio::test(start_paused = true)]
    async fn a_request_that_may_have_left_is_not_sent_again() {
        let server = Server::default();
        // On a stream of its own, and on one after an echo; the first has dialled again already.
        let pool = server.pool_with_an_ending_session().await;
        for seen in [(1, 1), (2, 3)] {
            let reply = pool.call("a", "Test.Die", b"\x01").await;
            assert!(matches!(reply, Err(CallError::Io(_))), "{reply:?}");
            assert_eq!(server.seen(), seen);
            if seen.0 == 1 {
                pool.call("a", "Test.Echo", b"\x01").await.unwrap();
            }
        }
    }

    // req: ARC-6
    #[tokio::test(start_paused = true)]
    async fn a_written_request_is_flushed_and_not_kept() {
        let (io, mut peer) = tokio::io::duplex(4);
        // Holds what it is given until it is flushed.
        let mut exchange = Exchange::new(BufWriter::new(io));
        exchange.start(b"a request".to_vec());
        let server = async {
            let mut got = [0; 9];
            peer.read_exact(&mut got).await.unwrap();
            peer.write_all(b"r").await.unwrap();
            got
        };
        let call = async { tokio::join!(exchange.read_u8(), server) };
        let call = tokio::time::timeout(Duration::from_secs(1), call).await;
        let (reply, got) = call.expect("the request is flushed");
        assert_eq!((reply.unwrap(), &got), (b'r', b"a request"));
        assert!(exchange.is_written());
        assert_eq!(exchange.request.capacity(), 0, "an idle stream holds none");
    }
}
