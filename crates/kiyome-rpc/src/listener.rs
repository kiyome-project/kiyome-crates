//! The accept loop and first-byte dispatch (ADR-0015, `rpc.md` §8.1).

use std::collections::HashMap;
use std::fmt::Debug;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::dispatch::{Action, DispatchTable};
use crate::net::{BoxIo, Net};
use crate::tls::{self, Routed, Tls};

/// Listener settings.
#[derive(Clone)]
pub struct ListenerConfig {
    /// One deadline from accept for the type byte, a TLS handshake and the inner byte.
    pub handshake_timeout: Duration,
    /// Server TLS; `None` closes TLS bytes with [`Closed::NoTls`]. The upgrade byte uses it as
    /// given. Native TLS uses a copy whose ALPN names are the table's (see [`DispatchTable::alpn`]).
    /// Client certificates are verified as this config's verifier says (`verify_incoming`).
    /// Both TLS forms share that verifier: a product that wants mutual TLS on native TLS must
    /// require client certificates in it.
    pub tls: Option<Arc<rustls::ServerConfig>>,
    /// Refuse plain bytes the table does not allow when TLS is required.
    pub require_tls: bool,
    /// Most open connections from one IP address; more close with [`Closed::TooManyConns`]. An
    /// IPv4-mapped IPv6 address counts as the IPv4 one.
    pub max_conns_per_ip: Option<NonZeroUsize>,
    /// Most open connections in all; more close with [`Closed::AtCapacity`]. Both caps are checked
    /// before a connection gets a task. A product should set at least one: without a cap, every
    /// peer can hold a task and a socket per connection until the handshake deadline.
    pub max_conns: Option<NonZeroUsize>,
    /// Names the peers that `max_conns` neither refuses nor counts, such as a cluster's own
    /// servers, which strangers must not lock out; `max_conns_per_ip` holds for them as for all.
    /// Asked once per connection, when it is accepted; an IPv4-mapped IPv6 address comes as IPv4,
    /// as the count per address has it. It runs in the accept loop: it must be cheap and must not
    /// block or panic. Without `max_conns_per_ip` such a peer has no limit at all. Default: none.
    pub uncounted: Option<Arc<dyn Fn(IpAddr) -> bool + Send + Sync>>,
    /// How long `stop` waits for handlers to end after it cancels [`Conn::draining`]; the
    /// connections still open then are cut. Zero cuts them at once (ruling: M4c-Q5).
    pub drain: Duration,
}

impl Default for ListenerConfig {
    /// A 5 s handshake deadline; no TLS, TLS not required, no caps (set one, see `max_conns`), and
    /// no drain.
    // ruling: the deadline is this crate's default; a product sets its own.
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(5),
            tls: None,
            require_tls: false,
            max_conns_per_ip: None,
            max_conns: None,
            uncounted: None,
            drain: Duration::ZERO,
        }
    }
}

impl Debug for ListenerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ListenerConfig")
            .field("handshake_timeout", &self.handshake_timeout)
            .field("tls", &self.tls)
            .field("require_tls", &self.require_tls)
            .field("max_conns_per_ip", &self.max_conns_per_ip)
            .field("max_conns", &self.max_conns)
            .field("uncounted", &self.uncounted.is_some())
            .field("drain", &self.drain)
            .finish()
    }
}

/// A routed connection, handed to the [`Handler`].
pub struct Conn<R> {
    /// The route of the byte or ALPN name.
    pub route: R,
    /// The stream after the type byte.
    pub io: BoxIo,
    /// The dialling peer, as the socket has it: an IPv4-mapped IPv6 address stays one.
    pub peer: SocketAddr,
    /// Set when the connection came through TLS.
    pub tls: Option<TlsInfo>,
    /// Cancelled when the listener stops: the handler should finish its work in progress and
    /// end, within [`ListenerConfig::drain`] (for a session, pass it as
    /// [`SessionConfig::draining`](crate::SessionConfig::draining)).
    pub draining: CancellationToken,
}

impl<R: Debug> Debug for Conn<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Conn")
            .field("route", &self.route)
            .field("peer", &self.peer)
            .field("tls", &self.tls)
            .finish_non_exhaustive()
    }
}

/// What TLS told about the peer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TlsInfo {
    /// The negotiated ALPN name.
    pub alpn: Option<Vec<u8>>,
    /// The SNI the client sent.
    pub sni: Option<String>,
    /// The client's certificate chain.
    pub peer_certs: Vec<CertificateDer<'static>>,
}

/// Serves routed connections.
pub trait Handler<R>: Clone + Send + Sync + 'static {
    /// Serves one connection until it ends.
    fn handle(&self, conn: Conn<R>) -> impl Future<Output = ()> + Send;
}

/// Why a connection was closed without reaching the handler.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Closed {
    /// EOF before the type byte (or the inner byte after a TLS upgrade).
    #[error("connection closed before the type byte")]
    Eof,
    /// No byte (or handshake) within the deadline.
    #[error("no type byte or TLS handshake within the handshake timeout")]
    Timeout,
    /// A byte the table does not know.
    #[error("unrecognized RPC byte {0:#04x}")]
    Unknown(u8),
    /// The table refuses the byte or ALPN name with this reason.
    #[error("{0}")]
    Refused(&'static str),
    /// A TLS byte inside TLS: an inner [`Action::Tls`] or native-TLS byte (the inner byte), or an
    /// ALPN name mapped to [`Action::Tls`] (the native-TLS byte).
    #[error("TLS-in-TLS refused (inner byte {0:#04x})")]
    TlsInTls(u8),
    /// A TLS byte while TLS is not configured.
    #[error("TLS connection (byte {0:#04x}) but TLS is not configured")]
    NoTls(u8),
    /// A plain byte while TLS is required.
    #[error("non-TLS connection (type byte {0:#04x}) refused: TLS is required")]
    PlainRefused(u8),
    /// Native TLS negotiated no ALPN name the table knows.
    #[error("native TLS without a served ALPN name")]
    NoAlpn,
    /// The TLS handshake failed.
    #[error("TLS handshake failed: {0}")]
    Handshake(String),
    /// The peer's IP already holds the most connections allowed.
    #[error("too many connections from this address")]
    TooManyConns,
    /// The listener already holds the most connections allowed in all.
    #[error("too many connections")]
    AtCapacity,
    /// `accept` failed; the listener backs off and keeps listening.
    #[error("accept failed: {0}")]
    Accept(io::ErrorKind),
    /// Reading the type byte (or the inner byte) failed.
    #[error("reading the type byte failed: {0}")]
    Io(io::ErrorKind),
}

/// One connection's outcome, passed to the product's callback (M4-Q5).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Report<R> {
    /// The dialling peer; `None` for an accept error.
    pub peer: Option<SocketAddr>,
    /// Set once a route was chosen.
    pub route: Option<R>,
    /// Why it closed; `None` when the handler served it.
    pub closed: Option<Closed>,
    /// Accept to handler start, or to the close.
    pub routed_after: Duration,
}

/// The first accept error waits this long; each further one doubles it.
// ruling: accept-error backoff (ADR-0015 Consequences names no values; M4a plan Task 5).
const BACKOFF_MIN: Duration = Duration::from_millis(5);
/// The longest wait after an accept error.
const BACKOFF_MAX: Duration = Duration::from_secs(1);

struct Ctx<R, H, F> {
    table: Arc<DispatchTable<R>>,
    cfg: ListenerConfig,
    tls: Option<Tls>,
    handler: H,
    report: F,
}

/// Accepts on `listener` until `stop`, serving each connection on its own task.
///
/// Accept errors are reported, then the loop backs off (5 ms, doubling to 1 s) and keeps
/// listening. Stopping closes the listener and cancels every [`Conn::draining`], waits up to
/// [`ListenerConfig::drain`] for the connection tasks to end, then cuts the rest; every
/// connection task has ended before this returns. The stream tasks of a cut session are
/// aborted, not awaited: they finish dropping shortly after this returns. Dropping the future (or a panic in `report`)
/// cuts them at once.
///
/// `report` is called inline: in the accept loop for accept errors and cap refusals, and on the
/// connection's task otherwise. It must be cheap and must not block (hand the report to a channel
/// or a non-blocking logger), or it stalls accepting.
pub async fn serve<N: Net, R, H: Handler<R>>(
    net: N,
    listener: N::Listener,
    table: Arc<DispatchTable<R>>,
    cfg: ListenerConfig,
    handler: H,
    report: impl Fn(Report<R>) + Send + Sync + 'static,
    stop: CancellationToken,
) where
    R: Copy + Debug + Send + Sync + 'static,
{
    let caps = (cfg.max_conns_per_ip, cfg.max_conns);
    let tls = cfg.tls.as_ref().map(|c| Tls::new(c, &table));
    let ctx = Arc::new(Ctx {
        table,
        cfg,
        tls,
        handler,
        report,
    });
    // Cuts every connection task; cancelled on drop too, so dropping `serve` or unwinding from a
    // panic in `report` ends them.
    let cut = CancellationToken::new();
    let _cut_on_drop = cut.clone().drop_guard();
    let draining = CancellationToken::new();
    let open = Open::default();
    let tracker = TaskTracker::new();
    let mut backoff = BACKOFF_MIN;
    loop {
        let accepted = tokio::select! {
            () = stop.cancelled() => break,
            a = net.accept(&listener) => a,
        };
        let start = Instant::now();
        let (stream, peer) = match accepted {
            Ok(a) => {
                backoff = BACKOFF_MIN;
                a
            }
            Err(e) => {
                (ctx.report)(closed_report(
                    None,
                    Closed::Accept(e.kind()),
                    Duration::ZERO,
                ));
                tokio::select! {
                    () = stop.cancelled() => break,
                    () = tokio::time::sleep(backoff) => {}
                }
                backoff = backoff.saturating_mul(2).min(BACKOFF_MAX);
                continue;
            }
        };
        let ip = peer.ip().to_canonical();
        let counted = !ctx.cfg.uncounted.as_ref().is_some_and(|hook| hook(ip));
        let slot = match open.take(ip, counted, caps) {
            Ok(slot) => slot,
            Err(closed) => {
                drop(stream);
                (ctx.report)(closed_report(Some(peer), closed, Duration::ZERO));
                continue;
            }
        };
        let (ctx, cut, draining) = (Arc::clone(&ctx), cut.clone(), draining.clone());
        tracker.spawn(async move {
            tokio::select! {
                () = cut.cancelled() => {}
                () = conn(stream, peer, start, draining, &ctx) => {}
            }
            drop(slot);
        });
    }
    // ruling: M4c-Q5: stop accepting, drain for `drain`, then cut what is left.
    drop(listener);
    draining.cancel();
    tracker.close();
    let _ = tokio::time::timeout(ctx.cfg.drain, tracker.wait()).await;
    cut.cancel();
    tracker.wait().await;
}

fn closed_report<R>(peer: Option<SocketAddr>, closed: Closed, routed_after: Duration) -> Report<R> {
    Report {
        peer,
        route: None,
        closed: Some(closed),
        routed_after,
    }
}

/// Routes one connection under the deadline from `start` (accept), runs its handler, then reports.
async fn conn<S, R, H, F>(
    stream: S,
    peer: SocketAddr,
    start: Instant,
    draining: CancellationToken,
    ctx: &Ctx<R, H, F>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    R: Copy + Debug + Send + Sync + 'static,
    H: Handler<R>,
    F: Fn(Report<R>),
{
    // `timeout`, not `timeout_at`: it cannot overflow on a huge configured timeout.
    let left = ctx.cfg.handshake_timeout.saturating_sub(start.elapsed());
    // The handshake and the inner byte run inside `route`, so this one deadline covers them.
    let routed = tokio::time::timeout(left, route(stream, ctx))
        .await
        .unwrap_or(Err(Closed::Timeout));
    let routed_after = start.elapsed();
    match routed {
        Ok((route, io, tls)) => {
            ctx.handler
                .handle(Conn {
                    route,
                    io,
                    peer,
                    tls,
                    draining,
                })
                .await;
            (ctx.report)(Report {
                peer: Some(peer),
                route: Some(route),
                closed: None,
                routed_after,
            });
        }
        Err(closed) => (ctx.report)(closed_report(Some(peer), closed, routed_after)),
    }
}

/// Reads the first byte and picks the route (`rpc.md` §8.1), through TLS when the byte says so.
async fn route<S, R, H, F>(mut stream: S, ctx: &Ctx<R, H, F>) -> Result<Routed<R>, Closed>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    R: Copy + Debug + Send + Sync + 'static,
{
    let (table, tls) = (&*ctx.table, ctx.tls.as_ref());
    let b = first_byte(&mut stream).await?;
    if table.is_native_tls(b) {
        return tls::native(stream, b, tls, table).await;
    }
    match table.outer(b) {
        None => Err(Closed::Unknown(b)),
        // Checked before `require_tls`, so a refused byte keeps its reason (M6 follow-up).
        Some(Action::Refuse(reason)) => Err(Closed::Refused(reason)),
        Some(Action::Tls) => tls::upgrade(stream, b, tls, table).await,
        Some(Action::Serve(_)) if ctx.cfg.require_tls && !table.plain_allowed(b) => {
            Err(Closed::PlainRefused(b))
        }
        Some(Action::Serve(r)) => Ok((r, Box::new(stream), None)),
    }
}

/// Reads one type byte.
pub(crate) async fn first_byte<S: AsyncRead + Unpin>(stream: &mut S) -> Result<u8, Closed> {
    let mut first = [0u8];
    match stream.read(&mut first).await {
        Ok(0) => Err(Closed::Eof),
        Ok(_) => {
            let [b] = first;
            Ok(b)
        }
        Err(e) => Err(Closed::Io(e.kind())),
    }
}

/// Open connections, in all (but for [`ListenerConfig::uncounted`]) and per IP address.
#[derive(Default)]
struct Counts {
    total: usize,
    per_ip: HashMap<IpAddr, usize>,
}

/// The open-connection counts, for the caps.
#[derive(Default)]
struct Open(Arc<Mutex<Counts>>);

/// One counted connection; dropping it frees the slot.
struct Slot {
    counts: Arc<Mutex<Counts>>,
    ip: IpAddr,
    /// Whether it is in `total`, as decided when it was taken.
    counted: bool,
}

impl Open {
    /// A slot for `ip`, or the reason it is refused under `(per_ip, total)` caps; the total holds
    /// only for a `counted` one.
    fn take(
        &self,
        ip: IpAddr,
        counted: bool,
        caps: (Option<NonZeroUsize>, Option<NonZeroUsize>),
    ) -> Result<Slot, Closed> {
        let (per_ip, total) = caps;
        let mut c = lock(&self.0);
        if counted && total.is_some_and(|cap| c.total >= cap.get()) {
            return Err(Closed::AtCapacity);
        }
        let n = c.per_ip.entry(ip).or_insert(0);
        if per_ip.is_some_and(|cap| *n >= cap.get()) {
            return Err(Closed::TooManyConns);
        }
        *n += 1;
        c.total += usize::from(counted);
        Ok(Slot {
            counts: Arc::clone(&self.0),
            ip,
            counted,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut c = lock(&self.counts);
        c.total -= usize::from(self.counted);
        if let Some(n) = c.per_ip.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                c.per_ip.remove(&self.ip);
            }
        }
    }
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
