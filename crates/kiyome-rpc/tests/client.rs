//! The msgpack-RPC client against the server (`serve_session`) behind the listener (`serve`), on
//! turmoil (unsu `docs/protocol/rpc.md` §1 to §3).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only crate

mod support;

use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use kiyome_rpc::net::TurmoilNet;
use kiyome_rpc::{
    BoxIo, CallError, ClientTls, Conn, ErrorReply, Handler, NoAlpn, Pool, PoolConfig, Preamble,
    ReadError, Reply, RequestHeader, ResponseHeader, Router, SessionConfig, StreamByte,
    ValueReader, dial, serve, serve_session,
};
use rustls::pki_types::ServerName;
use support::{NATIVE, PORT, Pki, R, SERVER_NAME, TICK, TLS, config, table, tls_config};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::{Instant, sleep};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use tokio_util::sync::CancellationToken;

const ADDR: &str = "server:9000";
/// Long enough for the server host to bind.
const START: Duration = Duration::from_millis(10);
/// `{"K": 7}`.
const BODY: [u8; 4] = [0x81, 0xa1, b'K', 0x07];

/// Echoes the body, except for a few test methods.
#[derive(Clone)]
struct TestRouter;

/// Set when a `Test.Guard` call starts, and when it is dropped.
// Statics, shared by every test in this binary: only `dropped_pool_call_cancels_the_router_call`
// calls `Test.Guard`, so no other test may use them.
static GUARD_STARTED: AtomicBool = AtomicBool::new(false);
static GUARD_DROPPED: AtomicBool = AtomicBool::new(false);

/// Sets [`GUARD_DROPPED`] when dropped.
struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        GUARD_DROPPED.store(true, Ordering::SeqCst);
    }
}

impl Router for TestRouter {
    async fn call(&self, method: String, body: Vec<u8>, _peer: SocketAddr) -> Reply {
        match method.as_str() {
            "PreparedQuery.Get" => Err("Query not found".into()),
            // A reply header of over 2 KiB.
            "Test.BigError" => Err("x".repeat(2 << 10).into()),
            "Test.Slow" => {
                sleep(Duration::from_secs(1)).await;
                Ok(body)
            }
            // rpc.md §9.2 kind 1: a FIN follows the error.
            "Test.End" => {
                sleep(Duration::from_secs(2)).await;
                Err(ErrorReply::end("ended"))
            }
            "Test.Hang" => std::future::pending().await,
            "Test.Guard" => {
                let _guard = Guard;
                GUARD_STARTED.store(true, Ordering::SeqCst);
                std::future::pending().await
            }
            _ => Ok(body),
        }
    }
}

/// What the server saw of one connection.
#[derive(Debug, Clone)]
struct Seen {
    route: R,
    tls: bool,
    alpn: Option<Vec<u8>>,
    /// yamux streams the client opened (SYN) and reset (RST), as frames arrived.
    syn: Vec<u32>,
    rst: Vec<u32>,
    /// Route B: every byte after the preamble.
    raw: Vec<u8>,
}

type Conns = Arc<Mutex<Vec<Seen>>>;

/// Route A serves msgpack-RPC over yamux under the given config, route B records the raw bytes.
#[derive(Clone)]
struct Rpc(Conns, SessionConfig);

/// The listener's largest value.
const MAX_VALUE: usize = 1 << 20;

fn session() -> SessionConfig {
    SessionConfig {
        max_value: MAX_VALUE,
        max_streams: 64,
        header_options: kiyome_codec::Options::consul(),
        ..SessionConfig::default()
    }
}

/// Records a connection; its index.
fn record(conns: &Conns, conn: &Conn<R>) -> usize {
    let mut c = conns.lock().unwrap();
    c.push(Seen {
        route: conn.route,
        tls: conn.tls.is_some(),
        alpn: conn.tls.as_ref().and_then(|t| t.alpn.clone()),
        syn: Vec::new(),
        rst: Vec::new(),
        raw: Vec::new(),
    });
    c.len() - 1
}

impl Handler<R> for Rpc {
    async fn handle(&self, mut conn: Conn<R>) {
        assert!(format!("{conn:?}").starts_with("Conn { route: "));
        let i = record(&self.0, &conn);
        if conn.route == R::B {
            let mut raw = Vec::new();
            let _ = conn.io.read_to_end(&mut raw).await;
            self.0.lock().unwrap()[i].raw = raw;
            return;
        }
        let io = Sniff::new(conn.io, &self.0, i);
        let _ = serve_session(Box::new(io), conn.peer, TestRouter, self.1.clone()).await;
    }
}

/// Reads the client's yamux frame headers as they pass (`rpc.md` §2: 12 bytes big-endian:
/// version, type, flags, stream ID, length; flags 1 SYN, 8 RST; a data frame's length is its
/// payload; stream 0 for session-level frames).
struct Sniff {
    io: BoxIo,
    conns: Conns,
    i: usize,
    head: Vec<u8>,
    skip: usize,
}

impl Sniff {
    fn new(io: BoxIo, conns: &Conns, i: usize) -> Self {
        Self {
            io,
            conns: Arc::clone(conns),
            i,
            head: Vec::new(),
            skip: 0,
        }
    }

    fn feed(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.skip > 0 {
                let n = self.skip.min(bytes.len());
                self.skip -= n;
                bytes = &bytes[n..];
                continue;
            }
            let n = (12 - self.head.len()).min(bytes.len());
            self.head.extend_from_slice(&bytes[..n]);
            bytes = &bytes[n..];
            if self.head.len() == 12 {
                let h = std::mem::take(&mut self.head);
                let flags = u16::from_be_bytes([h[2], h[3]]);
                let id = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
                let mut c = self.conns.lock().unwrap();
                // Stream 0 is the session itself (ping, go-away).
                if flags & 1 != 0 && id != 0 {
                    c[self.i].syn.push(id);
                }
                if flags & 8 != 0 {
                    c[self.i].rst.push(id);
                }
                if h[1] == 0 {
                    self.skip = u32::from_be_bytes([h[8], h[9], h[10], h[11]]) as usize;
                }
            }
        }
    }
}

impl AsyncRead for Sniff {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.io).poll_read(cx, buf);
        let new = buf.filled()[before..].to_vec();
        self.feed(&new);
        r
    }
}

impl AsyncWrite for Sniff {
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

/// Starts host `server` with the test table, TLS from `pki` if given; returns its record.
fn server(sim: &mut turmoil::Sim<'_>, pki: Option<&Pki>) -> Conns {
    let conns = Conns::default();
    server_with(sim, pki, Rpc(Arc::clone(&conns), session()));
    conns
}

fn server_with<H: Handler<R>>(sim: &mut turmoil::Sim<'_>, pki: Option<&Pki>, handler: H) {
    let cfg = pki.map_or_else(config, tls_config);
    sim.host("server", move || {
        let (handler, cfg) = (handler.clone(), cfg.clone());
        async move {
            let l = turmoil::net::TcpListener::bind(("0.0.0.0", PORT)).await?;
            let stop = CancellationToken::new();
            serve(TurmoilNet, l, Arc::new(table()), cfg, handler, |_| {}, stop).await;
            Ok(())
        }
    });
}

/// A yamux server that answers each call wrongly: `Test.Seq` with the next call's `Seq`,
/// `Test.Close` by closing the stream, `Test.Extra` with a reply and one byte more, `Test.Half`
/// with a header and the first 4 KiB of a 16 KiB body, then nothing, `Test.Late` with a reply and
/// 5 ms later one byte more, anything else with a
/// header that is not a map. Before it reads the request's body, it answers
/// - `Test.Early` as usual,
/// - `Test.EarlyHeader` with the reply's header; the reply's body comes after the request's,
/// - `Test.Refuse` with an error and a FIN, and reads no more,
/// - `Test.RefuseReset` with an error and a reset,
/// - `Test.Reset` with a reset,
/// - `Test.Stall` not at all, and reads no more.
#[derive(Clone)]
struct Liar(Conns);

impl Handler<R> for Liar {
    async fn handle(&self, conn: Conn<R>) {
        let i = record(&self.0, &conn);
        let mut mux = yamux::Connection::new(
            Sniff::new(conn.io, &self.0, i).compat(),
            yamux::Config::default(),
            yamux::Mode::Server,
        );
        let mut streams = tokio::task::JoinSet::new();
        // Polling for streams also moves the spawned streams' frames.
        while let Some(Ok(stream)) = poll_fn(|cx| mux.poll_next_inbound(cx)).await {
            streams.spawn(lie(stream));
        }
    }
}

async fn lie(stream: yamux::Stream) {
    let mut r = ValueReader::new(stream.compat(), 1 << 20);
    while let Ok(Some(head)) = r.next().await {
        let head: RequestHeader = kiyome_codec::from_slice(&head).unwrap();
        let error_head = |seq, error: &str| {
            kiyome_codec::to_vec(&ResponseHeader {
                error: error.to_owned(),
                seq,
                service_method: head.service_method.clone(),
            })
            .unwrap()
        };
        let reply_head = |seq| error_head(seq, "");
        let early = match head.service_method.as_str() {
            "Test.Early" => [reply_head(head.seq), vec![0x80]].concat(),
            "Test.EarlyHeader" => reply_head(head.seq),
            "Test.Refuse" | "Test.RefuseReset" => {
                [error_head(head.seq, "refused"), vec![0x80]].concat()
            }
            _ => Vec::new(),
        };
        r.get_mut().write_all(&early).await.unwrap();
        r.get_mut().flush().await.unwrap();
        match head.service_method.as_str() {
            "Test.Refuse" => break,
            "Test.RefuseReset" | "Test.Reset" => return,
            "Test.Stall" => std::future::pending().await,
            _ => {}
        }
        // The client may reset the stream once it has its answer.
        let Ok(Some(_)) = r.next().await else { return };
        let mut reply = match head.service_method.as_str() {
            "Test.Seq" => reply_head(head.seq + 1),
            "Test.Close" => break,
            "Test.Early" => continue,
            "Test.EarlyHeader" => Vec::new(),
            "Test.Late" => reply_head(head.seq),
            "Test.Extra" => {
                let mut r = reply_head(head.seq);
                r.push(0x80);
                r
            }
            "Test.Half" => {
                let mut r = reply_head(head.seq);
                r.extend_from_slice(&[0xc6, 0, 0, 0x40, 0]);
                r.resize(r.len() + (4 << 10), b'x');
                r
            }
            _ => vec![0x01],
        };
        reply.push(0x80);
        let io = r.get_mut();
        io.write_all(&reply).await.unwrap();
        io.flush().await.unwrap();
        if head.service_method == "Test.Half" {
            std::future::pending::<()>().await;
        }
        if head.service_method == "Test.Late" {
            sleep(5 * TICK).await;
            io.write_all(&[0x80]).await.unwrap();
            io.flush().await.unwrap();
        }
    }
    let _ = r.get_mut().shutdown().await;
}

fn sorted(ids: &[u32]) -> Vec<u32> {
    let mut ids = ids.to_vec();
    ids.sort_unstable();
    ids
}

fn seen(conns: &Conns) -> Vec<Seen> {
    conns.lock().unwrap().clone()
}

/// A fixed one-tick latency, so a close reaches the client before its next call.
fn sim<'a>() -> turmoil::Sim<'a> {
    turmoil::Builder::new()
        .simulation_duration(Duration::from_secs(60))
        .tick_duration(TICK)
        .min_message_latency(TICK)
        .max_message_latency(TICK)
        .build()
}

/// Plain `0x04`: route A.
fn plain() -> Preamble {
    Preamble {
        tls: None,
        byte: 0x04,
    }
}

/// The TLS upgrade byte, then `inner`.
fn upgrade(pki: &Pki, inner: u8) -> Preamble {
    Preamble {
        tls: Some(ClientTls {
            byte: Some(TLS),
            config: pki.client(pki, &[]),
            server_name: ServerName::try_from(SERVER_NAME).unwrap(),
        }),
        byte: inner,
    }
}

/// Native TLS offering `alpn`; the type byte is not written.
fn native(pki: &Pki, alpn: &str) -> Preamble {
    Preamble {
        tls: Some(ClientTls {
            byte: None,
            config: pki.client(pki, &[alpn]),
            server_name: ServerName::try_from(SERVER_NAME).unwrap(),
        }),
        byte: NATIVE,
    }
}

fn cfg(preamble: Preamble) -> PoolConfig {
    PoolConfig {
        max_value: 1 << 20,
        max_streams: 16,
        connect_timeout: Duration::from_secs(1),
        call_timeout: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(30),
        header_options: kiyome_codec::Options::consul(),
        ..PoolConfig::new(preamble)
    }
}

// req: WIRE-004
#[test]
fn pool_config_new_has_the_defaults() {
    let c = PoolConfig::new(plain());
    assert_eq!(
        (
            c.max_value,
            c.max_streams,
            c.connect_timeout,
            c.call_timeout,
            c.idle_timeout
        ),
        (
            4 << 20,
            256,
            Duration::from_secs(5),
            Duration::from_secs(30),
            Duration::from_secs(60)
        )
    );
    assert_eq!(c.header_options, kiyome_codec::Options::default());
    assert!(c.reply_budget.is_none());
    assert!(c.stream_byte.is_none());
    // ruling: M4c-Q106: the server's default request header limit.
    assert_eq!(c.max_header, 64 << 10);
    let pool = format!("{:?}", Pool::new(TurmoilNet, c));
    assert!(pool.contains("addresses: 0"), "{pool}");
}

/// Runs `client` against a plain server and returns what the server saw.
fn run_plain<F>(client: impl FnOnce() -> F + 'static) -> Vec<Seen>
where
    F: Future<Output = ()> + 'static,
{
    let conns = Conns::default();
    run_against(Rpc(Arc::clone(&conns), session()), client);
    seen(&conns)
}

/// Runs `client` against a plain server with `handler`.
fn run_against<F>(handler: impl Handler<R>, client: impl FnOnce() -> F + 'static)
where
    F: Future<Output = ()> + 'static,
{
    let mut sim = sim();
    server_with(&mut sim, None, handler);
    sim.client("client", async move {
        sleep(START).await;
        client().await;
        Ok(())
    });
    sim.run().unwrap();
}

// req: WIRE-004
#[test]
fn call_round_trips() {
    let conns = run_plain(|| async {
        let pool = Pool::new(TurmoilNet, cfg(plain()));
        assert_eq!(pool.call(ADDR, "Test.Echo", &BODY).await.unwrap(), BODY);
        assert_eq!(pool.call(ADDR, "Test.Echo", &[0x80]).await.unwrap(), [0x80]);
    });
    assert_eq!(conns.len(), 1);
    assert_eq!(conns[0].route, R::A);
}

// req: WIRE-004
#[test]
fn remote_error_is_call_error_remote() {
    let conns = run_plain(|| async {
        let pool = Pool::new(TurmoilNet, cfg(plain()));
        match pool.call(ADDR, "PreparedQuery.Get", &BODY).await {
            Err(CallError::Remote(text)) => assert_eq!(text, "Query not found"),
            other => panic!("{other:?}"),
        }
        // rpc.md §3.1: the stream stays open and carries the next call.
        assert_eq!(pool.call(ADDR, "Test.Echo", &BODY).await.unwrap(), BODY);
    });
    assert_eq!(conns[0].syn, [1]);
}

// req: WIRE-004
#[test]
fn client_writes_plain_and_tls_preambles() {
    let pki = Pki::new();
    let mut sim = sim();
    let conns = server(&mut sim, Some(&pki));
    let pools = [plain(), upgrade(&pki, 0x04), native(&pki, "test/a")];
    sim.client("client", async move {
        sleep(START).await;
        for p in pools {
            let pool = Pool::new(TurmoilNet, cfg(p));
            assert_eq!(pool.call(ADDR, "Test.Echo", &BODY).await.unwrap(), BODY);
        }
        Ok(())
    });
    sim.run().unwrap();
    let got: Vec<_> = seen(&conns)
        .into_iter()
        .map(|s| (s.route, s.tls, s.alpn))
        .collect();
    assert_eq!(
        got,
        [
            (R::A, false, None),
            (R::A, true, None),
            (R::A, true, Some(b"test/a".to_vec()))
        ]
    );
}

// req: WIRE-004
#[test]
fn sequential_calls_reuse_one_stream() {
    let conns = run_plain(|| async {
        let pool = Pool::new(TurmoilNet, cfg(plain()));
        for _ in 0..3 {
            assert_eq!(pool.call(ADDR, "Test.Echo", &BODY).await.unwrap(), BODY);
        }
    });
    assert_eq!(conns.len(), 1);
    assert_eq!(conns[0].syn, [1]);
}

// req: WIRE-004
#[test]
fn pool_writes_the_stream_byte_once_per_stream() {
    let mut sim = sim();
    let conns = Conns::default();
    let required = SessionConfig {
        stream_byte: StreamByte::Required(0x01),
        ..session()
    };
    server_with(&mut sim, None, Rpc(Arc::clone(&conns), required));
    sim.client("client", async move {
        sleep(START).await;
        let typed = || PoolConfig {
            stream_byte: Some(0x01),
            ..cfg(plain())
        };
        // A missing byte, or one more, would close the stream with no reply.
        let pool = Pool::new(TurmoilNet, typed());
        for _ in 0..5 {
            assert_eq!(pool.call(ADDR, "Test.Echo", &BODY).await.unwrap(), BODY);
        }
        // A second session, so both concurrent calls open a stream.
        let pool = Pool::new(TurmoilNet, typed());
        let (a, b) = tokio::join!(
            pool.call(ADDR, "Test.Slow", &BODY),
            pool.call(ADDR, "Test.Slow", &[0x80])
        );
        assert_eq!((a.unwrap(), b.unwrap()), (BODY.to_vec(), vec![0x80]));
        Ok(())
    });
    sim.run().unwrap();
    let conns = seen(&conns);
    assert_eq!(conns.len(), 2);
    assert_eq!(conns[0].syn, [1], "the five calls share one stream");
    assert_eq!(sorted(&conns[1].syn), [1, 3]);
    assert!(conns.iter().all(|c| c.rst.is_empty()), "{conns:?}");
}

// req: WIRE-004
#[test]
fn concurrent_calls_use_separate_streams() {
    let conns = run_plain(|| async {
        let pool = Pool::new(TurmoilNet, cfg(plain()));
        let start = Instant::now();
        let (a, b) = tokio::join!(
            pool.call(ADDR, "Test.Slow", &BODY),
            pool.call(ADDR, "Test.Slow", &[0x80])
        );
        assert_eq!((a.unwrap(), b.unwrap()), (BODY.to_vec(), vec![0x80]));
        // Both slept their second at once.
        assert!(start.elapsed() < Duration::from_millis(1500));
        // Both streams are idle now; the next call reuses one.
        assert_eq!(pool.call(ADDR, "Test.Echo", &BODY).await.unwrap(), BODY);
    });
    assert_eq!(conns.len(), 1);
    assert_eq!(sorted(&conns[0].syn), [1, 3]);
}

// req: WIRE-004
#[test]
fn timed_out_call_discards_its_stream() {
    let conns = run_plain(|| async {
        let pool = Pool::new(
            TurmoilNet,
            PoolConfig {
                call_timeout: Duration::from_secs(2),
                ..cfg(plain())
            },
        );
        // The slow call's reply arrives while the other call waits, so the session is alive.
        let (hang, slow) = tokio::join!(
            pool.call(ADDR, "Test.Hang", &BODY),
            pool.call(ADDR, "Test.Slow", &BODY)
        );
        assert!(matches!(hang, Err(CallError::Timeout)), "{hang:?}");
        assert_eq!(slow.unwrap(), BODY);
        // The next calls run on the slow call's stream, never on the timed-out one.
        for _ in 0..2 {
            assert_eq!(pool.call(ADDR, "Test.Echo", &BODY).await.unwrap(), BODY);
        }
        sleep(START).await;
    });
    assert_eq!(conns.len(), 1, "the session stays");
    assert_eq!(sorted(&conns[0].syn), [1, 3]);
    // Which stream the hanging call got depends on scheduling; it is the one reset.
    assert_eq!(conns[0].rst.len(), 1, "the timed-out stream is reset");
}

// req: WIRE-004, ARC-6
#[test]
fn dropped_pool_call_cancels_the_router_call() {
    run_plain(|| async {
        let pool = Pool::new(TurmoilNet, cfg(plain()));
        let started = async {
            while !GUARD_STARTED.load(Ordering::SeqCst) {
                sleep(TICK).await;
            }
        };
        tokio::select! {
            r = pool.call(ADDR, "Test.Guard", &BODY) => panic!("{r:?}"),
            () = started => {}
        }
        // ruling: M4c-Q89: the dropped call's stream is reset, and the server drops the call.
        sleep(10 * TICK).await;
        assert!(
            GUARD_DROPPED.load(Ordering::SeqCst),
            "the router call is dropped"
        );
    });
}

// req: WIRE-004
#[test]
fn dead_session_is_redialed() {
    let mut sim = sim();
    let conns = server(&mut sim, None);
    let phase = Arc::new(AtomicUsize::new(0));
    let p = Arc::clone(&phase);
    sim.client("client", async move {
        sleep(START).await;
        let pool = Pool::new(TurmoilNet, cfg(plain()));
        assert_eq!(pool.call(ADDR, "Test.Echo", &BODY).await.unwrap(), BODY);
        p.store(1, Ordering::SeqCst);
        while p.load(Ordering::SeqCst) != 2 {
            sleep(TICK).await;
        }
        sleep(START).await;
        assert_eq!(pool.call(ADDR, "Test.Echo", &BODY).await.unwrap(), BODY);
        Ok(())
    });
    while phase.load(Ordering::SeqCst) != 1 {
        sim.step().unwrap();
    }
    sim.bounce("server");
    phase.store(2, Ordering::SeqCst);
    sim.run().unwrap();
    assert_eq!(seen(&conns).len(), 2);
}

// req: WIRE-004
#[test]
fn partitioned_server_times_out_and_recovers() {
    let conns = run_plain(|| async {
        let pool = Pool::new(
            TurmoilNet,
            PoolConfig {
                call_timeout: Duration::from_secs(1),
                ..cfg(plain())
            },
        );
        assert_eq!(pool.call(ADDR, "Test.Echo", &BODY).await.unwrap(), BODY);
        turmoil::partition("client", "server");
        let cut = pool.call(ADDR, "Test.Echo", &BODY).await;
        assert!(matches!(cut, Err(CallError::Timeout)), "{cut:?}");
        turmoil::repair("client", "server");
        // Nothing arrived on the session during the timed-out call: it was closed, and this
        // call dials a new one.
        assert_eq!(pool.call(ADDR, "Test.Echo", &BODY).await.unwrap(), BODY);
    });
    assert_eq!(conns.len(), 2);
}

// req: WIRE-004
#[test]
fn raw_dial_writes_only_the_preamble() {
    let pki = Pki::new();
    let mut sim = sim();
    let conns = server(&mut sim, Some(&pki));
    let preambles = [
        Preamble {
            tls: None,
            byte: 0x07,
        },
        upgrade(&pki, 0x05),
        native(&pki, "test/b"),
    ];
    sim.client("client", async move {
        sleep(START).await;
        for p in &preambles {
            let mut io = dial(&TurmoilNet, ADDR, p, Duration::from_secs(1))
                .await
                .unwrap();
            io.write_all(b"raw").await.unwrap();
            io.shutdown().await.unwrap();
            let _ = io.read_to_end(&mut Vec::new()).await;
        }
        // A dial that gets no answer ends at its timeout.
        turmoil::hold("client", "server");
        let start = Instant::now();
        let held = dial(&TurmoilNet, ADDR, &preambles[0], Duration::from_secs(1)).await;
        assert_eq!(held.err().map(|e| e.kind()), Some(io::ErrorKind::TimedOut));
        assert!(start.elapsed() <= Duration::from_secs(1) + TICK);
        Ok(())
    });
    sim.run().unwrap();
    let got: Vec<_> = seen(&conns)
        .into_iter()
        .map(|s| (s.route, s.tls, s.raw))
        .collect();
    assert_eq!(
        got,
        [
            (R::B, false, b"raw".to_vec()),
            (R::B, true, b"raw".to_vec()),
            (R::B, true, b"raw".to_vec())
        ]
    );
}

// req: WIRE-004
#[test]
fn idle_session_is_closed_and_redialed() {
    let conns = run_plain(|| async {
        let pool = Pool::new(
            TurmoilNet,
            PoolConfig {
                idle_timeout: Duration::from_secs(1),
                ..cfg(plain())
            },
        );
        assert_eq!(pool.call(ADDR, "Test.Echo", &BODY).await.unwrap(), BODY);
        // Busy for longer than the idle timeout: the session stays.
        assert_eq!(pool.call(ADDR, "Test.Slow", &BODY).await.unwrap(), BODY);
        sleep(Duration::from_millis(500)).await;
        assert_eq!(pool.call(ADDR, "Test.Slow", &BODY).await.unwrap(), BODY);
        sleep(Duration::from_secs(2)).await;
        assert_eq!(pool.call(ADDR, "Test.Echo", &BODY).await.unwrap(), BODY);
    });
    assert_eq!(conns.len(), 2);
}

// req: WIRE-004
#[test]
fn oversized_reply_is_a_protocol_error() {
    let conns = run_plain(|| async {
        let pool = Pool::new(
            TurmoilNet,
            PoolConfig {
                max_value: 64,
                ..cfg(plain())
            },
        );
        let mut big = vec![0xda, 0, 100];
        big.resize(103, b'x');
        match pool.call(ADDR, "Test.Echo", &big).await {
            Err(e @ CallError::Read(ReadError::TooLarge { limit: 64 })) => {
                assert_eq!(
                    e.to_string(),
                    "RPC reply: msgpack value larger than 64 bytes"
                );
            }
            other => panic!("{other:?}"),
        }
        // The stream is out of step and is dropped; the next call opens another.
        assert_eq!(pool.call(ADDR, "Test.Echo", &BODY).await.unwrap(), BODY);
        sleep(START).await;
    });
    assert_eq!(conns[0].syn, [1, 3]);
    assert_eq!(conns[0].rst, [1]);
}

// req: WIRE-004
#[test]
fn bad_replies_are_protocol_errors() {
    let mut sim = sim();
    server_with(&mut sim, None, Liar(Conns::default()));
    sim.client("client", async move {
        sleep(START).await;
        let pool = Pool::new(TurmoilNet, cfg(plain()));
        match pool.call(ADDR, "Test.Seq", &BODY).await {
            Err(e @ CallError::Seq { sent: 1, got: 2 }) => {
                assert_eq!(e.to_string(), "reply Seq 2 to call Seq 1");
            }
            other => panic!("{other:?}"),
        }
        let head = pool.call(ADDR, "Test.Head", &BODY).await;
        assert!(matches!(head, Err(CallError::Header(_))), "{head:?}");
        match pool.call(ADDR, "Test.Close", &BODY).await {
            Err(CallError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof),
            other => panic!("{other:?}"),
        }
        Ok(())
    });
    sim.run().unwrap();
}

// req: WIRE-004
// A server that negotiates no ALPN name on native TLS: dial must not hand out a stream whose
// route the server cannot know.
#[test]
fn native_tls_without_negotiated_alpn_fails() {
    let pki = Pki::new();
    let mut sim = sim();
    let server = pki.server(); // offers no ALPN name
    sim.host("server", move || {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&server));
        async move {
            let l = turmoil::net::TcpListener::bind(("0.0.0.0", PORT)).await?;
            loop {
                let (s, _) = l.accept().await?;
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut s) = acceptor.accept(s).await {
                        let _ = s.read_u8().await;
                    }
                });
            }
        }
    });
    sim.client("client", async move {
        sleep(START).await;
        let p = native(&pki, "test/a");
        let Err(err) = dial(&TurmoilNet, ADDR, &p, Duration::from_secs(1)).await else {
            panic!("dial succeeded without ALPN");
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let inner = err.into_inner().unwrap();
        assert!(inner.is::<NoAlpn>(), "{inner:?}");
        Ok(())
    });
    sim.run().unwrap();
}

/// The reply budget of the budget tests.
const REPLY_BUDGET: usize = 64 << 10;

/// A msgpack bin 32 value of exactly `len` bytes, header included.
fn bin(len: usize) -> Vec<u8> {
    let mut v = vec![0xc6];
    v.extend_from_slice(&u32::try_from(len - 5).unwrap().to_be_bytes());
    v.resize(len, b'x');
    v
}

/// A pool over a plain server whose replies are charged to `budget`.
fn budget_pool(budget: &Arc<tokio::sync::Semaphore>) -> Pool<TurmoilNet> {
    Pool::new(
        TurmoilNet,
        PoolConfig {
            reply_budget: Some(Arc::clone(budget)),
            ..cfg(plain())
        },
    )
}

// req: WIRE-004, ARC-6
#[test]
fn reply_over_the_budget_fails_the_call() {
    let conns = run_plain(|| async {
        let budget = Arc::new(tokio::sync::Semaphore::new(REPLY_BUDGET));
        let pool = budget_pool(&budget);
        match pool.call(ADDR, "Test.Echo", &bin(100 << 10)).await {
            Err(e @ CallError::Read(ReadError::OverBudget)) => {
                assert_eq!(e.to_string(), "RPC reply: buffer budget exhausted");
            }
            other => panic!("{other:?}"),
        }
        let small = bin(1 << 10);
        assert_eq!(pool.call(ADDR, "Test.Echo", &small).await.unwrap(), small);
        assert_eq!(budget.available_permits(), REPLY_BUDGET);
        sleep(START).await;
    });
    // The stream is reset; the session is kept.
    assert_eq!(conns.len(), 1);
    assert_eq!(conns[0].syn, [1, 3]);
    assert_eq!(conns[0].rst, [1]);
}

// req: WIRE-004, ARC-6
#[test]
fn held_reply_keeps_its_charge_until_dropped() {
    run_plain(|| async {
        let budget = Arc::new(tokio::sync::Semaphore::new(REPLY_BUDGET));
        let pool = budget_pool(&budget);
        let body = bin(24 << 10);
        let held = pool.call_held(ADDR, "Test.Echo", &body).await.unwrap();
        assert_eq!((&*held, held.charged()), (&body[..], 24 << 10));
        assert_eq!(budget.available_permits(), 40 << 10);
        assert_eq!(held.into_vec(), body);
        assert_eq!(budget.available_permits(), REPLY_BUDGET);
        // Without a budget nothing is charged.
        let pool = Pool::new(TurmoilNet, cfg(plain()));
        let held = pool.call_held(ADDR, "Test.Echo", &BODY).await.unwrap();
        assert_eq!((&*held, held.charged()), (&BODY[..], 0));
        // An error reply holds nothing either.
        let pool = budget_pool(&budget);
        assert!(matches!(
            pool.call_held(ADDR, "PreparedQuery.Get", &BODY).await,
            Err(CallError::Remote(_))
        ));
        assert_eq!(budget.available_permits(), REPLY_BUDGET);
    });
}

// req: WIRE-004, ARC-6
#[test]
fn held_reply_into_charged_keeps_the_charge() {
    run_plain(|| async {
        let budget = Arc::new(tokio::sync::Semaphore::new(REPLY_BUDGET));
        let pool = budget_pool(&budget);
        let body = bin(24 << 10);
        let held = pool.call_held(ADDR, "Test.Echo", &body).await.unwrap();
        let charged = held.into_charged();
        assert_eq!((&*charged, charged.charged()), (&body[..], 24 << 10));
        assert_eq!(budget.available_permits(), 40 << 10);
        drop(charged);
        assert_eq!(budget.available_permits(), REPLY_BUDGET);
    });
}

// req: WIRE-004, ARC-6
#[test]
fn idle_streams_hold_no_reply_charge() {
    let conns = run_plain(|| async {
        let budget = Arc::new(tokio::sync::Semaphore::new(REPLY_BUDGET));
        let pool = budget_pool(&budget);
        for _ in 0..5 {
            assert_eq!(pool.call(ADDR, "Test.Echo", &BODY).await.unwrap(), BODY);
        }
        assert_eq!(budget.available_permits(), REPLY_BUDGET);
    });
    assert_eq!(conns[0].syn, [1]);
}

// req: WIRE-004, ARC-6
#[test]
fn dropped_held_reply_releases_its_charge() {
    run_plain(|| async {
        let budget = Arc::new(tokio::sync::Semaphore::new(REPLY_BUDGET));
        let pool = budget_pool(&budget);
        let held = pool
            .call_held(ADDR, "Test.Echo", &bin(24 << 10))
            .await
            .unwrap();
        assert_eq!(budget.available_permits(), 40 << 10);
        assert_eq!(
            format!("{held:?}"),
            "HeldReply { len: 24576, charged: 24576, .. }"
        );
        drop(held);
        assert_eq!(budget.available_permits(), REPLY_BUDGET);
    });
}

// req: WIRE-004, ARC-6
#[test]
fn a_call_notes_whether_its_request_went_out() {
    let conns = run_plain(|| async {
        let pool = Pool::new(
            TurmoilNet,
            PoolConfig {
                max_streams: 1,
                connect_timeout: Duration::from_secs(2),
                call_timeout: Duration::from_secs(2),
                ..cfg(plain())
            },
        );
        // Whether it was sent, and the result, if it came within 1 s.
        let call = async |addr, method| {
            let sent = AtomicBool::new(false);
            let reply = pool.call_noting_sent(addr, method, &BODY, &sent);
            let reply = tokio::time::timeout(Duration::from_secs(1), reply).await;
            (sent.into_inner(), reply.map(|r| r.map(|r| r.to_vec())))
        };
        let refused = call("server:1", "Test.Echo").await;
        assert!(matches!(refused, (false, Ok(Err(CallError::Io(_))))));
        turmoil::hold("client", "server");
        // Dropped while it dials.
        let held = call(ADDR, "Test.Echo").await;
        assert!(matches!(held, (false, Err(_))), "{held:?}");
        turmoil::release("client", "server");
        let echo = call(ADDR, "Test.Echo").await;
        assert!(matches!(echo, (true, Ok(Ok(body))) if body == BODY));
        let error = call(ADDR, "PreparedQuery.Get").await;
        assert!(matches!(error, (true, Ok(Err(CallError::Remote(_))))));
        // The only stream is taken: the second one waits for it, until it is dropped.
        let (hang, waits) = tokio::join!(call(ADDR, "Test.Hang"), async {
            sleep(TICK).await;
            let sent = AtomicBool::new(false);
            let waits = pool.call_noting_sent(ADDR, "Test.Echo", &BODY, &sent);
            assert!(tokio::time::timeout(100 * TICK, waits).await.is_err());
            sent.into_inner()
        });
        assert!(matches!(hang, (true, Err(_))));
        assert!(!waits);
    });
    // One stream for all that went out.
    assert_eq!(conns.iter().map(|c| c.syn.len()).sum::<usize>(), 1);
}

/// Runs `client` against the [`Liar`] server and returns what the server saw.
fn run_liar<F>(client: impl FnOnce() -> F + 'static) -> Vec<Seen>
where
    F: Future<Output = ()> + 'static,
{
    let conns = Conns::default();
    run_against(Liar(Arc::clone(&conns)), client);
    seen(&conns)
}

// req: WIRE-004, ARC-6
#[test]
fn half_read_reply_releases_its_charge_on_timeout_or_drop() {
    run_liar(|| async {
        let budget = Arc::new(tokio::sync::Semaphore::new(REPLY_BUDGET));
        let pool = Pool::new(
            TurmoilNet,
            PoolConfig {
                reply_budget: Some(Arc::clone(&budget)),
                call_timeout: Duration::from_secs(1),
                ..cfg(plain())
            },
        );
        let timed_out = pool.call_held(ADDR, "Test.Half", &BODY).await;
        assert!(
            matches!(timed_out, Err(CallError::Timeout)),
            "{timed_out:?}"
        );
        assert_eq!(budget.available_permits(), REPLY_BUDGET);
        let mut call = Box::pin(pool.call_held(ADDR, "Test.Half", &BODY));
        tokio::select! {
            r = &mut call => panic!("{r:?}"),
            () = sleep(Duration::from_millis(500)) => {}
        }
        assert!(
            budget.available_permits() < REPLY_BUDGET,
            "the half reply is charged"
        );
        drop(call);
        assert_eq!(budget.available_permits(), REPLY_BUDGET);
    });
}

// req: WIRE-004, ARC-6
#[test]
fn reply_header_over_the_limit_fails_the_call() {
    let conns = run_plain(|| async {
        let pool = Pool::new(
            TurmoilNet,
            PoolConfig {
                max_header: 1 << 10,
                ..cfg(plain())
            },
        );
        let big = pool.call(ADDR, "Test.BigError", &BODY).await;
        assert!(
            matches!(
                big,
                Err(CallError::Read(ReadError::TooLarge { limit: 1024 }))
            ),
            "{big:?}"
        );
        assert_eq!(pool.call(ADDR, "Test.Echo", &BODY).await.unwrap(), BODY);
        sleep(START).await;
    });
    // ruling: M4c-Q106: the stream is reset; the session is kept.
    assert_eq!(conns.len(), 1);
    assert_eq!(conns[0].syn, [1, 3]);
    assert_eq!(conns[0].rst, [1]);
}

// req: WIRE-004, ARC-6
#[test]
fn stream_with_bytes_past_its_reply_is_not_reused() {
    run_liar(|| async {
        let budget = Arc::new(tokio::sync::Semaphore::new(REPLY_BUDGET));
        let pool = budget_pool(&budget);
        // ruling: M4c-Q106: reused, the second call would read the extra byte as its header.
        for _ in 0..2 {
            assert_eq!(pool.call(ADDR, "Test.Extra", &BODY).await.unwrap(), [0x80]);
            assert_eq!(budget.available_permits(), REPLY_BUDGET);
        }
    });
}

// req: WIRE-004, ARC-6
#[test]
fn stream_with_bytes_past_its_reply_is_not_reused_without_a_budget() {
    run_liar(|| async {
        let pool = Pool::new(TurmoilNet, cfg(plain()));
        // ruling: M4c-Q106: the stream is reset, so the next call succeeds on a new one.
        for _ in 0..2 {
            assert_eq!(pool.call(ADDR, "Test.Extra", &BODY).await.unwrap(), [0x80]);
        }
    });
}

// req: WIRE-004, ARC-6
#[test]
fn timed_out_call_releases_the_reply_budget_with_its_session() {
    run_plain(|| async {
        let budget = Arc::new(tokio::sync::Semaphore::new(REPLY_BUDGET));
        let pool = Pool::new(
            TurmoilNet,
            PoolConfig {
                reply_budget: Some(Arc::clone(&budget)),
                call_timeout: Duration::from_secs(1),
                ..cfg(plain())
            },
        );
        assert_eq!(pool.call(ADDR, "Test.Echo", &BODY).await.unwrap(), BODY);
        // ruling: M4c-Q106: a silent timeout kills the session; its idle streams are dropped.
        turmoil::partition("client", "server");
        let cut = pool.call(ADDR, "Test.Echo", &BODY).await;
        assert!(matches!(cut, Err(CallError::Timeout)), "{cut:?}");
        assert_eq!(budget.available_permits(), REPLY_BUDGET);
        turmoil::repair("client", "server");
    });
}

/// Runs a call within the time of a few round trips, long before its timeout.
async fn at_once<T>(call: impl Future<Output = T>) -> T {
    let start = Instant::now();
    let reply = call.await;
    assert!(start.elapsed() < 20 * TICK, "{:?}", start.elapsed());
    reply
}

// rpc.md §9.2: a refusal ends with a FIN, and the server reads no further, so the client's
// window never opens again (ruling: M4d-Q115).
// req: WIRE-004, ARC-6
#[test]
fn a_refused_large_request_fails_at_once() {
    let all = 2 * (MAX_VALUE + (8 << 10));
    let budget = Arc::new(tokio::sync::Semaphore::new(all));
    let shared = SessionConfig {
        budget: Some(Arc::clone(&budget)),
        ..session()
    };
    let conns = Conns::default();
    run_against(Rpc(Arc::clone(&conns), shared), move || async move {
        let pool = Pool::new(TurmoilNet, cfg(plain()));
        // One byte over the listener's largest value; then a value it takes, but whose budget is
        // used up but for 64 KiB.
        for (len, left) in [(MAX_VALUE + 1, all), (MAX_VALUE, 64 << 10)] {
            let used = u32::try_from(all - left).unwrap();
            let _used = budget.try_acquire_many(used).unwrap();
            match at_once(pool.call(ADDR, "Test.Echo", &bin(len))).await {
                Err(CallError::Io(e)) => {
                    assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof, "{e}");
                    assert_eq!(e.to_string(), "stream closed before the reply");
                }
                other => panic!("{:?}", other.map(|r| r.len())),
            }
        }
        assert_eq!(pool.call(ADDR, "Test.Echo", &BODY).await.unwrap(), BODY);
        sleep(START).await;
    });
    let conns = seen(&conns);
    assert_eq!(conns.len(), 1, "the session stays");
    assert_eq!(conns[0].syn, [1, 3, 5], "a refused stream is not reused");
}

// req: WIRE-004
#[test]
fn a_large_request_that_is_accepted_is_unchanged() {
    let conns = run_plain(|| async {
        let pool = Pool::new(TurmoilNet, cfg(plain()));
        for len in [MAX_VALUE, 300 << 10, MAX_VALUE] {
            let body = bin(len);
            let reply = pool.call(ADDR, "Test.Echo", &body).await.unwrap();
            assert!(reply == body, "{} bytes of {len}", reply.len());
        }
        assert_eq!(pool.call(ADDR, "Test.Echo", &BODY).await.unwrap(), BODY);
        sleep(START).await;
    });
    assert_eq!(conns.len(), 1);
    assert_eq!(conns[0].syn, [1], "one stream carries every call");
    assert_eq!(conns[0].rst, [] as [u32; 0]);
}

// req: WIRE-004, ARC-6
#[test]
fn an_answer_before_the_request_is_written_is_the_calls_answer() {
    let conns = run_liar(|| async {
        let budget = Arc::new(tokio::sync::Semaphore::new(REPLY_BUDGET));
        let pool = budget_pool(&budget);
        let body = bin(MAX_VALUE);
        // The server's error, although a FIN or a reset follows it.
        for method in ["Test.Refuse", "Test.RefuseReset"] {
            match at_once(pool.call(ADDR, method, &body)).await {
                Err(CallError::Remote(e)) => assert_eq!(e, "refused"),
                other => panic!("{method}: {other:?}"),
            }
        }
        // An answer from a server that goes on reading. Its stream is not reused: the rest of
        // the first request would be missing.
        for _ in 0..2 {
            let reply = at_once(pool.call(ADDR, "Test.Early", &body)).await;
            assert_eq!(reply.unwrap(), [0x80]);
        }
        // The reply's body comes only once the whole request is read. That stream is in step.
        for _ in 0..2 {
            let reply = pool.call(ADDR, "Test.EarlyHeader", &body).await;
            assert_eq!(reply.unwrap(), [0x80]);
        }
        assert_eq!(budget.available_permits(), REPLY_BUDGET);
        sleep(START).await;
    });
    assert_eq!(conns.len(), 1, "the session stays");
    assert_eq!(conns[0].syn, [1, 3, 5, 7, 9]);
    assert_eq!(conns[0].rst, [5, 7], "the half-written streams");
}

// req: WIRE-004, ARC-6
#[test]
fn a_half_written_request_ends_with_its_stream() {
    let conns = run_liar(|| async {
        let config = PoolConfig {
            call_timeout: Duration::from_secs(1),
            ..cfg(plain())
        };
        let pool = Pool::new(TurmoilNet, config);
        let body = bin(MAX_VALUE);
        // Reset by the server without an answer.
        match at_once(pool.call(ADDR, "Test.Reset", &body)).await {
            Err(CallError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::WriteZero, "{e}"),
            other => panic!("{other:?}"),
        }
        // Dropped by the caller.
        tokio::select! {
            r = pool.call(ADDR, "Test.Stall", &body) => panic!("{r:?}"),
            () = sleep(START) => {}
        }
        // Never answered, and not a byte arrives: the session ends too.
        let cut = pool.call(ADDR, "Test.Stall", &body).await;
        assert!(matches!(cut, Err(CallError::Timeout)), "{cut:?}");
        let reply = pool.call(ADDR, "Test.EarlyHeader", &body).await;
        assert_eq!(reply.unwrap(), [0x80]);
        sleep(START).await;
    });
    assert_eq!(conns.len(), 2);
    assert_eq!(conns[0].syn, [1, 3, 5]);
    assert_eq!(conns[0].rst, [3], "the dropped call");
    assert_eq!(conns[1].syn, [1]);
}

// req: WIRE-004, ARC-6
#[test]
fn an_idle_stream_the_server_ended_is_not_reused() {
    let conns = run_plain(|| async {
        let pool = Pool::new(TurmoilNet, cfg(plain()));
        let (open, end) = tokio::join!(
            pool.call(ADDR, "Test.Slow", &BODY),
            pool.call(ADDR, "Test.End", &BODY)
        );
        assert_eq!(open.unwrap(), BODY);
        assert!(
            matches!(&end, Err(CallError::Remote(e)) if e == "ended"),
            "{end:?}"
        );
        // Time for the FIN. The ended stream became idle last, so it would be taken first.
        sleep(START).await;
        for _ in 0..2 {
            assert_eq!(pool.call(ADDR, "Test.Echo", &BODY).await.unwrap(), BODY);
        }
        // No idle stream left: the only one ends too, and the next call opens another.
        assert!(pool.call(ADDR, "Test.End", &BODY).await.is_err());
        sleep(START).await;
        assert_eq!(pool.call(ADDR, "Test.Echo", &BODY).await.unwrap(), BODY);
        sleep(START).await;
    });
    assert_eq!(conns.len(), 1, "the session stays");
    // The stream that was still open carried the calls in between.
    assert_eq!(sorted(&conns[0].syn), [1, 3, 5]);
}

// req: WIRE-004, ARC-6
#[test]
fn an_idle_stream_that_received_bytes_is_not_reused() {
    let conns = run_liar(|| async {
        let pool = Pool::new(TurmoilNet, cfg(plain()));
        for _ in 0..2 {
            assert_eq!(pool.call(ADDR, "Test.Late", &BODY).await.unwrap(), [0x80]);
            sleep(START).await;
        }
    });
    assert_eq!(conns.len(), 1);
    assert_eq!(conns[0].syn, [1, 3]);
    assert_eq!(conns[0].rst, [1]);
}
