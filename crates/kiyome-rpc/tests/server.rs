//! msgpack-RPC over yamux, the server side (unsu `docs/protocol/rpc.md` §2 and §3).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only crate

use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

mod support;

use kiyome_rpc::net::TurmoilNet;
use kiyome_rpc::{
    Body, BodyDeadline, BoxIo, ChargedReply, Conn, EMPTY_MAP, ErrorReply, Handler, ListenerConfig,
    ReadError, Reply, RequestHeader, ResponseHeader, Router, SessionConfig, SessionError,
    StreamByte, StreamClosed, StreamHandler, StreamReport, ValueReader, serve, serve_session,
};
use proptest::prelude::*;
use support::TICK;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use tokio_util::sync::CancellationToken;

const PEER: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 1);
const CFG: SessionConfig = SessionConfig {
    max_value: 1024,
    max_header: 1024,
    max_streams: 16,
    max_session_bytes: 1 << 20,
    budget: None,
    idle_timeout: None,
    header_deadline: None,
    body_deadline: None,
    draining: None,
    header_options: kiyome_codec::Options::consul(),
    report: None,
    stream_byte: StreamByte::None,
    write_deadline: None,
};

type Reports = Arc<Mutex<Vec<StreamReport>>>;

/// `cfg` with a report callback that records every stream report.
fn reporting(mut cfg: SessionConfig) -> (SessionConfig, Reports) {
    let reports = Reports::default();
    let sink = Arc::clone(&reports);
    cfg.report = Some(Arc::new(move |r| sink.lock().unwrap().push(r)));
    (cfg, reports)
}

/// Waits for `n` reports and returns how each stream closed, as text.
async fn closes(reports: &Reports, n: usize) -> Vec<Option<String>> {
    timeout(LONG, async {
        while reports.lock().unwrap().len() < n {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    let r = reports.lock().unwrap();
    assert_eq!(r.len(), n, "{r:?}");
    r.iter()
        .map(|r| r.closed.as_ref().map(ToString::to_string))
        .collect()
}
const LONG: Duration = Duration::from_secs(60);

/// Echoes the body, except for a few test methods.
#[derive(Clone, Default)]
struct TestRouter {
    calls: Arc<Mutex<Vec<Call>>>,
    /// `Test.Guard` calls dropped.
    dropped: Arc<AtomicUsize>,
}

/// Counts its drop.
struct OnDrop(Arc<AtomicUsize>);

impl Drop for OnDrop {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// A call the router saw: method and body.
type Call = (String, Vec<u8>);

impl TestRouter {
    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    async fn wait_calls(&self, n: usize) {
        timeout(LONG, async {
            while self.calls().len() < n {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
    }
}

impl Router for TestRouter {
    fn call(
        &self,
        method: String,
        body: Vec<u8>,
        peer: SocketAddr,
    ) -> impl Future<Output = Reply> + Send {
        self.call_body(method, Body::new(body), peer)
    }

    fn call_body(
        &self,
        method: String,
        mut body: Body,
        _peer: SocketAddr,
    ) -> impl Future<Output = Reply> + Send {
        self.calls
            .lock()
            .unwrap()
            .push((method.clone(), body.to_vec()));
        let dropped = Arc::clone(&self.dropped);
        async move {
            match method.as_str() {
                "PreparedQuery.Get" => Err("Query not found".into()),
                "Test.End" => Err(ErrorReply::end("x")),
                "Test.Slow" => {
                    sleep(Duration::from_secs(10)).await;
                    Ok(body.into_vec())
                }
                "Test.Sleep1" => {
                    sleep(Duration::from_secs(1)).await;
                    Ok(body.into_vec())
                }
                "Test.Sleep2" => {
                    sleep(Duration::from_secs(2)).await;
                    Ok(body.into_vec())
                }
                "Test.Sleep30" => {
                    sleep(Duration::from_secs(30)).await;
                    Ok(body.into_vec())
                }
                // Holds the body, and its charge, for 1 s.
                "Test.Keep" => {
                    assert_eq!(body.charged(), body.len());
                    sleep(Duration::from_secs(1)).await;
                    drop(body);
                    Ok(EMPTY_MAP.to_vec())
                }
                // Releases the charge, then holds the bytes for 1 s.
                "Test.Release" => {
                    body.release();
                    assert_eq!(body.charged(), 0);
                    sleep(Duration::from_secs(1)).await;
                    drop(body);
                    Ok(EMPTY_MAP.to_vec())
                }
                "Test.Guard" => {
                    let _guard = OnDrop(dropped);
                    std::future::pending().await
                }
                "Test.Hang" => std::future::pending().await,
                "Test.Panic" => panic!("boom"),
                "Test.PanicAny" => std::panic::panic_any(42_u32),
                _ => Ok(body.into_vec()),
            }
        }
    }
}

/// A yamux client whose connection is driven on its own task.
struct Client {
    open: Option<mpsc::UnboundedSender<oneshot::Sender<yamux::Stream>>>,
    driver: JoinHandle<()>,
}

impl Client {
    fn new(io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel::<oneshot::Sender<yamux::Stream>>();
        let mut conn =
            yamux::Connection::new(io.compat(), yamux::Config::default(), yamux::Mode::Client);
        let driver = tokio::spawn(async move {
            let mut waiting = Vec::new();
            // true: the client was dropped and closes; false: the server ended the session.
            let close = poll_fn(|cx| {
                loop {
                    match rx.poll_recv(cx) {
                        Poll::Ready(Some(w)) => waiting.push(w),
                        Poll::Ready(None) => return Poll::Ready(true),
                        Poll::Pending => break,
                    }
                }
                while !waiting.is_empty() {
                    match conn.poll_new_outbound(cx) {
                        Poll::Ready(Ok(s)) => {
                            let _ = waiting.remove(0).send(s);
                        }
                        Poll::Ready(Err(_)) => return Poll::Ready(false),
                        Poll::Pending => break,
                    }
                }
                loop {
                    match conn.poll_next_inbound(cx) {
                        Poll::Ready(Some(Ok(_))) => {}
                        Poll::Ready(_) => return Poll::Ready(false),
                        Poll::Pending => return Poll::Pending,
                    }
                }
            })
            .await;
            if close {
                let _ = poll_fn(|cx| conn.poll_close(cx)).await;
            }
        });
        Self {
            open: Some(tx),
            driver,
        }
    }

    async fn stream(&self) -> Calls {
        let (tx, rx) = oneshot::channel();
        self.open.as_ref().unwrap().send(tx).unwrap();
        Calls(ValueReader::new(rx.await.unwrap().compat(), 1 << 20))
    }

    /// Closes the session with a yamux go-away and waits for it to be sent.
    async fn close(mut self) {
        self.open = None;
        timeout(LONG, &mut self.driver).await.unwrap().unwrap();
    }

    /// Drops the TCP connection without a go-away.
    async fn kill(self) {
        self.driver.abort();
        let _ = self.driver.await;
    }
}

/// One client stream: write calls, read replies.
struct Calls(ValueReader<Compat<yamux::Stream>>);

impl Calls {
    async fn send_raw(&mut self, bytes: &[u8]) {
        let s = self.0.get_mut();
        s.write_all(bytes).await.unwrap();
        s.flush().await.unwrap();
    }

    async fn send(&mut self, seq: u64, method: &str, body: &[u8]) {
        self.send_raw(&request(seq, method, body)).await;
    }

    async fn recv(&mut self) -> (ResponseHeader, Vec<u8>) {
        let head = timeout(LONG, self.0.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let body = timeout(LONG, self.0.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        (kiyome_codec::from_slice(&head).unwrap(), body)
    }

    async fn call(&mut self, seq: u64, method: &str, body: &[u8]) -> (ResponseHeader, Vec<u8>) {
        self.send(seq, method, body).await;
        self.recv().await
    }

    /// The server closed the stream: EOF or an error, and no further value.
    async fn closed(&mut self) {
        let next = timeout(LONG, self.0.next()).await.unwrap();
        assert!(!matches!(next, Ok(Some(_))), "stream still open: {next:?}");
    }

    /// The server half-closed the stream with a FIN (a clean EOF, no RST) and sent no byte
    /// that is not a whole value already read.
    async fn fin(&mut self) {
        let next = timeout(LONG, self.0.next()).await.unwrap();
        assert!(matches!(next, Ok(None)), "no clean EOF: {next:?}");
    }
}

fn request(seq: u64, method: &str, body: &[u8]) -> Vec<u8> {
    let head = RequestHeader {
        seq,
        service_method: method.to_owned(),
    };
    let mut out = kiyome_codec::to_vec(&head).unwrap();
    out.extend_from_slice(body);
    out
}

fn ok(seq: u64, method: &str) -> ResponseHeader {
    ResponseHeader {
        error: String::new(),
        seq,
        service_method: method.to_owned(),
    }
}

/// A msgpack raw16 string of `n` bytes.
fn str16(n: u16) -> Vec<u8> {
    let mut v = vec![0xda];
    v.extend_from_slice(&n.to_be_bytes());
    v.resize(3 + usize::from(n), b'x');
    v
}

fn session<R: Router>(
    router: R,
    cfg: SessionConfig,
) -> (Client, JoinHandle<Result<(), SessionError>>) {
    let (a, b) = tokio::io::duplex(1 << 20);
    let server = tokio::spawn(serve_session(Box::new(b), PEER, router, cfg));
    (Client::new(a), server)
}

async fn ended(server: JoinHandle<Result<(), SessionError>>) -> Result<(), SessionError> {
    timeout(LONG, server).await.unwrap().unwrap()
}

fn paused_rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
}

/// Yields `data` in chunks of the given sizes, cycling.
struct Chunks {
    data: Vec<u8>,
    sizes: Vec<usize>,
    pos: usize,
    i: usize,
}

impl AsyncRead for Chunks {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let size = self.sizes[self.i % self.sizes.len()];
        let n = size.min(self.data.len() - self.pos).min(buf.remaining());
        buf.put_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        self.i += 1;
        Poll::Ready(Ok(()))
    }
}

/// Fails every read.
struct Broken;

impl AsyncRead for Broken {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
    }
}

fn reader(data: &[u8], max: usize) -> ValueReader<Chunks> {
    let chunks = Chunks {
        data: data.to_vec(),
        sizes: vec![3],
        pos: 0,
        i: 0,
    };
    ValueReader::new(chunks, max)
}

type Payload = BTreeMap<String, (Vec<u64>, String, i64, bool, f64, Option<Vec<u8>>)>;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    // req: WIRE-004
    #[test]
    fn reads_header_then_body_across_frame_splits(
        seq in any::<u64>(),
        method in "[A-Za-z.]{0,40}",
        body in proptest::collection::btree_map(
            "[a-z]{0,20}",
            (
                proptest::collection::vec(any::<u64>(), 0..8),
                ".{0,300}",
                any::<i64>(),
                any::<bool>(),
                any::<f64>(),
                proptest::option::of(proptest::collection::vec(any::<u8>(), 0..40)),
            ),
            0..6,
        ),
        sizes in proptest::collection::vec(1usize..=9, 1..8),
    ) {
        let head = RequestHeader { seq, service_method: method };
        let head_bytes = kiyome_codec::to_vec(&head).unwrap();
        let body: Payload = body;
        let body_bytes = kiyome_codec::to_vec(&body).unwrap();
        let data = [head_bytes.clone(), body_bytes.clone()].concat();
        let mut r = ValueReader::new(Chunks { data, sizes, pos: 0, i: 0 }, 1 << 20);
        paused_rt().block_on(async {
            let got = r.next().await.unwrap().unwrap();
            prop_assert_eq!(&got, &head_bytes);
            prop_assert_eq!(kiyome_codec::from_slice::<RequestHeader>(&got).unwrap(), head);
            prop_assert_eq!(r.next().await.unwrap().unwrap(), body_bytes);
            prop_assert!(r.next().await.unwrap().is_none());
            Ok(())
        })?;
    }

    // req: ARC-6
    // At least one byte: yamux 0.14.1's client sends a stream's SYN with its first data, so a
    // stream closed with no data reaches the server as a bare FIN and never opens.
    #[test]
    fn arbitrary_stream_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 1..=256)) {
        paused_rt().block_on(async {
            let (client, server) = session(TestRouter::default(), CFG);
            let mut s = client.stream().await;
            // The server may close the stream before it reads everything.
            let _ = s.0.get_mut().write_all(&bytes).await;
            let _ = s.0.get_mut().shutdown().await;
            timeout(LONG, async { while let Ok(Some(_)) = s.0.next().await {} })
                .await
                .unwrap();
            // The session still serves.
            let mut t = client.stream().await;
            assert_eq!(t.call(1, "Test.Echo", &EMPTY_MAP).await, (ok(1, "Test.Echo"), EMPTY_MAP.to_vec()));
            client.close().await;
            ended(server).await.unwrap();
        });
    }

    // req: ARC-6
    #[test]
    fn arbitrary_session_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..=256)) {
        paused_rt().block_on(async {
            let (mut a, b) = tokio::io::duplex(1 << 20);
            let server = tokio::spawn(serve_session(Box::new(b), PEER, TestRouter::default(), CFG));
            let _ = a.write_all(&bytes).await;
            let _ = a.shutdown().await;
            // Ok or a yamux error, but it ends.
            let _ = ended(server).await;
        });
    }
}

// req: WIRE-004, WIRE-007
#[tokio::test(start_paused = true)]
async fn endpoint_error_keeps_the_stream_open() {
    let (client, _server) = session(TestRouter::default(), CFG);
    let mut s = client.stream().await;
    s.send(70, "PreparedQuery.Get", &EMPTY_MAP).await;
    // rpc.md §3.1, byte for byte.
    let expected = [
        &[0x83, 0xa5][..],
        b"Error",
        &[0xaf],
        b"Query not found",
        &[0xa3],
        b"Seq",
        &[0x46, 0xad],
        b"ServiceMethod",
        &[0xb1],
        b"PreparedQuery.Get",
        &[0x80],
    ]
    .concat();
    let mut got = vec![0; expected.len()];
    timeout(
        LONG,
        tokio::io::AsyncReadExt::read_exact(s.0.get_mut(), &mut got),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(got, expected);
    // The stream stays open and carries the next call (rpc.md §3.1).
    assert_eq!(
        s.call(71, "Status.Ping", &[0xc3]).await,
        (ok(71, "Status.Ping"), vec![0xc3])
    );
}

// req: WIRE-004
#[tokio::test]
async fn stream_carries_sequential_calls() {
    let router = TestRouter::default();
    let (client, _server) = session(router.clone(), CFG);
    let mut s = client.stream().await;
    // Pipelined: the replies come back in order, each echoing its Seq and ServiceMethod.
    for seq in 1..=3u8 {
        s.send(u64::from(seq), &format!("Test.M{seq}"), &[seq])
            .await;
    }
    for seq in 1..=3u8 {
        let method = format!("Test.M{seq}");
        assert_eq!(s.recv().await, (ok(u64::from(seq), &method), vec![seq]));
    }
    // And one at a time.
    assert_eq!(
        s.call(4, "Test.M4", &str16(300)).await,
        (ok(4, "Test.M4"), str16(300))
    );
    let methods: Vec<_> = router.calls().into_iter().map(|c| c.0).collect();
    assert_eq!(methods, ["Test.M1", "Test.M2", "Test.M3", "Test.M4"]);
}

// req: WIRE-004
#[tokio::test(start_paused = true)]
async fn streams_are_served_concurrently() {
    let (client, _server) = session(TestRouter::default(), CFG);
    let start = Instant::now();
    let mut s1 = client.stream().await;
    let mut s3 = client.stream().await;
    s1.send(1, "Test.Slow", &[0x01]).await;
    // Queued behind the slow call: one stream answers in order (M4-Q3).
    s1.send(2, "Test.Echo", &[0x02]).await;
    assert_eq!(s3.call(3, "Test.Echo", &[0x03]).await.0.seq, 3);
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(s1.recv().await, (ok(1, "Test.Slow"), vec![0x01]));
    assert!(start.elapsed() >= Duration::from_secs(10));
    assert_eq!(s1.recv().await, (ok(2, "Test.Echo"), vec![0x02]));
}

// req: ARC-6
#[tokio::test]
async fn oversized_value_closes_only_its_stream() {
    let (cfg, reports) = reporting(CFG);
    let (client, server) = session(TestRouter::default(), cfg);
    let mut a = client.stream().await;
    assert_eq!(a.call(1, "Test.Echo", &EMPTY_MAP).await.0.seq, 1);
    // A body one byte over the cap.
    let mut big = client.stream().await;
    big.send(2, "Test.Echo", &str16(1022)).await;
    big.closed().await;
    // A header that only announces 4 GiB is refused before the rest arrives.
    let mut announced = client.stream().await;
    announced.send_raw(&[0xdb, 0xff, 0xff, 0xff, 0xff]).await;
    announced.closed().await;
    // An array announcing more items than the cap leaves room for.
    let mut items = client.stream().await;
    items.send_raw(&[0xdd, 0x00, 0x01, 0x00, 0x00]).await;
    items.closed().await;
    let too_large = Some("read: msgpack value larger than 1024 bytes".to_owned());
    assert_eq!(closes(&reports, 3).await, vec![too_large; 3]);
    // The other stream and new streams keep working; the largest value that fits is served.
    assert_eq!(a.call(3, "Test.Echo", &EMPTY_MAP).await.0.seq, 3);
    let mut c = client.stream().await;
    assert_eq!(
        c.call(4, "Test.Echo", &str16(1021)).await,
        (ok(4, "Test.Echo"), str16(1021))
    );
    client.close().await;
    ended(server).await.unwrap();
}

// req: ARC-6
// A header under max_value but over max_header would keep its ServiceMethod outside the budget.
#[tokio::test(start_paused = true)]
async fn oversized_header_closes_only_its_stream() {
    let (cfg, reports) = reporting(SessionConfig {
        max_header: 64 << 10,
        ..CFG_4M
    });
    let router = TestRouter::default();
    let (client, server) = session(router.clone(), cfg);
    let mut big = client.stream().await;
    // The server stops reading at the bound: the write may never finish once the window is spent.
    let call = request(1, &"x".repeat(1 << 20), &EMPTY_MAP);
    let _ = timeout(Duration::from_secs(1), big.0.get_mut().write_all(&call)).await;
    big.closed().await;
    assert_eq!(
        closes(&reports, 1).await,
        [Some(
            "read: msgpack value larger than 65536 bytes".to_owned()
        )]
    );
    assert_eq!(router.calls(), Vec::<Call>::new());
    // The session keeps serving.
    let mut s = client.stream().await;
    assert_eq!(s.call(2, "Test.Echo", &EMPTY_MAP).await.0.seq, 2);
    client.close().await;
    ended(server).await.unwrap();
}

// req: ARC-6
#[tokio::test]
async fn malformed_header_closes_the_stream() {
    let (cfg, reports) = reporting(CFG);
    let (client, _server) = session(TestRouter::default(), cfg);
    // 0xc1 is no msgpack value; 0xc7 is an extension, which the wire format does not use.
    for bad in [
        &[0xc1][..],
        &[0xc7, 0x01, 0x05, 0x00],
        &[0x01, 0x80],
        &[0x93, 1, 2, 3, 0x80],
    ] {
        let mut s = client.stream().await;
        s.send_raw(bad).await;
        s.closed().await;
    }
    // A malformed body closes the stream too, with no reply.
    let mut s = client.stream().await;
    s.send(1, "Test.Echo", &[0x81, 0xc1]).await;
    s.closed().await;
    closes(&reports, 5).await;
    let kinds: Vec<_> = reports
        .lock()
        .unwrap()
        .iter()
        .map(|r| match &r.closed {
            Some(StreamClosed::Read(ReadError::Invalid(_))) => "invalid",
            Some(StreamClosed::Header(_)) => "header",
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(kinds, ["invalid", "invalid", "header", "header", "invalid"]);
    let mut ok_stream = client.stream().await;
    assert_eq!(ok_stream.call(2, "Test.Echo", &EMPTY_MAP).await.0.seq, 2);
}

// req: WIRE-004
// rpc.md §9.2: a missing ServiceMethod is the router's to answer; the stream stays open.
#[tokio::test(start_paused = true)]
async fn header_without_service_method_reaches_the_router() {
    let (cfg, reports) = reporting(CFG);
    let router = TestRouter::default();
    let (client, _server) = session(router.clone(), cfg);
    let mut s = client.stream().await;
    // {"Seq": 1}
    s.send_raw(&[0x81, 0xa3, b'S', b'e', b'q', 0x01, 0x80])
        .await;
    assert_eq!(s.recv().await, (ok(1, ""), vec![0x80]));
    assert_eq!(s.call(2, "Test.Echo", &[0x80]).await.0.seq, 2);
    // Other keys are ignored, a string one and an integer one, so a header with only Seq and
    // ServiceMethod and one with extra keys both decode.
    let mut t = client.stream().await;
    let mut extra = vec![0x84, 0xa3, b'F', b'o', b'o', 0xc0, 0x01, 0xa1, b'x'];
    extra.extend_from_slice(&request(5, "Test.Echo", &[0x80])[1..]);
    t.send_raw(&extra).await;
    assert_eq!(t.recv().await, (ok(5, "Test.Echo"), vec![0x80]));
    assert_eq!(t.call(6, "Test.Echo", &[0x80]).await.0.seq, 6);
    let methods: Vec<_> = router.calls().into_iter().map(|c| c.0).collect();
    assert_eq!(methods, ["", "Test.Echo", "Test.Echo", "Test.Echo"]);
    assert!(reports.lock().unwrap().is_empty());
}

// req: WIRE-004
#[tokio::test(start_paused = true)]
async fn missing_seq_and_service_method_reach_the_router_as_defaults() {
    let router = TestRouter::default();
    let (client, _server) = session(router.clone(), CFG);
    let seq = [0xa3, b'S', b'e', b'q'];
    let sm = [&[0xad][..], b"ServiceMethod"].concat();
    let echo = [&[0xa9][..], b"Test.Echo"].concat();
    // rpc.md §9.2 (M4c-Q3): header, then the reply's Seq; the router sees "" each time.
    let cases: [(Vec<u8>, u64); 4] = [
        (vec![0x80], 0),
        ([&[0x81][..], &seq, &[0x07]].concat(), 7),
        ([&[0x82][..], &seq, &[0x07], &sm, &[0xc0]].concat(), 7),
        // A nil key: Seq 0 and "" whatever the other keys hold.
        (
            [&[0x83, 0xc0, 0x01][..], &seq, &[0x07], &sm, &echo].concat(),
            0,
        ),
    ];
    for (i, (head, want)) in cases.into_iter().enumerate() {
        let mut s = client.stream().await;
        s.send_raw(&[head, vec![0x80]].concat()).await;
        assert_eq!(s.recv().await, (ok(want, ""), vec![0x80]), "case {i}");
        // The stream stays open (rpc.md §9.2: not an error of this layer).
        assert_eq!(s.call(9, "Test.Echo", &[0x80]).await.0.seq, 9, "case {i}");
    }
    let methods: Vec<_> = router.calls().into_iter().map(|c| c.0).collect();
    assert_eq!(methods, ["", "Test.Echo"].repeat(4));
}

// req: ARC-6
// rpc.md §9.2 kind 2: a header that does not decode gets no reply and a FIN.
#[tokio::test(start_paused = true)]
async fn ill_typed_header_gets_no_reply() {
    let (cfg, reports) = reporting(CFG);
    let router = TestRouter::default();
    let (client, _server) = session(router.clone(), cfg);
    let mut other = client.stream().await;
    assert_eq!(other.call(1, "Test.Echo", &[0x80]).await.0.seq, 1);
    let seq = [0xa3, b'S', b'e', b'q'];
    let sm = [&[0xad][..], b"ServiceMethod"].concat();
    let echo = [&[0xa9][..], b"Test.Echo"].concat();
    let bad: [Vec<u8>; 5] = [
        // ServiceMethod 7.
        [&[0x82][..], &seq, &[0x01], &sm, &[0x07]].concat(),
        // Seq "a".
        [&[0x82][..], &seq, &[0xa1, b'a'], &sm, &echo].concat(),
        // A string, an array.
        vec![0xa1, b'x'],
        vec![0x92, 0x01, 0x02],
        // The byte c1.
        vec![0xc1],
    ];
    for head in bad {
        let mut s = client.stream().await;
        s.send_raw(&[head.clone(), vec![0x80]].concat()).await;
        s.fin().await;
    }
    closes(&reports, 5).await;
    let kinds: Vec<_> = reports
        .lock()
        .unwrap()
        .iter()
        .map(|r| match &r.closed {
            Some(StreamClosed::Read(ReadError::Invalid(_))) => "invalid",
            Some(StreamClosed::Header(_)) => "header",
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(kinds, ["header", "header", "header", "header", "invalid"]);
    assert_eq!(router.calls().len(), 1);
    assert_eq!(other.call(2, "Test.Echo", &[0x80]).await.0.seq, 2);
}

// req: ARC-6
// rpc.md §9.2: an error of the RPC layer is answered, then the stream is half-closed.
#[tokio::test(start_paused = true)]
async fn layer_error_replies_then_half_closes() {
    let (cfg, reports) = reporting(CFG);
    let router = TestRouter::default();
    let (client, _server) = session(router.clone(), cfg);
    let mut s = client.stream().await;
    let reply = s.call(12, "Test.End", &[0x80]).await;
    let want = ResponseHeader {
        error: "x".to_owned(),
        ..ok(12, "Test.End")
    };
    assert_eq!(reply, (want, EMPTY_MAP.to_vec()));
    // A FIN, no RST.
    s.fin().await;
    assert_eq!(
        closes(&reports, 1).await,
        [Some("ended by the error reply: x".to_owned())]
    );
    // A further request on it is not answered and never reaches the router.
    let _ =
        s.0.get_mut()
            .write_all(&request(13, "Test.Echo", &[0x80]))
            .await;
    let _ = s.0.get_mut().flush().await;
    s.closed().await;
    // A new stream is.
    let mut t = client.stream().await;
    assert_eq!(t.call(14, "Test.Echo", &[0x80]).await.0.seq, 14);
    let methods: Vec<_> = router.calls().into_iter().map(|c| c.0).collect();
    assert_eq!(methods, ["Test.End", "Test.Echo"]);
}

/// A request header `{Seq: seq, ServiceMethod: <n bytes as raw16>}`: n + 23 bytes (rpc.md §9.2).
fn header16(seq: u8, n: u16) -> Vec<u8> {
    assert!(seq < 0x80, "a positive fixint");
    let head = [
        &[0x82, 0xa3][..],
        b"Seq",
        &[seq, 0xad],
        b"ServiceMethod",
        &str16(n),
    ]
    .concat();
    assert_eq!(head.len(), usize::from(n) + 23);
    head
}

// req: ARC-6
// rpc.md §9.2: 511- and 512-byte headers are answered, 513 bytes and 1 MiB are not.
#[tokio::test(start_paused = true)]
async fn header_over_max_header_is_refused_before_buffering() {
    let (cfg, reports) = reporting(SessionConfig {
        max_header: 512,
        ..CFG
    });
    let router = TestRouter::default();
    let (client, _server) = session(router.clone(), cfg);
    for (seq, n) in [(1, 488), (2, 489)] {
        let mut s = client.stream().await;
        s.send_raw(&[header16(seq, n), vec![0x80]].concat()).await;
        let method = "x".repeat(usize::from(n));
        assert_eq!(s.recv().await, (ok(u64::from(seq), &method), vec![0x80]));
    }
    let mut over = client.stream().await;
    over.send_raw(&[header16(3, 490), vec![0x80]].concat())
        .await;
    over.fin().await;
    assert_eq!(router.calls().len(), 2);
    // The two answered streams were dropped by the client.
    assert_eq!(closes(&reports, 3).await[..2], [None, None]);
    assert!(matches!(
        reports.lock().unwrap()[2].closed,
        Some(StreamClosed::Read(ReadError::TooLarge { limit: 512 }))
    ));

    // A 1 MiB header under a large max_value, with a shared budget of exactly 512 + 8 KiB: the
    // reader stops at the header bound, else it would overrun the budget (OverBudget).
    let shared = Arc::new(tokio::sync::Semaphore::new(512 + 8 * 1024));
    let (cfg, reports) = reporting(SessionConfig {
        max_header: 512,
        budget: Some(Arc::clone(&shared)),
        ..CFG_4M
    });
    let router = TestRouter::default();
    let (client, _server) = session(router.clone(), cfg);
    let mut big = client.stream().await;
    let mut head = [&[0x82, 0xa3][..], b"Seq", &[0x04, 0xad], b"ServiceMethod"].concat();
    head.push(0xdb);
    head.extend_from_slice(&(1u32 << 20).to_be_bytes());
    head.resize(head.len() + (1 << 20), b'x');
    // The server stops reading: the write may never finish once the window is spent.
    let _ = timeout(Duration::from_secs(1), big.0.get_mut().write_all(&head)).await;
    big.fin().await;
    closes(&reports, 1).await;
    assert!(
        matches!(
            reports.lock().unwrap()[0].closed,
            Some(StreamClosed::Read(ReadError::TooLarge { limit: 512 }))
        ),
        "{:?}",
        reports.lock().unwrap()
    );
    assert_eq!(router.calls().len(), 0);
    assert_eq!(shared.available_permits(), 512 + 8 * 1024);
    let mut s = client.stream().await;
    assert_eq!(s.call(5, "Test.Echo", &[0x80]).await.0.seq, 5);
}

// req: ARC-6
// rpc.md §9.2: the body must arrive within the deadline from the end of the header.
#[tokio::test(start_paused = true)]
async fn body_deadline_replies_the_product_text() {
    let (cfg, reports) = reporting(SessionConfig {
        body_deadline: Some(BodyDeadline {
            after: Duration::from_secs(5),
            text: "deadline text".to_owned(),
        }),
        ..CFG
    });
    let router = TestRouter::default();
    let (client, _server) = session(router.clone(), cfg);
    // A header without its body.
    let mut s = client.stream().await;
    s.send_raw(&request(21, "Test.Echo", &[])).await;
    let start = Instant::now();
    let reply = s.recv().await;
    let took = start.elapsed();
    let tick = Duration::from_millis(1);
    let after = Duration::from_secs(5);
    assert!(took + tick >= after && took <= after + tick, "{took:?}");
    let want = ResponseHeader {
        error: "deadline text".to_owned(),
        ..ok(21, "Test.Echo")
    };
    assert_eq!(reply, (want, EMPTY_MAP.to_vec()));
    s.fin().await;
    assert_eq!(
        closes(&reports, 1).await,
        [Some("ended by the error reply: deadline text".to_owned())]
    );
    assert_eq!(router.calls().len(), 0);
    // A body 4.5 s after its header is answered, and the stream goes on.
    let mut t = client.stream().await;
    t.send_raw(&request(22, "Test.Echo", &[])).await;
    sleep(Duration::from_millis(4500)).await;
    t.send_raw(&[0x80]).await;
    assert_eq!(t.recv().await, (ok(22, "Test.Echo"), vec![0x80]));
    // A stream idle for 8 s before its header is not cut.
    sleep(Duration::from_secs(8)).await;
    assert_eq!(t.call(23, "Test.Echo", &[0x80]).await.0.seq, 23);
    assert_eq!(reports.lock().unwrap().len(), 1);
}

// req: ARC-6
#[tokio::test(start_paused = true)]
async fn a_stalled_header_is_cut_and_frees_its_budget() {
    let after = Duration::from_secs(5);
    let tick = Duration::from_millis(1);
    let head = request(1, "Test.Echo", &[]);
    let peek = StreamByte::Peek(BTreeMap::new());
    for (stream_byte, len) in [(StreamByte::None, 1), (StreamByte::None, 20), (peek, 1)] {
        let budget = Arc::new(Semaphore::new(MIN_BUDGET));
        let (cfg, reports) = reporting(SessionConfig {
            header_deadline: Some(after),
            budget: Some(Arc::clone(&budget)),
            stream_byte,
            ..CFG
        });
        let router = TestRouter::default();
        let (client, _server) = session(router.clone(), cfg);
        let mut s = client.stream().await;
        // The clock starts at the first byte, and later bytes do not start it again.
        s.send_raw(&head[..len]).await;
        let start = Instant::now();
        sleep(after / 2).await;
        s.send_raw(&head[len..=len]).await;
        sleep(tick).await;
        assert_eq!(budget.available_permits(), MIN_BUDGET - len - 1);
        // A FIN and no reply, as for a header that does not decode (rpc.md §9.2 kind 2).
        s.fin().await;
        let took = start.elapsed();
        assert!(took + tick >= after && took <= after + tick, "{took:?}");
        assert!(!s.0.get_mut().get_ref().is_closed(), "a FIN, not a reset");
        assert_eq!(
            closes(&reports, 1).await,
            [Some(
                "the request header did not arrive within the header deadline".to_owned()
            )]
        );
        let closed = reports.lock().unwrap()[0].closed.take();
        assert!(
            matches!(closed, Some(StreamClosed::HeaderDeadline)),
            "{closed:?}"
        );
        assert_eq!(budget.available_permits(), MIN_BUDGET);
        assert_eq!(router.calls().len(), 0);
        // The session goes on.
        let mut next = client.stream().await;
        assert_eq!(next.call(2, "Test.Echo", &[0x80]).await.0.seq, 2);
    }
}

// req: ARC-6
#[tokio::test(start_paused = true)]
async fn an_idle_stream_is_not_cut_by_the_header_deadline() {
    let after = Duration::from_secs(5);
    for stream_byte in [StreamByte::None, StreamByte::Required(0x01)] {
        let required = matches!(stream_byte, StreamByte::Required(_));
        let (cfg, reports) = reporting(SessionConfig {
            header_deadline: Some(after),
            stream_byte,
            ..CFG
        });
        let (client, _server) = session(TestRouter::default(), cfg);
        let mut s = client.stream().await;
        // Open without a header: an empty frame carries the SYN. A required byte is no header.
        s.send_raw(if required { &[0x01] } else { &[] }).await;
        sleep(2 * after).await;
        for seq in 1..=2 {
            // The header arrives in two parts, within the deadline from its first byte.
            let call = request(seq, "Test.Echo", &[0x80]);
            s.send_raw(&call[..3]).await;
            sleep(after / 2).await;
            s.send_raw(&call[3..]).await;
            assert_eq!(s.recv().await, (ok(seq, "Test.Echo"), vec![0x80]));
            // Between two calls.
            sleep(2 * after).await;
        }
        // The next header's first part arrives during a call that outlasts the deadline.
        let next = request(4, "Test.Echo", &[0x80]);
        s.send_raw(&[&request(3, "Test.Slow", &[0x80]), &next[..3]].concat())
            .await;
        assert_eq!(s.recv().await, (ok(3, "Test.Slow"), vec![0x80]));
        sleep(after / 2).await;
        s.send_raw(&next[3..]).await;
        assert_eq!(s.recv().await, (ok(4, "Test.Echo"), vec![0x80]));
        assert_eq!(reports.lock().unwrap().len(), 0);
        s.0.get_mut().shutdown().await.unwrap();
        s.fin().await;
        assert_eq!(closes(&reports, 1).await, [None]);
    }
}

// req: ARC-6
#[tokio::test(flavor = "current_thread")]
async fn session_ends_when_the_client_closes() {
    let metrics = tokio::runtime::Handle::current().metrics();
    let baseline = metrics.num_alive_tasks();
    for graceful in [true, false] {
        let router = TestRouter::default();
        let (client, server) = session(router.clone(), CFG);
        // One stream blocked in its handler, one idle.
        let mut hung = client.stream().await;
        hung.send(1, "Test.Hang", &EMPTY_MAP).await;
        let mut idle = client.stream().await;
        assert_eq!(idle.call(2, "Test.Echo", &EMPTY_MAP).await.0.seq, 2);
        router.wait_calls(2).await;
        if graceful {
            client.close().await;
        } else {
            client.kill().await;
        }
        drop((hung, idle));
        ended(server).await.unwrap();
        tokio::task::yield_now().await;
        assert_eq!(metrics.num_alive_tasks(), baseline, "graceful: {graceful}");
    }
}

// req: WIRE-007
#[tokio::test]
async fn recorded_session_reaches_the_router() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/wire/consul-rpc/consul-2.1.1/conns");
    let c2s = std::fs::read(dir.join("000.c2s")).unwrap();
    let s2c = std::fs::read(dir.join("000.s2c")).unwrap();
    let mut expected: Vec<(String, Vec<u8>)> =
        kiyome_testkit::wire::consul_connection(&c2s, &s2c, "000")
            .unwrap()
            .into_rpc()
            .unwrap()
            .into_iter()
            .filter_map(|m| {
                let method = m.label.strip_suffix(" request")?.to_owned();
                Some((method, m.bytes))
            })
            .collect();
    assert_eq!(expected.len(), 22, "rpc.md §2: 22 requests");

    let router = TestRouter::default();
    let (a, b) = tokio::io::duplex(1 << 20);
    let server = tokio::spawn(serve_session(Box::new(b), PEER, router.clone(), CFG_4M));
    let (mut rd, mut wr) = tokio::io::split(a);
    tokio::spawn(async move { tokio::io::copy(&mut rd, &mut tokio::io::sink()).await });
    // The type byte 0x04 is the listener's; the session starts after it.
    wr.write_all(&c2s[1..]).await.unwrap();
    router.wait_calls(22).await;
    wr.shutdown().await.unwrap();
    ended(server).await.unwrap();

    let mut got = router.calls();
    got.sort();
    expected.sort();
    assert_eq!(got, expected);
}

const CFG_4M: SessionConfig = SessionConfig {
    max_value: 4 << 20,
    max_session_bytes: 64 << 20,
    ..CFG
};

// req: ARC-6
#[tokio::test]
async fn value_reader_reports_each_failure() {
    let call = request(1, "Test.Echo", &[0x81, 0xa1, b'K', 0x01]);
    // EOF inside the body, and inside the header.
    let mut r = reader(&call[..call.len() - 1], 1024);
    assert!(r.next().await.unwrap().is_some());
    assert!(matches!(r.next().await, Err(ReadError::Truncated)));
    assert!(matches!(
        reader(&call[..4], 1024).next().await,
        Err(ReadError::Truncated)
    ));
    // Every fixed-size form is read whole.
    let fixed = [
        0xc0, 0xc2, 0xc3, 0xe0, 0x7f, 0xca, 0, 0, 0, 0, 0xcb, 0, 0, 0, 0, 0, 0, 0, 0, 0xcc, 0,
        0xcd, 0, 0, 0xce, 0, 0, 0, 0, 0xcf, 0, 0, 0, 0, 0, 0, 0, 0, 0xd0, 0, 0xd1, 0, 0, 0xd2, 0,
        0, 0, 0, 0xd3, 0, 0, 0, 0, 0, 0, 0, 0, 0xc4, 1, 0, 0xc5, 0, 1, 0, 0xc6, 0, 0, 0, 1, 0,
        0xd9, 1, b'a', 0xdc, 0, 1, 0x90, 0xde, 0, 1, 0xa0, 0x80, 0xdf, 0, 0, 0, 0,
    ];
    let mut r = reader(&fixed, 1024);
    let mut count = 0;
    while r.next().await.unwrap().is_some() {
        count += 1;
    }
    assert_eq!(count, 22);
    // Invalid tags, among them every extension form.
    for tag in [0xc1, 0xc7, 0xc8, 0xc9, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8] {
        assert!(
            matches!(
                reader(&[tag, 0, 0, 0], 1024).next().await,
                Err(ReadError::Invalid(kiyome_codec::Error::InvalidTag(t))) if t == tag
            ),
            "{tag:#04x}"
        );
    }
    // Announced sizes over the cap fail before the bytes arrive.
    for head in [&[0xc6, 0, 0, 4, 1][..], &[0xdf, 0, 0, 2, 0], &[0x9f]] {
        assert!(
            matches!(
                reader(head, 1024.min(head.len() + 14)).next().await,
                Err(ReadError::TooLarge { .. })
            ),
            "{head:02x?}"
        );
    }
    // The limit is in the error, and an I/O error passes through.
    let err = reader(&str16(100), 50).next().await.unwrap_err();
    assert_eq!(err.to_string(), "msgpack value larger than 50 bytes");
    // next_within reads under the smaller of its limit and max_value.
    let mut r = reader(&[str16(40), str16(40)].concat(), 50);
    assert_eq!(r.next_within(43).await.unwrap(), Some(str16(40)));
    assert!(matches!(
        r.next_within(42).await,
        Err(ReadError::TooLarge { limit: 42 })
    ));
    assert!(matches!(
        reader(&str16(100), 50).next_within(1000).await,
        Err(ReadError::TooLarge { limit: 50 })
    ));
    assert!(matches!(
        ValueReader::new(Broken, 10).next().await,
        Err(ReadError::Io(e)) if e.kind() == io::ErrorKind::ConnectionReset
    ));
}

// req: WIRE-007
#[test]
fn response_header_keys_are_sorted() {
    let bytes = kiyome_codec::to_vec(&ok(1, "A.B")).unwrap();
    assert_eq!(
        bytes,
        [
            &[0x83, 0xa5][..],
            b"Error",
            &[0xa0, 0xa3],
            b"Seq",
            &[0x01, 0xad],
            b"ServiceMethod",
            &[0xa3],
            b"A.B",
        ]
        .concat()
    );
}

// req: ARC-6
// yamux 0.14.1 answers a stream over `max_streams` with a go-away: the whole session ends.
#[tokio::test]
async fn streams_over_the_limit_end_the_session() {
    let cfg = SessionConfig {
        max_streams: 2,
        ..CFG
    };
    let (client, server) = session(TestRouter::default(), cfg);
    let mut a = client.stream().await;
    let mut b = client.stream().await;
    a.send(1, "Test.Hang", &EMPTY_MAP).await;
    b.send(2, "Test.Echo", &EMPTY_MAP).await;
    assert_eq!(b.recv().await.0.seq, 2);
    let mut c = client.stream().await;
    c.send(3, "Test.Echo", &EMPTY_MAP).await;
    c.closed().await;
    a.closed().await;
    b.closed().await;
    // yamux ends the session after its own go-away as if the client had closed it.
    ended(server).await.unwrap();
    client.kill().await;
}

// req: ARC-6
#[tokio::test]
async fn max_streams_beyond_the_window_default_serves() {
    let cfg = SessionConfig {
        max_streams: 5000,
        ..CFG
    };
    let (client, server) = session(TestRouter::default(), cfg);
    let mut s = client.stream().await;
    assert_eq!(s.call(1, "Test.Echo", &EMPTY_MAP).await.0.seq, 1);
    client.close().await;
    ended(server).await.unwrap();
}

// req: ARC-6
#[tokio::test(start_paused = true)]
async fn session_without_streams_ends_after_idle_timeout() {
    let idle = Duration::from_secs(10);
    let cfg = SessionConfig {
        idle_timeout: Some(idle),
        ..CFG
    };
    // A session that never opens a stream ends.
    let start = Instant::now();
    let (client, server) = session(TestRouter::default(), cfg.clone());
    ended(server).await.unwrap();
    assert!(start.elapsed() >= idle, "{:?}", start.elapsed());
    client.kill().await;
    // An open stream, even an idle one, keeps the session; the wait starts when it ends.
    let (client, server) = session(TestRouter::default(), cfg);
    let mut s = client.stream().await;
    assert_eq!(s.call(1, "Test.Echo", &EMPTY_MAP).await.0.seq, 1);
    sleep(3 * idle).await;
    assert!(!server.is_finished());
    assert_eq!(s.call(2, "Test.Echo", &EMPTY_MAP).await.0.seq, 2);
    s.0.get_mut().shutdown().await.unwrap();
    s.closed().await;
    let last = Instant::now();
    ended(server).await.unwrap();
    assert!(last.elapsed() >= idle, "{:?}", last.elapsed());
    client.kill().await;
}

// req: ARC-6
#[tokio::test]
async fn out_of_range_config_is_refused() {
    let bad = [
        SessionConfig {
            max_streams: 0,
            ..CFG
        },
        SessionConfig {
            max_streams: 65_537,
            ..CFG
        },
        SessionConfig {
            max_session_bytes: 2 * (1024 + 8 * 1024) - 1,
            ..CFG
        },
    ];
    for cfg in bad {
        let (_a, b) = tokio::io::duplex(64);
        // A config that is accepted would serve until the client goes: time out instead.
        let end = timeout(
            Duration::from_secs(1),
            serve_session(Box::new(b), PEER, TestRouter::default(), cfg),
        )
        .await;
        assert!(matches!(end, Ok(Err(SessionError::Config(_)))), "{end:?}");
    }
    let d = SessionConfig::default();
    assert_eq!(
        (
            d.max_value,
            d.max_header,
            d.max_streams,
            d.max_session_bytes
        ),
        (4 << 20, 64 << 10, 256, 64 << 20)
    );
    assert!(d.header_deadline.is_none());
    assert!(d.body_deadline.is_none());
    assert!(format!("{d:?}").contains("report: false"));
}

// req: ARC-6
#[tokio::test(start_paused = true)]
async fn session_budget_closes_the_stream_that_overruns_it() {
    let settle = || sleep(Duration::from_millis(1));
    // The smallest budget allowed: 2 x (1024 + 8 KiB) = 18432 bytes.
    let (cfg, reports) = reporting(SessionConfig {
        max_session_bytes: MIN_BUDGET,
        max_streams: 32,
        ..CFG
    });
    let (client, _server) = session(TestRouter::default(), cfg);
    // Eighteen calls each hold 990 bytes of a 1000-byte body: 17820 bytes of the budget.
    let body = str16(997);
    let mut held = Vec::new();
    for seq in 1..=18 {
        let mut s = client.stream().await;
        let call = request(seq, "Test.Echo", &body);
        s.send_raw(&call[..call.len() - 10]).await;
        settle().await;
        held.push((s, call));
    }
    // The next read overruns the budget and closes only its stream.
    let mut over = client.stream().await;
    over.send(19, "Test.Echo", &body).await;
    over.closed().await;
    assert_eq!(
        closes(&reports, 1).await,
        [Some("read: buffer budget exhausted".to_owned())]
    );
    // The other held streams end, which releases their budget; then the first call completes
    // (its body and the copy handed to the router: 2000 bytes) and a new stream is served.
    let mut held = held.into_iter();
    let (mut first, call) = held.next().unwrap();
    for (mut s, _) in held {
        s.0.get_mut().shutdown().await.unwrap();
        s.closed().await;
    }
    closes(&reports, 18).await;
    first.send_raw(&call[call.len() - 10..]).await;
    assert_eq!(first.recv().await, (ok(1, "Test.Echo"), body.clone()));
    let mut late = client.stream().await;
    assert_eq!(late.call(20, "Test.Echo", &body).await.0.seq, 20);
}

/// The smallest `max_session_bytes` for `CFG.max_value`: 2 x (1024 + 8 KiB).
const MIN_BUDGET: usize = 2 * (1024 + 8 * 1024);

// req: ARC-6
#[tokio::test(start_paused = true)]
async fn sessions_share_a_budget() {
    let settle = || sleep(Duration::from_millis(1));
    let shared = Arc::new(tokio::sync::Semaphore::new(MIN_BUDGET));
    // Each session's own budget (1 MiB) would serve all of this.
    let (cfg, reports) = reporting(SessionConfig {
        budget: Some(Arc::clone(&shared)),
        max_streams: 32,
        ..CFG
    });
    let (a, a_server) = session(TestRouter::default(), cfg.clone());
    let (b, b_server) = session(TestRouter::default(), cfg);
    // Nine calls on each session hold 990 bytes each: 17820 bytes of the shared budget.
    let body = str16(997);
    let mut held = Vec::new();
    for (seq, client) in (1..=18).zip([&a, &b].into_iter().cycle()) {
        let mut s = client.stream().await;
        let call = request(seq, "Test.Echo", &body);
        s.send_raw(&call[..call.len() - 10]).await;
        settle().await;
        held.push(s);
    }
    assert!(shared.available_permits() < 1000);
    let mut over = b.stream().await;
    over.send(19, "Test.Echo", &body).await;
    over.closed().await;
    assert_eq!(
        closes(&reports, 1).await,
        [Some("read: buffer budget exhausted".to_owned())]
    );
    // Ended sessions give their part back.
    drop(held);
    a.close().await;
    b.close().await;
    ended(a_server).await.unwrap();
    ended(b_server).await.unwrap();
    assert_eq!(shared.available_permits(), MIN_BUDGET);
}

// req: ARC-6
#[tokio::test]
async fn lone_stream_at_the_minimum_budget_is_served() {
    let (cfg, reports) = reporting(SessionConfig {
        max_session_bytes: MIN_BUDGET,
        ..CFG
    });
    let (client, _server) = session(TestRouter::default(), cfg);
    // Nine pipelined calls in one write: the server's first 8 KiB read holds seven whole calls,
    // returned one by one from the same buffer, plus a value at the cap that straddles reads.
    let body = str16(997);
    let mut calls = Vec::new();
    for seq in 1..=8 {
        calls.extend(request(seq, "Test.Echo", &body));
    }
    let big = str16(1021);
    calls.extend(request(9, "Test.Echo", &big));
    let mut s = client.stream().await;
    s.send_raw(&calls).await;
    for seq in 1..=8 {
        assert_eq!(s.recv().await, (ok(seq, "Test.Echo"), body.clone()));
    }
    assert_eq!(s.recv().await, (ok(9, "Test.Echo"), big));
    assert!(reports.lock().unwrap().is_empty());
}

// req: ARC-6
#[tokio::test]
async fn stream_reports_name_each_close() {
    let (cfg, reports) = reporting(CFG);
    let (client, _server) = session(TestRouter::default(), cfg);
    // The client closes between calls.
    let mut s = client.stream().await;
    assert_eq!(s.call(1, "Test.Echo", &EMPTY_MAP).await.0.seq, 1);
    s.0.get_mut().shutdown().await.unwrap();
    s.closed().await;
    assert_eq!(closes(&reports, 1).await, [None]);
    assert_eq!(reports.lock().unwrap()[0].stream, 1);
    assert_eq!(reports.lock().unwrap()[0].peer, PEER);
    // A header, then EOF.
    let mut t = client.stream().await;
    t.send_raw(&request(2, "Test.Echo", &[])).await;
    t.0.get_mut().shutdown().await.unwrap();
    t.closed().await;
    assert_eq!(
        closes(&reports, 2).await[1],
        Some("read: stream ended inside a msgpack value".to_owned())
    );
    // A router panic ends its stream; the session keeps serving.
    let mut p = client.stream().await;
    p.send(3, "Test.Panic", &EMPTY_MAP).await;
    p.closed().await;
    assert_eq!(
        closes(&reports, 3).await[2],
        Some("router panicked: boom".to_owned())
    );
    // A panic whose payload is not a string gets a fixed text.
    let mut any = client.stream().await;
    any.send(4, "Test.PanicAny", &EMPTY_MAP).await;
    any.closed().await;
    assert_eq!(
        closes(&reports, 4).await[3],
        Some("router panicked: non-string panic payload".to_owned())
    );
    let mut u = client.stream().await;
    assert_eq!(u.call(5, "Test.Echo", &EMPTY_MAP).await.0.seq, 5);
}

/// A msgpack bin32 value of `len` bytes in all.
fn bin32(len: usize) -> Vec<u8> {
    let mut v = vec![0xc6];
    v.extend_from_slice(&u32::try_from(len - 5).unwrap().to_be_bytes());
    v.resize(len, b'x');
    v
}

// req: WIRE-004, ARC-6
#[tokio::test(start_paused = true)]
async fn body_charge_follows_the_router() {
    const MIB: usize = 1 << 20;
    let shared = Arc::new(tokio::sync::Semaphore::new(MIB));
    let cfg = SessionConfig {
        max_value: 400 << 10,
        budget: Some(Arc::clone(&shared)),
        ..CFG
    };
    let (client, _server) = session(TestRouter::default(), cfg);
    let body = bin32(300 << 10);
    for (seq, method) in [(1, "Test.Keep"), (2, "Test.Release")] {
        let mut s = client.stream().await;
        s.send(seq, method, &body).await;
        // The call runs for 1 s.
        sleep(Duration::from_millis(500)).await;
        let available = shared.available_permits();
        if method == "Test.Keep" {
            assert_eq!(available, MIB - (300 << 10), "{method}");
        } else {
            assert_eq!(available, MIB, "{method}");
        }
        assert_eq!(s.recv().await, (ok(seq, method), EMPTY_MAP.to_vec()));
        assert_eq!(shared.available_permits(), MIB, "{method}: after the call");
    }
}

// req: WIRE-004
#[test]
fn body_without_a_budget_holds_no_charge() {
    let mut body = Body::new(vec![0x80]);
    assert_eq!((body.charged(), &body[..]), (0, &[0x80][..]));
    body.release();
    assert_eq!(format!("{body:?}"), "Body { len: 1, charged: 0, .. }");
    assert_eq!(body.into_vec(), [0x80]);
}

/// A router written for `Router::call` alone (the v0.7.0 shape).
#[derive(Clone, Default)]
struct CallOnly {
    dropped: Arc<AtomicUsize>,
}

impl Router for CallOnly {
    async fn call(&self, method: String, body: Vec<u8>, _peer: SocketAddr) -> Reply {
        match method.as_str() {
            "Test.Err" => Err("nope".into()),
            "Test.Keep" => {
                sleep(Duration::from_secs(1)).await;
                Ok(EMPTY_MAP.to_vec())
            }
            "Test.Guard" => {
                let _guard = OnDrop(Arc::clone(&self.dropped));
                std::future::pending().await
            }
            _ => Ok(body),
        }
    }
}

// req: WIRE-004, ARC-6
#[tokio::test(start_paused = true)]
async fn call_only_router_keeps_the_body_charge_until_the_call_ends() {
    // ruling: M4c-Q107
    const MIB: usize = 1 << 20;
    let shared = Arc::new(tokio::sync::Semaphore::new(MIB));
    let cfg = SessionConfig {
        max_value: 400 << 10,
        budget: Some(Arc::clone(&shared)),
        ..CFG
    };
    let (client, _server) = session(CallOnly::default(), cfg);
    let mut s = client.stream().await;
    s.send(1, "Test.Keep", &bin32(300 << 10)).await;
    sleep(Duration::from_millis(500)).await;
    assert_eq!(shared.available_permits(), MIB - (300 << 10));
    assert_eq!(s.recv().await, (ok(1, "Test.Keep"), EMPTY_MAP.to_vec()));
    assert_eq!(shared.available_permits(), MIB);
}

// req: WIRE-004, ARC-6
#[tokio::test(start_paused = true)]
async fn call_only_router_answers_errors_and_is_cancelled() {
    // ruling: M4c-Q107
    let router = CallOnly::default();
    let (client, _server) = session(router.clone(), CFG);
    let mut a = client.stream().await;
    a.send(1, "Test.Guard", &EMPTY_MAP).await;
    let mut b = client.stream().await;
    assert_eq!(b.call(2, "Test.Echo", &EMPTY_MAP).await.0.seq, 2);
    assert_eq!(b.call(3, "Test.Err", &EMPTY_MAP).await.0.error, "nope");
    drop(a);
    sleep(TICK).await;
    assert_eq!(router.dropped.load(Ordering::SeqCst), 1);
}

// req: WIRE-004, ARC-6
#[tokio::test(start_paused = true)]
async fn reset_stream_cancels_the_router_call() {
    let router = TestRouter::default();
    let (cfg, reports) = reporting(SessionConfig {
        max_streams: 2,
        ..CFG
    });
    let (client, _server) = session(router.clone(), cfg);
    let mut a = client.stream().await;
    a.send(1, "Test.Guard", &EMPTY_MAP).await;
    router.wait_calls(1).await;
    let mut b = client.stream().await;
    assert_eq!(b.call(2, "Test.Echo", &EMPTY_MAP).await.0.seq, 2);
    // rpc.md §2: a yamux client resets a stream by dropping it (RST, flags 0x8).
    drop(a);
    sleep(TICK).await;
    assert_eq!(
        router.dropped.load(Ordering::SeqCst),
        1,
        "the call is dropped"
    );
    {
        let r = reports.lock().unwrap();
        assert_eq!(r.len(), 1, "{r:?}");
        assert!(
            matches!(r[0].closed, Some(StreamClosed::Cancelled)),
            "{r:?}"
        );
    }
    // The other stream is still served, and the reset one gave its slot back.
    assert_eq!(b.call(3, "Test.Echo", &EMPTY_MAP).await.0.seq, 3);
    let mut c = client.stream().await;
    assert_eq!(c.call(4, "Test.Echo", &EMPTY_MAP).await.0.seq, 4);
}

// req: WIRE-004
#[tokio::test(start_paused = true)]
async fn fin_during_a_call_still_gets_the_reply() {
    let (client, _server) = session(TestRouter::default(), CFG);
    let mut s = client.stream().await;
    let start = Instant::now();
    s.send(1, "Test.Sleep1", &[0x01]).await;
    s.0.get_mut().shutdown().await.unwrap();
    assert_eq!(s.recv().await, (ok(1, "Test.Sleep1"), vec![0x01]));
    assert!(start.elapsed() >= Duration::from_secs(1));
    s.fin().await;
}

// req: WIRE-004
#[tokio::test(start_paused = true)]
async fn pipelined_request_during_a_call_is_answered_after_it() {
    let (client, _server) = session(TestRouter::default(), CFG);
    let mut s = client.stream().await;
    s.send(1, "Test.Sleep1", &[0x01]).await;
    sleep(Duration::from_millis(100)).await;
    s.send(2, "Test.Echo", &[0x02]).await;
    assert_eq!(s.recv().await, (ok(1, "Test.Sleep1"), vec![0x01]));
    assert_eq!(s.recv().await, (ok(2, "Test.Echo"), vec![0x02]));
}

// req: ARC-6
#[tokio::test(start_paused = true)]
async fn pipelining_during_a_call_buffers_at_most_max_header() {
    const BUDGET: usize = 4 << 20;
    let shared = Arc::new(tokio::sync::Semaphore::new(BUDGET));
    let cfg = SessionConfig {
        max_value: 64 << 10,
        budget: Some(Arc::clone(&shared)),
        ..CFG
    };
    let (client, _server) = session(TestRouter::default(), cfg.clone());
    let mut s = client.stream().await;
    s.send(1, "Test.Sleep1", &EMPTY_MAP).await;
    // ruling: M4c-Q103: 1 MiB written during the call; the write stalls once unread.
    let _ = timeout(Duration::from_millis(500), s.send_raw(&vec![0; 1 << 20])).await;
    let held = BUDGET - shared.available_permits();
    assert!(
        held <= EMPTY_MAP.len() + cfg.max_header + 8 * 1024,
        "{held}"
    );
    assert_eq!(s.recv().await, (ok(1, "Test.Sleep1"), EMPTY_MAP.to_vec()));
}

/// Replies `size` bytes that hold `size` permits of `shared` (`Router::call_charged`), except
/// that `Test.Echo` echoes and `Test.End` ends the stream.
#[derive(Clone)]
struct Charged {
    shared: Arc<Semaphore>,
    size: usize,
}

impl Router for Charged {
    fn call(
        &self,
        _method: String,
        body: Vec<u8>,
        _peer: SocketAddr,
    ) -> impl Future<Output = Reply> + Send {
        std::future::ready(Ok(body))
    }

    fn call_charged(
        &self,
        method: String,
        body: Body,
        _peer: SocketAddr,
    ) -> impl Future<Output = ChargedReply> + Send {
        std::future::ready(match method.as_str() {
            "Test.Echo" => Ok(body),
            "Test.End" => Err(ErrorReply::end("x")),
            _ => {
                let mut reply = Body::new(bin32(self.size));
                let n = u32::try_from(self.size).unwrap();
                reply.hold(Arc::clone(&self.shared).try_acquire_many_owned(n).unwrap());
                Ok(reply)
            }
        })
    }
}

const MIB: usize = 1 << 20;
const WRITE_DEADLINE: Duration = Duration::from_secs(5);

/// The response header of a successful call, as the session encodes it.
fn ok_bytes(seq: u64, method: &str) -> Vec<u8> {
    kiyome_codec::to_vec_with(&ok(seq, method), kiyome_codec::Options::consul()).unwrap()
}

/// How the one stream reported so far closed; `None` before its report.
fn closed(reports: &Reports) -> Option<String> {
    let r = reports.lock().unwrap();
    assert!(r.len() <= 1, "{r:?}");
    r.first().map(|r| format!("{:?}", r.closed))
}

// req: WIRE-004, ARC-6
#[tokio::test(start_paused = true)]
async fn reply_keeps_its_charge_until_written() {
    let shared = Arc::new(Semaphore::new(MIB));
    let cfg = SessionConfig {
        budget: Some(Arc::clone(&shared)),
        ..CFG
    };
    let router = Charged {
        shared: Arc::clone(&shared),
        size: 600 << 10,
    };
    let (client, _server) = session(router, cfg);
    let mut s = client.stream().await;
    s.send(1, "Test.Big", &EMPTY_MAP).await;
    // The client does not read: the write stalls once the yamux window is full.
    sleep(Duration::from_secs(1)).await;
    assert_eq!(shared.available_permits(), MIB - (600 << 10));
    let (head, body) = s.recv().await;
    assert_eq!((head, body.len()), (ok(1, "Test.Big"), 600 << 10));
    sleep(TICK).await;
    assert_eq!(shared.available_permits(), MIB);
}

// req: WIRE-004, ARC-6
#[tokio::test(start_paused = true)]
async fn unwritten_reply_is_cut_at_the_write_deadline() {
    let shared = Arc::new(Semaphore::new(8 * MIB));
    let (cfg, reports) = reporting(SessionConfig {
        budget: Some(Arc::clone(&shared)),
        write_deadline: Some(WRITE_DEADLINE),
        ..CFG
    });
    assert!(
        format!("{cfg:?}").contains("write_deadline: Some(5s)"),
        "{cfg:?}"
    );
    let router = Charged {
        shared: Arc::clone(&shared),
        size: 4 * MIB,
    };
    let (client, _server) = session(router, cfg);
    let mut s = client.stream().await;
    s.send(1, "Test.Big", &EMPTY_MAP).await;
    sleep(Duration::from_secs(4)).await;
    assert_eq!(shared.available_permits(), 4 * MIB);
    assert_eq!(closed(&reports), None);
    sleep(Duration::from_secs(1) + TICK).await;
    assert_eq!(closed(&reports).as_deref(), Some("Some(WriteDeadline)"));
    assert_eq!(
        reports.lock().unwrap()[0]
            .closed
            .as_ref()
            .unwrap()
            .to_string(),
        "the reply was not written within the write deadline"
    );
    assert_eq!(shared.available_permits(), 8 * MIB);
    // F1: dropped, so reset; EOF alone would not show it, only `is_closed` does.
    assert!(s.0.get_mut().get_ref().is_closed(), "a reset, not a FIN");
    let mut other = client.stream().await;
    assert_eq!(
        other.call(2, "Test.Echo", &EMPTY_MAP).await,
        (ok(2, "Test.Echo"), EMPTY_MAP.to_vec())
    );
}

// req: WIRE-004, ARC-6
#[tokio::test(start_paused = true)]
async fn stalled_error_reply_write_is_cut_at_the_write_deadline() {
    let (cfg, reports) = reporting(SessionConfig {
        write_deadline: Some(WRITE_DEADLINE),
        ..CFG
    });
    // A first reply of exactly one yamux window, header included: written at once, it fills
    // the window, so the write of the ending error reply after it stalls. (Under yamux 0.14.1 the
    // FIN itself does not stall; `fin`'s own test in `src/server.rs` covers its deadline.)
    let window = yamux::DEFAULT_CREDIT as usize;
    let router = Charged {
        shared: Arc::new(Semaphore::new(window)),
        size: window - ok_bytes(1, "Test.Fill").len(),
    };
    let (client, _server) = session(router, cfg);
    let mut s = client.stream().await;
    s.send(1, "Test.Fill", &EMPTY_MAP).await;
    s.send(2, "Test.End", &EMPTY_MAP).await;
    sleep(WRITE_DEADLINE.checked_sub(TICK).unwrap()).await;
    assert_eq!(closed(&reports), None);
    sleep(TICK * 2).await;
    assert_eq!(closed(&reports).as_deref(), Some("Some(WriteDeadline)"));
    assert!(s.0.get_mut().get_ref().is_closed(), "a reset, not a FIN");
}

// req: WIRE-004, ARC-6
#[tokio::test(start_paused = true)]
async fn reading_client_gets_the_reply_within_the_deadline() {
    let shared = Arc::new(Semaphore::new(8 * MIB));
    let (cfg, reports) = reporting(SessionConfig {
        budget: Some(Arc::clone(&shared)),
        write_deadline: Some(WRITE_DEADLINE),
        ..CFG
    });
    let router = Charged {
        shared: Arc::clone(&shared),
        size: 4 * MIB,
    };
    let (client, _server) = session(router, cfg);
    let mut s = client.stream().await;
    s.send(1, "Test.Big", &EMPTY_MAP).await;
    let want = [ok_bytes(1, "Test.Big"), bin32(4 * MIB)].concat();
    let mut got = Vec::new();
    // 1 MiB per simulated second.
    while got.len() < want.len() {
        let mut chunk = vec![0; MIB.min(want.len() - got.len())];
        s.0.get_mut().read_exact(&mut chunk).await.unwrap();
        got.extend_from_slice(&chunk);
        sleep(Duration::from_secs(1)).await;
    }
    assert!(got == want, "the reply differs");
    assert_eq!(closed(&reports), None);
    assert_eq!(shared.available_permits(), 8 * MIB);
    assert_eq!(
        s.call(2, "Test.Echo", &EMPTY_MAP).await,
        (ok(2, "Test.Echo"), EMPTY_MAP.to_vec())
    );
}

// req: WIRE-004
#[tokio::test(start_paused = true)]
async fn call_body_routers_still_answer() {
    // ruling: M4c-Q107: the default `call_charged` goes through `call_body` to `call`.
    let (client, _server) = session(CallOnly::default(), CFG);
    let mut s = client.stream().await;
    assert_eq!(
        s.call(1, "Test.Echo", &[0xc3]).await,
        (ok(1, "Test.Echo"), vec![0xc3])
    );
    assert_eq!(s.call(2, "Test.Err", &EMPTY_MAP).await.0.error, "nope");
    // A router that implements `call_body`.
    let (client, _server) = session(TestRouter::default(), CFG);
    let mut s = client.stream().await;
    assert_eq!(
        s.call(3, "Test.Echo", &[0xc2]).await,
        (ok(3, "Test.Echo"), vec![0xc2])
    );
}

/// The client's side of a connection, keeping every byte the server sent.
struct Tap {
    io: tokio::io::DuplexStream,
    seen: Arc<Mutex<Vec<u8>>>,
}

impl AsyncRead for Tap {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let read = Pin::new(&mut self.io).poll_read(cx, buf);
        let got = buf.filled()[before..].to_vec();
        self.seen.lock().unwrap().extend(got);
        read
    }
}

impl AsyncWrite for Tap {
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

// req: WIRE-004
#[tokio::test(start_paused = true)]
async fn small_reply_leaves_in_one_frame() {
    let (a, b) = tokio::io::duplex(1 << 20);
    let _server = tokio::spawn(serve_session(Box::new(b), PEER, TestRouter::default(), CFG));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let client = Client::new(Tap {
        io: a,
        seen: Arc::clone(&seen),
    });
    let mut s = client.stream().await;
    let body = bin32(1000);
    assert_eq!(
        s.call(1, "Test.Echo", &body).await,
        (ok(1, "Test.Echo"), body)
    );
    // rpc.md §2: a 12-byte frame header (type at 1, length at 8..12; a data frame's payload
    // follows). rpc.md §8.5: Consul sends one data frame per reply.
    let seen = seen.lock().unwrap();
    let mut data = Vec::new();
    let mut at = 0;
    while at < seen.len() {
        let len = u32::from_be_bytes(seen[at + 8..at + 12].try_into().unwrap()) as usize;
        let payload = if seen[at + 1] == 0 { len } else { 0 };
        if payload > 0 {
            data.push(payload);
        }
        at += 12 + payload;
    }
    assert_eq!(data, [ok_bytes(1, "Test.Echo").len() + 1000]);
}

// req: WIRE-004
#[test]
fn held_permits_add_up_whatever_their_semaphore() {
    let bytes = Arc::new(Semaphore::new(100));
    let slots = Arc::new(Semaphore::new(2));
    let mut body = Body::new(vec![0x80]);
    body.hold(Arc::clone(&bytes).try_acquire_many_owned(40).unwrap());
    body.hold(Arc::clone(&slots).try_acquire_owned().unwrap());
    assert_eq!(body.charged(), 41);
    body.release();
    assert_eq!(body.charged(), 0);
    assert_eq!(
        (bytes.available_permits(), slots.available_permits()),
        (100, 2)
    );
}

/// A bare yamux server: its inbound streams, from a connection driven on its own task.
fn bare_server(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
) -> mpsc::UnboundedReceiver<yamux::Stream> {
    let (tx, rx) = mpsc::unbounded_channel();
    let mut conn =
        yamux::Connection::new(io.compat(), yamux::Config::default(), yamux::Mode::Server);
    tokio::spawn(async move {
        while let Some(Ok(s)) = poll_fn(|cx| conn.poll_next_inbound(cx)).await {
            let _ = tx.send(s);
        }
    });
    rx
}

// req: ARC-6
// yamux 0.14.1 reads a reset like a FIN, as EOF; only `Stream::is_closed` tells them apart
// (ruling: M4c-Q89). A yamux bump that changes this fails here first.
#[tokio::test(start_paused = true)]
async fn reset_reads_as_eof_with_the_stream_closed() {
    let (a, b) = tokio::io::duplex(1 << 20);
    let client = Client::new(a);
    let mut inbound = bare_server(b);
    for reset in [true, false] {
        let mut s = client.stream().await;
        s.send_raw(&EMPTY_MAP).await;
        let mut t = inbound.recv().await.unwrap().compat();
        let mut byte = [0];
        t.read_exact(&mut byte).await.unwrap();
        if reset {
            // rpc.md §2: dropping a yamux stream sends RST (flags 0x8).
            drop(s);
        } else {
            s.0.get_mut().shutdown().await.unwrap();
        }
        assert_eq!(t.read(&mut byte).await.unwrap(), 0, "reset: {reset}");
        assert_eq!(t.get_ref().is_closed(), reset);
    }
}

/// [`CFG`] where every stream starts with `0x01`.
const REQUIRED: SessionConfig = SessionConfig {
    stream_byte: StreamByte::Required(0x01),
    ..CFG
};

// req: WIRE-004
#[tokio::test(start_paused = true)]
async fn required_stream_byte_is_consumed() {
    assert_eq!(format!("{:?}", REQUIRED.stream_byte), "Required(1)");
    let (client, _server) = session(TestRouter::default(), REQUIRED);
    let mut s = client.stream().await;
    s.send_raw(&[&[0x01][..], &request(1, "Test.Echo", &[0xc3])].concat())
        .await;
    assert_eq!(s.recv().await, (ok(1, "Test.Echo"), vec![0xc3]));
    // The byte starts the stream, not each call.
    assert_eq!(
        s.call(2, "Test.Echo", &[0xc2]).await,
        (ok(2, "Test.Echo"), vec![0xc2])
    );
}

// req: ARC-6
#[tokio::test(start_paused = true)]
async fn wrong_stream_byte_closes_without_a_reply() {
    let (cfg, reports) = reporting(REQUIRED);
    let (client, _server) = session(TestRouter::default(), cfg);
    let mut bad = client.stream().await;
    let call = request(1, "Test.Echo", &[0xc3]);
    assert_eq!(call[0], 0x82, "a header map of two");
    bad.send_raw(&call).await;
    let mut got = Vec::new();
    let n = timeout(LONG, bad.0.get_mut().read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0, "{got:?}");
    assert!(!bad.0.get_mut().get_ref().is_closed(), "a FIN, not a reset");
    closes(&reports, 1).await;
    let closed = reports.lock().unwrap()[0].closed.take();
    assert!(
        matches!(closed, Some(StreamClosed::StreamByte(0x82))),
        "{closed:?}"
    );
    assert_eq!(closed.unwrap().to_string(), "unexpected stream byte 0x82");
    let mut good = client.stream().await;
    good.send_raw(&[0x01]).await;
    assert_eq!(
        good.call(2, "Test.Echo", &[0xc3]).await,
        (ok(2, "Test.Echo"), vec![0xc3])
    );
    // Closed before its byte: a stream that ended between calls.
    let mut empty = client.stream().await;
    // An empty data frame carries the SYN.
    assert_eq!(empty.0.get_mut().write(&[]).await.unwrap(), 0);
    empty.0.get_mut().shutdown().await.unwrap();
    empty.fin().await;
    assert_eq!(closes(&reports, 2).await[1], None);
}

// req: WIRE-004
#[tokio::test(start_paused = true)]
async fn peeked_byte_goes_to_its_handler() {
    let (tx, rx) = oneshot::channel();
    let tx = Mutex::new(Some(tx));
    let handler: StreamHandler = Arc::new(move |byte, mut io: BoxIo, _peer, drain| {
        let tx = tx.lock().unwrap().take().unwrap();
        Box::pin(async move {
            // ruling: M4d-Q39: a session without `draining` passes a token never cancelled.
            assert!(!drain.is_cancelled());
            let mut got = [0; 3];
            io.read_exact(&mut got).await.unwrap();
            tx.send((byte, got)).unwrap();
        })
    });
    let stream_byte = StreamByte::Peek(BTreeMap::from([(0x06, handler)]));
    assert_eq!(format!("{stream_byte:?}"), "Peek([6])");
    let (cfg, reports) = reporting(SessionConfig { stream_byte, ..CFG });
    assert!(
        format!("{cfg:?}").contains("stream_byte: Peek([6])"),
        "{cfg:?}"
    );
    let (client, _server) = session(TestRouter::default(), cfg);
    let mut raw = client.stream().await;
    raw.send_raw(b"\x06abc").await;
    assert_eq!(timeout(LONG, rx).await.unwrap().unwrap(), (0x06, *b"abc"));
    // The handler's end is a stream's end between calls.
    assert_eq!(closes(&reports, 1).await, [None]);
    // Any other first byte is the first of a request header.
    let mut rpc = client.stream().await;
    assert_eq!(
        rpc.call(1, "Test.Echo", &[0xc3]).await,
        (ok(1, "Test.Echo"), vec![0xc3])
    );
}

// req: ARC-6
#[tokio::test(start_paused = true)]
async fn peeked_handler_ends_when_the_session_drains() {
    // ruling: M4d-Q39: the handler gets the session's drain token.
    let (started, wait_started) = oneshot::channel();
    let started = Mutex::new(Some(started));
    let ended_on_drain = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&ended_on_drain);
    let handler: StreamHandler = Arc::new(move |_byte, _io: BoxIo, _peer, drain| {
        let started = started.lock().unwrap().take().unwrap();
        let seen = Arc::clone(&seen);
        Box::pin(async move {
            started.send(()).unwrap();
            drain.cancelled().await;
            seen.fetch_add(1, Ordering::SeqCst);
        })
    });
    let draining = CancellationToken::new();
    let (cfg, reports) = reporting(SessionConfig {
        stream_byte: StreamByte::Peek(BTreeMap::from([(0x06, handler)])),
        draining: Some(draining.clone()),
        ..CFG
    });
    let (client, server) = session(TestRouter::default(), cfg);
    let mut raw = client.stream().await;
    raw.send_raw(b"\x06").await;
    timeout(LONG, wait_started).await.unwrap().unwrap();
    draining.cancel();
    // The handler ends, so the draining session ends too, without a cut.
    ended(server).await.unwrap();
    assert_eq!(ended_on_drain.load(Ordering::SeqCst), 1);
    assert_eq!(closes(&reports, 1).await, [None]);
}

// req: ARC-6
#[tokio::test(start_paused = true)]
async fn draining_half_closes_a_stream_waiting_for_its_byte() {
    let draining = CancellationToken::new();
    let cfg = SessionConfig {
        draining: Some(draining.clone()),
        ..REQUIRED
    };
    let router = TestRouter::default();
    let (client, server) = session(router.clone(), cfg);
    // A call in progress keeps the session up after the drain starts.
    let mut busy = client.stream().await;
    busy.send_raw(&[&[0x01][..], &request(1, "Test.Sleep1", &EMPTY_MAP)].concat())
        .await;
    router.wait_calls(1).await;
    // An empty data frame carries the SYN: the server sees the stream, no byte.
    let mut waiting = client.stream().await;
    assert_eq!(waiting.0.get_mut().write(&[]).await.unwrap(), 0);
    waiting.0.get_mut().flush().await.unwrap();
    sleep(Duration::from_millis(10)).await;
    draining.cancel();
    let mut byte = [0];
    let n = timeout(LONG, waiting.0.get_mut().read(&mut byte))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0);
    assert!(
        !waiting.0.get_mut().get_ref().is_closed(),
        "a FIN, not a reset"
    );
    assert_eq!(
        busy.recv().await,
        (ok(1, "Test.Sleep1"), EMPTY_MAP.to_vec())
    );
    ended(server).await.unwrap();
}

// req: ARC-6
#[tokio::test(start_paused = true)]
async fn draining_half_closes_a_stream_under_a_header_deadline() {
    let head = request(2, "Test.Echo", &[]);
    // An idle stream, and one that waits for the rest of its header.
    for part in [&[][..], &head[..head.len() / 2]] {
        let draining = CancellationToken::new();
        let (cfg, reports) = reporting(SessionConfig {
            draining: Some(draining.clone()),
            header_deadline: Some(LONG / 2),
            ..CFG
        });
        let router = TestRouter::default();
        let (client, server) = session(router.clone(), cfg);
        // A call in progress keeps the session up after the drain starts.
        let mut busy = client.stream().await;
        busy.send(1, "Test.Sleep1", &EMPTY_MAP).await;
        router.wait_calls(1).await;
        let mut waiting = client.stream().await;
        // An empty data frame carries the SYN.
        assert_eq!(waiting.0.get_mut().write(part).await.unwrap(), part.len());
        sleep(Duration::from_millis(10)).await;
        draining.cancel();
        let start = Instant::now();
        waiting.fin().await;
        assert!(start.elapsed() < Duration::from_millis(10), "at once");
        assert!(
            !waiting.0.get_mut().get_ref().is_closed(),
            "a FIN, not a reset"
        );
        assert_eq!(closes(&reports, 1).await, [None], "{} bytes", part.len());
        assert_eq!(busy.recv().await.0, ok(1, "Test.Sleep1"));
        ended(server).await.unwrap();
    }
}

/// Serves each connection as a session that drains with the listener.
#[derive(Clone)]
struct Draining(TestRouter);

impl Handler<support::R> for Draining {
    async fn handle(&self, conn: Conn<support::R>) {
        let cfg = SessionConfig {
            draining: Some(conn.draining),
            ..CFG
        };
        let _ = serve_session(conn.io, conn.peer, self.0.clone(), cfg).await;
    }
}

/// What the drain tests share with the server host.
#[derive(Clone, Default)]
struct Host {
    router: TestRouter,
    stop: CancellationToken,
    /// The simulated time `serve` returned at.
    ended: Arc<Mutex<Option<Duration>>>,
    /// The server host's live task count, refreshed every tick.
    tasks: Arc<AtomicUsize>,
}

impl Host {
    /// Starts host `server`: the listener with `drain`, serving [`Draining`] sessions.
    fn start(sim: &mut turmoil::Sim<'_>, drain: Duration) -> Self {
        let host = Self::default();
        let h = host.clone();
        sim.host("server", move || {
            let h = h.clone();
            async move {
                let l = turmoil::net::TcpListener::bind(("0.0.0.0", support::PORT)).await?;
                let cfg = ListenerConfig {
                    drain,
                    ..support::config()
                };
                let table = Arc::new(support::table());
                let handler = Draining(h.router.clone());
                let run = async {
                    serve(TurmoilNet, l, table, cfg, handler, |_| {}, h.stop.clone()).await;
                    *h.ended.lock().unwrap() = Some(now());
                };
                // Inline, not spawned: once `serve` returned, the count is back to the start.
                let monitor = async {
                    loop {
                        h.tasks.store(support::alive_tasks(), Ordering::SeqCst);
                        sleep(TICK).await;
                    }
                };
                tokio::join!(run, monitor);
                Ok(())
            }
        });
        host
    }

    /// Waits until `serve` returned; the simulated time it returned at.
    async fn wait_ended(&self) -> Duration {
        timeout(LONG, async {
            loop {
                if let Some(t) = *self.ended.lock().unwrap() {
                    return t;
                }
                sleep(TICK).await;
            }
        })
        .await
        .unwrap()
    }
}

/// The simulated time.
fn now() -> Duration {
    turmoil::sim_elapsed().unwrap()
}

/// The simulated time since `t`.
fn since(t: Duration) -> Duration {
    now().checked_sub(t).unwrap()
}

/// A yamux session to the server host (`rpc.md` §1: type byte `0x04`).
async fn dial_session() -> Client {
    let mut tcp = support::connect().await;
    tcp.write_all(&[0x04]).await.unwrap();
    Client::new(tcp)
}

// req: WIRE-004
#[test]
fn stop_drains_in_flight_calls() {
    let mut sim = support::sim();
    let host = Host::start(&mut sim, Duration::from_secs(5));
    sim.client("client", async move {
        let client = dial_session().await;
        let mut busy = client.stream().await;
        let mut idle = client.stream().await;
        assert_eq!(idle.call(1, "Test.Echo", &EMPTY_MAP).await.0.seq, 1);
        busy.send(2, "Test.Sleep2", &EMPTY_MAP).await;
        host.router.wait_calls(2).await;
        let stop = now();
        host.stop.cancel();
        // The idle stream is half-closed at once.
        idle.fin().await;
        assert!(since(stop) <= 3 * TICK, "idle FIN after {:?}", since(stop));
        // Half-closed only: the client may still write on it.
        let write = idle.0.get_mut().write_all(&EMPTY_MAP).await;
        assert!(write.is_ok(), "idle stream reset: {write:?}");
        // A stream opened after the stop is reset and reaches no router.
        let mut late = client.stream().await;
        late.send(3, "Test.Echo", &EMPTY_MAP).await;
        late.closed().await;
        // Reset, not half-closed: the stream refuses writes too.
        let write = late.0.get_mut().write_all(&EMPTY_MAP).await;
        assert!(write.is_err(), "late stream only half-closed");
        // The call in progress is answered at 2 s, then its stream is half-closed.
        assert_eq!(
            busy.recv().await,
            (ok(2, "Test.Sleep2"), EMPTY_MAP.to_vec())
        );
        let replied = since(stop);
        let two = Duration::from_secs(2);
        assert!(replied >= two && replied <= two + 3 * TICK, "{replied:?}");
        busy.fin().await;
        assert_eq!(host.router.calls().len(), 2, "{:?}", host.router.calls());
        let ended = host.wait_ended().await.checked_sub(stop).unwrap();
        assert!(ended >= two && ended <= two + 3 * TICK, "{ended:?}");
        // The listener is gone: a new connection is refused or reads EOF.
        if let Ok(c) = turmoil::net::TcpStream::connect(("server", support::PORT)).await {
            assert_eq!(support::until_closed(c).await, Vec::<u8>::new());
        }
        Ok(())
    });
    sim.run().unwrap();
}

// req: ARC-6
#[test]
fn drain_deadline_cuts_long_calls() {
    let mut sim = support::sim();
    let host = Host::start(&mut sim, Duration::from_secs(5));
    sim.client("client", async move {
        sleep(10 * TICK).await;
        let baseline = host.tasks.load(Ordering::SeqCst);
        let client = dial_session().await;
        let mut s = client.stream().await;
        s.send(1, "Test.Sleep30", &EMPTY_MAP).await;
        host.router.wait_calls(1).await;
        let stop = now();
        host.stop.cancel();
        s.closed().await;
        let ended = host.wait_ended().await.checked_sub(stop).unwrap();
        let five = Duration::from_secs(5);
        assert!(
            ended >= five.checked_sub(TICK).unwrap() && ended <= five + TICK,
            "{ended:?}"
        );
        for _ in 0..100 {
            if host.tasks.load(Ordering::SeqCst) == baseline {
                return Ok(());
            }
            sleep(TICK).await;
        }
        panic!(
            "{} tasks alive, baseline {baseline}",
            host.tasks.load(Ordering::SeqCst)
        );
    });
    sim.run().unwrap();
}

// req: ARC-6
#[test]
fn drain_deadline_cuts_a_stream_with_a_header_but_no_body() {
    let mut sim = support::sim();
    let host = Host::start(&mut sim, Duration::from_secs(5));
    sim.client("client", async move {
        let client = dial_session().await;
        let mut s = client.stream().await;
        s.send_raw(&request(1, "Test.Echo", &[])).await;
        sleep(2 * TICK).await;
        let stop = now();
        host.stop.cancel();
        s.closed().await;
        let ended = host.wait_ended().await.checked_sub(stop).unwrap();
        let five = Duration::from_secs(5);
        assert!(
            ended >= five.checked_sub(TICK).unwrap() && ended <= five + TICK,
            "{ended:?}"
        );
        Ok(())
    });
    sim.run().unwrap();
}

// req: WIRE-004
#[test]
fn inbound_ping_is_acked() {
    let mut sim = support::sim();
    let _host = Host::start(&mut sim, Duration::ZERO);
    sim.client("client", async move {
        let mut tcp = support::connect().await;
        // rpc.md §1: type byte 0x04. rpc.md §2: a 12-byte header, version 0, type 2 (ping),
        // flags 1 (SYN), stream ID 0, length 7 (the opaque value).
        tcp.write_all(&[0x04, 0, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 7])
            .await?;
        let sent = now();
        // rpc.md §9.4: both sides ping, so the server's own ping (flags 1) may come first; it
        // is answered with an ACK of its value, as a Go agent does.
        let pong = loop {
            let mut frame = [0u8; 12];
            tcp.read_exact(&mut frame).await?;
            match frame {
                [0, 2, 0, 1, rest @ ..] => {
                    tcp.write_all(&[[0, 2, 0, 2].as_slice(), &rest].concat())
                        .await?;
                }
                _ => break frame,
            }
        };
        // rpc.md §2, §9.4: the peer answers type 2, flags 2 (ACK), the same opaque value.
        assert_eq!(pong, [0, 2, 0, 2, 0, 0, 0, 0, 0, 0, 0, 7]);
        // One tick of link latency each way; the server answers within one tick.
        assert!(since(sent) <= 3 * TICK, "pong after {:?}", since(sent));
        // The session still serves calls.
        let client = Client::new(tcp);
        let mut s = client.stream().await;
        assert_eq!(s.call(1, "Test.Echo", &EMPTY_MAP).await.0.seq, 1);
        Ok(())
    });
    sim.run().unwrap();
}

/// Runs `ValueReader::next` over a slice, which never blocks.
fn scan_now(data: &[u8], max: usize) -> Result<Option<Vec<u8>>, ReadError> {
    let mut r = ValueReader::new(data, max);
    let mut next = std::pin::pin!(r.next());
    let mut cx = Context::from_waker(std::task::Waker::noop());
    match next.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("a slice never blocks"),
    }
}

/// A msgpack length head for `n` in `width` (0 fix, 1 8-bit, 2 16-bit, 3 32-bit); a width that
/// does not exist for the type or cannot hold `n` falls to the next.
fn head(
    width: u8,
    n: usize,
    fix: Option<(u8, usize)>,
    t8: Option<u8>,
    t16: u8,
    t32: u8,
) -> Vec<u8> {
    match (width, fix, t8) {
        (0, Some((base, max)), _) if n <= max => vec![base | u8::try_from(n).unwrap()],
        (0 | 1, _, Some(t)) if n <= 0xff => vec![t, u8::try_from(n).unwrap()],
        (0..=2, _, _) if n <= 0xffff => {
            [&[t16][..], &u16::try_from(n).unwrap().to_be_bytes()].concat()
        }
        _ => [&[t32][..], &u32::try_from(n).unwrap().to_be_bytes()].concat(),
    }
}

/// Valid msgpack of the wire format in every width, nested.
fn msgpack() -> impl Strategy<Value = Vec<u8>> {
    let single = any::<u8>().prop_filter(
        "single-byte forms",
        |b| matches!(b, 0x00..=0x7f | 0xc0 | 0xc2 | 0xc3 | 0xe0..=0xff),
    );
    let widths = vec![
        (0xcc, 1),
        (0xcd, 2),
        (0xce, 4),
        (0xcf, 8),
        (0xd0, 1),
        (0xd1, 2),
        (0xd2, 4),
        (0xd3, 8),
        (0xca, 4),
        (0xcb, 8),
    ];
    let number = (prop::sample::select(widths), any::<[u8; 8]>())
        .prop_map(|((tag, n), b): ((u8, usize), [u8; 8])| [&[tag][..], &b[..n]].concat());
    let raw = (
        0u8..4,
        any::<bool>(),
        proptest::collection::vec(any::<u8>(), 0..40),
    )
        .prop_map(|(w, bin, data)| {
            let mut v = if bin {
                head(w.max(1), data.len(), None, Some(0xc4), 0xc5, 0xc6)
            } else {
                head(w, data.len(), Some((0xa0, 31)), Some(0xd9), 0xda, 0xdb)
            };
            v.extend(data);
            v
        });
    let leaf = prop_oneof![single.prop_map(|b| vec![b]), number, raw];
    leaf.prop_recursive(4, 64, 8, |inner| {
        prop_oneof![
            (0u8..4, proptest::collection::vec(inner.clone(), 0..8)).prop_map(|(w, items)| {
                let h = head(w, items.len(), Some((0x90, 15)), None, 0xdc, 0xdd);
                [h, items.concat()].concat()
            }),
            (0u8..4, proptest::collection::vec(inner, 0..12)).prop_map(|(w, kv)| {
                let n = kv.len() / 2;
                let h = head(w, n, Some((0x80, 15)), None, 0xde, 0xdf);
                [h, kv[..2 * n].concat()].concat()
            }),
        ]
    })
}

/// An extension tag, which the scanner refuses at once and the codec only once it is whole.
fn is_ext(tag: u8) -> bool {
    matches!(tag, 0xc7..=0xc9 | 0xd4..=0xd8)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1000))]

    // req: ARC-6
    #[test]
    fn scanner_agrees_with_the_codec_on_valid_values(
        v in msgpack(),
        tail in proptest::collection::vec(any::<u8>(), 0..8),
    ) {
        let data = [v.clone(), tail].concat();
        let (_, used) =
            kiyome_codec::from_slice_partial::<serde::de::IgnoredAny>(&data).unwrap();
        prop_assert_eq!(used, v.len());
        prop_assert_eq!(scan_now(&data, 1 << 20).unwrap(), Some(v.clone()));
        prop_assert_eq!(scan_now(&v, v.len()).unwrap(), Some(v.clone()));
        prop_assert!(
            matches!(scan_now(&v, v.len() - 1), Err(ReadError::TooLarge { .. })),
            "max = len - 1"
        );
        for cut in 1..v.len() {
            prop_assert!(
                matches!(scan_now(&v[..cut], 1 << 20), Err(ReadError::Truncated)),
                "prefix {}", cut
            );
        }
    }

    // req: ARC-6
    #[test]
    fn scanner_agrees_with_the_codec_on_random_bytes(
        bytes in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let codec = kiyome_codec::from_slice_partial::<serde::de::IgnoredAny>(&bytes);
        let scan = scan_now(&bytes, 1 << 20);
        let agree = match (&scan, &codec) {
            (Ok(Some(v)), Ok((_, used))) => v.len() == *used,
            (Ok(None), _) => bytes.is_empty(),
            // A size announced past the cap fails before its bytes arrive, whatever follows.
            (Err(ReadError::TooLarge { .. }), Err(_))
            | (Err(ReadError::Truncated), Err(kiyome_codec::Error::Truncated))
            // The scanner has no depth limit (it keeps one count, not a stack); depth is
            // enforced where values are decoded: the header here, the body by the product.
            | (_, Err(kiyome_codec::Error::TooDeep(_))) => true,
            (Err(ReadError::Invalid(kiyome_codec::Error::InvalidTag(t))), Err(e)) => {
                is_ext(*t) || *e == kiyome_codec::Error::InvalidTag(*t)
            }
            _ => false,
        };
        prop_assert!(agree, "scanner {:?}, codec {:?}", scan, codec);
    }
}
