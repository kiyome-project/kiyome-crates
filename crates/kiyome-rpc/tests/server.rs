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
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use kiyome_rpc::{
    EMPTY_MAP, ReadError, Reply, RequestHeader, ResponseHeader, Router, SessionConfig,
    SessionError, ValueReader, serve_session,
};
use proptest::prelude::*;
use tokio::io::{AsyncRead, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

const PEER: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 1);
const CFG: SessionConfig = SessionConfig {
    max_value: 1024,
    max_streams: 16,
    header_options: kiyome_codec::Options::consul(),
};
const LONG: Duration = Duration::from_secs(60);

/// Echoes the body, except for a few test methods.
#[derive(Clone, Default)]
struct TestRouter {
    calls: Arc<Mutex<Vec<Call>>>,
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
        _peer: SocketAddr,
    ) -> impl Future<Output = Reply> + Send {
        self.calls
            .lock()
            .unwrap()
            .push((method.clone(), body.clone()));
        async move {
            match method.as_str() {
                "PreparedQuery.Get" => Err("Query not found".to_owned()),
                "Test.Slow" => {
                    sleep(Duration::from_secs(10)).await;
                    Ok(body)
                }
                "Test.Hang" => std::future::pending().await,
                _ => Ok(body),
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
    fn new(io: DuplexStream) -> Self {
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

type Body = BTreeMap<String, (Vec<u64>, String, i64, bool, f64, Option<Vec<u8>>)>;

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
        let body: Body = body;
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

// req: WIRE-007
#[tokio::test]
async fn error_reply_matches_the_recorded_bytes() {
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
    let (client, server) = session(TestRouter::default(), CFG);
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
#[tokio::test]
async fn malformed_header_closes_the_stream() {
    let (client, _server) = session(TestRouter::default(), CFG);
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
    let mut ok_stream = client.stream().await;
    assert_eq!(ok_stream.call(2, "Test.Echo", &EMPTY_MAP).await.0.seq, 2);
}

// req: WIRE-004
#[tokio::test]
async fn header_without_service_method_closes_the_stream() {
    let (client, _server) = session(TestRouter::default(), CFG);
    let mut s = client.stream().await;
    // {"Seq": 1}
    s.send_raw(&[0x81, 0xa3, b'S', b'e', b'q', 0x01, 0x80])
        .await;
    s.closed().await;
    // Other keys are ignored, so a header with only Seq and ServiceMethod and one with an extra
    // key both decode.
    let mut t = client.stream().await;
    let mut extra = vec![0x83, 0xa3, b'F', b'o', b'o', 0xc0];
    extra.extend_from_slice(&request(5, "Test.Echo", &[0x80])[1..]);
    t.send_raw(&extra).await;
    assert_eq!(t.recv().await, (ok(5, "Test.Echo"), vec![0x80]));
    assert_eq!(t.call(6, "Test.Echo", &[0x80]).await.0.seq, 6);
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
#[tokio::test]
async fn streams_over_the_limit_are_refused() {
    let cfg = SessionConfig {
        max_streams: 2,
        ..CFG
    };
    let (client, server) = session(TestRouter::default(), cfg);
    let mut a = client.stream().await;
    let mut b = client.stream().await;
    a.send(1, "Test.Hang", &EMPTY_MAP).await;
    b.send(2, "Test.Hang", &EMPTY_MAP).await;
    let mut c = client.stream().await;
    c.send(3, "Test.Echo", &EMPTY_MAP).await;
    c.closed().await;
    drop((a, b, c));
    client.close().await;
    ended(server).await.unwrap();
}
