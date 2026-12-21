//! Test harness: a turmoil [`Net`], a test dispatch table, an echo handler, a task counter and a
//! test PKI generated at run time (no key material is committed).

#![allow(dead_code)] // each test crate uses a different part

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kiyome_rpc::{
    Action, Conn, DispatchTable, Handler, ListenerConfig, Net, Report, TlsInfo, serve,
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::client::TlsStream;
use tokio_util::sync::CancellationToken;

/// The listener's port in the simulation.
pub const PORT: u16 = 9000;
/// The test's refusal reason.
pub const REASON: &str = "test reason";
/// One simulation step.
pub const TICK: Duration = Duration::from_millis(1);

/// Routes of the test table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum R {
    /// `0x04`, inner `0x04`, ALPN `test/a`.
    A,
    /// `0x07` (allowed plain when TLS is required), inner `0x05`, ALPN `test/b`.
    B,
}

/// The test's TLS upgrade byte.
pub const TLS: u8 = 0x03;
/// The test's native-TLS byte (a TLS handshake record).
pub const NATIVE: u8 = 0x16;

/// The test table. No product's meaning is implied:
/// - plain: `0x04` served, `0x07` served (and allowed when TLS is required), `0x01` refused,
///   [`TLS`] upgrades;
/// - inside TLS: `0x04` and `0x05` served, `0x01` refused, [`TLS`] is TLS-in-TLS;
/// - native TLS on [`NATIVE`]: ALPN `test/a` and `test/b` served, `test/refused` refused,
///   `test/tls` is TLS-in-TLS.
pub fn table() -> DispatchTable<R> {
    DispatchTable::new()
        .byte(0x04, Action::Serve(R::A))
        .byte(0x07, Action::Serve(R::B))
        .byte(0x01, Action::Refuse(REASON))
        .byte(TLS, Action::Tls)
        .inner(0x04, Action::Serve(R::A))
        .inner(0x05, Action::Serve(R::B))
        .inner(0x01, Action::Refuse(REASON))
        .inner(TLS, Action::Tls)
        .native_tls(NATIVE)
        .alpn("test/a", Action::Serve(R::A))
        .alpn("test/b", Action::Serve(R::B))
        .alpn("test/refused", Action::Refuse(REASON))
        .alpn("test/tls", Action::Tls)
        .plain_allowed_when_tls_required(0x07)
}

/// The default config: a 5 s deadline, no TLS and no cap.
pub fn config() -> ListenerConfig {
    ListenerConfig::default()
}

/// A config with a per-IP cap.
pub fn capped(n: usize) -> ListenerConfig {
    ListenerConfig {
        max_conns_per_ip: NonZeroUsize::new(n),
        ..config()
    }
}

/// turmoil's simulated TCP.
#[derive(Debug, Clone, Copy)]
pub struct TurmoilNet;

impl Net for TurmoilNet {
    type Stream = turmoil::net::TcpStream;
    type Listener = turmoil::net::TcpListener;

    fn accept(
        &self,
        l: &Self::Listener,
    ) -> impl Future<Output = io::Result<(Self::Stream, SocketAddr)>> + Send {
        l.accept()
    }

    fn connect(&self, addr: &str) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        turmoil::net::TcpStream::connect(addr.to_owned())
    }
}

/// A config with TLS from `pki`.
pub fn tls_config(pki: &Pki) -> ListenerConfig {
    ListenerConfig {
        tls: Some(pki.server()),
        ..config()
    }
}

/// Reads one byte, writes it back, then holds the connection until the client closes.
#[derive(Debug, Clone, Default)]
pub struct Echo {
    /// Routes the handler was given.
    pub seen: Arc<Mutex<Vec<R>>>,
    /// The TLS info of each connection, in the same order.
    pub tls: Arc<Mutex<Vec<Option<TlsInfo>>>>,
}

impl Handler<R> for Echo {
    async fn handle(&self, mut conn: Conn<R>) {
        self.seen.lock().unwrap().push(conn.route);
        self.tls.lock().unwrap().push(conn.tls.take());
        let mut b = [0u8];
        if conn.io.read_exact(&mut b).await.is_ok() && conn.io.write_all(&b).await.is_ok() {
            let _ = tokio::io::copy(&mut conn.io, &mut tokio::io::sink()).await;
        }
    }
}

/// tokio's count of live tasks on the current runtime (each turmoil host has its own).
pub fn alive_tasks() -> usize {
    tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks()
}

/// What the server host shares with the test.
#[derive(Debug, Clone, Default)]
pub struct Server {
    /// Every report, in order.
    pub reports: Arc<Mutex<Vec<Report<R>>>>,
    /// The server host's live task count, refreshed every tick.
    pub tasks: Arc<AtomicUsize>,
    /// The echo handler's record.
    pub echo: Echo,
    /// Stops the listener.
    pub stop: CancellationToken,
    /// Drops the `serve` future without stopping it.
    pub kill: CancellationToken,
    /// Set once `serve` returned, was dropped or panicked.
    pub done: Arc<AtomicBool>,
    /// Makes the report callback panic (after recording the report).
    pub panic_on_report: Arc<AtomicBool>,
}

impl Server {
    /// Starts host `server` with `net` and `cfg`.
    pub fn start<N>(sim: &mut turmoil::Sim<'_>, net: N, cfg: ListenerConfig) -> Self
    where
        N: Net<Listener = turmoil::net::TcpListener>,
    {
        let server = Self::default();
        let shared = server.clone();
        sim.host("server", move || {
            let (net, cfg, s) = (net.clone(), cfg.clone(), shared.clone());
            async move {
                let listener = turmoil::net::TcpListener::bind(("0.0.0.0", PORT)).await?;
                let (reports, panics) = (Arc::clone(&s.reports), Arc::clone(&s.panic_on_report));
                // Its own task, so the test can drop it (`kill`) or let it panic.
                let mut task = tokio::spawn(serve(
                    net,
                    listener,
                    Arc::new(table()),
                    cfg,
                    s.echo.clone(),
                    move |r| {
                        reports.lock().unwrap().push(r);
                        assert!(!panics.load(Ordering::SeqCst), "report callback panics");
                    },
                    s.stop.clone(),
                ));
                let run = async {
                    tokio::select! {
                        _ = &mut task => {}
                        () = s.kill.cancelled() => {
                            task.abort();
                            let _ = task.await;
                        }
                    }
                    s.done.store(true, Ordering::SeqCst);
                };
                // The task count stays live after `serve` ended, for the leak checks.
                let monitor = async {
                    loop {
                        s.tasks.store(alive_tasks(), Ordering::SeqCst);
                        tokio::time::sleep(TICK).await;
                    }
                };
                tokio::join!(run, monitor);
                Ok(())
            }
        });
        server
    }

    /// The reports so far.
    pub fn reports(&self) -> Vec<Report<R>> {
        self.reports.lock().unwrap().clone()
    }

    /// Waits until there are `n` reports and returns them.
    pub async fn wait_reports(&self, n: usize) -> Vec<Report<R>> {
        for _ in 0..60_000 {
            let r = self.reports();
            if r.len() >= n {
                return r;
            }
            tokio::time::sleep(TICK).await;
        }
        panic!("{n} reports expected, got {:?}", self.reports());
    }
}

/// Waits until the server host runs `n` tasks; panics after 1 s.
pub async fn wait_tasks(s: &Server, n: usize) {
    for _ in 0..1000 {
        if s.tasks.load(Ordering::SeqCst) == n {
            return;
        }
        tokio::time::sleep(TICK).await;
    }
    panic!(
        "{} tasks alive, {n} expected",
        s.tasks.load(Ordering::SeqCst)
    );
}

/// Connects to the server, retrying while it starts.
pub async fn connect() -> turmoil::net::TcpStream {
    for _ in 0..100 {
        if let Ok(s) = turmoil::net::TcpStream::connect(("server", PORT)).await {
            return s;
        }
        tokio::time::sleep(TICK).await;
    }
    panic!("server did not start");
}

/// Sends `bytes`, half-closes and returns everything the server sent until it closed.
pub async fn exchange(bytes: &[u8]) -> Vec<u8> {
    let mut s = connect().await;
    s.write_all(bytes).await.unwrap();
    s.shutdown().await.unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    out
}

/// A simulation long enough for the 5 s deadline tests. The link latency is fixed: turmoil's
/// default is random (0 to 100 ms) from an OS-seeded RNG, which made timing bounds flaky.
pub fn sim<'a>() -> turmoil::Sim<'a> {
    turmoil::Builder::new()
        .simulation_duration(Duration::from_secs(120))
        .tick_duration(TICK)
        .min_message_latency(TICK)
        .max_message_latency(TICK)
        .build()
}

/// The name the server certificate carries and clients verify.
pub const SERVER_NAME: &str = "server.test.example";

/// A CA generated at run time; its key never leaves memory.
pub struct Pki {
    ca: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
}

type Leaf = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

impl Pki {
    /// A fresh CA.
    pub fn new() -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = params.self_signed(&key).unwrap().der().clone();
        Self {
            ca,
            issuer: Issuer::new(params, key),
        }
    }

    fn leaf(&self, name: &str) -> Leaf {
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec![name.to_owned()])
            .unwrap()
            .signed_by(&key, &self.issuer)
            .unwrap();
        (
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
    }

    fn roots(&self) -> Arc<RootCertStore> {
        let mut roots = RootCertStore::empty();
        roots.add(self.ca.clone()).unwrap();
        Arc::new(roots)
    }

    /// Server TLS for [`SERVER_NAME`]; requires a client certificate from this CA. No ALPN names.
    pub fn server(&self) -> Arc<ServerConfig> {
        let verifier = WebPkiClientVerifier::builder_with_provider(self.roots(), provider())
            .build()
            .unwrap();
        let (chain, key) = self.leaf(SERVER_NAME);
        let cfg = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)
            .unwrap();
        Arc::new(cfg)
    }

    /// Client TLS trusting this CA, offering `alpn`, with a certificate signed by `signer` (a
    /// different `Pki` makes it untrusted). Also returns that certificate.
    pub fn client_with_cert(
        &self,
        signer: &Pki,
        alpn: &[&str],
    ) -> (Arc<ClientConfig>, CertificateDer<'static>) {
        let (chain, key) = signer.leaf("client.test.example");
        let cert = chain.first().unwrap().clone();
        let mut cfg = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(self.roots())
            .with_client_auth_cert(chain, key)
            .unwrap();
        cfg.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        (Arc::new(cfg), cert)
    }

    /// Client TLS trusting this CA, offering `alpn`, with no client certificate.
    pub fn client_without_cert(&self, alpn: &[&str]) -> Arc<ClientConfig> {
        let mut cfg = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(self.roots())
            .with_no_client_auth();
        cfg.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        Arc::new(cfg)
    }

    /// The first flight of a handshake with `client`: the record carrying its `ClientHello`.
    pub fn client_hello(client: Arc<ClientConfig>) -> Vec<u8> {
        let name = ServerName::try_from(SERVER_NAME).unwrap();
        let mut c = rustls::ClientConnection::new(client, name).unwrap();
        let mut out = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut out).unwrap();
        }
        out
    }

    /// [`Pki::client_with_cert`] without the certificate.
    pub fn client(&self, signer: &Pki, alpn: &[&str]) -> Arc<ClientConfig> {
        self.client_with_cert(signer, alpn).0
    }
}

/// aws-lc-rs, the provider of DEP-5.
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Connects, writes `prefix` (the upgrade byte) if given, then runs a TLS handshake for
/// [`SERVER_NAME`]. Without a prefix this is native TLS.
pub async fn tls_connect(
    prefix: Option<u8>,
    client: Arc<ClientConfig>,
) -> io::Result<TlsStream<turmoil::net::TcpStream>> {
    let mut c = connect().await;
    if let Some(b) = prefix {
        c.write_all(&[b]).await?;
    }
    let name = ServerName::try_from(SERVER_NAME).unwrap();
    tokio_rustls::TlsConnector::from(client)
        .connect(name, c)
        .await
}

/// Writes `byte` on `io`, reads it back from the echo handler, then closes.
pub async fn echo_through(
    mut io: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    byte: u8,
) {
    io.write_all(&[byte]).await.unwrap();
    // A TLS stream may hold part of the record until flushed.
    io.flush().await.unwrap();
    let mut b = [0u8];
    io.read_exact(&mut b).await.unwrap();
    assert_eq!(b, [byte], "echoed through the route");
    io.shutdown().await.unwrap();
    let _ = io.read_to_end(&mut Vec::new()).await;
}

/// Reads until the server closes; errors (a TLS close without `close_notify`) count as closed.
pub async fn until_closed(mut io: impl tokio::io::AsyncRead + Unpin) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = io.read_to_end(&mut out).await;
    out
}

/// Writes at most 1, 2, 3, 1, 2, 3, ... bytes per call, so the peer reads them in pieces. The
/// first write is one byte, followed by `pause` before the next.
pub struct Trickle<S> {
    inner: S,
    writes: usize,
    pause: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    pause_for: Duration,
}

impl<S> Trickle<S> {
    /// Wraps `inner`.
    pub fn new(inner: S, pause: Duration) -> Self {
        Self {
            inner,
            writes: 0,
            pause: None,
            pause_for: pause,
        }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Trickle<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Trickle<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        if let Some(p) = self.pause.as_mut() {
            std::task::ready!(p.as_mut().poll(cx));
            self.pause = None;
        }
        let n = buf.len().min(self.writes % 3 + 1);
        let r = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf.get(..n).unwrap_or(buf));
        if matches!(r, std::task::Poll::Ready(Ok(_))) {
            if self.writes == 0 {
                self.pause = Some(Box::pin(tokio::time::sleep(self.pause_for)));
            }
            self.writes += 1;
        }
        r
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
