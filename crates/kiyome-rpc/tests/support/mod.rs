//! Test harness: a turmoil [`Net`], a test dispatch table, an echo handler and a task counter.

#![allow(dead_code)] // each test crate uses a different part

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kiyome_rpc::{Action, Conn, DispatchTable, Handler, ListenerConfig, Net, Report, serve};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
    /// `0x04`.
    A,
}

/// The test table: `0x04` is served, `0x01` refused. No product's meaning is implied.
pub fn table() -> DispatchTable<R> {
    DispatchTable::new()
        .byte(0x04, Action::Serve(R::A))
        .byte(0x01, Action::Refuse(REASON))
}

/// A config with a 5 s deadline, no TLS and no cap.
pub fn config() -> ListenerConfig {
    ListenerConfig {
        handshake_timeout: Duration::from_secs(5),
        tls: None,
        require_tls: false,
        max_conns_per_ip: None,
    }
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

/// Reads one byte, writes it back, then holds the connection until the client closes.
#[derive(Debug, Clone, Default)]
pub struct Echo {
    /// Routes the handler was given.
    pub seen: Arc<Mutex<Vec<R>>>,
}

impl Handler<R> for Echo {
    async fn handle(&self, mut conn: Conn<R>) {
        self.seen.lock().unwrap().push(conn.route);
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
                let reports = Arc::clone(&s.reports);
                let tasks = Arc::clone(&s.tasks);
                let monitor = async move {
                    loop {
                        tasks.store(alive_tasks(), Ordering::SeqCst);
                        tokio::time::sleep(TICK).await;
                    }
                };
                tokio::select! {
                    () = serve(
                        net,
                        listener,
                        Arc::new(table()),
                        cfg,
                        s.echo.clone(),
                        move |r| reports.lock().unwrap().push(r),
                        s.stop.clone(),
                    ) => {}
                    () = monitor => {}
                }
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

/// A simulation long enough for the 5 s deadline tests.
pub fn sim<'a>() -> turmoil::Sim<'a> {
    turmoil::Builder::new()
        .simulation_duration(Duration::from_secs(120))
        .tick_duration(TICK)
        .build()
}
