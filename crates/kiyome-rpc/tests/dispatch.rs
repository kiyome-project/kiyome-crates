//! First-byte dispatch over turmoil's simulated TCP (ADR-0015, `rpc.md` §8.1).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test-only crate

mod support;

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use kiyome_rpc::net::TurmoilNet;
use kiyome_rpc::{Action, Closed, DispatchTable, ListenerConfig, Net, TokioNet, serve};
use proptest::prelude::*;
use support::{
    Echo, R, REASON, Server, TICK, capped, config, connect, exchange, sim, until_closed, wait_tasks,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// No bytes: what a closed connection sent back.
const NONE: &[u8] = &[];

fn closed(s: &Server) -> Vec<Option<Closed>> {
    s.reports().into_iter().map(|r| r.closed).collect()
}

// req: WIRE-005
#[test]
fn plain_byte_reaches_its_route() {
    let mut sim = sim();
    let server = Server::start(&mut sim, TurmoilNet, config());
    let s = server.clone();
    sim.client("client", async move {
        let mut c = connect().await;
        c.write_all(&[0x04, 0x42]).await?;
        let mut b = [0u8];
        c.read_exact(&mut b).await?;
        assert_eq!(b, [0x42], "the type byte is consumed");
        c.shutdown().await?;
        let r = s.wait_reports(1).await;
        assert_eq!(r[0].route, Some(R::A));
        assert_eq!(r[0].closed, None);
        assert_eq!(*s.echo.seen.lock().unwrap(), vec![R::A]);
        Ok(())
    });
    sim.run().unwrap();
}

// req: WIRE-005
#[test]
fn unknown_byte_closes_with_the_byte() {
    let mut sim = sim();
    let server = Server::start(&mut sim, TurmoilNet, config());
    let s = server.clone();
    sim.client("client", async move {
        assert_eq!(exchange(&[0x0a]).await, NONE, "nothing is written back");
        s.wait_reports(1).await;
        assert_eq!(closed(&s), vec![Some(Closed::Unknown(0x0a))]);
        assert_eq!(
            Closed::Unknown(0x0a).to_string(),
            "unrecognized RPC byte 0x0a"
        );
        Ok(())
    });
    sim.run().unwrap();
}

// req: WIRE-005
#[test]
fn refused_byte_closes_with_its_reason() {
    let mut sim = sim();
    let server = Server::start(&mut sim, TurmoilNet, config());
    let s = server.clone();
    sim.client("client", async move {
        assert_eq!(exchange(&[0x01]).await, NONE);
        let r = s.wait_reports(1).await;
        assert_eq!(r[0].closed, Some(Closed::Refused(REASON)));
        assert_eq!(r[0].route, None);
        Ok(())
    });
    sim.run().unwrap();
}

// req: WIRE-005
#[test]
fn silence_closes_after_the_handshake_timeout() {
    let mut sim = sim();
    let server = Server::start(&mut sim, TurmoilNet, config());
    let s = server.clone();
    sim.client("client", async move {
        let mut c = connect().await;
        let mut out = Vec::new();
        c.read_to_end(&mut out).await?;
        assert_eq!(out, NONE);
        let r = s.wait_reports(1).await;
        assert_eq!(r[0].closed, Some(Closed::Timeout));
        let t = r[0].routed_after;
        let deadline = Duration::from_secs(5);
        assert!(t >= deadline && t <= deadline + TICK, "closed after {t:?}");
        Ok(())
    });
    sim.run().unwrap();
}

// req: WIRE-005
#[test]
fn eof_before_the_byte_closes() {
    let mut sim = sim();
    let server = Server::start(&mut sim, TurmoilNet, config());
    let s = server.clone();
    sim.client("client", async move {
        assert_eq!(exchange(&[]).await, NONE);
        s.wait_reports(1).await;
        assert_eq!(closed(&s), vec![Some(Closed::Eof)]);
        Ok(())
    });
    sim.run().unwrap();
}

/// turmoil's net whose first `fails` accepts fail with `EMFILE`; it records when each was called.
#[derive(Clone)]
struct FailN {
    fails: usize,
    calls: Arc<Mutex<Vec<Instant>>>,
}

const EMFILE: i32 = 24;

impl FailN {
    fn new(fails: usize) -> Self {
        Self {
            fails,
            calls: Arc::default(),
        }
    }

    fn calls(&self) -> Vec<Instant> {
        self.calls.lock().unwrap().clone()
    }
}

impl Net for FailN {
    type Stream = turmoil::net::TcpStream;
    type Listener = turmoil::net::TcpListener;

    async fn accept(&self, l: &Self::Listener) -> io::Result<(Self::Stream, std::net::SocketAddr)> {
        let n = {
            let mut calls = self.calls.lock().unwrap();
            calls.push(Instant::now());
            calls.len()
        };
        if n <= self.fails {
            return Err(io::Error::from_raw_os_error(EMFILE));
        }
        TurmoilNet.accept(l).await
    }

    async fn connect(&self, addr: &str) -> io::Result<Self::Stream> {
        TurmoilNet.connect(addr).await
    }
}

// req: ARC-6
#[test]
fn accept_error_backs_off_and_keeps_listening() {
    let mut sim = sim();
    let server = Server::start(&mut sim, FailN::new(1), config());
    let s = server.clone();
    sim.client("client", async move {
        assert_eq!(exchange(&[0x04, 7]).await, vec![7]);
        let r = s.wait_reports(2).await;
        let emfile = io::Error::from_raw_os_error(EMFILE).kind();
        assert_eq!(r[0].closed, Some(Closed::Accept(emfile)));
        assert_eq!(r[0].peer, None);
        assert_eq!((r[1].route, r[1].closed.clone()), (Some(R::A), None));
        Ok(())
    });
    sim.run().unwrap();
}

// req: ARC-6
#[test]
fn connections_per_ip_are_capped() {
    let mut sim = sim();
    let server = Server::start(&mut sim, TurmoilNet, capped(2));
    let s = server.clone();
    sim.client("client", async move {
        let mut held = Vec::new();
        for _ in 0..2 {
            let mut c = connect().await;
            c.write_all(&[0x04, 1]).await?;
            let mut b = [0u8];
            c.read_exact(&mut b).await?;
            held.push(c);
        }
        assert_eq!(exchange(&[0x04, 1]).await, NONE, "third is closed");
        let r = s.wait_reports(1).await;
        assert_eq!(r[0].closed, Some(Closed::TooManyConns));
        drop(held.pop());
        s.wait_reports(2).await;
        assert_eq!(exchange(&[0x04, 9]).await, vec![9], "a slot is free again");
        Ok(())
    });
    sim.run().unwrap();
}

// req: ARC-6
#[test]
fn no_task_leaks_after_close() {
    let mut sim = sim();
    let server = Server::start(&mut sim, TurmoilNet, capped(40));
    let s = server.clone();
    sim.client("client", async move {
        tokio::time::sleep(10 * TICK).await;
        let baseline = s.tasks.load(Ordering::SeqCst);
        let inputs: [&[u8]; 5] = [&[0x04, 1], &[0x0a], &[0x01], &[], &[0x04]];
        let mut clients = tokio::task::JoinSet::new();
        for i in 0..50 {
            let bytes = inputs[i % inputs.len()];
            clients.spawn(async move { exchange(bytes).await });
        }
        // Two held connections stay silent until the deadline closes them.
        for _ in 0..2 {
            clients.spawn(async move {
                let mut c = connect().await;
                let mut out = Vec::new();
                let _ = c.read_to_end(&mut out).await;
                out
            });
        }
        while clients.join_next().await.is_some() {}
        s.wait_reports(52).await;
        for _ in 0..100 {
            if s.tasks.load(Ordering::SeqCst) == baseline {
                return Ok(());
            }
            tokio::time::sleep(TICK).await;
        }
        panic!(
            "{} tasks alive, baseline {baseline}",
            s.tasks.load(Ordering::SeqCst)
        );
    });
    sim.run().unwrap();
}

// req: ARC-6
#[test]
fn accept_backoff_doubles_to_one_second() {
    let net = FailN::new(11);
    let mut sim = sim();
    let server = Server::start(&mut sim, net.clone(), config());
    let s = server.clone();
    sim.client("client", async move {
        // The twelfth accept is real: it serves this connection.
        assert_eq!(exchange(&[0x04, 7]).await, vec![7]);
        s.wait_reports(12).await;
        // Eleven failures and the accept that served; the loop is already in its next accept.
        let calls = &net.calls()[..12];
        let gaps: Vec<Duration> = calls.windows(2).map(|w| w[1] - w[0]).collect();
        let want = [5, 10, 20, 40, 80, 160, 320, 640, 1000, 1000, 1000].map(Duration::from_millis);
        assert_eq!(gaps.len(), want.len(), "{gaps:?}");
        for (got, want) in gaps.iter().zip(want) {
            assert!(*got >= want && *got <= want + 2 * TICK, "{gaps:?}");
        }
        Ok(())
    });
    sim.run().unwrap();
}

// req: ARC-6
#[test]
fn stop_during_backoff_returns_promptly() {
    let net = FailN::new(usize::MAX);
    let mut sim = sim();
    let server = Server::start(&mut sim, net.clone(), config());
    let s = server.clone();
    sim.client("client", async move {
        // After ten failures the loop sleeps 1 s; stop in the middle of that.
        while net.calls().len() < 10 {
            tokio::time::sleep(TICK).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let accepts = net.calls().len();
        s.stop.cancel();
        for _ in 0..2 {
            tokio::time::sleep(TICK).await;
        }
        assert!(s.done.load(Ordering::SeqCst), "serve still running");
        assert_eq!(net.calls().len(), accepts, "no accept after stop");
        Ok(())
    });
    sim.run().unwrap();
}

/// A served connection and one still waiting for its first byte, both held open; returns them
/// with the server host's task count before they connected.
async fn hold_two(s: &Server) -> (usize, turmoil::net::TcpStream, turmoil::net::TcpStream) {
    tokio::time::sleep(10 * TICK).await;
    let baseline = s.tasks.load(Ordering::SeqCst);
    let mut served = connect().await;
    served.write_all(&[0x04, 1]).await.unwrap();
    let mut b = [0u8];
    served.read_exact(&mut b).await.unwrap();
    let silent = connect().await;
    wait_tasks(s, baseline + 2).await;
    (baseline, served, silent)
}

/// After `serve` ended: it is done, its task and both connection tasks are gone, and both
/// connections are closed well before the 5 s handshake deadline.
async fn assert_all_ended(
    s: &Server,
    baseline: usize,
    served: turmoil::net::TcpStream,
    silent: turmoil::net::TcpStream,
) {
    let t = Instant::now();
    wait_tasks(s, baseline - 1).await; // `serve`'s own task is gone too
    assert!(s.done.load(Ordering::SeqCst));
    assert_eq!(
        until_closed(silent).await,
        NONE,
        "waiting connection closed"
    );
    assert_eq!(until_closed(served).await, NONE, "served connection closed");
    assert!(
        t.elapsed() < Duration::from_millis(100),
        "{:?}",
        t.elapsed()
    );
}

// req: ARC-6
#[test]
fn stop_ends_every_connection() {
    let mut sim = sim();
    let server = Server::start(&mut sim, TurmoilNet, config());
    let s = server.clone();
    sim.client("client", async move {
        let (baseline, held, silent) = hold_two(&s).await;
        s.stop.cancel();
        assert_all_ended(&s, baseline, held, silent).await;
        Ok(())
    });
    sim.run().unwrap();
}

// req: ARC-6
#[test]
fn dropping_serve_ends_every_connection() {
    let mut sim = sim();
    let server = Server::start(&mut sim, TurmoilNet, config());
    let s = server.clone();
    sim.client("client", async move {
        let (baseline, held, silent) = hold_two(&s).await;
        s.kill.cancel();
        assert_all_ended(&s, baseline, held, silent).await;
        Ok(())
    });
    sim.run().unwrap();
}

// req: ARC-6
#[test]
fn report_panic_ends_every_connection() {
    let mut sim = sim();
    let server = Server::start(&mut sim, TurmoilNet, capped(2));
    let s = server.clone();
    sim.client("client", async move {
        let (baseline, held, silent) = hold_two(&s).await;
        s.panic_on_report.store(true, Ordering::SeqCst);
        // The third connection is refused in the accept loop; reporting that panics `serve`.
        until_closed(connect().await).await;
        assert_all_ended(&s, baseline, held, silent).await;
        assert_eq!(closed(&s), vec![Some(Closed::TooManyConns)]);
        Ok(())
    });
    sim.run().unwrap();
}

// req: ARC-6
#[test]
fn total_connections_are_capped() {
    let mut sim = sim();
    let cfg = ListenerConfig {
        max_conns: NonZeroUsize::new(2),
        ..config()
    };
    let server = Server::start(&mut sim, TurmoilNet, cfg);
    let s = server.clone();
    sim.client("client", async move {
        let mut held = Vec::new();
        for _ in 0..2 {
            let mut c = connect().await;
            c.write_all(&[0x04, 1]).await?;
            let mut b = [0u8];
            c.read_exact(&mut b).await?;
            held.push(c);
        }
        assert_eq!(exchange(&[0x04, 1]).await, NONE, "third is closed");
        let r = s.wait_reports(1).await;
        assert_eq!(r[0].closed, Some(Closed::AtCapacity));
        drop(held.pop());
        s.wait_reports(2).await;
        assert_eq!(exchange(&[0x04, 9]).await, vec![9], "a slot is free again");
        Ok(())
    });
    sim.run().unwrap();
}

/// turmoil's network, whose accepted connections come from the addresses in the list, in turn.
#[derive(Clone, Default)]
struct Peers(Arc<Mutex<VecDeque<IpAddr>>>);

impl Peers {
    /// Connects as `ip`: the open connection, or `None` if the server refused it.
    async fn dial(&self, ip: &str) -> Option<turmoil::net::TcpStream> {
        self.0.lock().unwrap().push_back(ip.parse().unwrap());
        let mut c = connect().await;
        c.write_all(&[0x04, 1]).await.ok()?;
        let mut b = [0u8];
        c.read_exact(&mut b).await.ok()?;
        Some(c)
    }
}

impl Net for Peers {
    type Stream = turmoil::net::TcpStream;
    type Listener = turmoil::net::TcpListener;

    async fn accept(&self, l: &Self::Listener) -> io::Result<(Self::Stream, std::net::SocketAddr)> {
        let (stream, peer) = l.accept().await?;
        let ip = self.0.lock().unwrap().pop_front().unwrap();
        Ok((stream, (ip, peer.port()).into()))
    }

    fn connect(&self, addr: &str) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        TurmoilNet.connect(addr)
    }
}

/// At most two connections in all and two of an address; those of 192.0.2.9 are not counted while
/// the flag is set. Also what the hook was asked.
fn uncounted() -> (ListenerConfig, Arc<AtomicBool>, Arc<Mutex<Vec<IpAddr>>>) {
    let (on, asked) = (Arc::new(AtomicBool::new(true)), Arc::default());
    let (flag, ips) = (Arc::clone(&on), Arc::<Mutex<Vec<_>>>::clone(&asked));
    let cfg = ListenerConfig {
        max_conns: NonZeroUsize::new(2),
        uncounted: Some(Arc::new(move |ip| {
            ips.lock().unwrap().push(ip);
            flag.load(Ordering::SeqCst) && ip == IpAddr::from([192, 0, 2, 9])
        })),
        ..capped(2)
    };
    (cfg, on, asked)
}

// req: ARC-6
#[test]
fn uncounted_addresses_have_room_beside_strangers() {
    let mut sim = sim();
    let (cfg, _, asked) = uncounted();
    assert!(format!("{cfg:?}").contains("uncounted: true"));
    let net = Peers::default();
    let s = Server::start(&mut sim, net.clone(), cfg);
    sim.client("client", async move {
        let first = net.dial("192.0.2.1").await.unwrap();
        let _second = net.dial("192.0.2.2").await.unwrap();
        assert!(net.dial("192.0.2.3").await.is_none());
        // Both forms are one address, for the hook and for the count per address.
        let named = net.dial("::ffff:192.0.2.9").await.unwrap();
        let _other = net.dial("192.0.2.9").await.unwrap();
        assert!(net.dial("::ffff:192.0.2.9").await.is_none());
        let refused = [Some(Closed::AtCapacity), Some(Closed::TooManyConns)];
        assert_eq!(closed(&s), refused);
        // The place it leaves is not a stranger's, but its address may come again.
        drop(named);
        s.wait_reports(3).await;
        assert!(net.dial("192.0.2.3").await.is_none());
        let _named = net.dial("192.0.2.9").await.unwrap();
        // A stranger's place is.
        drop(first);
        s.wait_reports(5).await;
        let _third = net.dial("192.0.2.3").await.unwrap();
        assert!(net.dial("192.0.2.4").await.is_none());
        let want = [1, 2, 3, 9, 9, 9, 3, 9, 3, 4].map(|n| IpAddr::from([192, 0, 2, n]));
        assert_eq!(*asked.lock().unwrap(), want, "asked once each");
        Ok(())
    });
    sim.run().unwrap();
}

// req: ARC-6
#[test]
fn a_place_is_given_back_as_it_was_taken() {
    let mut sim = sim();
    let (cfg, on, _) = uncounted();
    let net = Peers::default();
    let s = Server::start(&mut sim, net.clone(), cfg);
    sim.client("client", async move {
        // Not counted when it came, but it would be by now; and the other way round.
        for (round, before) in [(0, true), (1, false)] {
            let first = net.dial("192.0.2.1").await.unwrap();
            on.store(before, Ordering::SeqCst);
            let named = net.dial("192.0.2.9").await.unwrap();
            on.store(!before, Ordering::SeqCst);
            drop(named);
            s.wait_reports(4 * round + 1).await;
            // One place is free, no more and no less.
            let second = net.dial("192.0.2.2").await.unwrap();
            assert!(net.dial("192.0.2.3").await.is_none());
            drop((first, second));
            s.wait_reports(4 * round + 4).await;
        }
        Ok(())
    });
    sim.run().unwrap();
}

/// A stream whose reads fail with a reset.
struct Reset;

impl AsyncRead for Reset {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
    }
}

impl AsyncWrite for Reset {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(b.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Accepts one [`Reset`] stream, then nothing.
#[derive(Clone, Default)]
struct ResetNet(Arc<AtomicBool>);

impl Net for ResetNet {
    type Stream = Reset;
    type Listener = ();

    async fn accept(&self, (): &()) -> io::Result<(Reset, std::net::SocketAddr)> {
        if self.0.swap(true, Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        Ok((Reset, "192.0.2.1:1".parse().unwrap()))
    }

    fn connect(&self, _: &str) -> impl Future<Output = io::Result<Reset>> + Send {
        std::future::ready(Ok(Reset))
    }
}

// req: WIRE-005
#[tokio::test]
async fn read_error_before_the_byte_closes_with_its_kind() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let stop = CancellationToken::new();
    let task = tokio::spawn(serve(
        ResetNet::default(),
        (),
        Arc::new(support::table()),
        config(),
        Echo::default(),
        move |r| {
            let _ = tx.send(r);
        },
        stop.clone(),
    ));
    let r = rx.recv().await.unwrap();
    assert_eq!(r.closed, Some(Closed::Io(io::ErrorKind::ConnectionReset)));
    assert!(ResetNet::default().connect("x").await.is_ok());
    stop.cancel();
    task.await.unwrap();
}

// req: WIRE-005 (M6 follow-up: with TLS required, 0x01/0x09 keep their refusal reason)
#[test]
fn require_tls_keeps_the_refusal_reason() {
    let mut sim = sim();
    let cfg = kiyome_rpc::ListenerConfig {
        require_tls: true,
        ..config()
    };
    let server = Server::start(&mut sim, TurmoilNet, cfg);
    let s = server.clone();
    sim.client("client", async move {
        exchange(&[0x01]).await;
        s.wait_reports(1).await;
        exchange(&[0x04, 1]).await;
        s.wait_reports(2).await;
        exchange(&[0x0a]).await;
        s.wait_reports(3).await;
        assert_eq!(
            closed(&s),
            vec![
                Some(Closed::Refused(REASON)),
                Some(Closed::PlainRefused(0x04)),
                Some(Closed::Unknown(0x0a)),
            ]
        );
        Ok(())
    });
    sim.run().unwrap();
}

/// Runs `table` on tokio's loopback with `cfg`; returns what `bytes` got back and the report.
async fn on_tokio(
    table: DispatchTable<R>,
    cfg: kiyome_rpc::ListenerConfig,
    bytes: &[u8],
) -> (Vec<u8>, kiyome_rpc::Report<R>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let stop = CancellationToken::new();
    let task = tokio::spawn(serve(
        TokioNet,
        listener,
        Arc::new(table),
        cfg,
        Echo::default(),
        move |r| {
            let _ = tx.send(r);
        },
        stop.clone(),
    ));
    let mut c = TokioNet.connect(&addr).await.unwrap();
    c.write_all(bytes).await.unwrap();
    c.shutdown().await.unwrap();
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out).await;
    let report = rx.recv().await.unwrap();
    stop.cancel();
    task.await.unwrap();
    (out, report)
}

// req: WIRE-005
#[tokio::test]
async fn tokio_net_serves_plain_and_closes_tls_without_config() {
    // Without TLS configured, the inner and ALPN rows must not disturb plain bytes.
    let table = DispatchTable::default()
        .byte(0x04, Action::Serve(R::A))
        .byte(0x03, Action::Tls)
        .inner(0x04, Action::Serve(R::A))
        .native_tls(0x16)
        .alpn("test/a", Action::Serve(R::A))
        .plain_allowed_when_tls_required(0x04);
    let (out, r) = on_tokio(table.clone(), config(), &[0x04, 5]).await;
    assert_eq!((out, r.route, r.closed), (vec![5], Some(R::A), None));
    let (_, r) = on_tokio(table.clone(), config(), &[0x03]).await;
    assert_eq!(r.closed, Some(Closed::NoTls(0x03)));
    let (_, r) = on_tokio(table.clone(), config(), &[0x16, 0x03]).await;
    assert_eq!(r.closed, Some(Closed::NoTls(0x16)));
    let tls_required = kiyome_rpc::ListenerConfig {
        require_tls: true,
        handshake_timeout: Duration::MAX, // must not overflow the deadline
        ..config()
    };
    let (out, r) = on_tokio(table, tls_required, &[0x04, 6]).await;
    assert_eq!((out, r.closed), (vec![6], None), "allowed plain byte");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    // req: ARC-6
    #[test]
    fn arbitrary_first_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..=64)) {
        let mut sim = sim();
        let server = Server::start(&mut sim, TurmoilNet, config());
        let s = server.clone();
        sim.client("client", async move {
            exchange(&bytes).await;
            s.wait_reports(1).await;
            tokio::time::sleep(10 * TICK).await;
            assert_eq!(s.reports().len(), 1);
            Ok(())
        });
        sim.run().unwrap();
    }
}

// req: ARC-6
// A peer that vanishes without a FIN or RST is found by TCP keepalive, not by an open stream. With
// Nagle's algorithm on, small frames wait for the peer's delayed ACK.
#[tokio::test]
async fn tokio_net_sets_keepalive_and_nodelay_on_both_ends() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let (c, a) = tokio::join!(TokioNet.connect(&addr), TokioNet.accept(&l));
    let (c, (a, _)) = (c.unwrap(), a.unwrap());
    for s in [&c, &a] {
        assert!(socket2::SockRef::from(s).keepalive().unwrap());
        assert!(s.nodelay().unwrap());
    }
}
