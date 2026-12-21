//! First-byte dispatch over turmoil's simulated TCP (ADR-0015, `rpc.md` §8.1).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test-only crate

mod support;

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use kiyome_rpc::{Action, Closed, DispatchTable, Net, TokioNet, serve};
use proptest::prelude::*;
use support::{Echo, R, REASON, Server, TICK, TurmoilNet, capped, config, connect, exchange, sim};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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

/// turmoil's net whose first `accept` fails with `EMFILE`.
#[derive(Clone, Default)]
struct FailOnce(Arc<AtomicBool>);

const EMFILE: i32 = 24;

impl Net for FailOnce {
    type Stream = turmoil::net::TcpStream;
    type Listener = turmoil::net::TcpListener;

    async fn accept(&self, l: &Self::Listener) -> io::Result<(Self::Stream, std::net::SocketAddr)> {
        if !self.0.swap(true, Ordering::SeqCst) {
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
    let server = Server::start(&mut sim, FailOnce::default(), config());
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
fn stop_ends_every_connection() {
    let mut sim = sim();
    let server = Server::start(&mut sim, TurmoilNet, config());
    let s = server.clone();
    sim.client("client", async move {
        let mut c = connect().await;
        c.write_all(&[0x04, 1]).await?;
        let mut b = [0u8];
        c.read_exact(&mut b).await?;
        s.stop.cancel();
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out).await;
        assert_eq!(out, NONE, "the held connection is closed");
        Ok(())
    });
    sim.run().unwrap();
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
    // The inner and ALPN rows take effect with TLS (Task 6); here they must not disturb plain bytes.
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
