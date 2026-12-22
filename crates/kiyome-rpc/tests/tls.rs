//! TLS upgrade byte and native TLS with ALPN over turmoil (ADR-0015, unsu `rpc.md` §8.1, §8.4).
//!
//! Ported from the `spikes/rpc-mux` failure tests; the table comes from `support::table`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test-only crate

mod support;

use std::sync::Arc;
use std::time::Duration;

use kiyome_rpc::net::TurmoilNet;
use kiyome_rpc::{Closed, ListenerConfig, Net, TokioNet, serve};
use rustls::AlertDescription;
use rustls::pki_types::ServerName;
use support::{
    Echo, NATIVE, Pki, R, REASON, SERVER_NAME, Server, TICK, TLS, Trickle, config, connect,
    echo_through, exchange, sim, table, tls_config, tls_connect, until_closed,
};
use tokio::io::AsyncWriteExt;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

fn closed(s: &Server) -> Vec<Option<Closed>> {
    s.reports().into_iter().map(|r| r.closed).collect()
}

// req: WIRE-006
#[test]
fn tls_byte_then_inner_byte_routes() {
    let pki = Pki::new();
    let client = pki.client(&pki, &[]);
    let mut sim = sim();
    let server = Server::start(&mut sim, TurmoilNet, tls_config(&pki));
    let s = server.clone();
    sim.client("client", async move {
        for (n, inner) in [0x04u8, 0x05].into_iter().enumerate() {
            let mut c = tls_connect(Some(TLS), client.clone()).await?;
            c.write_all(&[inner]).await?;
            echo_through(c, 0x42).await;
            s.wait_reports(n + 1).await;
        }
        assert_eq!(closed(&s), vec![None, None]);
        assert_eq!(*s.echo.seen.lock().unwrap(), vec![R::A, R::B]);
        Ok(())
    });
    sim.run().unwrap();
}

// req: WIRE-006
#[test]
fn tls_in_tls_is_refused() {
    let pki = Pki::new();
    let (plain, tls_alpn) = (pki.client(&pki, &[]), pki.client(&pki, &["test/tls"]));
    let mut sim = sim();
    let server = Server::start(&mut sim, TurmoilNet, tls_config(&pki));
    let s = server.clone();
    sim.client("client", async move {
        // Inner upgrade byte, inner native-TLS byte (not in the inner table), and an ALPN `Tls`.
        for inner in [TLS, NATIVE] {
            let mut c = tls_connect(Some(TLS), plain.clone()).await?;
            c.write_all(&[inner]).await?;
            assert_eq!(until_closed(c).await, Vec::<u8>::new());
        }
        let c = tls_connect(None, tls_alpn).await?;
        until_closed(c).await;
        s.wait_reports(3).await;
        assert_eq!(
            closed(&s),
            vec![
                Some(Closed::TlsInTls(TLS)),
                Some(Closed::TlsInTls(NATIVE)),
                Some(Closed::TlsInTls(NATIVE)),
            ]
        );
        assert_eq!(
            Closed::TlsInTls(TLS).to_string(),
            "TLS-in-TLS refused (inner byte 0x03)"
        );
        Ok(())
    });
    sim.run().unwrap();
}

// req: WIRE-006
#[test]
fn native_tls_routes_by_alpn() {
    let pki = Pki::new();
    let (a, b) = (pki.client(&pki, &["test/a"]), pki.client(&pki, &["test/b"]));
    let mut sim = sim();
    let server = Server::start(&mut sim, TurmoilNet, tls_config(&pki));
    let s = server.clone();
    sim.client("client", async move {
        for (n, client) in [a, b].into_iter().enumerate() {
            // The ALPN name replaces the type byte: no byte follows inside TLS (rpc.md §8.4).
            echo_through(tls_connect(None, client).await?, 0x42).await;
            s.wait_reports(n + 1).await;
        }
        assert_eq!(closed(&s), vec![None, None]);
        assert_eq!(*s.echo.seen.lock().unwrap(), vec![R::A, R::B]);
        Ok(())
    });
    sim.run().unwrap();
}

// req: WIRE-006
#[test]
fn native_tls_without_alpn_closes() {
    let pki = Pki::new();
    let client = pki.client(&pki, &[]);
    let mut sim = sim();
    let server = Server::start(&mut sim, TurmoilNet, tls_config(&pki));
    let s = server.clone();
    sim.client("client", async move {
        let c = tls_connect(None, client).await?;
        assert_eq!(c.get_ref().1.alpn_protocol(), None);
        until_closed(c).await;
        let r = s.wait_reports(1).await;
        assert_eq!(r[0].closed, Some(Closed::NoAlpn));
        Ok(())
    });
    sim.run().unwrap();
}

// req: WIRE-006
// On tokio's loopback: turmoil's stream has no vectored write, so tokio-rustls's one last-gasp
// write sends only the queued ServerHello and drops the alert behind it. Real TCP sends both.
#[tokio::test]
async fn unknown_alpn_fails_with_no_application_protocol() {
    let pki = Pki::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let stop = CancellationToken::new();
    let task = tokio::spawn(serve(
        TokioNet,
        listener,
        Arc::new(table()),
        tls_config(&pki),
        Echo::default(),
        move |r| {
            let _ = tx.send(r);
        },
        stop.clone(),
    ));
    let c = TokioNet.connect(&addr).await.unwrap();
    let name = ServerName::try_from(SERVER_NAME).unwrap();
    let e = TlsConnector::from(pki.client(&pki, &["test/unknown"]))
        .connect(name, c)
        .await
        .unwrap_err();
    let got = e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>());
    let want = rustls::Error::AlertReceived(AlertDescription::NoApplicationProtocol);
    assert_eq!(got, Some(&want), "{e}");
    assert_eq!(u8::from(AlertDescription::NoApplicationProtocol), 120);
    let r = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(&r.closed, Some(Closed::Handshake(_))), "{r:?}");
    stop.cancel();
    task.await.unwrap();
}

// req: WIRE-005
#[test]
fn refused_alpn_negotiates_then_closes_with_reason() {
    let pki = Pki::new();
    let client = pki.client(&pki, &["test/refused"]);
    let mut sim = sim();
    let server = Server::start(&mut sim, TurmoilNet, tls_config(&pki));
    let s = server.clone();
    sim.client("client", async move {
        let c = tls_connect(None, client).await?;
        assert_eq!(c.get_ref().1.alpn_protocol(), Some(&b"test/refused"[..]));
        assert_eq!(until_closed(c).await, Vec::<u8>::new());
        let r = s.wait_reports(1).await;
        assert_eq!(
            (r[0].route, r[0].closed.clone()),
            (None, Some(Closed::Refused(REASON)))
        );
        Ok(())
    });
    sim.run().unwrap();
}

// req: WIRE-006
#[test]
fn untrusted_client_certificate_is_refused() {
    let (pki, stranger) = (Pki::new(), Pki::new());
    let (upgrade, native) = (
        pki.client(&stranger, &[]),
        pki.client(&stranger, &["test/a"]),
    );
    let trusted = pki.client(&pki, &["test/a"]);
    let mut sim = sim();
    let server = Server::start(&mut sim, TurmoilNet, tls_config(&pki));
    let s = server.clone();
    sim.client("client", async move {
        // TLS 1.3: the client may finish its side first; the server still refuses.
        for (prefix, client) in [(Some(TLS), upgrade), (None, native)] {
            if let Ok(mut c) = tls_connect(prefix, client).await {
                let _ = c.write_all(&[0x04]).await;
                until_closed(c).await;
            }
        }
        let r = s.wait_reports(2).await;
        for r in r {
            assert!(matches!(&r.closed, Some(Closed::Handshake(_))), "{r:?}");
        }
        // Control: the same server serves a trusted certificate.
        echo_through(tls_connect(None, trusted).await?, 1).await;
        s.wait_reports(3).await;
        assert_eq!(*s.echo.seen.lock().unwrap(), vec![R::A]);
        Ok(())
    });
    sim.run().unwrap();
}

// req: WIRE-006
#[test]
fn require_tls_refuses_plain_bytes() {
    let pki = Pki::new();
    let client = pki.client(&pki, &[]);
    let cfg = ListenerConfig {
        require_tls: true,
        ..tls_config(&pki)
    };
    let mut sim = sim();
    let server = Server::start(&mut sim, TurmoilNet, cfg);
    let s = server.clone();
    sim.client("client", async move {
        assert_eq!(exchange(&[0x04, 1]).await, Vec::<u8>::new(), "plain 0x04");
        s.wait_reports(1).await;
        assert_eq!(exchange(&[0x07, 2]).await, vec![2], "allowed plain byte");
        s.wait_reports(2).await;
        let mut c = tls_connect(Some(TLS), client).await?;
        c.write_all(&[0x04]).await?;
        echo_through(c, 3).await;
        s.wait_reports(3).await;
        assert_eq!(
            closed(&s),
            vec![Some(Closed::PlainRefused(0x04)), None, None]
        );
        assert_eq!(*s.echo.seen.lock().unwrap(), vec![R::B, R::A]);
        Ok(())
    });
    sim.run().unwrap();
}

// req: WIRE-006
#[test]
fn tls_byte_without_tls_config_closes() {
    let mut sim = sim();
    let server = Server::start(&mut sim, TurmoilNet, config());
    let s = server.clone();
    sim.client("client", async move {
        exchange(&[TLS, NATIVE, 3, 1]).await;
        s.wait_reports(1).await;
        exchange(&[NATIVE, 3, 1]).await;
        s.wait_reports(2).await;
        assert_eq!(
            closed(&s),
            vec![Some(Closed::NoTls(TLS)), Some(Closed::NoTls(NATIVE))]
        );
        Ok(())
    });
    sim.run().unwrap();
}

// req: WIRE-006
#[test]
fn one_deadline_covers_handshake_and_inner_byte() {
    let pki = Pki::new();
    let client = pki.client(&pki, &[]);
    // Fixed latency, so the handshake ends a few ticks after it starts.
    let mut sim = turmoil::Builder::new()
        .simulation_duration(Duration::from_secs(60))
        .tick_duration(TICK)
        .min_message_latency(TICK)
        .max_message_latency(TICK)
        .build();
    let server = Server::start(&mut sim, TurmoilNet, tls_config(&pki));
    let s = server.clone();
    sim.client("client", async move {
        let start = tokio::time::Instant::now();
        let mut c = connect().await;
        c.write_all(&[TLS]).await?;
        tokio::time::sleep(Duration::from_secs(4)).await;
        let name = ServerName::try_from(SERVER_NAME).unwrap();
        let c = TlsConnector::from(client).connect(name, c).await?;
        let done = start.elapsed();
        assert!(
            done >= Duration::from_secs(4) && done < Duration::from_millis(4100),
            "{done:?}"
        );
        // No inner byte follows: the deadline from accept closes the connection at 5 s.
        until_closed(c).await;
        let r = s.wait_reports(1).await;
        assert_eq!(r[0].closed, Some(Closed::Timeout));
        let t = r[0].routed_after;
        let deadline = Duration::from_secs(5);
        assert!(t >= deadline && t <= deadline + TICK, "closed after {t:?}");
        Ok(())
    });
    sim.run().unwrap();
}

// req: WIRE-006
#[test]
fn tls_info_carries_sni_alpn_and_peer_certs() {
    let pki = Pki::new();
    let (native, native_cert) = pki.client_with_cert(&pki, &["test/b"]);
    let (upgrade, upgrade_cert) = pki.client_with_cert(&pki, &[]);
    let mut sim = sim();
    let server = Server::start(&mut sim, TurmoilNet, tls_config(&pki));
    let s = server.clone();
    sim.client("client", async move {
        echo_through(tls_connect(None, native).await?, 1).await;
        s.wait_reports(1).await;
        let mut c = tls_connect(Some(TLS), upgrade).await?;
        c.write_all(&[0x04]).await?;
        echo_through(c, 2).await;
        s.wait_reports(2).await;
        let mut c = connect().await;
        c.write_all(&[0x04]).await?;
        echo_through(c, 3).await;
        s.wait_reports(3).await;

        let tls = s.echo.tls.lock().unwrap().clone();
        let [Some(n), Some(u), None] = tls.as_slice() else {
            panic!("native, upgrade, plain expected: {tls:?}");
        };
        assert_eq!(n.alpn.as_deref(), Some(&b"test/b"[..]));
        assert_eq!(n.sni.as_deref(), Some(SERVER_NAME));
        assert_eq!(n.peer_certs, vec![native_cert]);
        assert_eq!(u.alpn, None);
        assert_eq!(u.sni.as_deref(), Some(SERVER_NAME));
        assert_eq!(u.peer_certs, vec![upgrade_cert]);
        Ok(())
    });
    sim.run().unwrap();
}

// req: WIRE-006
#[test]
fn client_hello_in_small_pieces_routes() {
    let pki = Pki::new();
    let (native, upgrade) = (pki.client(&pki, &["test/b"]), pki.client(&pki, &[]));
    let mut sim = sim();
    let server = Server::start(&mut sim, TurmoilNet, tls_config(&pki));
    let s = server.clone();
    sim.client("client", async move {
        let name = ServerName::try_from(SERVER_NAME).unwrap();
        // Native: 0x16 alone, a pause, then the rest of the ClientHello in 1-3 byte pieces.
        let c = Trickle::new(connect().await, Duration::from_millis(500));
        let c = TlsConnector::from(native).connect(name.clone(), c).await?;
        echo_through(c, 1).await;
        s.wait_reports(1).await;
        // Upgrade: 0x03 alone, a pause, then the ClientHello in 1-3 byte pieces.
        let mut c = Trickle::new(connect().await, Duration::from_millis(500));
        c.write_all(&[TLS]).await?;
        let mut c = TlsConnector::from(upgrade).connect(name, c).await?;
        c.write_all(&[0x04]).await?;
        echo_through(c, 2).await;
        s.wait_reports(2).await;

        assert_eq!(closed(&s), vec![None, None]);
        assert_eq!(*s.echo.seen.lock().unwrap(), vec![R::B, R::A]);
        let tls = s.echo.tls.lock().unwrap().clone();
        let [Some(n), Some(u)] = tls.as_slice() else {
            panic!("two TLS connections expected: {tls:?}");
        };
        assert_eq!(n.alpn.as_deref(), Some(&b"test/b"[..]));
        assert_eq!(n.sni.as_deref(), Some(SERVER_NAME));
        assert_eq!(
            (u.alpn.as_deref(), u.sni.as_deref()),
            (None, Some(SERVER_NAME))
        );
        Ok(())
    });
    sim.run().unwrap();
}

// req: ARC-6
#[test]
fn malformed_client_hello_closes_and_serve_keeps_running() {
    let pki = Pki::new();
    let hello = Pki::client_hello(pki.client(&pki, &["test/a"]));
    assert_eq!(hello[0], NATIVE);
    let half = hello[..hello.len() / 2].to_vec();
    let client = pki.client(&pki, &["test/a"]);
    let mut sim = sim();
    let server = Server::start(&mut sim, TurmoilNet, tls_config(&pki));
    let s = server.clone();
    sim.client("client", async move {
        let garbage = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01, 0x02, 0x03, 0xff, 0xff];
        let inputs = [
            [&[NATIVE][..], &garbage].concat(),
            [&[TLS][..], &garbage].concat(),
            // Truncated ClientHellos, then EOF.
            half.clone(),
            [&[TLS][..], &half].concat(),
        ];
        for (n, input) in inputs.iter().enumerate() {
            // The server may answer with a TLS alert; then it closes.
            exchange(input).await;
            s.wait_reports(n + 1).await;
        }
        for r in s.reports() {
            assert!(matches!(&r.closed, Some(Closed::Handshake(_))), "{r:?}");
        }
        // serve keeps running.
        echo_through(tls_connect(None, client).await?, 1).await;
        s.wait_reports(5).await;
        assert_eq!(closed(&s)[4], None);
        Ok(())
    });
    sim.run().unwrap();
}

// req: WIRE-006
#[test]
fn stalled_handshake_closes_at_the_deadline() {
    let pki = Pki::new();
    let mut sim = sim();
    let server = Server::start(&mut sim, TurmoilNet, tls_config(&pki));
    let s = server.clone();
    sim.client("client", async move {
        for (n, b) in [TLS, NATIVE].into_iter().enumerate() {
            let mut c = connect().await;
            c.write_all(&[b]).await?;
            // Stall: no ClientHello follows.
            assert_eq!(until_closed(c).await, Vec::<u8>::new());
            let r = s.wait_reports(n + 1).await;
            assert_eq!(r[n].closed, Some(Closed::Timeout), "{b:#04x}");
            let t = r[n].routed_after;
            let deadline = Duration::from_secs(5);
            assert!(t >= deadline && t <= deadline + TICK, "{b:#04x}: {t:?}");
        }
        Ok(())
    });
    sim.run().unwrap();
}

// req: WIRE-006
#[test]
fn client_without_certificate_is_refused() {
    let pki = Pki::new();
    let (upgrade, native) = (
        pki.client_without_cert(&[]),
        pki.client_without_cert(&["test/a"]),
    );
    let mut sim = sim();
    let server = Server::start(&mut sim, TurmoilNet, tls_config(&pki));
    let s = server.clone();
    sim.client("client", async move {
        // TLS 1.3: the client may finish its side first; the server still refuses.
        for (prefix, client) in [(Some(TLS), upgrade), (None, native)] {
            if let Ok(mut c) = tls_connect(prefix, client).await {
                let _ = c.write_all(&[0x04]).await;
                until_closed(c).await;
            }
        }
        for r in s.wait_reports(2).await {
            assert!(matches!(&r.closed, Some(Closed::Handshake(_))), "{r:?}");
        }
        assert!(s.echo.seen.lock().unwrap().is_empty());
        Ok(())
    });
    sim.run().unwrap();
}
