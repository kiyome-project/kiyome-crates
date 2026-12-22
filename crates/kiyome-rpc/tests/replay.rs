//! Replay of recorded Consul 2.1.1 server-port traffic (unsu `docs/protocol/rpc.md` §1, §5 and
//! §8.5, ADR-0015). The Consul byte table is built here; `src/` holds none (M4-Q2).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only crate

mod support;

use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kiyome_codec::Value;
use kiyome_rpc::{
    Action, Body, Closed, Conn, DispatchTable, Handler, Reply, Report, Router, SessionConfig,
    TokioNet, serve, serve_session,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

/// `rpc.md` §1: the type bytes this test table uses.
const RPC_MULTIPLEX: u8 = 0x04;
const RPC_SNAPSHOT: u8 = 0x05;
const RPC_GRPC: u8 = 0x08;
const RPC_TLS: u8 = 0x03;
const RPC_RAFT: u8 = 0x01;
const RPC_RAFT_FORWARDING: u8 = 0x09;
/// ADR-0015: the refusal reason of Go Raft bytes (WIRE-005).
const WIRE005: &str = "Raft from a Consul (Go) server: unsu servers run openraft on type byte 0x55 \
                       and cannot share a Raft group with Go servers (WIRE-005)";
const LONG: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    Rpc,
    Snapshot,
    Grpc,
}

fn table() -> DispatchTable<Route> {
    DispatchTable::new()
        .byte(RPC_MULTIPLEX, Action::Serve(Route::Rpc))
        .byte(RPC_SNAPSHOT, Action::Serve(Route::Snapshot))
        .byte(RPC_GRPC, Action::Serve(Route::Grpc))
        .byte(RPC_TLS, Action::Tls)
        .byte(RPC_RAFT, Action::Refuse(WIRE005))
        .byte(RPC_RAFT_FORWARDING, Action::Refuse(WIRE005))
        .inner(RPC_MULTIPLEX, Action::Serve(Route::Rpc))
        .inner(RPC_SNAPSHOT, Action::Serve(Route::Snapshot))
        .inner(RPC_GRPC, Action::Serve(Route::Grpc))
        .native_tls(0x16)
}

/// Answers every call with its own body.
#[derive(Clone)]
struct EchoRouter;

impl Router for EchoRouter {
    fn call(
        &self,
        _method: String,
        body: Body,
        _peer: SocketAddr,
    ) -> impl Future<Output = Reply> + Send {
        std::future::ready(Ok(body.into_vec()))
    }
}

/// Runs yamux sessions on the echo router and drains every other route.
#[derive(Clone, Default)]
struct Serving {
    sessions: Arc<Mutex<Vec<Result<(), String>>>>,
}

impl Handler<Route> for Serving {
    async fn handle(&self, conn: Conn<Route>) {
        if conn.route == Route::Rpc {
            let r = serve_session(conn.io, conn.peer, EchoRouter, SessionConfig::default()).await;
            self.sessions
                .lock()
                .unwrap()
                .push(r.map_err(|e| e.to_string()));
        } else {
            let mut io = conn.io;
            let _ = tokio::io::copy(&mut io, &mut tokio::io::sink()).await;
        }
    }
}

struct Listener {
    addr: String,
    reports: UnboundedReceiver<Report<Route>>,
    serving: Serving,
    stop: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

async fn start() -> Listener {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let (tx, reports) = tokio::sync::mpsc::unbounded_channel();
    let serving = Serving::default();
    let stop = CancellationToken::new();
    // TLS from a throwaway CA: the recorded keys are gone, so no handshake can finish.
    let cfg = support::tls_config(&support::Pki::new());
    let task = tokio::spawn(serve(
        TokioNet,
        l,
        Arc::new(table()),
        cfg,
        serving.clone(),
        move |r| {
            let _ = tx.send(r);
        },
        stop.clone(),
    ));
    Listener {
        addr,
        reports,
        serving,
        stop,
        task,
    }
}

impl Listener {
    async fn dial(&self) -> tokio::net::TcpStream {
        tokio::net::TcpStream::connect(&self.addr).await.unwrap()
    }

    /// Sends a whole recording, half-closes, and returns what the server sent and its report.
    async fn replay(&mut self, c2s: &[u8]) -> (Vec<u8>, Report<Route>) {
        let mut s = self.dial().await;
        // The server may close first (refusal, failed handshake): write errors are expected.
        let _ = s.write_all(c2s).await;
        let _ = s.shutdown().await;
        let mut out = Vec::new();
        let _ = timeout(LONG, s.read_to_end(&mut out)).await.unwrap();
        (out, self.report().await)
    }

    async fn report(&mut self) -> Report<Route> {
        timeout(LONG, self.reports.recv()).await.unwrap().unwrap()
    }

    async fn finish(self) {
        self.stop.cancel();
        self.task.await.unwrap();
    }
}

fn data(path: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data")
            .join(path),
    )
    .unwrap()
}

/// One yamux frame: `(type, flags, stream id, payload)`; stops at an incomplete frame.
fn frames(mut buf: &[u8]) -> Vec<(u8, u16, u32, Vec<u8>)> {
    let mut out = Vec::new();
    while let Some(h) = buf.get(..12) {
        let flags = u16::from_be_bytes([h[2], h[3]]);
        let id = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
        let len = u32::from_be_bytes([h[8], h[9], h[10], h[11]]) as usize;
        let payload = if h[1] == 0 {
            match buf.get(12..12 + len) {
                Some(p) => p.to_vec(),
                None => break,
            }
        } else {
            Vec::new()
        };
        buf = &buf[12 + payload.len()..];
        out.push((h[1], flags, id, payload));
    }
    out
}

/// `(stream, Seq, ServiceMethod)` of every request or response header in a yamux byte stream
/// (no type byte), in sorted order.
fn headers(buf: &[u8]) -> Vec<(u32, u64, String)> {
    let mut streams: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    for (kind, _, id, payload) in frames(buf) {
        if kind == 0 {
            streams.entry(id).or_default().extend(payload);
        }
    }
    let mut out = Vec::new();
    for (id, mut rest) in streams {
        // A value cut off at the end is not decoded yet.
        while let Ok((v, used)) = kiyome_codec::from_slice_partial::<Value>(rest.as_slice()) {
            if let Some(m) = v.get("ServiceMethod").and_then(Value::as_str) {
                let seq = v.get("Seq").and_then(Value::as_u64).unwrap();
                out.push((id, seq, m.to_owned()));
            }
            rest.drain(..used);
        }
    }
    out.sort();
    out
}

/// `(SYN window updates, data frames, stream ids)` of a `0x04` recording's client side; every
/// frame is one of the two (`rpc.md` §2).
fn yamux_counts(c2s: &[u8]) -> Counts {
    let f = frames(&c2s[1..]);
    let used: usize = f.iter().map(|(_, _, _, p)| 12 + p.len()).sum();
    assert_eq!(used, c2s.len() - 1, "ends on a frame boundary");
    let syn = f
        .iter()
        .filter(|(k, fl, ..)| *k == 1 && fl & 1 != 0)
        .count();
    let data = f.iter().filter(|(k, ..)| *k == 0).count();
    assert_eq!(syn + data, f.len());
    let mut ids: Vec<u32> = f.iter().map(|f| f.2).collect();
    ids.sort_unstable();
    ids.dedup();
    (syn, data, ids)
}

/// `(SYN window updates, data frames, stream ids)`.
type Counts = (usize, usize, Vec<u32>);

enum Want {
    Served(Route),
    Raft,
    TlsHandshake,
}

// req: WIRE-005
#[tokio::test]
async fn replays_rpc_port_captures() {
    use Route::{Grpc, Rpc};
    use Want::{Raft, Served, TlsHandshake};
    // `rpc.md` §8.5, in capture order: the type byte, the route and the c2s yamux counts.
    let conns: [(&str, u8, Want, Option<Counts>); 9] = [
        ("plain/client-to-server-2/000", 0x08, Served(Grpc), None),
        (
            "plain/client-to-server-2/001",
            0x04,
            Served(Rpc),
            Some((1, 10, vec![1])),
        ),
        ("plain/server-1-to-server-2/000", 0x01, Raft, None),
        ("plain/server-1-to-server-2/001", 0x01, Raft, None),
        (
            "plain/server-1-to-server-2/002",
            0x04,
            Served(Rpc),
            Some((1, 6, vec![1])),
        ),
        (
            "plain/server-2-to-server-1/000",
            0x04,
            Served(Rpc),
            Some((3, 17, vec![1, 3, 5])),
        ),
        ("plain/server-2-to-server-1/001", 0x08, Served(Grpc), None),
        ("tls/client-to-server/000", 0x03, TlsHandshake, None),
        ("tls/client-to-server/001", 0x03, TlsHandshake, None),
    ];
    let mut l = start().await;
    let (mut syn, mut data_frames) = (0, 0);
    for (name, byte, want, counts) in conns {
        let c2s = data(&format!("rpc-port/{name}.c2s"));
        assert_eq!(c2s[0], byte, "{name}");
        let (_, r) = l.replay(&c2s).await;
        match want {
            Served(route) => assert_eq!((r.route, &r.closed), (Some(route), &None), "{name}"),
            Raft => {
                assert_eq!(r.route, None, "{name}");
                assert_eq!(r.closed, Some(Closed::Refused(WIRE005)), "{name}");
            }
            TlsHandshake => {
                assert_eq!(r.route, None, "{name}");
                assert!(
                    matches!(r.closed, Some(Closed::Handshake(_))),
                    "{name}: {r:?}"
                );
            }
        }
        if let Some(counts) = counts {
            let got = yamux_counts(&c2s);
            assert_eq!(got, counts, "{name}");
            syn += got.0;
            data_frames += got.1;
        }
    }
    // `rpc.md` §8.5 totals: 38 yamux frames client to server.
    assert_eq!(syn + data_frames, 38);
    assert_eq!(*l.serving.sessions.lock().unwrap(), vec![Ok(()); 3]);
    l.finish().await;
}

// req: WIRE-007
#[tokio::test]
async fn replays_m3_session() {
    let c2s = data("m3/000.c2s");
    assert_eq!(c2s[0], 0x04);
    let want = headers(&c2s[1..]);
    // `rpc.md` §5: 22 requests, every one with its own Seq.
    assert_eq!(want.len(), 22);
    let mut l = start().await;
    let mut s = l.dial().await;
    s.write_all(&c2s).await.unwrap();
    // Keep the connection open until every reply is in: a client close ends the session.
    let mut got = Vec::new();
    let mut buf = [0u8; 8192];
    timeout(LONG, async {
        while headers(&got).len() < 22 {
            let n = s.read(&mut buf).await.unwrap();
            assert!(n > 0, "server closed early");
            got.extend_from_slice(&buf[..n]);
        }
    })
    .await
    .unwrap();
    assert_eq!(headers(&got), want);
    s.shutdown().await.unwrap();
    let r = l.report().await;
    assert_eq!((r.route, r.closed), (Some(Route::Rpc), None));
    assert_eq!(*l.serving.sessions.lock().unwrap(), [Ok(())]);

    // `conns/001` is the snapshot connection: `0x05` is routed to its handler.
    let snap = data("m3/001.c2s");
    assert_eq!(snap[0], 0x05);
    let (_, r) = l.replay(&snap).await;
    assert_eq!((r.route, r.closed), (Some(Route::Snapshot), None));
    l.finish().await;
}
