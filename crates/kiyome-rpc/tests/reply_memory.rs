//! A reply is held once while it is written (ARC-6, M4d-Q6). Its own test binary, so `dhat` can
//! be the global allocator.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only crate

use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::task::Poll;
use std::time::Duration;

use kiyome_rpc::{Reply, RequestHeader, Router, SessionConfig, serve_session};
use tokio::io::AsyncWriteExt;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

const MIB: usize = 1 << 20;
const PEER: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 1);

/// Replies an 8 MiB msgpack bin 32 value to every call.
#[derive(Clone)]
struct Big;

impl Router for Big {
    fn call(
        &self,
        _method: String,
        _body: Vec<u8>,
        _peer: SocketAddr,
    ) -> impl Future<Output = Reply> + Send {
        let mut v = Vec::with_capacity(8 * MIB);
        v.push(0xc6);
        v.extend_from_slice(&u32::try_from(8 * MIB - 5).unwrap().to_be_bytes());
        v.resize(8 * MIB, b'x');
        std::future::ready(Ok(v))
    }
}

// req: ARC-6
#[test]
fn reply_is_held_once_while_it_is_written() {
    let _profiler = dhat::Profiler::builder().testing().build();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    rt.block_on(async {
        let (a, b) = tokio::io::duplex(1 << 20);
        tokio::spawn(serve_session(
            Box::new(b),
            PEER,
            Big,
            SessionConfig::default(),
        ));
        let mut conn =
            yamux::Connection::new(a.compat(), yamux::Config::default(), yamux::Mode::Client);
        let mut stream = poll_fn(|cx| conn.poll_new_outbound(cx))
            .await
            .unwrap()
            .compat();
        // The client drives its connection but never reads the stream.
        tokio::spawn(poll_fn(move |cx| {
            loop {
                match conn.poll_next_inbound(cx) {
                    Poll::Ready(Some(Ok(_))) => {}
                    Poll::Ready(_) => return Poll::Ready(()),
                    Poll::Pending => return Poll::Pending,
                }
            }
        }));
        let head = RequestHeader {
            seq: 1,
            service_method: "Test.Big".to_owned(),
        };
        let mut request = kiyome_codec::to_vec(&head).unwrap();
        request.push(0x80);
        tokio::time::sleep(Duration::from_millis(1)).await;
        let before = dhat::HeapStats::get().curr_bytes;
        stream.write_all(&request).await.unwrap();
        stream.flush().await.unwrap();
        drop(request);
        // The write stalls once the yamux window is full.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let stats = dhat::HeapStats::get();
        assert!(
            stats.curr_bytes >= before + 8 * MIB,
            "the reply is held: {before} -> {}",
            stats.curr_bytes
        );
        // The peak, so a copy freed before now counts too: the body once, its header and first
        // 64 KiB copied for the first write (ruling: M4d-Q6), two 256 KiB yamux windows of the
        // reply in transit (sent, and in the client's receive buffer), and a 64 KiB margin.
        // Measured: 8 MiB + 587.5 KiB.
        let header = 64;
        let window = yamux::DEFAULT_CREDIT as usize;
        let bound = before + 8 * MIB + (64 << 10) + header + 2 * window + (64 << 10);
        assert!(
            stats.max_bytes <= bound,
            "held once: {before} -> peak {} (bound {bound})",
            stats.max_bytes
        );
    });
}
