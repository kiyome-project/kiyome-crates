//! The msgpack-RPC server over yamux (unsu `docs/protocol/rpc.md` §2 and §3).

use std::future::{Future, poll_fn};
use std::net::SocketAddr;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::task::JoinSet;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

use crate::codec::{EMPTY_MAP, RequestHeader, ResponseHeader, ValueReader};
use crate::net::BoxIo;

/// A call's outcome: `Ok` is the product-encoded body, `Err` the `Error` text.
pub type Reply = Result<Vec<u8>, String>;

/// The product's method table and handlers.
pub trait Router: Clone + Send + Sync + 'static {
    /// Answers one call. `body` is the raw msgpack request body.
    fn call(
        &self,
        method: String,
        body: Vec<u8>,
        peer: SocketAddr,
    ) -> impl Future<Output = Reply> + Send;
}

/// Limits and codec options from the product (M4-Q2, M4-Q4).
#[derive(Debug, Clone, Copy)]
pub struct SessionConfig {
    /// The largest msgpack value (header or body) a stream may send.
    pub max_value: usize,
    /// The most streams open at once in one session.
    pub max_streams: usize,
    /// Encoder options for response headers.
    pub header_options: kiyome_codec::Options,
}

/// Why a session ended other than by the client closing it.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SessionError {
    /// The yamux session failed.
    #[error("yamux: {0}")]
    Mux(String),
}

/// Serves one yamux session of msgpack-RPC streams, after the listener consumed the session's
/// type byte (`rpc.md` §1, §2).
///
/// Each inbound stream is a msgpack-RPC stream with no stream-type byte (`rpc.md` §1; Nomad's
/// comes when ronin adopts this crate, M4-Q2). A stream answers its calls in order, one at a
/// time; concurrency comes from streams (M4-Q3). A malformed or oversized value closes only its
/// stream. When the session ends, every stream task has ended.
///
/// # Errors
/// [`SessionError::Mux`] when the yamux session fails (a protocol error or an I/O error).
pub async fn serve_session<R: Router>(
    io: BoxIo,
    peer: SocketAddr,
    router: R,
    cfg: SessionConfig,
) -> Result<(), SessionError> {
    let mut mux = yamux::Config::default();
    mux.set_max_num_streams(cfg.max_streams);
    // The smallest total yamux allows (256 KiB per stream): all receive windows of a session
    // together, so its unread data, stay within `max_streams` x 256 KiB.
    mux.set_max_connection_receive_window(Some(
        cfg.max_streams
            .saturating_mul(yamux::DEFAULT_CREDIT as usize),
    ));
    let mut conn = yamux::Connection::new(io.compat(), mux, yamux::Mode::Server);
    let mut streams = JoinSet::new();
    let end = loop {
        // Polling the connection also moves every stream's frames.
        tokio::select! {
            next = poll_fn(|cx| conn.poll_next_inbound(cx)) => match next {
                Some(Ok(stream)) => {
                    streams.spawn(serve_stream(stream.compat(), peer, router.clone(), cfg));
                }
                Some(Err(e)) => break Err(SessionError::Mux(e.to_string())),
                None => break Ok(()),
            },
            Some(_) = streams.join_next(), if !streams.is_empty() => {}
        }
    };
    streams.shutdown().await;
    end
}

/// Answers the calls of one stream in order until it ends.
async fn serve_stream<S, R>(io: S, peer: SocketAddr, router: R, cfg: SessionConfig)
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: Router,
{
    let mut values = ValueReader::new(io, cfg.max_value);
    // ruling: rpc.md documents no reply to an oversized or malformed value, and no Seq is known
    // before a header decodes, so a read or decode failure closes the stream without a reply.
    // A header without ServiceMethod is malformed here (rpc.md §3 lists it as a header field).
    while let Ok(Some(head)) = values.next().await {
        let Ok(head) = kiyome_codec::from_slice::<RequestHeader>(&head) else {
            break;
        };
        let Ok(Some(body)) = values.next().await else {
            break;
        };
        let (error, body) = match router.call(head.service_method.clone(), body, peer).await {
            Ok(body) => (String::new(), body),
            // rpc.md §3.1: the error text in the header, an empty map as the body.
            Err(error) => (error, EMPTY_MAP.to_vec()),
        };
        let head = ResponseHeader {
            error,
            seq: head.seq,
            service_method: head.service_method,
        };
        let Ok(mut out) = kiyome_codec::to_vec_with(&head, cfg.header_options) else {
            break;
        };
        out.extend_from_slice(&body);
        // One write per reply: header and body leave together, then flush (rpc.md §3).
        let io = values.get_mut();
        if io.write_all(&out).await.is_err() || io.flush().await.is_err() {
            break;
        }
    }
    // shortcut: a stream closed for bad input ends with a FIN like a finished one, not a RST;
    // the client sees the stream end either way. Upgrade if a client must tell them apart.
    let _ = values.get_mut().shutdown().await;
}
