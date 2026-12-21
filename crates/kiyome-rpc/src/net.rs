//! The network the listener runs on: tokio in production, turmoil in tests (ARC-7).

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};

/// Accepts and opens byte streams. Same shape as `kiyome_raft::network::Connector`, plus `accept`.
pub trait Net: Clone + Send + Sync + 'static {
    /// The stream type.
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    /// The bound listener.
    type Listener: Send + Sync + 'static;

    /// Accepts the next connection on `l`.
    fn accept(
        &self,
        l: &Self::Listener,
    ) -> impl Future<Output = io::Result<(Self::Stream, SocketAddr)>> + Send;

    /// Connects to `addr`.
    fn connect(&self, addr: &str) -> impl Future<Output = io::Result<Self::Stream>> + Send;
}

/// Plain TCP via tokio, with TCP keepalive on every connection: probes start after 30 s idle,
/// then follow the OS settings. A product's own [`Net`] should turn keepalive on too: a peer that
/// vanishes without a FIN or RST holds an open stream, and with it the session, until TCP
/// reports the connection dead.
#[derive(Debug, Clone, Copy, Default)]
pub struct TokioNet;

impl Net for TokioNet {
    type Stream = tokio::net::TcpStream;
    type Listener = tokio::net::TcpListener;

    async fn accept(&self, l: &Self::Listener) -> io::Result<(Self::Stream, SocketAddr)> {
        let (s, peer) = l.accept().await?;
        keepalive(&s)?;
        Ok((s, peer))
    }

    async fn connect(&self, addr: &str) -> io::Result<Self::Stream> {
        let s = tokio::net::TcpStream::connect(addr).await?;
        keepalive(&s)?;
        Ok(s)
    }
}

fn keepalive(s: &tokio::net::TcpStream) -> io::Result<()> {
    let ka = socket2::TcpKeepalive::new().with_time(Duration::from_secs(30));
    socket2::SockRef::from(s).set_tcp_keepalive(&ka)
}

/// A connection after dispatch: TCP or, once TLS is in, a TLS stream.
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// A boxed connection.
pub type BoxIo = Box<dyn Io>;
