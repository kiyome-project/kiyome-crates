//! The network the memberlist shell runs on: tokio in production, turmoil in tests (ARC-7,
//! ruling M4b-Q2). `accept` and `connect` have the shape of `kiyome_rpc::Net`, so one product
//! type can implement both.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};

/// UDP datagrams, TCP streams and name resolution.
pub trait Transport: Clone + Send + Sync + 'static {
    /// A bound UDP socket.
    type Udp: Send + Sync + 'static;
    /// A TCP stream.
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    /// A bound TCP listener.
    type Listener: Send + Sync + 'static;

    /// Sends one datagram.
    fn send_to(
        &self,
        s: &Self::Udp,
        buf: &[u8],
        to: SocketAddr,
    ) -> impl Future<Output = io::Result<usize>> + Send;

    /// Receives one datagram. One that does not fit `buf` may be cut to its length; the shell
    /// passes a buffer one byte over the limit to see that (gossip.md §8.7).
    fn recv_from(
        &self,
        s: &Self::Udp,
        buf: &mut [u8],
    ) -> impl Future<Output = io::Result<(usize, SocketAddr)>> + Send;

    /// Accepts the next stream. Return `Err` only when the listener fails; a failure of the
    /// accepted stream alone (a socket option) must still return the stream.
    fn accept(
        &self,
        l: &Self::Listener,
    ) -> impl Future<Output = io::Result<(Self::Stream, SocketAddr)>> + Send;

    /// Opens a stream to `to`.
    fn connect(&self, to: SocketAddr) -> impl Future<Output = io::Result<Self::Stream>> + Send;

    /// Every address of `host` (gossip.md §10.10).
    fn resolve(&self, host: &str) -> impl Future<Output = io::Result<Vec<IpAddr>>> + Send;

    /// The address `s` is bound to; the shell checks its port (ruling M4b-Q27).
    ///
    /// # Errors
    /// When the socket cannot tell.
    fn udp_local_addr(&self, s: &Self::Udp) -> io::Result<SocketAddr>;

    /// The address `l` listens on; the shell checks its port (ruling M4b-Q27).
    ///
    /// # Errors
    /// When the listener cannot tell.
    fn listener_local_addr(&self, l: &Self::Listener) -> io::Result<SocketAddr>;
}

/// UDP and TCP via tokio, with TCP keepalive on every stream as in `kiyome_rpc::TokioNet`:
/// probes start after 30 s idle, then follow the OS settings.
#[derive(Debug, Clone, Copy, Default)]
pub struct TokioTransport;

/// Idle time before TCP keepalive probes start.
// ruling: as kiyome_rpc::TokioNet; no protocol fact involved.
const KEEPALIVE_IDLE: Duration = Duration::from_secs(30);

/// Turns keepalive on; a failure is this stream's alone and is ignored.
fn keepalive(s: tokio::net::TcpStream) -> tokio::net::TcpStream {
    let ka = socket2::TcpKeepalive::new().with_time(KEEPALIVE_IDLE);
    let _ = socket2::SockRef::from(&s).set_tcp_keepalive(&ka);
    s
}

impl Transport for TokioTransport {
    type Udp = tokio::net::UdpSocket;
    type Stream = tokio::net::TcpStream;
    type Listener = tokio::net::TcpListener;

    async fn send_to(&self, s: &Self::Udp, buf: &[u8], to: SocketAddr) -> io::Result<usize> {
        s.send_to(buf, to).await
    }

    async fn recv_from(&self, s: &Self::Udp, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        s.recv_from(buf).await
    }

    async fn accept(&self, l: &Self::Listener) -> io::Result<(Self::Stream, SocketAddr)> {
        let (s, peer) = l.accept().await?;
        Ok((keepalive(s), peer))
    }

    async fn connect(&self, to: SocketAddr) -> io::Result<Self::Stream> {
        Ok(keepalive(tokio::net::TcpStream::connect(to).await?))
    }

    async fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        Ok(tokio::net::lookup_host((host, 0))
            .await?
            .map(|a| a.ip())
            .collect())
    }

    fn udp_local_addr(&self, s: &Self::Udp) -> io::Result<SocketAddr> {
        s.local_addr()
    }

    fn listener_local_addr(&self, l: &Self::Listener) -> io::Result<SocketAddr> {
        l.local_addr()
    }
}
