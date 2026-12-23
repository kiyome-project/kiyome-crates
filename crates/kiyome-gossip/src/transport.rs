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
/// probes start after 30 s idle, then follow the OS settings (ruling M4b-Q56).
///
/// Bind the UDP socket with a 2 MiB receive buffer (`SO_RCVBUF`), as the reference requests
/// (gossip.md §8.7); this type takes the socket as bound and does not set it.
#[derive(Debug, Clone, Copy, Default)]
pub struct TokioTransport;

/// Idle time before TCP keepalive probes start.
// ruling: M4b-Q56.
const KEEPALIVE_IDLE: Duration = Duration::from_secs(30);

/// Turns keepalive on; a failure is this stream's alone and is ignored.
fn keepalive(s: tokio::net::TcpStream) -> tokio::net::TcpStream {
    let ka = socket2::TcpKeepalive::new().with_time(KEEPALIVE_IDLE);
    let _ = socket2::SockRef::from(&s).set_tcp_keepalive(&ka);
    s
}

/// An accept error that concerns one connection only. Resource errors have no stable
/// `ErrorKind`, so everything else counts as one.
fn per_connection(kind: io::ErrorKind) -> bool {
    use io::ErrorKind::{
        ConnectionAborted, ConnectionRefused, ConnectionReset, HostUnreachable, Interrupted,
        NetworkDown, NetworkUnreachable,
    };
    matches!(
        kind,
        ConnectionAborted
            | ConnectionRefused
            | ConnectionReset
            | Interrupted
            | HostUnreachable
            | NetworkUnreachable
            | NetworkDown
    )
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

    /// Retries at once when one connection failed before it was accepted (aborted, refused,
    /// reset, interrupted, or its host or network unreachable or down); returns other
    /// errors (out of descriptors or memory: `EMFILE`, `ENFILE`, `ENOBUFS`, `ENOMEM`), on which
    /// the shell backs off (ruling M4b-Q55).
    async fn accept(&self, l: &Self::Listener) -> io::Result<(Self::Stream, SocketAddr)> {
        loop {
            match l.accept().await {
                Ok((s, peer)) => return Ok((keepalive(s), peer)),
                Err(e) if per_connection(e.kind()) => {}
                Err(e) => return Err(e),
            }
        }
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

/// turmoil's simulated UDP and TCP, for deterministic tests (ARC-7). Behind the crate feature
/// `turmoil`, off by default: a product enables it in `[dev-dependencies]` only (ruling: M4d-Q9).
///
/// Bind the sockets on `0.0.0.0` (turmoil binds no other address) and advertise
/// `turmoil::lookup(host)`. `resolve` is `turmoil::lookup`, which gives an unknown name a fresh
/// address instead of failing.
///
/// Use it inside a turmoil simulation only: outside one, `resolve` and turmoil's sockets panic.
#[cfg(feature = "turmoil")]
#[derive(Clone, Debug, Default)]
pub struct TurmoilTransport;

#[cfg(feature = "turmoil")]
impl Transport for TurmoilTransport {
    type Udp = turmoil::net::UdpSocket;
    type Stream = turmoil::net::TcpStream;
    type Listener = turmoil::net::TcpListener;

    async fn send_to(&self, s: &Self::Udp, buf: &[u8], to: SocketAddr) -> io::Result<usize> {
        s.send_to(buf, to).await
    }

    async fn recv_from(&self, s: &Self::Udp, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        s.recv_from(buf).await
    }

    async fn accept(&self, l: &Self::Listener) -> io::Result<(Self::Stream, SocketAddr)> {
        l.accept().await
    }

    async fn connect(&self, to: SocketAddr) -> io::Result<Self::Stream> {
        turmoil::net::TcpStream::connect(to).await
    }

    fn resolve(&self, host: &str) -> impl Future<Output = io::Result<Vec<IpAddr>>> + Send {
        std::future::ready(Ok(vec![turmoil::lookup(host)]))
    }

    fn udp_local_addr(&self, s: &Self::Udp) -> io::Result<SocketAddr> {
        s.local_addr()
    }

    fn listener_local_addr(&self, l: &Self::Listener) -> io::Result<SocketAddr> {
        l.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;

    // req: ARC-6
    #[test]
    fn only_per_connection_accept_errors_are_retried_at_once() {
        for k in [
            ErrorKind::ConnectionAborted,
            ErrorKind::ConnectionRefused,
            ErrorKind::ConnectionReset,
            ErrorKind::Interrupted,
            ErrorKind::HostUnreachable,
            ErrorKind::NetworkUnreachable,
            ErrorKind::NetworkDown,
        ] {
            assert!(super::per_connection(k), "{k:?}");
        }
        // EMFILE and ENFILE have no stable kind; ENOMEM maps to OutOfMemory.
        for k in [ErrorKind::OutOfMemory, ErrorKind::Other] {
            assert!(!super::per_connection(k), "{k:?}");
        }
    }

    // req: ARC-6
    #[cfg(target_os = "linux")]
    #[test]
    fn resource_errors_from_the_os_back_off() {
        // Linux EMFILE, ENFILE, ENOBUFS, ENOMEM.
        for errno in [24, 23, 105, 12] {
            let kind = std::io::Error::from_raw_os_error(errno).kind();
            assert!(!super::per_connection(kind), "errno {errno}: {kind:?}");
        }
    }
}
