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

    /// Accepts the next connection on `l`. Return `Err` only when the listener fails: [`serve`]
    /// backs off on it, for every peer. A failure of the accepted connection alone, such as
    /// setting a socket option, must not be an `Err`: return the stream, which fails on its own.
    ///
    /// [`serve`]: crate::serve
    fn accept(
        &self,
        l: &Self::Listener,
    ) -> impl Future<Output = io::Result<(Self::Stream, SocketAddr)>> + Send;

    /// Connects to `addr`.
    fn connect(&self, addr: &str) -> impl Future<Output = io::Result<Self::Stream>> + Send;
}

/// Plain TCP via tokio, with two options on every connection, accepted or dialled. A product's own
/// [`Net`] should set both too:
///
/// - TCP keepalive: probes start after 30 s idle, then follow the OS settings. Without it a peer
///   that vanishes without a FIN or RST holds an open stream, and with it the session, until TCP
///   reports the connection dead.
/// - `TCP_NODELAY`: a call is several small writes. Without it Nagle's algorithm holds them back
///   until the peer's delayed ACK, which costs a call up to about 90 ms (measured on Linux).
#[derive(Debug, Clone, Copy, Default)]
pub struct TokioNet;

impl Net for TokioNet {
    type Stream = tokio::net::TcpStream;
    type Listener = tokio::net::TcpListener;

    async fn accept(&self, l: &Self::Listener) -> io::Result<(Self::Stream, SocketAddr)> {
        let (s, peer) = l.accept().await?;
        Ok((set_options(s, KEEPALIVE_IDLE), peer))
    }

    async fn connect(&self, addr: &str) -> io::Result<Self::Stream> {
        let s = tokio::net::TcpStream::connect(addr).await?;
        Ok(set_options(s, KEEPALIVE_IDLE))
    }
}

/// Idle time before TCP keepalive probes start.
const KEEPALIVE_IDLE: Duration = Duration::from_secs(30);

/// Turns keepalive on and Nagle's algorithm off; a failure is this connection's alone and is
/// ignored (see [`Net::accept`]).
fn set_options(s: tokio::net::TcpStream, idle: Duration) -> tokio::net::TcpStream {
    let ka = socket2::TcpKeepalive::new().with_time(idle);
    let _ = socket2::SockRef::from(&s).set_tcp_keepalive(&ka);
    let _ = s.set_nodelay(true);
    s
}

/// turmoil's simulated TCP, for deterministic tests (ARC-7). Behind the crate feature `turmoil`,
/// off by default: a product enables it in `[dev-dependencies]` only (ruling: M4c-Q32).
#[cfg(feature = "turmoil")]
#[derive(Debug, Clone, Copy, Default)]
pub struct TurmoilNet;

#[cfg(feature = "turmoil")]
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

/// A connection after dispatch: TCP or, once TLS is in, a TLS stream.
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// A boxed connection.
pub type BoxIo = Box<dyn Io>;

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    // req: ARC-6
    #[tokio::test]
    async fn keepalive_failure_still_returns_the_stream() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut c = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (s, _) = l.accept().await.unwrap();
        // An idle time of 0 is refused by the OS (Linux: EINVAL), so the option fails.
        let zero = socket2::TcpKeepalive::new().with_time(Duration::ZERO);
        assert!(socket2::SockRef::from(&s).set_tcp_keepalive(&zero).is_err());
        let mut s = super::set_options(s, Duration::ZERO);
        c.write_all(b"x").await.unwrap();
        assert_eq!(s.read_u8().await.unwrap(), b'x');
    }
}
