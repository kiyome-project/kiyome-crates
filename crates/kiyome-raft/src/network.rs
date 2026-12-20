//! Raft RPC over byte streams (RFT-002).
//!
//! Each RPC opens a connection, sends one length-prefixed postcard frame and
//! reads one response frame. The stream type is abstracted by [`Connector`], so
//! the same code runs over tokio TCP, over turmoil's simulated network in tests,
//! and later over an `kiyome-rpc` stream.

use std::future::Future;
use std::io;
use std::marker::PhantomData;

use openraft::error::{
    InstallSnapshotError, NetworkError, RPCError, RaftError, RemoteError, Unreachable,
};
use openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::{BasicNode, Raft, RaftTypeConfig};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Largest accepted frame (snapshots are sent in chunks below this).
pub const MAX_FRAME: u32 = 64 * 1024 * 1024;

/// Opens streams to peers.
pub trait Connector: Clone + Send + Sync + 'static {
    /// The stream type.
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// Connects to `addr`.
    fn connect(&self, addr: &str) -> impl Future<Output = io::Result<Self::Stream>> + Send;
}

/// Plain TCP via tokio.
#[derive(Debug, Clone, Copy, Default)]
pub struct TcpConnector;

impl Connector for TcpConnector {
    type Stream = tokio::net::TcpStream;

    fn connect(&self, addr: &str) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        tokio::net::TcpStream::connect(addr.to_owned())
    }
}

/// Writes one length-prefixed frame.
///
/// # Errors
/// Fails on I/O or encoding errors.
pub async fn write_frame<W, T>(writer: &mut W, value: &T) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    write_frame_limited(writer, value, MAX_FRAME).await
}

async fn write_frame_limited<W, T>(writer: &mut W, value: &T, max: u32) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let bytes = postcard::to_stdvec(value).map_err(io::Error::other)?;
    let len = u32::try_from(bytes.len())
        .ok()
        .filter(|&n| n <= max)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    writer.write_u32(len).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await
}

/// Reads one length-prefixed frame.
///
/// # Errors
/// Fails on I/O errors, oversized frames or invalid encoding.
pub async fn read_frame<R, T>(reader: &mut R) -> io::Result<T>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    read_frame_limited(reader, MAX_FRAME).await
}

async fn read_frame_limited<R, T>(reader: &mut R, max: u32) -> io::Result<T>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let len = checked_len(reader.read_u32().await?, max)?;
    let buf = read_payload(reader, len).await?;
    postcard::from_bytes(&buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Initial payload capacity; the buffer grows only with bytes that arrive.
const INITIAL_CAPACITY: usize = 16 * 1024;

fn initial_capacity(len: usize) -> usize {
    len.min(INITIAL_CAPACITY)
}

async fn read_payload<R: AsyncRead + Unpin>(reader: &mut R, len: usize) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(initial_capacity(len));
    fill(reader, len, &mut buf).await?;
    Ok(buf)
}

/// Reads exactly `len` bytes into `buf`, allocating only as data arrives.
async fn fill<R: AsyncRead + Unpin>(
    reader: &mut R,
    len: usize,
    buf: &mut Vec<u8>,
) -> io::Result<()> {
    reader.take(len as u64).read_to_end(buf).await?;
    if buf.len() < len {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

/// Validates an incoming frame length against `max`.
fn checked_len(len: u32, max: u32) -> io::Result<usize> {
    if len > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    usize::try_from(len).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame too large"))
}

/// A Raft RPC request.
#[derive(Debug, Serialize, Deserialize)]
#[serde(bound = "")]
pub enum Request<C: RaftTypeConfig> {
    /// `AppendEntries` (also heartbeats).
    Append(AppendEntriesRequest<C>),
    /// `RequestVote`.
    Vote(VoteRequest<C::NodeId>),
    /// One chunk of an `InstallSnapshot` stream.
    Snapshot(InstallSnapshotRequest<C>),
}

/// A Raft RPC response.
#[derive(Debug, Serialize, Deserialize)]
#[serde(bound = "")]
pub enum Response<C: RaftTypeConfig> {
    /// Reply to [`Request::Append`].
    Append(Result<AppendEntriesResponse<C::NodeId>, RaftError<C::NodeId>>),
    /// Reply to [`Request::Vote`].
    Vote(Result<VoteResponse<C::NodeId>, RaftError<C::NodeId>>),
    /// Reply to [`Request::Snapshot`].
    Snapshot(
        Result<InstallSnapshotResponse<C::NodeId>, RaftError<C::NodeId, InstallSnapshotError>>,
    ),
}

/// Serves one connection: reads a request, hands it to `raft`, writes the response.
///
/// # Errors
/// Fails on I/O errors; Raft errors are sent to the peer.
pub async fn serve<C, S>(raft: &Raft<C>, mut stream: S) -> io::Result<()>
where
    C: RaftTypeConfig,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request: Request<C> = read_frame(&mut stream).await?;
    let response: Response<C> = match request {
        Request::Append(rpc) => Response::Append(raft.append_entries(rpc).await),
        Request::Vote(rpc) => Response::Vote(raft.vote(rpc).await),
        Request::Snapshot(rpc) => Response::Snapshot(raft.install_snapshot(rpc).await),
    };
    write_frame(&mut stream, &response).await
}

/// Creates per-peer [`StreamNetwork`] clients.
#[derive(Debug, Clone)]
pub struct StreamNetworkFactory<C, K> {
    connector: K,
    _types: PhantomData<fn() -> C>,
}

impl<C, K> StreamNetworkFactory<C, K> {
    /// A factory using `connector`.
    pub fn new(connector: K) -> Self {
        Self {
            connector,
            _types: PhantomData,
        }
    }
}

impl<C, K> RaftNetworkFactory<C> for StreamNetworkFactory<C, K>
where
    C: RaftTypeConfig<Node = BasicNode>,
    K: Connector,
{
    type Network = StreamNetwork<C, K>;

    async fn new_client(&mut self, target: C::NodeId, node: &BasicNode) -> Self::Network {
        StreamNetwork {
            connector: self.connector.clone(),
            target,
            addr: node.addr.clone(),
            _types: PhantomData,
        }
    }
}

/// The client side of the Raft network for one peer.
#[derive(Debug)]
pub struct StreamNetwork<C: RaftTypeConfig, K> {
    connector: K,
    target: C::NodeId,
    addr: String,
    _types: PhantomData<fn() -> C>,
}

/// Why a call failed before a response arrived.
enum CallError {
    Unreachable(io::Error),
    Network(io::Error),
}

impl<C, K> StreamNetwork<C, K>
where
    C: RaftTypeConfig,
    K: Connector,
{
    async fn call(
        &self,
        request: Request<C>,
        option: &RPCOption,
    ) -> Result<Response<C>, CallError> {
        let exchange = async {
            let mut stream = self
                .connector
                .connect(&self.addr)
                .await
                .map_err(CallError::Unreachable)?;
            write_frame(&mut stream, &request)
                .await
                .map_err(CallError::Network)?;
            read_frame(&mut stream).await.map_err(CallError::Network)
        };
        tokio::time::timeout(option.hard_ttl(), exchange)
            .await
            .unwrap_or_else(|_| {
                Err(CallError::Network(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "rpc timed out",
                )))
            })
    }

    fn rpc_error<E>(e: CallError) -> RPCError<C::NodeId, C::Node, E>
    where
        E: std::error::Error,
    {
        match e {
            CallError::Unreachable(e) => RPCError::Unreachable(Unreachable::new(&e)),
            CallError::Network(e) => RPCError::Network(NetworkError::new(&e)),
        }
    }

    fn unexpected<E: std::error::Error>() -> RPCError<C::NodeId, C::Node, E> {
        RPCError::Network(NetworkError::new(&io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected response type",
        )))
    }
}

impl<C, K> RaftNetwork<C> for StreamNetwork<C, K>
where
    C: RaftTypeConfig,
    K: Connector,
{
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<C>,
        option: RPCOption,
    ) -> Result<AppendEntriesResponse<C::NodeId>, RPCError<C::NodeId, C::Node, RaftError<C::NodeId>>>
    {
        match self.call(Request::Append(rpc), &option).await {
            Ok(Response::Append(Ok(resp))) => Ok(resp),
            Ok(Response::Append(Err(e))) => Err(RPCError::RemoteError(RemoteError::new(
                self.target.clone(),
                e,
            ))),
            Ok(_) => Err(Self::unexpected()),
            Err(e) => Err(Self::rpc_error(e)),
        }
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<C>,
        option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<C::NodeId>,
        RPCError<C::NodeId, C::Node, RaftError<C::NodeId, InstallSnapshotError>>,
    > {
        match self.call(Request::Snapshot(rpc), &option).await {
            Ok(Response::Snapshot(Ok(resp))) => Ok(resp),
            Ok(Response::Snapshot(Err(e))) => Err(RPCError::RemoteError(RemoteError::new(
                self.target.clone(),
                e,
            ))),
            Ok(_) => Err(Self::unexpected()),
            Err(e) => Err(Self::rpc_error(e)),
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<C::NodeId>,
        option: RPCOption,
    ) -> Result<VoteResponse<C::NodeId>, RPCError<C::NodeId, C::Node, RaftError<C::NodeId>>> {
        match self.call(Request::Vote(rpc), &option).await {
            Ok(Response::Vote(Ok(resp))) => Ok(resp),
            Ok(Response::Vote(Err(e))) => Err(RPCError::RemoteError(RemoteError::new(
                self.target.clone(),
                e,
            ))),
            Ok(_) => Err(Self::unexpected()),
            Err(e) => Err(Self::rpc_error(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use openraft::error::Fatal;
    use openraft::storage::SnapshotMeta;
    use openraft::{BasicNode, Vote};

    use super::*;
    use crate::kv::KvConfig;

    type Responder = Arc<dyn Fn(Request<KvConfig>) -> Option<Response<KvConfig>> + Send + Sync>;

    /// Connects to an in-process peer that answers with `respond` (or hangs on `None`).
    #[derive(Clone)]
    struct Fake {
        respond: Responder,
        refuse: bool,
    }

    impl Connector for Fake {
        type Stream = tokio::io::DuplexStream;

        fn connect(&self, _addr: &str) -> impl Future<Output = io::Result<Self::Stream>> + Send {
            let fake = self.clone();
            async move {
                if fake.refuse {
                    return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "refused"));
                }
                let (client, mut server) = tokio::io::duplex(1 << 16);
                tokio::spawn(async move {
                    let request: Request<KvConfig> = read_frame(&mut server).await.unwrap();
                    match (fake.respond)(request) {
                        Some(response) => write_frame(&mut server, &response).await.unwrap(),
                        None => std::future::pending().await,
                    }
                });
                Ok(client)
            }
        }
    }

    async fn network(respond: Responder, refuse: bool) -> StreamNetwork<KvConfig, Fake> {
        let mut factory = StreamNetworkFactory::<KvConfig, _>::new(Fake { respond, refuse });
        factory.new_client(2, &BasicNode::new("peer")).await
    }

    fn append() -> AppendEntriesRequest<KvConfig> {
        AppendEntriesRequest {
            vote: Vote::new(1, 1),
            prev_log_id: None,
            entries: vec![],
            leader_commit: None,
        }
    }

    fn snapshot() -> InstallSnapshotRequest<KvConfig> {
        InstallSnapshotRequest {
            vote: Vote::new(1, 1),
            meta: SnapshotMeta::default(),
            offset: 0,
            data: vec![],
            done: true,
        }
    }

    fn option() -> RPCOption {
        RPCOption::new(Duration::from_secs(1))
    }

    fn fatal<E>() -> RaftError<u64, E> {
        RaftError::Fatal(Fatal::Stopped)
    }

    #[tokio::test]
    async fn successful_responses_are_returned() {
        let mut net = network(
            Arc::new(|req| {
                Some(match req {
                    Request::Append(_) => Response::Append(Ok(AppendEntriesResponse::Success)),
                    Request::Vote(_) => {
                        Response::Vote(Ok(VoteResponse::new(Vote::new(1, 2), None, true)))
                    }
                    Request::Snapshot(_) => Response::Snapshot(Ok(InstallSnapshotResponse {
                        vote: Vote::new(1, 2),
                    })),
                })
            }),
            false,
        )
        .await;
        assert!(matches!(
            net.append_entries(append(), option()).await,
            Ok(AppendEntriesResponse::Success)
        ));
        assert!(
            net.vote(VoteRequest::new(Vote::new(1, 1), None), option())
                .await
                .unwrap()
                .vote_granted
        );
        assert_eq!(
            net.install_snapshot(snapshot(), option())
                .await
                .unwrap()
                .vote,
            Vote::new(1, 2)
        );
    }

    #[tokio::test]
    async fn remote_errors_carry_the_target() {
        let mut net = network(
            Arc::new(|req| {
                Some(match req {
                    Request::Append(_) => Response::Append(Err(fatal())),
                    Request::Vote(_) => Response::Vote(Err(fatal())),
                    Request::Snapshot(_) => Response::Snapshot(Err(fatal())),
                })
            }),
            false,
        )
        .await;
        let err = net.append_entries(append(), option()).await.unwrap_err();
        assert!(
            format!("{err:?}").starts_with("RemoteError(RemoteError { target: 2,"),
            "{err:?}"
        );
        assert!(matches!(
            net.vote(VoteRequest::new(Vote::new(1, 1), None), option())
                .await,
            Err(RPCError::RemoteError(_))
        ));
        assert!(matches!(
            net.install_snapshot(snapshot(), option()).await,
            Err(RPCError::RemoteError(_))
        ));
    }

    #[tokio::test]
    async fn mismatched_responses_are_network_errors() {
        let mut net = network(
            Arc::new(|req| {
                Some(match req {
                    Request::Vote(_) => Response::Append(Ok(AppendEntriesResponse::Success)),
                    _ => Response::Vote(Err(fatal())),
                })
            }),
            false,
        )
        .await;
        assert!(matches!(
            net.append_entries(append(), option()).await,
            Err(RPCError::Network(_))
        ));
        assert!(matches!(
            net.vote(VoteRequest::new(Vote::new(1, 1), None), option())
                .await,
            Err(RPCError::Network(_))
        ));
        assert!(matches!(
            net.install_snapshot(snapshot(), option()).await,
            Err(RPCError::Network(_))
        ));
    }

    #[tokio::test]
    async fn refused_connections_are_unreachable() {
        let mut net = network(Arc::new(|_| None), true).await;
        assert!(matches!(
            net.append_entries(append(), option()).await,
            Err(RPCError::Unreachable(_))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn silent_peers_time_out() {
        let mut net = network(Arc::new(|_| None), false).await;
        let err = net
            .vote(VoteRequest::new(Vote::new(1, 1), None), option())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err}");
    }

    #[tokio::test]
    async fn frames_round_trip_and_enforce_limits() {
        let (mut a, mut b) = tokio::io::duplex(1 << 16);
        write_frame(&mut a, &("hello", 42_u32)).await.unwrap();
        assert_eq!(
            read_frame::<_, (String, u32)>(&mut b).await.unwrap(),
            ("hello".into(), 42)
        );

        let err = write_frame_limited(&mut a, &vec![0_u8; 64], 8)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        write_frame(&mut a, &vec![0_u8; 64]).await.unwrap();
        let err = read_frame_limited::<_, Vec<u8>>(&mut b, 8)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_u32(1).await.unwrap();
        a.write_all(&[0xff]).await.unwrap();
        let err = read_frame::<_, String>(&mut b).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    // req: RFT-002
    #[test]
    fn initial_capacity_is_bounded() {
        assert_eq!(initial_capacity(64 << 20), INITIAL_CAPACITY);
        assert_eq!(initial_capacity(10), 10);
    }

    /// Serves `data`, then EOF, and records the largest read window offered.
    struct ProbeReader {
        max_window: usize,
        data: &'static [u8],
    }

    impl AsyncRead for ProbeReader {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            self.max_window = self.max_window.max(buf.remaining());
            let n = self.data.len().min(buf.remaining());
            buf.put_slice(&self.data[..n]);
            self.data = &self.data[n..];
            std::task::Poll::Ready(Ok(()))
        }
    }

    // req: RFT-002
    #[tokio::test]
    async fn read_payload_offers_only_a_small_read_window() {
        let mut probe = ProbeReader {
            max_window: 0,
            data: &[1, 2, 3],
        };
        let err = read_payload(&mut probe, 64 << 20).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert!(probe.max_window <= INITIAL_CAPACITY, "{}", probe.max_window);
    }

    // req: RFT-002
    #[tokio::test]
    async fn read_payload_reports_eof_and_reads_full_frames() {
        let mut input: &[u8] = &[1, 2, 3];
        let err = read_payload(&mut input, 64 << 20).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        let data = vec![7_u8; 40_000];
        let mut input = data.as_slice();
        assert_eq!(read_payload(&mut input, 40_000).await.unwrap(), data);
    }

    #[test]
    fn frame_limit_is_64_mib_inclusive() {
        assert_eq!(checked_len(67_108_864, MAX_FRAME).unwrap(), 67_108_864);
        assert!(checked_len(67_108_865, MAX_FRAME).is_err());
        assert_eq!(checked_len(8, 8).unwrap(), 8);
        assert!(checked_len(9, 8).is_err());
    }

    #[tokio::test]
    async fn tcp_connector_reaches_a_listener() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let value: String = read_frame(&mut stream).await.unwrap();
            write_frame(&mut stream, &value.to_uppercase())
                .await
                .unwrap();
        });
        let mut stream = TcpConnector.connect(&addr).await.unwrap();
        write_frame(&mut stream, &"ping").await.unwrap();
        assert_eq!(read_frame::<_, String>(&mut stream).await.unwrap(), "PING");
        server.await.unwrap();
    }
}
