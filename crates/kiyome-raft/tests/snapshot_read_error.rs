//! A snapshot that cannot be read while it is sent does not stop the leader.

#![allow(
    clippy::unwrap_used,
    clippy::result_large_err, // openraft's error types
    clippy::unused_async_trait_impl
)] // test-only crate

use std::collections::BTreeMap;
use std::io::{self, Cursor, SeekFrom};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use kiyome_raft::kv::{KvConfig, KvRequest, KvResponse, KvStateMachine};
use kiyome_raft::log_store::RedbLogStore;
use kiyome_raft::network::{Connector, StreamNetworkFactory, serve};
use openraft::storage::{RaftStateMachine, Snapshot, SnapshotMeta};
use openraft::{
    BasicNode, Config, Entry, LogId, OptionalSend, Raft, RaftMetrics, RaftSnapshotBuilder,
    SnapshotPolicy, StorageError, StoredMembership,
};
use tokio::io::{AsyncRead, AsyncSeek, AsyncWrite, ReadBuf};
use tokio::time::sleep;

openraft::declare_raft_types!(
    /// [`KvConfig`] with snapshots that may not be read.
    TestConfig:
        D = KvRequest,
        R = KvResponse,
        Entry = Entry<KvConfig>,
        SnapshotData = Data,
);

/// No read of a snapshot passes this offset.
#[derive(Clone)]
struct Bad(Arc<AtomicU64>);

struct Data {
    data: Cursor<Vec<u8>>,
    bad: Bad,
}

impl AsyncRead for Data {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.data).poll_read(cx, buf))?;
        if self.data.position() > self.bad.0.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::Error::other("a bad sector")));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncSeek for Data {
    fn start_seek(mut self: Pin<&mut Self>, position: SeekFrom) -> io::Result<()> {
        Pin::new(&mut self.data).start_seek(position)
    }

    fn poll_complete(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<u64>> {
        Pin::new(&mut self.data).poll_complete(cx)
    }
}

impl AsyncWrite for Data {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.data).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.data).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.data).poll_shutdown(cx)
    }
}

#[derive(Clone)]
struct Machine {
    kv: KvStateMachine,
    bad: Bad,
}

impl Machine {
    fn wrap(&self, snapshot: Snapshot<KvConfig>) -> Snapshot<TestConfig> {
        let (data, bad) = (*snapshot.snapshot, self.bad.clone());
        Snapshot {
            meta: snapshot.meta,
            snapshot: Box::new(Data { data, bad }),
        }
    }
}

impl RaftSnapshotBuilder<TestConfig> for Machine {
    async fn build_snapshot(&mut self) -> Result<Snapshot<TestConfig>, StorageError<u64>> {
        let snapshot = self.kv.build_snapshot().await?;
        Ok(self.wrap(snapshot))
    }
}

impl RaftStateMachine<TestConfig> for Machine {
    type SnapshotBuilder = Self;

    async fn applied_state(
        &mut self,
    ) -> Result<(Option<LogId<u64>>, StoredMembership<u64, BasicNode>), StorageError<u64>> {
        self.kv.applied_state().await
    }

    async fn apply<I>(&mut self, entries: I) -> Result<Vec<KvResponse>, StorageError<u64>>
    where
        I: IntoIterator<Item = Entry<KvConfig>> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        self.kv.apply(entries).await
    }

    async fn get_snapshot_builder(&mut self) -> Self {
        self.clone()
    }

    async fn begin_receiving_snapshot(&mut self) -> Result<Box<Data>, StorageError<u64>> {
        let data = *self.kv.begin_receiving_snapshot().await?;
        let bad = self.bad.clone();
        Ok(Box::new(Data { data, bad }))
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<u64, BasicNode>,
        snapshot: Box<Data>,
    ) -> Result<(), StorageError<u64>> {
        self.kv
            .install_snapshot(meta, Box::new(snapshot.data))
            .await
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<Snapshot<TestConfig>>, StorageError<u64>> {
        let snapshot = self.kv.get_current_snapshot().await?;
        Ok(snapshot.map(|snapshot| self.wrap(snapshot)))
    }
}

/// Connects to the running nodes, by the ID that is their address.
#[derive(Clone, Default)]
struct Nodes(Arc<Mutex<BTreeMap<String, Raft<TestConfig>>>>);

impl Connector for Nodes {
    type Stream = tokio::io::DuplexStream;

    async fn connect(&self, addr: &str) -> io::Result<Self::Stream> {
        let raft = self.0.lock().unwrap().get(addr).cloned();
        let raft = raft.ok_or(io::ErrorKind::ConnectionRefused)?;
        let (client, peer) = tokio::io::duplex(1 << 16);
        tokio::spawn(async move { serve(&raft, peer).await });
        Ok(client)
    }
}

async fn write(leader: &Raft<TestConfig>, count: usize) {
    for _ in 0..count {
        let index = leader.metrics().borrow().last_log_index;
        let request = KvRequest::Set {
            key: format!("k{index:?}"),
            value: "v".into(),
        };
        leader.client_write(request).await.unwrap();
    }
}

/// Voter 3 comes back behind the purged log of its leader, which cannot read its snapshot from byte
/// `bad` on.
async fn leader_goes_on(bad: u64) {
    let dir = tempfile::tempdir().unwrap();
    let nodes = Nodes::default();
    let bad = Bad(Arc::new(AtomicU64::new(bad)));
    let kvs = [1, 2, 3].map(|_| KvStateMachine::default());
    let [_, _, received] = &kvs;
    let add = async |id: u64, kv: &KvStateMachine| {
        let log = RedbLogStore::<TestConfig>::open(dir.path().join(format!("{id}.redb"))).unwrap();
        let machine = Machine {
            kv: kv.clone(),
            bad: bad.clone(),
        };
        let config = Config {
            snapshot_policy: SnapshotPolicy::Never,
            max_in_snapshot_log_to_keep: 0,
            purge_batch_size: 1,
            snapshot_max_chunk_size: 64,
            ..Config::default()
        };
        let config = Arc::new(config.validate().unwrap());
        let network = StreamNetworkFactory::new(nodes.clone());
        let raft = Raft::new(id, config, network, log, machine);
        let raft = raft.await.unwrap();
        let mut running = nodes.0.lock().unwrap();
        running.insert(id.to_string(), raft.clone());
        raft
    };
    let one = add(1, &kvs[0]).await;
    let two = add(2, &kvs[1]).await;
    let three = add(3, received).await;
    let members: BTreeMap<u64, BasicNode> = [1, 2, 3]
        .map(|id| (id, BasicNode::new(id.to_string())))
        .into();
    one.initialize(members).await.unwrap();
    // Not voter 3, which stops.
    let leads = |m: &RaftMetrics<u64, BasicNode>| m.current_leader == Some(1);
    while !leads(&one.metrics().borrow().clone()) {
        one.trigger().elect().await.unwrap();
        sleep(Duration::from_secs(1)).await;
    }
    write(&one, 5).await;
    sleep(Duration::from_secs(1)).await;
    three.shutdown().await.unwrap();
    drop((nodes.0.lock().unwrap().remove("3"), three));
    write(&one, 20).await;
    let last = one.metrics().borrow().last_applied;
    one.trigger().snapshot().await.unwrap();
    let wait = one.wait(Some(Duration::from_secs(5)));
    wait.purged(last, "purged").await.unwrap();
    let vote = one.metrics().borrow().vote;

    let three = add(3, received).await;
    let reads = kvs[0].snapshot_reads();
    sleep(Duration::from_secs(20)).await;
    let reads = kvs[0].snapshot_reads() - reads;
    assert_eq!(one.metrics().borrow().running_state, Ok(()));
    assert_eq!(one.metrics().borrow().vote, vote, "no election");
    // One each 550 ms.
    assert!((30..=40).contains(&reads), "{reads} reads");
    write(&one, 3).await;
    assert_eq!(received.data().len(), 5);

    bad.0.store(u64::MAX, Ordering::Relaxed);
    sleep(Duration::from_secs(5)).await;
    assert_eq!(received.data(), kvs[0].data());
    for raft in [one, two, three] {
        assert_eq!(raft.metrics().borrow().vote, vote);
    }
}

// req: RFT-002, RFT-003
#[tokio::test(start_paused = true)]
async fn a_snapshot_with_a_bad_start_does_not_stop_the_leader() {
    leader_goes_on(0).await;
}

// req: RFT-002, RFT-003
#[tokio::test(start_paused = true)]
async fn a_snapshot_with_a_bad_middle_does_not_stop_the_leader() {
    leader_goes_on(200).await;
}
