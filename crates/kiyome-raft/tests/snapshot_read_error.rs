//! A snapshot that cannot be read while it is sent does not stop the leader.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::result_large_err, // openraft's error types
    clippy::unused_async_trait_impl
)] // test-only crate

use std::collections::BTreeMap;
use std::io::{self, Cursor, SeekFrom};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use kiyome_raft::kv::{KvConfig, KvRequest, KvResponse, KvStateMachine};
use kiyome_raft::log_store::RedbLogStore;
use kiyome_raft::network::{
    Connector, Envelope, Request, Response, StreamNetworkFactory, read_frame, serve, write_frame,
};
use kiyome_raft::respond;
use openraft::raft::AppendEntriesResponse;
use openraft::storage::{RaftLogStorage, RaftStateMachine, Snapshot, SnapshotMeta};
use openraft::{
    BasicNode, Config, Entry, LogId, OptionalSend, Raft, RaftMetrics, RaftSnapshotBuilder,
    SnapshotPolicy, StorageError, StoredMembership, Vote,
};
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncSeek, AsyncWrite, DuplexStream, ReadBuf};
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
struct Nodes {
    running: Arc<Mutex<BTreeMap<String, Raft<TestConfig>>>>,
    /// Node 3 takes connections and answers nothing.
    hangs: Arc<AtomicBool>,
    /// Node 3 refuses the heartbeats of the pause with the leader's own vote.
    echoes: Arc<AtomicBool>,
}

/// [`serve`] for a node that [`Nodes::echoes`].
async fn serve_echo(raft: &Raft<TestConfig>, mut stream: DuplexStream) -> io::Result<()> {
    let envelope: Envelope<TestConfig> = read_frame(&mut stream).await?;
    let response = match envelope.request {
        // openraft's own to node 3 name an entry before.
        Request::Append(rpc) if rpc.prev_log_id.is_none() && rpc.entries.is_empty() => {
            Response::Append(Ok(AppendEntriesResponse::HigherVote(rpc.vote)))
        }
        request => respond(raft, request).await,
    };
    write_frame(&mut stream, &response).await
}

impl Connector for Nodes {
    type Stream = DuplexStream;

    async fn connect(&self, addr: &str) -> io::Result<Self::Stream> {
        let raft = self.running.lock().unwrap().get(addr).cloned();
        let raft = raft.ok_or(io::ErrorKind::ConnectionRefused)?;
        let hangs = addr == "3" && self.hangs.load(Ordering::Relaxed);
        let echoes = addr == "3" && self.echoes.load(Ordering::Relaxed);
        let (client, peer) = tokio::io::duplex(1 << 16);
        tokio::spawn(async move {
            if hangs {
                std::future::pending::<()>().await;
            }
            if echoes {
                return serve_echo(&raft, peer).await;
            }
            serve(&raft, peer).await
        });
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

/// Three voters.
struct Group {
    dir: TempDir,
    nodes: Nodes,
    bad: Bad,
    kvs: [KvStateMachine; 3],
}

impl Group {
    fn log(&self, id: u64) -> RedbLogStore<TestConfig> {
        RedbLogStore::open(self.dir.path().join(format!("{id}.redb"))).unwrap()
    }

    async fn add(&self, id: u64) -> Raft<TestConfig> {
        let machine = Machine {
            kv: self.kvs[usize::try_from(id).unwrap() - 1].clone(),
            bad: self.bad.clone(),
        };
        let config = Config {
            snapshot_policy: SnapshotPolicy::Never,
            max_in_snapshot_log_to_keep: 0,
            purge_batch_size: 1,
            snapshot_max_chunk_size: 64,
            install_snapshot_timeout: 10_000,
            ..Config::default()
        };
        let config = Arc::new(config.validate().unwrap());
        let network = StreamNetworkFactory::new(self.nodes.clone());
        let raft = Raft::new(id, config, network, self.log(id), machine);
        let raft = raft.await.unwrap();
        let mut running = self.nodes.running.lock().unwrap();
        running.insert(id.to_string(), raft.clone());
        raft
    }

    /// Voter 1 leads and purged its log, whose snapshot it cannot read from byte `bad` on. Voter 3
    /// stopped before.
    async fn start(bad: u64) -> (Self, [Raft<TestConfig>; 2]) {
        let group = Self {
            dir: tempfile::tempdir().unwrap(),
            nodes: Nodes::default(),
            bad: Bad(Arc::new(AtomicU64::new(bad))),
            kvs: [1, 2, 3].map(|_| KvStateMachine::default()),
        };
        let one = group.add(1).await;
        let two = group.add(2).await;
        let three = group.add(3).await;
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
        drop((group.nodes.running.lock().unwrap().remove("3"), three));
        write(&one, 20).await;
        let last = one.metrics().borrow().last_applied;
        one.trigger().snapshot().await.unwrap();
        let wait = one.wait(Some(Duration::from_secs(5)));
        wait.purged(last, "purged").await.unwrap();
        (group, [one, two])
    }

    /// How often the leader opens its snapshot in 20 s.
    async fn transfers(&self) -> u64 {
        let reads = self.kvs[0].snapshot_reads();
        sleep(Duration::from_secs(20)).await;
        self.kvs[0].snapshot_reads() - reads
    }
}

async fn leader_goes_on(bad: u64) {
    let (group, [one, two]) = Group::start(bad).await;
    let vote = one.metrics().borrow().vote;
    let three = group.add(3).await;
    let transfers = group.transfers().await;
    assert_eq!(one.metrics().borrow().running_state, Ok(()));
    assert_eq!(one.metrics().borrow().vote, vote, "no election");
    // One each 550 ms.
    assert!((30..=40).contains(&transfers), "{transfers} transfers");
    write(&one, 3).await;
    assert_eq!(group.kvs[2].data().len(), 5);

    group.bad.0.store(u64::MAX, Ordering::Relaxed);
    sleep(Duration::from_secs(5)).await;
    assert_eq!(group.kvs[2].data(), group.kvs[0].data());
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

// req: RFT-002
#[tokio::test(start_paused = true)]
async fn a_hanging_peer_does_not_hold_the_pause() {
    let (group, _voters) = Group::start(0).await;
    group.nodes.hangs.store(true, Ordering::Relaxed);
    let _three = group.add(3).await;
    let transfers = group.transfers().await;
    // One each 1.05 s; the snapshot timeout is 10 s.
    assert!((15..=25).contains(&transfers), "{transfers} transfers");
}

// req: RFT-002
#[tokio::test(start_paused = true)]
async fn the_leader_learns_of_a_higher_vote_in_the_pause() {
    let (group, [one, two]) = Group::start(0).await;
    group.log(3).save_vote(&Vote::new(7, 3)).await.unwrap();
    let three = group.add(3).await;
    sleep(Duration::from_secs(20)).await;
    for raft in [one, two, three] {
        let metrics = raft.metrics().borrow().clone();
        assert!(metrics.current_term > 7, "{metrics:?}");
        assert!(metrics.current_leader.is_some(), "{metrics:?}");
    }
}

// openraft takes an answer without a higher vote for an installed snapshot.
// req: RFT-002
#[tokio::test(start_paused = true)]
async fn a_vote_that_is_not_higher_does_not_end_the_pause() {
    let (group, [one, _two]) = Group::start(0).await;
    group.nodes.echoes.store(true, Ordering::Relaxed);
    let _three = group.add(3).await;
    let purged = one.metrics().borrow().purged;
    let holds = |m: &RaftMetrics<u64, BasicNode>| {
        let known = m.replication.as_ref().and_then(|r| r.get(&3).copied());
        known.flatten() >= purged
    };
    let wait = one.wait(Some(Duration::from_secs(20)));
    let counted = wait.metrics(holds, "voter 3 counts as refilled").await;
    assert!(counted.is_err(), "{counted:?}");
    assert_eq!(one.metrics().borrow().running_state, Ok(()));

    group.bad.0.store(u64::MAX, Ordering::Relaxed);
    sleep(Duration::from_secs(5)).await;
    assert_eq!(group.kvs[2].data(), group.kvs[0].data());
}
