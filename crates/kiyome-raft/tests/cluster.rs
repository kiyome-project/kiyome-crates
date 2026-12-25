//! Deterministic cluster simulations with turmoil (spec 08 §2 and §6, RFT-007).
//!
//! Three Raft nodes talk over turmoil's simulated TCP and persist to real redb
//! files, so crashes and restarts exercise recovery from disk.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test-only crate

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kiyome_raft::kv::{KvConfig, KvRequest, KvStateMachine};
use kiyome_raft::log_store::RedbLogStore;
use kiyome_raft::network::{
    Connector, Envelope, MAX_FRAME, Request, Response, StreamNetworkFactory, frame_len, read_frame,
    serve, write_frame,
};
use kiyome_raft::respond;
use openraft::{BasicNode, Config, Raft, SnapshotPolicy};
use tokio::io::AsyncReadExt;
use tokio::time::timeout;

const PORT: u16 = 9000;
const NODES: [u64; 3] = [1, 2, 3];

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Copy)]
struct TurmoilConnector;

impl Connector for TurmoilConnector {
    type Stream = turmoil::net::TcpStream;

    fn connect(&self, addr: &str) -> impl Future<Output = std::io::Result<Self::Stream>> + Send {
        turmoil::net::TcpStream::connect(addr.to_owned())
    }
}

fn host(id: u64) -> String {
    format!("n{id}")
}

/// Running nodes, by id. Hosts register on start; the test removes them on crash.
#[derive(Clone, Default)]
struct Cluster(Arc<Mutex<BTreeMap<u64, Node>>>);

type Node = (Raft<KvConfig>, KvStateMachine);

impl Cluster {
    fn raft(&self, id: u64) -> Option<Raft<KvConfig>> {
        self.0.lock().unwrap().get(&id).map(|(r, _)| r.clone())
    }

    fn data(&self, id: u64) -> Option<BTreeMap<String, String>> {
        self.0.lock().unwrap().get(&id).map(|(_, sm)| sm.data())
    }

    /// The term and the leader that node `id` sees.
    fn state(&self, id: u64) -> (u64, Option<u64>) {
        let raft = self.raft(id).unwrap();
        let metrics = raft.metrics();
        let m = metrics.borrow();
        (m.current_term, m.current_leader)
    }

    fn remove(&self, id: u64) {
        self.0.lock().unwrap().remove(&id);
    }

    fn ids(&self) -> BTreeSet<u64> {
        self.0.lock().unwrap().keys().copied().collect()
    }

    /// The leader as seen by a majority of running nodes.
    fn leader(&self, among: &[u64]) -> Option<u64> {
        let mut votes: BTreeMap<u64, usize> = BTreeMap::new();
        for id in among {
            if let Some(raft) = self.raft(*id)
                && let Some(leader) = raft.metrics().borrow().current_leader
                && among.contains(&leader)
            {
                *votes.entry(leader).or_default() += 1;
            }
        }
        votes
            .into_iter()
            .find(|(_, n)| *n * 2 > among.len())
            .map(|(id, _)| id)
    }
}

fn config(snapshot_every: Option<u64>) -> Arc<Config> {
    let mut config = Config {
        heartbeat_interval: 50,
        election_timeout_min: 300,
        election_timeout_max: 600,
        ..Default::default()
    };
    if let Some(n) = snapshot_every {
        config.snapshot_policy = SnapshotPolicy::LogsSinceLast(n);
        config.max_in_snapshot_log_to_keep = 0;
        config.purge_batch_size = 1;
    }
    Arc::new(config.validate().unwrap())
}

fn add_node(
    sim: &mut turmoil::Sim<'_>,
    cluster: &Cluster,
    dir: &Path,
    id: u64,
    snapshot_every: Option<u64>,
) {
    add_node_with(
        sim,
        cluster,
        dir,
        id,
        config(snapshot_every),
        MAX_FRAME,
        None,
    );
}

/// What a node received.
#[derive(Default)]
struct Received {
    /// Encoded sizes of the `AppendEntries` frames with entries.
    appends: Vec<usize>,
    /// Snapshot chunks: when each arrived, and its offset.
    chunks: Vec<(Duration, u64)>,
    /// How many of the next connections are closed unread, and how many were.
    refuse: usize,
    refused: usize,
    /// How many bytes of an `AppendEntries` frame cross the link in a millisecond; 0: no limit.
    bytes_per_ms: usize,
}

type Frames = Arc<Mutex<Received>>;

fn add_node_with(
    sim: &mut turmoil::Sim<'_>,
    cluster: &Cluster,
    dir: &Path,
    id: u64,
    config: Arc<Config>,
    max_frame: u32,
    frames: Option<&Frames>,
) {
    let cluster = cluster.clone();
    let frames = frames.cloned();
    let path = dir.join(format!("{}.redb", host(id)));
    sim.host(host(id), move || {
        let cluster = cluster.clone();
        let frames = frames.clone();
        let config = Arc::clone(&config);
        let path = path.clone();
        async move {
            let store = RedbLogStore::<KvConfig>::open(&path)?;
            let sm = KvStateMachine::default();
            let network = StreamNetworkFactory::new(TurmoilConnector).with_max_frame(max_frame);
            let raft = Raft::new(id, config, network, store, sm.clone()).await?;
            cluster.0.lock().unwrap().insert(id, (raft.clone(), sm));
            let listener = turmoil::net::TcpListener::bind(("0.0.0.0", PORT)).await?;
            loop {
                let (stream, _) = listener.accept().await?;
                if let Some(frames) = &frames {
                    let mut received = frames.lock().unwrap();
                    if received.refuse > 0 {
                        received.refuse -= 1;
                        received.refused += 1;
                        continue;
                    }
                }
                let raft = raft.clone();
                let frames = frames.clone();
                tokio::spawn(async move {
                    let _ = match frames {
                        Some(frames) => serve_counted(&raft, stream, &frames).await,
                        None => serve(&raft, stream).await,
                    };
                });
            }
        }
    });
}

/// [`serve`], recording what [`Received`] lists.
async fn serve_counted(
    raft: &Raft<KvConfig>,
    mut stream: turmoil::net::TcpStream,
    frames: &Frames,
) -> std::io::Result<()> {
    let envelope: Envelope<KvConfig> = read_frame(&mut stream).await?;
    match &envelope.request {
        Request::Append(rpc) if !rpc.entries.is_empty() => {
            let len = frame_len(&envelope)?;
            let rate = {
                let mut received = frames.lock().unwrap();
                received.appends.push(len);
                received.bytes_per_ms
            };
            if let Some(ms) = len.checked_div(rate) {
                let crossing = Duration::from_millis(ms.try_into().unwrap());
                // The sender writes nothing more: a read ends only when it has given up.
                if timeout(crossing, stream.read_u8()).await.is_ok() {
                    return Ok(());
                }
            }
        }
        Request::Snapshot(rpc) => {
            let chunk = (turmoil::elapsed(), rpc.offset);
            frames.lock().unwrap().chunks.push(chunk);
        }
        _ => {}
    }
    let response: Response<KvConfig> = respond(raft, envelope.request).await;
    write_frame(&mut stream, &response).await
}

async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) -> Result {
    for _ in 0..3000 {
        if cond() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Err(format!("timed out waiting for {what}").into())
}

async fn initialize(cluster: &Cluster) -> Result<u64> {
    wait_until("all nodes to start", || cluster.ids().len() == NODES.len()).await?;
    let members: BTreeMap<u64, BasicNode> = NODES
        .iter()
        .map(|id| (*id, BasicNode::new(format!("{}:{PORT}", host(*id)))))
        .collect();
    cluster.raft(1).unwrap().initialize(members).await?;
    let mut leader = None;
    wait_until("a leader", || {
        leader = cluster.leader(&NODES);
        leader.is_some()
    })
    .await?;
    Ok(leader.unwrap())
}

/// Writes through the current leader of `among`, retrying across leader changes.
async fn write(cluster: &Cluster, among: &[u64], key: &str, value: &str) -> Result {
    for _ in 0..100 {
        if let Some(raft) = cluster.leader(among).and_then(|id| cluster.raft(id)) {
            let request = KvRequest::Set {
                key: key.into(),
                value: value.into(),
            };
            if raft.client_write(request).await.is_ok() {
                return Ok(());
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(format!("write {key} failed").into())
}

async fn converged(cluster: &Cluster, ids: &[u64], expected: &BTreeMap<String, String>) -> Result {
    wait_until("convergence", || {
        ids.iter()
            .all(|id| cluster.data(*id).as_ref() == Some(expected))
    })
    .await
}

fn expected(keys: impl IntoIterator<Item = usize>) -> BTreeMap<String, String> {
    keys.into_iter()
        .map(|i| (format!("k{i}"), format!("v{i}")))
        .collect()
}

fn sim() -> turmoil::Sim<'static> {
    turmoil::Builder::new()
        .simulation_duration(Duration::from_secs(300))
        .tick_duration(Duration::from_millis(1))
        .rng_seed(7)
        .build()
}

/// Like [`sim`], with a latency of 1 ms for each message.
fn quick_sim() -> turmoil::Sim<'static> {
    turmoil::Builder::new()
        .simulation_duration(Duration::from_secs(300))
        .tick_duration(Duration::from_millis(1))
        .min_message_latency(Duration::from_millis(1))
        .max_message_latency(Duration::from_millis(1))
        .rng_seed(7)
        .build()
}

// req: RFT-001, RFT-002, RFT-007
#[test]
fn replicates_to_all_nodes() {
    let dir = tempfile::tempdir().unwrap();
    let cluster = Cluster::default();
    let mut sim = sim();
    for id in NODES {
        add_node(&mut sim, &cluster, dir.path(), id, None);
    }
    let c = cluster.clone();
    sim.client("test", async move {
        initialize(&c).await?;
        for i in 0..50 {
            write(&c, &NODES, &format!("k{i}"), &format!("v{i}")).await?;
        }
        converged(&c, &NODES, &expected(0..50)).await
    });
    sim.run().unwrap();
}

// req: RFT-007
#[test]
fn isolated_leader_cannot_commit_and_majority_continues() {
    let dir = tempfile::tempdir().unwrap();
    let cluster = Cluster::default();
    let mut sim = sim();
    for id in NODES {
        add_node(&mut sim, &cluster, dir.path(), id, None);
    }
    let c = cluster.clone();
    sim.client("test", async move {
        let old = initialize(&c).await?;
        for i in 0..10 {
            write(&c, &NODES, &format!("k{i}"), &format!("v{i}")).await?;
        }
        let majority: Vec<u64> = NODES.iter().copied().filter(|id| *id != old).collect();
        for other in &majority {
            turmoil::partition(host(old), host(*other));
        }

        // A write on the isolated leader must not commit.
        let stale = c.raft(old).unwrap();
        let attempt = tokio::time::timeout(
            Duration::from_secs(3),
            stale.client_write(KvRequest::Set {
                key: "lost".into(),
                value: "x".into(),
            }),
        )
        .await;
        assert!(
            !matches!(attempt, Ok(Ok(_))),
            "isolated leader committed a write"
        );

        wait_until("a new leader", || {
            c.leader(&majority).is_some_and(|l| l != old)
        })
        .await?;
        for i in 10..20 {
            write(&c, &majority, &format!("k{i}"), &format!("v{i}")).await?;
        }

        for other in &majority {
            turmoil::repair(host(old), host(*other));
        }
        // The old leader discards its uncommitted entry and catches up.
        converged(&c, &NODES, &expected(0..20)).await
    });
    sim.run().unwrap();
}

/// Drives the simulation and performs crash/restart requests from the test client.
fn run_with_restarts(
    sim: &mut turmoil::Sim<'_>,
    cluster: &Cluster,
    crash: &Arc<Mutex<Option<u64>>>,
    restart: &Arc<AtomicBool>,
) {
    let mut crashed = None;
    loop {
        if let Some(id) = crash.lock().unwrap().take() {
            sim.crash(host(id));
            cluster.remove(id);
            crashed = Some(id);
        }
        if restart.swap(false, Ordering::SeqCst)
            && let Some(id) = crashed.take()
        {
            sim.bounce(host(id));
        }
        if sim.step().unwrap() {
            break;
        }
    }
}

// req: RFT-003, RFT-007
#[test]
fn crashed_nodes_recover_from_disk() {
    let dir = tempfile::tempdir().unwrap();
    let cluster = Cluster::default();
    let crash = Arc::new(Mutex::new(None));
    let restart = Arc::new(AtomicBool::new(false));
    let mut sim = sim();
    for id in NODES {
        add_node(&mut sim, &cluster, dir.path(), id, None);
    }
    let (c, crash_req, restart_req) = (cluster.clone(), Arc::clone(&crash), Arc::clone(&restart));
    sim.client("test", async move {
        let leader = initialize(&c).await?;
        for i in 0..10 {
            write(&c, &NODES, &format!("k{i}"), &format!("v{i}")).await?;
        }

        // Crash the leader: the others elect a new one and keep accepting writes.
        *crash_req.lock().unwrap() = Some(leader);
        wait_until("crash", || !c.ids().contains(&leader)).await?;
        let rest: Vec<u64> = NODES.iter().copied().filter(|id| *id != leader).collect();
        for i in 10..20 {
            write(&c, &rest, &format!("k{i}"), &format!("v{i}")).await?;
        }

        // Restart it: it reloads its log and vote from redb and catches up.
        restart_req.store(true, Ordering::SeqCst);
        wait_until("restart", || c.ids().contains(&leader)).await?;
        converged(&c, &NODES, &expected(0..20)).await
    });
    run_with_restarts(&mut sim, &cluster, &crash, &restart);
}

// req: RFT-002, RFT-003
#[test]
fn lagging_node_catches_up_via_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let cluster = Cluster::default();
    let crash = Arc::new(Mutex::new(None));
    let restart = Arc::new(AtomicBool::new(false));
    let mut sim = sim();
    for id in NODES {
        add_node(&mut sim, &cluster, dir.path(), id, Some(10));
    }
    let (c, crash_req, restart_req) = (cluster.clone(), Arc::clone(&crash), Arc::clone(&restart));
    sim.client("test", async move {
        let leader = initialize(&c).await?;
        let follower = NODES.iter().copied().find(|id| *id != leader).unwrap();
        *crash_req.lock().unwrap() = Some(follower);
        wait_until("crash", || !c.ids().contains(&follower)).await?;

        // Enough writes to snapshot and purge the log the follower would need.
        let rest: Vec<u64> = NODES.iter().copied().filter(|id| *id != follower).collect();
        for i in 0..60 {
            write(&c, &rest, &format!("k{i}"), &format!("v{i}")).await?;
        }
        let leader_raft = c.raft(c.leader(&rest).unwrap()).unwrap();
        wait_until("log purge", || {
            leader_raft.metrics().borrow().purged.is_some()
        })
        .await?;

        restart_req.store(true, Ordering::SeqCst);
        wait_until("restart", || c.ids().contains(&follower)).await?;
        converged(&c, &NODES, &expected(0..60)).await?;
        let snapshot = c.raft(follower).unwrap().metrics().borrow().snapshot;
        assert!(
            snapshot.is_some(),
            "follower should have installed a snapshot"
        );
        Ok(())
    });
    run_with_restarts(&mut sim, &cluster, &crash, &restart);
}

/// openraft pauses only after an `Unreachable` error (ruling: M4d-Q116).
// req: RFT-002, RFT-007
#[test]
fn a_peer_that_refuses_is_not_dialled_without_a_pause() {
    let dir = tempfile::tempdir().unwrap();
    let cluster = Cluster::default();
    let received = NODES.map(|id| (id, Frames::default()));
    let mut sim = sim();
    for (id, frames) in &received {
        let (dir, frames) = (dir.path(), Some(frames));
        add_node_with(
            &mut sim,
            &cluster,
            dir,
            *id,
            config(None),
            MAX_FRAME,
            frames,
        );
    }
    let c = cluster.clone();
    sim.client("test", async move {
        let leader = initialize(&c).await?;
        write(&c, &NODES, "k0", "v0").await?;
        converged(&c, &NODES, &expected(0..1)).await?;

        let (peer, frames) = received.iter().find(|(id, _)| *id != leader).unwrap();
        frames.lock().unwrap().refuse = usize::MAX;
        // Entries in flight are what openraft sends again at once.
        let rest: Vec<u64> = NODES.iter().copied().filter(|id| id != peer).collect();
        for i in 1..10 {
            write(&c, &rest, &format!("k{i}"), &format!("v{i}")).await?;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        let refused = {
            let mut received = frames.lock().unwrap();
            received.refuse = 0;
            received.refused
        };
        // Pauses of 50, 100, 200 and 400 ms, then one dial each 500 ms: about 13.
        assert!((1..=20).contains(&refused), "{refused} connections");

        // It serves again: it is caught up.
        converged(&c, &NODES, &expected(0..10)).await
    });
    sim.run().unwrap();
}

/// openraft gives up on a transfer after 5 failed chunks, and fetches the snapshot again for the
/// next one: from disk, in the products (ruling: M4d-Q116).
// req: RFT-002, RFT-007
#[test]
fn a_peer_that_refuses_a_snapshot_costs_few_reads_of_it() {
    let dir = tempfile::tempdir().unwrap();
    let cluster = Cluster::default();
    let received = NODES.map(|id| (id, Frames::default()));
    let mut sim = quick_sim();
    for (id, frames) in &received {
        add_node_with(
            &mut sim,
            &cluster,
            dir.path(),
            *id,
            config(Some(10)),
            MAX_FRAME,
            Some(frames),
        );
    }
    let c = cluster.clone();
    sim.client("test", async move {
        let leader = initialize(&c).await?;
        let (peer, frames) = received.iter().find(|(id, _)| *id != leader).unwrap();
        frames.lock().unwrap().refuse = usize::MAX;
        let rest: Vec<u64> = NODES.iter().copied().filter(|id| id != peer).collect();
        for i in 0..40 {
            write(&c, &rest, &format!("k{i}"), &format!("v{i}")).await?;
        }
        let reads = || c.0.lock().unwrap()[&leader].1.snapshot_reads();
        let before = reads();
        tokio::time::sleep(Duration::from_secs(20)).await;
        let reads = reads() - before;
        // One each 1.6 s: pauses of 50, 500, 500 and 500 ms, then 50 ms before the next transfer.
        assert!((1..=14).contains(&reads), "{reads} reads");

        frames.lock().unwrap().refuse = 0;
        converged(&c, &NODES, &expected(0..40)).await
    });
    sim.run().unwrap();
}

/// openraft pauses a follower's heartbeats too after a dropped connection. With its default timers
/// the shortest election wait is 450 ms (ruling: M4d-Q116).
// req: RFT-002, RFT-007
#[test]
fn a_dropped_connection_calls_no_election() {
    // openraft draws a node's election timeout at random when it starts: one cluster would often
    // hide an election.
    for _ in 0..20 {
        one_dropped_connection_for_each_follower();
    }
}

fn one_dropped_connection_for_each_follower() {
    let dir = tempfile::tempdir().unwrap();
    let cluster = Cluster::default();
    let received = NODES.map(|id| (id, Frames::default()));
    let mut sim = quick_sim();
    for (id, frames) in &received {
        add_node_with(
            &mut sim,
            &cluster,
            dir.path(),
            *id,
            Arc::new(Config::default()),
            MAX_FRAME,
            Some(frames),
        );
    }
    let c = cluster.clone();
    sim.client("test", async move {
        let leader = initialize(&c).await?;
        write(&c, &NODES, "k0", "v0").await?;
        converged(&c, &NODES, &expected(0..1)).await?;
        let before = c.state(leader);

        let followers = received.iter().filter(|(id, _)| *id != leader);
        for (i, (follower, frames)) in (1..).zip(followers) {
            frames.lock().unwrap().refuse = 1;
            write(&c, &NODES, &format!("k{i}"), &format!("v{i}")).await?;
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(frames.lock().unwrap().refused, 1);
            for id in NODES {
                assert_eq!(c.state(id), before, "node {id}, dropped by {follower}");
            }
        }
        converged(&c, &NODES, &expected(0..3)).await
    });
    sim.run().unwrap();
}

/// openraft sends no heartbeat to a node while a snapshot to it is in flight (ruling: M4d-Q114).
// req: RFT-002, RFT-007
#[test]
fn a_voter_that_receives_a_long_snapshot_calls_no_election() {
    let dir = tempfile::tempdir().unwrap();
    let cluster = Cluster::default();
    let crash = Arc::new(Mutex::new(None));
    let restart = Arc::new(AtomicBool::new(false));
    let received = NODES.map(|id| (id, Frames::default()));
    // Many round trips of 10 ms, not many bytes, make the transfer long.
    let config = Arc::new(Config {
        snapshot_max_chunk_size: 256,
        ..config(Some(10)).as_ref().clone()
    });
    // openraft's leader lease is the largest election timeout.
    let timer = Duration::from_millis(2 * config.election_timeout_max);
    let mut sim = turmoil::Builder::new()
        .simulation_duration(Duration::from_secs(120))
        .tick_duration(Duration::from_millis(1))
        .min_message_latency(Duration::from_millis(5))
        .max_message_latency(Duration::from_millis(5))
        .rng_seed(7)
        .build();
    for (id, frames) in &received {
        let config = Arc::clone(&config);
        add_node_with(
            &mut sim,
            &cluster,
            dir.path(),
            *id,
            config,
            MAX_FRAME,
            Some(frames),
        );
    }
    let (c, crash_req, restart_req) = (cluster.clone(), Arc::clone(&crash), Arc::clone(&restart));
    sim.client("test", async move {
        let leader = initialize(&c).await?;
        let follower = NODES.iter().copied().find(|id| *id != leader).unwrap();
        *crash_req.lock().unwrap() = Some(follower);
        wait_until("crash", || !c.ids().contains(&follower)).await?;

        let rest: Vec<u64> = NODES.iter().copied().filter(|id| *id != follower).collect();
        let value = "x".repeat(1 << 10);
        for i in 0..40 {
            write(&c, &rest, &format!("k{i}"), &value).await?;
        }
        let leader_raft = c.raft(leader).unwrap();
        wait_until("log purge", || {
            leader_raft.metrics().borrow().purged.is_some()
        })
        .await?;
        let before = c.state(leader);
        assert_eq!(before.1, Some(leader));

        restart_req.store(true, Ordering::SeqCst);
        wait_until("restart", || c.ids().contains(&follower)).await?;
        let expected = (0..40).map(|i| (format!("k{i}"), value.clone())).collect();
        wait_until("the install or an election", || {
            c.data(follower).as_ref() == Some(&expected) || c.state(leader) != before
        })
        .await?;
        for id in NODES {
            assert_eq!(c.state(id), before, "term and leader of node {id}");
        }
        converged(&c, &NODES, &expected).await?;

        let (_, received) = received.iter().find(|(id, _)| *id == follower).unwrap();
        let chunks = &received.lock().unwrap().chunks;
        // The last transfer: an older snapshot may have been under way when the node came back.
        let first = chunks.iter().rposition(|(_, offset)| *offset == 0).unwrap();
        let took = chunks.last().unwrap().0.checked_sub(chunks[first].0);
        assert!(
            took.unwrap() > timer,
            "{took:?} is no longer than {timer:?}"
        );
        Ok(())
    });
    run_with_restarts(&mut sim, &cluster, &crash, &restart);
}

// req: RFT-002
#[test]
fn large_entries_replicate_under_the_frame_limit() {
    const FRAME: u32 = 64 << 10;
    let dir = tempfile::tempdir().unwrap();
    let cluster = Cluster::default();
    let n3_frames = Frames::default();
    let mut sim = sim();
    for id in NODES {
        let frames = (id == 3).then_some(&n3_frames);
        add_node_with(
            &mut sim,
            &cluster,
            dir.path(),
            id,
            config(None),
            FRAME,
            frames,
        );
    }
    let (c, frames) = (cluster.clone(), Arc::clone(&n3_frames));
    sim.client("test", async move {
        initialize(&c).await?;
        let rest = [1, 2];
        for other in rest {
            turmoil::partition(host(3), host(other));
        }
        let value = "x".repeat(10 << 10);
        for i in 0..50 {
            write(&c, &rest, &format!("k{i}"), &value).await?;
        }

        frames.lock().unwrap().appends.clear();
        for other in rest {
            turmoil::repair(host(3), host(other));
        }
        let expected = (0..50).map(|i| (format!("k{i}"), value.clone())).collect();
        converged(&c, &NODES, &expected).await?;

        let frames = &frames.lock().unwrap().appends;
        assert!(frames.len() >= 8, "{} frames", frames.len());
        assert!(frames.iter().all(|n| *n <= FRAME as usize), "{frames:?}");
        Ok(())
    });
    sim.run().unwrap();
}

/// A log can hold an entry over the frame limit when the limit was lowered. A leader elected since
/// sends it again to followers that hold it, before it knows that they do.
// req: RFT-002, RFT-003
#[test]
fn a_restarted_group_commits_past_an_entry_over_the_frame_limit() {
    const FRAME: u32 = 4 << 10;
    let dir = tempfile::tempdir().unwrap();
    let value = "x".repeat(100 << 10);
    let mut data = expected([0, 2]);
    data.insert("k1".into(), value.clone());

    let cluster = Cluster::default();
    let mut first = sim();
    for id in NODES {
        add_node(&mut first, &cluster, dir.path(), id, None);
    }
    let (c, all) = (cluster, data.clone());
    first.client("test", async move {
        initialize(&c).await?;
        write(&c, &NODES, "k0", "v0").await?;
        write(&c, &NODES, "k1", &value).await?;
        write(&c, &NODES, "k2", "v2").await?;
        converged(&c, &NODES, &all).await
    });
    first.run().unwrap();
    drop(first);

    // All three start again from their files, under the lower limit.
    let (cluster, frames) = (Cluster::default(), Frames::default());
    let mut second = sim();
    for id in NODES {
        add_node_with(
            &mut second,
            &cluster,
            dir.path(),
            id,
            config(None),
            FRAME,
            Some(&frames),
        );
    }
    let received = Arc::clone(&frames);
    second.client("test", async move {
        write(&cluster, &NODES, "k3", "v3").await?;
        data.insert("k3".into(), "v3".into());
        converged(&cluster, &NODES, &data).await?;
        let appends = &received.lock().unwrap().appends;
        assert!(appends.iter().any(|n| *n > 100 << 10), "{appends:?}");
        Ok(())
    });
    second.run().unwrap();
}

/// One request has a heartbeat interval to cross the link: here 50 KiB, and the backlog is ten
/// times that.
// req: RFT-002, RFT-007
#[test]
fn a_backlog_crosses_a_link_too_slow_for_one_frame() {
    let dir = tempfile::tempdir().unwrap();
    let cluster = Cluster::default();
    let n3 = Frames::default();
    n3.lock().unwrap().bytes_per_ms = 1 << 10;
    let mut sim = quick_sim();
    for id in NODES {
        let frames = (id == 3).then_some(&n3);
        add_node_with(
            &mut sim,
            &cluster,
            dir.path(),
            id,
            config(None),
            MAX_FRAME,
            frames,
        );
    }
    let c = cluster.clone();
    sim.client("test", async move {
        initialize(&c).await?;
        let rest = [1, 2];
        for other in rest {
            turmoil::partition(host(3), host(other));
        }
        let value = "x".repeat(10 << 10);
        for i in 0..50 {
            write(&c, &rest, &format!("k{i}"), &value).await?;
        }
        for other in rest {
            turmoil::repair(host(3), host(other));
        }
        let expected = (0..50).map(|i| (format!("k{i}"), value.clone())).collect();
        converged(&c, &NODES, &expected).await
    });
    sim.run().unwrap();
}
