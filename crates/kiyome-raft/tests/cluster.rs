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
use openraft::{BasicNode, Config, Raft, SnapshotPolicy};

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
    add_node_with(sim, cluster, dir, id, snapshot_every, MAX_FRAME, None);
}

/// Encoded sizes of the `AppendEntries` frames with entries a node received.
type Frames = Arc<Mutex<Vec<usize>>>;

fn add_node_with(
    sim: &mut turmoil::Sim<'_>,
    cluster: &Cluster,
    dir: &Path,
    id: u64,
    snapshot_every: Option<u64>,
    max_frame: u32,
    frames: Option<&Frames>,
) {
    let cluster = cluster.clone();
    let frames = frames.cloned();
    let path = dir.join(format!("{}.redb", host(id)));
    sim.host(host(id), move || {
        let cluster = cluster.clone();
        let frames = frames.clone();
        let path = path.clone();
        async move {
            let store = RedbLogStore::<KvConfig>::open(&path)?;
            let sm = KvStateMachine::default();
            let network = StreamNetworkFactory::new(TurmoilConnector).with_max_frame(max_frame);
            let raft = Raft::new(id, config(snapshot_every), network, store, sm.clone()).await?;
            cluster.0.lock().unwrap().insert(id, (raft.clone(), sm));
            let listener = turmoil::net::TcpListener::bind(("0.0.0.0", PORT)).await?;
            loop {
                let (stream, _) = listener.accept().await?;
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

/// [`serve`], recording the size of each `AppendEntries` frame that carries entries.
async fn serve_counted(
    raft: &Raft<KvConfig>,
    mut stream: turmoil::net::TcpStream,
    frames: &Frames,
) -> std::io::Result<()> {
    let envelope: Envelope<KvConfig> = read_frame(&mut stream).await?;
    if let Request::Append(rpc) = &envelope.request
        && !rpc.entries.is_empty()
    {
        frames.lock().unwrap().push(frame_len(&envelope)?);
    }
    let response: Response<KvConfig> = match envelope.request {
        Request::Append(rpc) => Response::Append(raft.append_entries(rpc).await),
        Request::Vote(rpc) => Response::Vote(raft.vote(rpc).await),
        Request::Snapshot(rpc) => Response::Snapshot(raft.install_snapshot(rpc).await),
    };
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
        add_node_with(&mut sim, &cluster, dir.path(), id, None, FRAME, frames);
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

        frames.lock().unwrap().clear();
        for other in rest {
            turmoil::repair(host(3), host(other));
        }
        let expected = (0..50).map(|i| (format!("k{i}"), value.clone())).collect();
        converged(&c, &NODES, &expected).await?;

        let frames = frames.lock().unwrap();
        assert!(frames.len() >= 8, "{} frames", frames.len());
        assert!(frames.iter().all(|n| *n <= FRAME as usize), "{frames:?}");
        Ok(())
    });
    sim.run().unwrap();
}
