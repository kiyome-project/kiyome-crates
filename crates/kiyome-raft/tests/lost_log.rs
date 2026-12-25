//! A voter that lost its log, or the end of it, while its leader runs on is refilled
//! (ruling: M4d-Q120).
//!
//! The leader remembers what that voter held. The clock is tokio's paused one.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::print_stdout,
    clippy::unused_async_trait_impl
)] // test-only crate

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kiyome_raft::durable::pair;
use kiyome_raft::kv::{KvConfig, KvRequest, KvStateMachine};
use kiyome_raft::log_store::RedbLogStore;
use kiyome_raft::network::{Connector, StreamNetworkFactory, serve};
use openraft::{BasicNode, Config, Raft, RaftMetrics, SnapshotPolicy};
use tempfile::TempDir;
use tokio::time::sleep;

/// What voter 3 loses.
#[derive(Debug, Clone, Copy)]
enum Loss {
    All,
    /// Its files are put back to an earlier state.
    End,
}

/// How far the leader has purged its log, against the last entry it knows voter 3 to hold.
#[derive(Debug, Clone, Copy)]
enum Purged {
    Nothing,
    /// Before the state that [`Loss::End`] goes back to: the log still holds what is lost.
    BeforeEarlier,
    Before,
    Past,
}

/// Connects to the running nodes, by the ID that is their address.
#[derive(Clone, Default)]
struct Nodes(Arc<Mutex<BTreeMap<String, Raft<KvConfig>>>>);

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

struct Group {
    dir: TempDir,
    nodes: Nodes,
    durable: bool,
}

impl Group {
    fn file(&self, id: u64) -> PathBuf {
        self.dir.path().join(format!("{id}.redb"))
    }

    /// Starts node `id` on its log. `machine` is what a durable state machine holds.
    async fn start(&self, id: u64, machine: &KvStateMachine) -> Raft<KvConfig> {
        let config = Config {
            snapshot_policy: SnapshotPolicy::Never,
            max_in_snapshot_log_to_keep: 0,
            purge_batch_size: 1,
            ..Config::default()
        };
        let config = Arc::new(config.validate().unwrap());
        let network = StreamNetworkFactory::new(self.nodes.clone());
        let log = RedbLogStore::<KvConfig>::open(self.file(id)).unwrap();
        let machine = machine.clone();
        let raft = if self.durable {
            let (log, machine) = pair(log, machine).await.unwrap();
            Raft::new(id, config, network, log, machine).await
        } else {
            Raft::new(id, config, network, log, machine).await
        };
        let raft = raft.unwrap();
        let mut running = self.nodes.0.lock().unwrap();
        running.insert(id.to_string(), raft.clone());
        raft
    }

    async fn stop(&self, id: u64, raft: Raft<KvConfig>) {
        raft.shutdown().await.unwrap();
        self.nodes.0.lock().unwrap().remove(&id.to_string());
    }
}

fn metrics(raft: &Raft<KvConfig>) -> RaftMetrics<u64, BasicNode> {
    raft.metrics().borrow().clone()
}

async fn write(leader: &Raft<KvConfig>, count: usize) {
    for _ in 0..count {
        let request = KvRequest::Set {
            key: format!("k{:?}", metrics(leader).last_log_index),
            value: "v".into(),
        };
        leader.client_write(request).await.unwrap();
    }
}

async fn purge(leader: &Raft<KvConfig>) {
    let last = metrics(leader).last_applied;
    leader.trigger().snapshot().await.unwrap();
    let wait = leader.wait(Some(Duration::from_secs(5)));
    wait.purged(last, "purged").await.unwrap();
}

async fn is_refilled(loss: Loss, purged: Purged, durable: bool) {
    let group = Group {
        dir: tempfile::tempdir().unwrap(),
        nodes: Nodes::default(),
        durable,
    };
    let settle = || sleep(Duration::from_secs(2));
    let machines = [1, 2, 3].map(|_| KvStateMachine::default());
    let one = group.start(1, &machines[0]).await;
    let two = group.start(2, &machines[1]).await;
    let three = group.start(3, &machines[2]).await;
    let members: BTreeMap<u64, BasicNode> = [1, 2, 3]
        .map(|id| (id, BasicNode::new(id.to_string())))
        .into();
    one.initialize(members).await.unwrap();
    while metrics(&one).current_leader != Some(1) {
        one.trigger().elect().await.unwrap();
        sleep(Duration::from_secs(1)).await;
    }

    write(&one, 10).await;
    if matches!(purged, Purged::BeforeEarlier) {
        purge(&one).await;
    }
    write(&one, 10).await;
    settle().await;
    group.stop(3, three).await;
    let earlier = group.dir.path().join("earlier");
    fs::copy(group.file(3), &earlier).unwrap();
    let three = group.start(3, &machines[2]).await;
    write(&one, 20).await;
    if matches!(purged, Purged::Before) {
        purge(&one).await;
    }
    write(&one, 20).await;
    settle().await;
    group.stop(3, three).await;
    let vote = metrics(&one).vote;
    let held = metrics(&one).last_log_index;
    write(&one, 20).await;
    if matches!(purged, Purged::Past) {
        purge(&one).await;
    }

    let known = metrics(&one).replication.unwrap()[&3].map(|id| id.index);
    assert_eq!(known, held);
    let gone = metrics(&one).purged.map(|id| id.index);
    match purged {
        Purged::Nothing => assert_eq!(gone, None),
        Purged::BeforeEarlier => assert!(gone > Some(5) && gone < Some(15), "{gone:?}"),
        Purged::Before => assert!(gone > Some(20) && gone < held, "{gone:?}"),
        Purged::Past => assert!(gone > held, "{gone:?}"),
    }

    match loss {
        Loss::All => fs::remove_file(group.file(3)).unwrap(),
        Loss::End => fs::rename(earlier, group.file(3)).unwrap(),
    }
    let reads = machines[0].snapshot_reads();
    let machine = KvStateMachine::default();
    let done = Arc::new(AtomicBool::new(false));
    let writes = tokio::spawn({
        let (one, done) = (one.clone(), Arc::clone(&done));
        async move {
            while !done.load(Ordering::Relaxed) {
                write(&one, 1).await;
                sleep(Duration::from_millis(20)).await;
            }
        }
    });
    let three = group.start(3, &machine).await;
    sleep(Duration::from_secs(5)).await;
    done.store(true, Ordering::Relaxed);
    writes.await.unwrap();
    settle().await;
    assert_eq!(metrics(&three).running_state, Ok(()));
    assert_eq!(machine.data(), machines[0].data());
    let by_log = match (loss, purged) {
        (_, Purged::Nothing) | (Loss::End, Purged::BeforeEarlier) => true,
        (_, Purged::Before | Purged::Past) | (Loss::All, Purged::BeforeEarlier) => false,
    };
    assert_eq!(machines[0].snapshot_reads() == reads, by_log);

    group.stop(3, three).await;
    let three = group.start(3, &machine).await;
    write(&one, 5).await;
    settle().await;
    assert_eq!(machine.data(), machines[0].data());
    for raft in [one, two, three] {
        let metrics = metrics(&raft);
        assert_eq!((metrics.running_state, metrics.vote), (Ok(()), vote));
    }
}

async fn is_refilled_with(purged: Purged) {
    for loss in [Loss::All, Loss::End] {
        for durable in [false, true] {
            println!("{loss:?} lost, {durable}");
            is_refilled(loss, purged, durable).await;
        }
    }
}

// req: RFT-002, RFT-003
#[tokio::test(start_paused = true)]
async fn a_lost_log_is_refilled_from_a_whole_log() {
    is_refilled_with(Purged::Nothing).await;
}

// req: RFT-002, RFT-003
#[tokio::test(start_paused = true)]
async fn a_lost_end_is_refilled_from_a_purged_log_that_still_holds_it() {
    is_refilled_with(Purged::BeforeEarlier).await;
}

// req: RFT-002, RFT-003
#[tokio::test(start_paused = true)]
async fn a_lost_log_is_refilled_from_a_log_purged_before_what_it_held() {
    is_refilled_with(Purged::Before).await;
}

// req: RFT-002, RFT-003
#[tokio::test(start_paused = true)]
async fn a_lost_log_is_refilled_from_a_log_purged_past_what_it_held() {
    is_refilled_with(Purged::Past).await;
}
