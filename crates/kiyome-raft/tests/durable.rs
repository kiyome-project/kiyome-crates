//! A failed or interrupted snapshot install leaves a node that starts again
//! (ruling: M4d-Q84, M4d-Q85, M4d-Q86).

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::result_large_err, // openraft's error types
    clippy::unused_async_trait_impl // the machine under test writes files synchronously
)] // test-only crate

use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use kiyome_raft::durable::{StartError, check_start, pair};
use kiyome_raft::kv::{KvConfig, KvRequest, KvResponse, KvStateMachine};
use kiyome_raft::log_store::RedbLogStore;
use kiyome_raft::network::{StreamNetworkFactory, TcpConnector};
use openraft::error::{InstallSnapshotError, RaftError};
use openraft::raft::{AppendEntriesRequest, InstallSnapshotRequest, InstallSnapshotResponse};
use openraft::storage::{
    LogState, RaftLogReader, RaftLogStorage, RaftLogStorageExt, RaftStateMachine, Snapshot,
    SnapshotMeta,
};
use openraft::{
    AnyError, BasicNode, CommittedLeaderId, Config, Entry, EntryPayload, LogId, OptionalSend, Raft,
    RaftSnapshotBuilder, StorageError, StorageIOError, StoredMembership, Vote,
};
use tokio::runtime::Runtime;

type Meta = SnapshotMeta<u64, BasicNode>;

const WAIT: Duration = Duration::from_secs(5);

/// What a step of the state machine does.
#[derive(Clone, Copy, PartialEq)]
enum Step {
    Works,
    Fails,
    Panics,
    Hangs,
}

/// What the state machine does in each step.
#[derive(Clone, Copy)]
struct Steps {
    apply: Step,
    install: Step,
    build: Step,
}

const WORKS: Steps = Steps {
    apply: Step::Works,
    install: Step::Works,
    build: Step::Works,
};

/// A key-value machine that stores its snapshot in a file and, like a product's, is cloned.
#[derive(Clone)]
struct Machine {
    kv: KvStateMachine,
    file: PathBuf,
    steps: Steps,
    installing: Arc<AtomicBool>,
}

impl Machine {
    async fn open(dir: &Path, steps: Steps) -> Self {
        let file = dir.join("snapshot");
        let mut kv = KvStateMachine::default();
        if let Ok(bytes) = std::fs::read(&file) {
            let (meta, data): (Meta, Vec<u8>) = postcard::from_bytes(&bytes).unwrap();
            kv.install_snapshot(&meta, Box::new(Cursor::new(data)))
                .await
                .unwrap();
        }
        Self {
            kv,
            file,
            steps,
            installing: Arc::default(),
        }
    }

    fn store(&self, meta: &Meta, data: &[u8]) {
        std::fs::write(&self.file, postcard::to_stdvec(&(meta, data)).unwrap()).unwrap();
    }
}

async fn step(step: Step, what: &str) -> Result<(), StorageError<u64>> {
    match step {
        Step::Works => return Ok(()),
        Step::Hangs => std::future::pending().await,
        Step::Fails | Step::Panics => {}
    }
    // Long enough for openraft to reach the purge.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(step != Step::Panics, "{what} panics");
    Err(StorageIOError::write_state_machine(AnyError::error(format!("{what} failed"))).into())
}

impl RaftSnapshotBuilder<KvConfig> for Machine {
    async fn build_snapshot(&mut self) -> Result<Snapshot<KvConfig>, StorageError<u64>> {
        step(self.steps.build, "build").await?;
        let snapshot = self.kv.build_snapshot().await?;
        self.store(&snapshot.meta, snapshot.snapshot.get_ref());
        Ok(snapshot)
    }
}

impl RaftStateMachine<KvConfig> for Machine {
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
        step(self.steps.apply, "apply").await?;
        self.kv.apply(entries).await
    }

    async fn get_snapshot_builder(&mut self) -> Self {
        self.clone()
    }

    async fn begin_receiving_snapshot(
        &mut self,
    ) -> Result<Box<Cursor<Vec<u8>>>, StorageError<u64>> {
        self.kv.begin_receiving_snapshot().await
    }

    async fn install_snapshot(
        &mut self,
        meta: &Meta,
        snapshot: Box<Cursor<Vec<u8>>>,
    ) -> Result<(), StorageError<u64>> {
        self.installing.store(true, Ordering::SeqCst);
        step(self.steps.install, "install").await?;
        let data = snapshot.get_ref().clone();
        self.kv.install_snapshot(meta, snapshot).await?;
        self.store(meta, &data);
        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<Snapshot<KvConfig>>, StorageError<u64>> {
        self.kv.get_current_snapshot().await
    }
}

/// Node 3 on the files in `dir`, and the clone of its machine a product would keep.
async fn start(dir: &Path, steps: Steps) -> (Raft<KvConfig>, Machine) {
    let log = RedbLogStore::<KvConfig>::open(dir.join("raft.redb")).unwrap();
    let machine = Machine::open(dir, steps).await;
    let config = Config {
        max_in_snapshot_log_to_keep: 0,
        purge_batch_size: 1,
        ..Config::default()
    };
    let network = StreamNetworkFactory::new(TcpConnector);
    let (log, wrapped) = pair(log, machine.clone()).await.unwrap();
    let config = Arc::new(config.validate().unwrap());
    let raft = Raft::new(3, config, network, log, wrapped).await.unwrap();
    (raft, machine)
}

fn log_id(index: u64) -> LogId<u64> {
    LogId::new(CommittedLeaderId::new(5, 1), index)
}

fn entry(index: u64) -> Entry<KvConfig> {
    Entry {
        log_id: log_id(index),
        payload: EntryPayload::Normal(KvRequest::Set {
            key: format!("k{index}"),
            value: "v".into(),
        }),
    }
}

/// The leader's snapshot of the entries 0 to 10.
async fn leader_snapshot() -> Snapshot<KvConfig> {
    let mut kv = KvStateMachine::default();
    kv.apply((0..=10).map(entry)).await.unwrap();
    kv.build_snapshot().await.unwrap()
}

/// Leader 1 of term 5 sends entry `index` and commits it.
async fn append(raft: &Raft<KvConfig>, index: u64) {
    let request = AppendEntriesRequest {
        vote: Vote::new_committed(5, 1),
        prev_log_id: index.checked_sub(1).map(log_id),
        entries: vec![entry(index)],
        leader_commit: Some(log_id(index)),
    };
    let sent = tokio::time::timeout(WAIT, raft.append_entries(request));
    assert!(sent.await.unwrap().unwrap().is_success());
}

/// Leader 1 of term 5 sends its snapshot, and `queued` once the transfer has begun.
async fn install(
    raft: &Raft<KvConfig>,
    queued: Option<u64>,
) -> Result<InstallSnapshotResponse<u64>, RaftError<u64, InstallSnapshotError>> {
    let snapshot = leader_snapshot().await;
    let data = snapshot.snapshot.into_inner();
    let (first, rest) = data.split_at(4);
    let chunk = |offset: usize, data: &[u8], done| InstallSnapshotRequest {
        vote: Vote::new_committed(5, 1),
        meta: snapshot.meta.clone(),
        offset: offset as u64,
        data: data.to_vec(),
        done,
    };
    raft.install_snapshot(chunk(0, first, false)).await?;
    if let Some(index) = queued {
        append(raft, index).await;
    }
    raft.install_snapshot(chunk(4, rest, true)).await
}

async fn purged(dir: &Path) -> Option<u64> {
    let mut log = RedbLogStore::<KvConfig>::open(dir.join("raft.redb")).unwrap();
    let state = log.get_log_state().await.unwrap();
    state.last_purged_log_id.map(|id| id.index)
}

/// Starts a working node 3 on `dir`; it takes the leader's snapshot and the next entry.
async fn catches_up(dir: &Path) {
    let (raft, machine) = start(dir, WORKS).await;
    install(&raft, None).await.unwrap();
    append(&raft, 11).await;
    let applied = |m: &openraft::RaftMetrics<u64, BasicNode>| m.last_applied == Some(log_id(11));
    raft.wait(Some(WAIT))
        .metrics(applied, "applied")
        .await
        .unwrap();
    assert_eq!(machine.kv.data().len(), 12);
    raft.shutdown().await.unwrap();
    drop(raft);
    assert_eq!(purged(dir).await, Some(10), "a normal install purges");
}

/// A node whose state machine ends in one of `steps` stops, having purged nothing, and
/// catches up after a restart.
async fn stops_and_starts_again(steps: Steps, reason: &str) {
    let dir = tempfile::tempdir().unwrap();
    let (raft, _kept) = start(dir.path(), steps).await;
    if steps.build != Step::Works {
        raft.trigger().snapshot().await.unwrap();
    }
    let queued = (steps.apply != Step::Works).then_some(0);
    let installed = tokio::time::timeout(WAIT, install(&raft, queued));
    let e = installed.await.expect("an answer").unwrap_err();
    assert!(e.to_string().contains(reason), "{e}");
    assert!(raft.metrics().borrow().running_state.is_err());
    let shutdown = tokio::time::timeout(WAIT, raft.shutdown());
    shutdown.await.expect("shutdown returns").unwrap();
    drop(raft);
    assert_eq!(purged(dir.path()).await, None);
    catches_up(dir.path()).await;
}

// req: RFT-003
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_install_purges_nothing() {
    stops_and_starts_again(
        Steps {
            install: Step::Fails,
            ..WORKS
        },
        "install failed",
    )
    .await;
}

// req: RFT-003
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_panicking_install_purges_nothing() {
    stops_and_starts_again(
        Steps {
            install: Step::Panics,
            ..WORKS
        },
        "the state machine stopped",
    )
    .await;
}

// req: RFT-003
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_apply_failing_before_the_install_purges_nothing() {
    stops_and_starts_again(
        Steps {
            apply: Step::Fails,
            ..WORKS
        },
        "apply failed",
    )
    .await;
}

// req: RFT-003
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_apply_panicking_before_the_install_purges_nothing() {
    stops_and_starts_again(
        Steps {
            apply: Step::Panics,
            ..WORKS
        },
        "the state machine stopped",
    )
    .await;
}

// req: RFT-003
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_running_build_does_not_keep_the_purge_waiting() {
    let steps = Steps {
        apply: Step::Panics,
        build: Step::Hangs,
        ..WORKS
    };
    stops_and_starts_again(steps, "the state machine stopped").await;
}

// req: RFT-003
#[test]
fn an_interrupted_install_purges_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = Runtime::new().unwrap();
    let hangs = Steps {
        install: Step::Hangs,
        ..WORKS
    };
    runtime.block_on(async {
        let (raft, machine) = start(dir.path(), hangs).await;
        tokio::spawn(async move { install(&raft, None).await });
        while !machine.installing.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Long enough for openraft to reach the purge.
        tokio::time::sleep(Duration::from_millis(200)).await;
    });
    drop(runtime);
    Runtime::new().unwrap().block_on(async {
        assert_eq!(purged(dir.path()).await, None);
        catches_up(dir.path()).await;
    });
}

// req: RFT-003
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_built_snapshot_purges() {
    let dir = tempfile::tempdir().unwrap();
    let (raft, _kept) = start(dir.path(), WORKS).await;
    for index in 0..5 {
        append(&raft, index).await;
    }
    let applied = |m: &openraft::RaftMetrics<u64, BasicNode>| m.last_applied == Some(log_id(4));
    raft.wait(Some(WAIT))
        .metrics(applied, "applied")
        .await
        .unwrap();
    raft.trigger().snapshot().await.unwrap();
    raft.wait(Some(WAIT))
        .metrics(|m| m.purged == Some(log_id(4)), "purged")
        .await
        .unwrap();
    raft.shutdown().await.unwrap();
    drop(raft);
    assert_eq!(purged(dir.path()).await, Some(4));
    // What the log store keeps besides entries is passed on.
    let mut log = RedbLogStore::<KvConfig>::open(dir.path().join("raft.redb")).unwrap();
    assert_eq!(log.read_committed().await.unwrap(), Some(log_id(4)));
}

/// A crash after the snapshot was stored and before the purge: `Raft::new` purges by itself.
// req: RFT-003
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_on_a_newer_snapshot_purges_without_waiting() {
    let dir = tempfile::tempdir().unwrap();
    let snapshot = leader_snapshot().await;
    let mut machine = Machine::open(dir.path(), WORKS).await;
    machine
        .install_snapshot(&snapshot.meta, snapshot.snapshot)
        .await
        .unwrap();
    let started = tokio::time::timeout(WAIT, start(dir.path(), WORKS));
    let (raft, _kept) = started.await.expect("no wait");
    raft.shutdown().await.unwrap();
    drop(raft);
    assert_eq!(purged(dir.path()).await, Some(10));
}

// req: RFT-003
#[tokio::test]
async fn a_start_on_a_log_purged_beyond_the_snapshot_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut log = RedbLogStore::<KvConfig>::open(dir.path().join("raft.redb")).unwrap();
    log.purge(log_id(10)).await.unwrap();
    let machine = Machine::open(dir.path(), WORKS).await;
    let e = pair(log, machine).await.err().unwrap();
    assert_eq!(
        e.to_string(),
        "the log is purged beyond the state machine (log purged up to index 10, state machine at \
         index none): the entries between them are gone"
    );

    let state = |purged| LogState::<KvConfig> {
        last_purged_log_id: purged,
        last_log_id: Some(log_id(20)),
    };
    check_start(&state(None), None).unwrap();
    check_start(&state(Some(log_id(10))), Some(&log_id(10))).unwrap();
    let e = check_start(&state(Some(log_id(10))), Some(&log_id(9))).unwrap_err();
    assert!(matches!(e, StartError::Purged { .. }), "{e}");
}

// req: RFT-003
#[tokio::test]
async fn a_start_on_a_state_no_snapshot_covers_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut log = RedbLogStore::<KvConfig>::open(dir.path().join("raft.redb")).unwrap();
    log.blocking_append([entry(0)]).await.unwrap();
    let mut machine = Machine::open(dir.path(), WORKS).await;
    machine.apply([entry(0), entry(1)]).await.unwrap();
    let e = pair(log, machine).await.err().unwrap();
    assert_eq!(
        e.to_string(),
        "no stored snapshot covers the state machine (state machine at index 1, log ends at \
         index 0, snapshot at index none)"
    );
}

/// A restart whose log goes on after the snapshot; the log wrapper passes everything else on.
// req: RFT-003
#[tokio::test]
async fn a_start_on_a_log_beyond_the_snapshot_reads_and_truncates_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut log = RedbLogStore::<KvConfig>::open(dir.path().join("raft.redb")).unwrap();
    log.blocking_append((0..5).map(entry)).await.unwrap();
    let mut machine = Machine::open(dir.path(), WORKS).await;
    machine.apply((0..3).map(entry)).await.unwrap();
    machine.build_snapshot().await.unwrap();
    let (mut log, _machine) = pair(log, machine).await.unwrap();
    assert_eq!(log.limited_get_log_entries(1, 3).await.unwrap().len(), 2);
    log.truncate(log_id(4)).await.unwrap();
    assert_eq!(log.try_get_log_entries(..).await.unwrap().len(), 4);
}

// req: RFT-003
#[test]
fn an_unreadable_store_keeps_its_error() {
    let e: StorageError<u64> = StorageIOError::read_logs(AnyError::error("bad page")).into();
    assert_eq!(StartError::from(e.clone()).to_string(), e.to_string());
}
