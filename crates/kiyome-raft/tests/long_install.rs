//! [`respond`] keeps a voter from an election while it installs a snapshot (ruling: M4d-Q114).
//!
//! The clock is tokio's paused one: an install takes virtual time only.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::result_large_err, // openraft's error types
    clippy::unused_async_trait_impl
)] // test-only crate

use std::collections::BTreeMap;
use std::io;
use std::io::Cursor;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kiyome_raft::durable::pair;
use kiyome_raft::kv::{KvConfig, KvRequest, KvResponse, KvStateMachine};
use kiyome_raft::log_store::RedbLogStore;
use kiyome_raft::network::{Connector, Request, Response, StreamNetworkFactory, serve};
use kiyome_raft::{elections, respond};
use openraft::error::{Fatal, RaftError};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, VoteRequest,
};
use openraft::storage::{RaftStateMachine, Snapshot, SnapshotMeta};
use openraft::{
    AnyError, BasicNode, CommittedLeaderId, Config, Entry, EntryPayload, LogId, Membership,
    OptionalSend, Raft, RaftMetrics, SnapshotPolicy, StorageError, StorageIOError,
    StoredMembership, Vote,
};
use tokio::time::{Instant, sleep, timeout};

/// Longer than the longest election wait, 600 ms at openraft's default timers.
const INSTALL: Duration = Duration::from_secs(3);
/// From the leader's last word: the lease, 300 ms, and an election timeout of 150 to 300 ms.
const SHORTEST_WAIT: Duration = Duration::from_millis(450);
const LONGEST_WAIT: Duration = Duration::from_millis(600);
/// openraft looks at its timers once per heartbeat interval.
const TICK: Duration = Duration::from_millis(50);

const LEADER: Vote<u64> = committed(5, 1);

const fn committed(term: u64, id: u64) -> Vote<u64> {
    Vote {
        leader_id: openraft::LeaderId { term, node_id: id },
        committed: true,
    }
}

/// A key-value machine whose installs take [`INSTALL`].
#[derive(Clone, Default)]
struct Slow {
    kv: KvStateMachine,
    fails: bool,
    /// How many installs have begun.
    installs: Arc<AtomicUsize>,
}

impl RaftStateMachine<KvConfig> for Slow {
    type SnapshotBuilder = KvStateMachine;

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

    async fn get_snapshot_builder(&mut self) -> KvStateMachine {
        self.kv.clone()
    }

    async fn begin_receiving_snapshot(
        &mut self,
    ) -> Result<Box<Cursor<Vec<u8>>>, StorageError<u64>> {
        self.kv.begin_receiving_snapshot().await
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<u64, BasicNode>,
        snapshot: Box<Cursor<Vec<u8>>>,
    ) -> Result<(), StorageError<u64>> {
        self.installs.fetch_add(1, Ordering::Relaxed);
        sleep(INSTALL).await;
        if self.fails {
            let e = StorageIOError::write_state_machine(AnyError::error("install failed"));
            return Err(e.into());
        }
        self.kv.install_snapshot(meta, snapshot).await
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<Snapshot<KvConfig>>, StorageError<u64>> {
        self.kv.get_current_snapshot().await
    }
}

/// Connects to the nodes of one test, by the ID that is their address.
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

/// Node `id` with an empty log in `dir`, and its network. `durable` wraps its stores in [`pair`].
async fn start(
    dir: &Path,
    nodes: &Nodes,
    id: u64,
    config: Config,
    machine: Slow,
    durable: bool,
) -> (Raft<KvConfig>, StreamNetworkFactory<KvConfig, Nodes>) {
    let log = RedbLogStore::<KvConfig>::open(dir.join(format!("{id}.redb"))).unwrap();
    let config = Arc::new(config.validate().unwrap());
    let network = StreamNetworkFactory::new(nodes.clone());
    let raft = if durable {
        let (log, machine) = pair(log, machine).await.unwrap();
        Raft::new(id, config, network.clone(), log, machine).await
    } else {
        Raft::new(id, config, network.clone(), log, machine).await
    };
    (raft.unwrap(), network)
}

fn members() -> BTreeMap<u64, BasicNode> {
    [1, 2, 3]
        .map(|id| (id, BasicNode::new(id.to_string())))
        .into()
}

/// Voter 3 of a group whose other members are not reached, and which only requests change.
async fn voter(dir: &Path, config: Config, machine: Slow, durable: bool) -> Raft<KvConfig> {
    let (raft, _) = start(dir, &Nodes::default(), 3, config, machine, durable).await;
    let entry = Entry {
        log_id: log_id(0),
        payload: EntryPayload::Membership(Membership::new(vec![[1, 2, 3].into()], members())),
    };
    assert!(append(&raft, LEADER, None, vec![entry]).await.is_success());
    raft
}

fn log_id(index: u64) -> LogId<u64> {
    LogId::new(CommittedLeaderId::new(5, 1), index)
}

async fn append(
    raft: &Raft<KvConfig>,
    vote: Vote<u64>,
    prev_log_id: Option<LogId<u64>>,
    entries: Vec<Entry<KvConfig>>,
) -> AppendEntriesResponse<u64> {
    let request = Request::Append(AppendEntriesRequest {
        vote,
        prev_log_id,
        leader_commit: entries.last().map(|e| e.log_id),
        entries,
    });
    match respond(raft, request).await {
        Response::Append(Ok(response)) => response,
        other => panic!("{other:?}"),
    }
}

/// The only chunk of a snapshot of the entries up to `last` from the leader with `vote`.
async fn snapshot(vote: Vote<u64>, last: u64) -> Request<KvConfig> {
    let mut kv = KvStateMachine::default();
    let membership = Membership::new(vec![[1, 2, 3].into()], members());
    let entries = (0..=last).map(|index| Entry {
        log_id: log_id(index),
        payload: EntryPayload::Membership(membership.clone()),
    });
    kv.apply(entries).await.unwrap();
    let built = openraft::RaftSnapshotBuilder::build_snapshot(&mut kv).await;
    let snapshot = built.unwrap();
    Request::Snapshot(InstallSnapshotRequest {
        vote,
        meta: snapshot.meta,
        offset: 0,
        data: snapshot.snapshot.into_inner(),
        done: true,
    })
}

/// The vote that answers a snapshot.
async fn answer(raft: &Raft<KvConfig>, request: Request<KvConfig>) -> Vote<u64> {
    match respond(raft, request).await {
        Response::Snapshot(Ok(response)) => response.vote,
        other => panic!("{other:?}"),
    }
}

/// The node still follows the leader with `vote`; then that leader is silent, and the node calls
/// its next election within its normal wait. Its leader's last word was at `heard`.
async fn elects_in_time(raft: &Raft<KvConfig>, vote: Vote<u64>, heard: Instant) {
    // Raft may still hold what it received during the install.
    let state = raft.with_raft_state(|state| *state.vote_ref()).await;
    assert_eq!(state.unwrap(), vote, "no election was called");
    let elects = raft
        .wait(Some(10 * LONGEST_WAIT))
        .metrics(|m| m.vote != vote, "an election")
        .await;
    assert_eq!(elects.unwrap().vote, Vote::new(vote.leader_id.term + 1, 3));
    let waited = heard.elapsed();
    let latest = LONGEST_WAIT + 2 * TICK;
    assert!((SHORTEST_WAIT..=latest).contains(&waited), "{waited:?}");
}

// req: RFT-002
#[tokio::test(start_paused = true)]
async fn a_long_install_calls_no_election() {
    for durable in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let machine = Slow::default();
        let raft = voter(dir.path(), Config::default(), machine.clone(), durable).await;
        let begun = Instant::now();
        assert_eq!(answer(&raft, snapshot(LEADER, 9).await).await, LEADER);
        assert!(begun.elapsed() >= INSTALL);
        assert_eq!(machine.kv.last_applied(), Some(log_id(9)));
        elects_in_time(&raft, LEADER, Instant::now()).await;
    }
}

// req: RFT-002
#[tokio::test(start_paused = true)]
async fn an_install_whose_request_is_dropped_calls_no_election() {
    for durable in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let machine = Slow::default();
        let raft = voter(dir.path(), Config::default(), machine.clone(), durable).await;
        let begun = Instant::now();
        let request = snapshot(LEADER, 9).await;
        let dropped = timeout(INSTALL / 10, respond(&raft, request)).await;
        assert!(dropped.is_err());
        sleep(INSTALL).await;
        assert_eq!(machine.kv.last_applied(), Some(log_id(9)));
        elects_in_time(&raft, LEADER, begun + INSTALL).await;
    }
}

// req: RFT-002
#[tokio::test(start_paused = true)]
async fn the_end_of_one_install_does_not_uncover_the_next() {
    for durable in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let machine = Slow::default();
        let raft = voter(dir.path(), Config::default(), machine.clone(), durable).await;
        let begun = Instant::now();
        // Each in a task, as in a server: the second goes on just when the first ends.
        let send = |request| {
            let raft = raft.clone();
            tokio::spawn(async move { answer(&raft, request).await })
        };
        let first = send(snapshot(LEADER, 9).await);
        sleep(INSTALL / 2).await;
        let second = send(snapshot(LEADER, 19).await);
        assert_eq!(
            (first.await.unwrap(), second.await.unwrap()),
            (LEADER, LEADER)
        );
        assert!(begun.elapsed() >= 2 * INSTALL, "both were installed");
        assert_eq!(machine.kv.last_applied(), Some(log_id(19)));
        elects_in_time(&raft, LEADER, Instant::now()).await;
    }
}

// req: RFT-002
#[tokio::test(start_paused = true)]
async fn a_vote_and_a_new_leader_are_answered_after_the_install() {
    for durable in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let raft = voter(dir.path(), Config::default(), Slow::default(), durable).await;
        let begun = Instant::now();
        let others = async {
            sleep(INSTALL / 2).await;
            let vote = VoteRequest::new(Vote::new(6, 2), Some(log_id(9)));
            match respond(&raft, Request::Vote(vote)).await {
                Response::Vote(Ok(answer)) => assert!(answer.vote_granted, "{answer:?}"),
                other => panic!("{other:?}"),
            }
            let entry = Entry {
                log_id: LogId::new(CommittedLeaderId::new(6, 2), 10),
                payload: EntryPayload::Blank,
            };
            let taken = append(&raft, committed(6, 2), Some(log_id(9)), vec![entry]).await;
            assert!(taken.is_success(), "{taken:?}");
            begun.elapsed()
        };
        let (_, answered) = tokio::join!(answer(&raft, snapshot(LEADER, 9).await), others);
        // openraft answers nothing while it installs.
        assert!(
            (INSTALL..INSTALL + TICK).contains(&answered),
            "{answered:?}"
        );
        elects_in_time(&raft, committed(6, 2), begun + answered).await;
    }
}

// req: RFT-002
#[tokio::test(start_paused = true)]
async fn a_failed_install_is_answered() {
    for durable in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let machine = Slow {
            fails: true,
            ..Slow::default()
        };
        let raft = voter(dir.path(), Config::default(), machine, durable).await;
        let response = respond(&raft, snapshot(LEADER, 9).await).await;
        assert!(
            matches!(
                response,
                Response::Snapshot(Err(RaftError::Fatal(Fatal::StorageError(_))))
            ),
            "{response:?}"
        );
    }
}

// req: RFT-002
#[tokio::test(start_paused = true)]
async fn a_refused_last_chunk_leaves_elections_on() {
    let dir = tempfile::tempdir().unwrap();
    let raft = voter(dir.path(), Config::default(), Slow::default(), false).await;
    let heard = Instant::now();
    let old = snapshot(committed(4, 2), 9).await;
    assert_eq!(answer(&raft, old).await, LEADER);
    elects_in_time(&raft, LEADER, heard).await;
}

// req: RFT-002
#[tokio::test(start_paused = true)]
async fn a_node_configured_without_elections_stays_so() {
    let dir = tempfile::tempdir().unwrap();
    let config = Config {
        enable_elect: false,
        ..Config::default()
    };
    let raft = voter(dir.path(), config, Slow::default(), false).await;
    assert_eq!(answer(&raft, snapshot(LEADER, 9).await).await, LEADER);
    sleep(10 * LONGEST_WAIT).await;
    assert_eq!(raft.metrics().borrow().vote, LEADER);
}

/// What the leader has for a voter that was down.
#[derive(Clone, Copy)]
struct Lag {
    /// Entries behind the newest snapshot. A voter without them cannot win an election, but its
    /// higher term ends the leader's.
    later: usize,
    /// openraft keeps the snapshot of a transfer through its retries: with a newer one meanwhile
    /// the voter installs both, one after the other.
    snapshots: usize,
}

/// Writes `count` entries, each under a new key.
async fn write(leader: &Raft<KvConfig>, count: usize) {
    for _ in 0..count {
        let index = leader.metrics().borrow().last_log_index;
        let request = KvRequest::Set {
            key: format!("k{index:?}"),
            value: "v".into(),
        };
        leader.client_write(request).await.unwrap();
    }
}

/// Voters 1 and 2 have a leader, which purged its log, when voter 3 starts and installs what the
/// leader has. The leader gives up on a chunk after `gives_up` ms.
///
/// With `asks` the nodes use [`elections`] in place of openraft's timer. The other voter is then
/// dead, so that the leader has no quorum but with the voter that installs.
async fn group_keeps_its_leader(durable: bool, gives_up: u64, lag: Lag, asks: bool) {
    let dir = tempfile::tempdir().unwrap();
    let nodes = Nodes::default();
    let add = async |id: u64| {
        let machine = Slow::default();
        let config = Config {
            install_snapshot_timeout: gives_up,
            snapshot_policy: SnapshotPolicy::Never,
            max_in_snapshot_log_to_keep: 0,
            purge_batch_size: 1,
            enable_elect: !asks,
            ..Config::default()
        };
        let started = start(dir.path(), &nodes, id, config, machine.clone(), durable).await;
        let (raft, network) = started;
        if asks {
            tokio::spawn(elections(raft.clone(), network, || true));
        }
        let mut running = nodes.0.lock().unwrap();
        running.insert(id.to_string(), raft.clone());
        (raft, machine)
    };
    let one = add(1).await;
    let two = add(2).await;
    one.0.initialize(members()).await.unwrap();
    let elected = |m: &RaftMetrics<u64, BasicNode>| m.current_leader.is_some();
    let before = one.0.wait(None).metrics(elected, "a leader").await.unwrap();
    let leads_two = before.current_leader == Some(2);
    let (leader, sent) = if leads_two { &two } else { &one };
    for newest in 1..=lag.snapshots {
        write(leader, 5).await;
        let last = leader.metrics().borrow().last_applied;
        let reads = sent.kv.snapshot_reads();
        leader.trigger().snapshot().await.unwrap();
        let purged = leader.wait(Some(INSTALL)).purged(last, "purged").await;
        purged.unwrap();
        if newest < lag.snapshots {
            let begun = async {
                while sent.kv.snapshot_reads() == reads {
                    sleep(Duration::from_millis(1)).await;
                }
            };
            timeout(INSTALL, begun).await.expect("a transfer begins");
        }
    }
    write(leader, lag.later).await;
    if asks {
        let (dead, other) = if leads_two { ("1", &one) } else { ("2", &two) };
        nodes.0.lock().unwrap().remove(dead);
        other.0.shutdown().await.unwrap();
    }
    let (three, machine) = add(3).await;
    sleep(5 * INSTALL).await;
    assert_eq!(machine.installs.load(Ordering::Relaxed), lag.snapshots);
    assert_eq!(machine.kv.data(), sent.kv.data());
    for raft in [&one.0, &two.0, &three] {
        let metrics = raft.metrics().borrow().clone();
        assert_eq!(metrics.vote, before.vote, "node {}", metrics.id);
    }
    for raft in [&one.0, &two.0, &three] {
        let _ = raft.shutdown().await;
    }
}

// A leader that waits for the answer sends the voter nothing meanwhile. One that gives up after
// openraft's default of 200 ms sends the snapshot again and again.
// req: RFT-002, RFT-007
#[tokio::test(start_paused = true)]
async fn a_group_keeps_its_leader_while_a_voter_installs() {
    for (later, snapshots) in [(0, 1), (3, 1), (0, 2), (3, 2)] {
        for (durable, gives_up) in [(false, 200), (false, 10_000), (true, 200), (true, 10_000)] {
            for asks in [false, true] {
                println!("{later} later, {snapshots} snapshots, {durable}, {gives_up} ms, {asks}");
                group_keeps_its_leader(durable, gives_up, Lag { later, snapshots }, asks).await;
            }
        }
    }
}
