//! [`elections`] keeps a leader that has its quorum, and never leaves a cluster without one that it
//! could have.
//!
//! The clusters run on turmoil's simulated network.

#![cfg(feature = "pre-vote")]
#![allow(clippy::unwrap_used, clippy::panic)] // test-only crate

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

mod slow;

use kiyome_raft::kv::{KvConfig, KvRequest, KvStateMachine};
use kiyome_raft::log_store::RedbLogStore;
use kiyome_raft::network::{
    Connector, Envelope, Request, Response, StreamNetworkFactory, read_frame, write_frame,
};
use kiyome_raft::{elections, respond};
use openraft::raft::{AppendEntriesRequest, InstallSnapshotRequest, VoteRequest};
use openraft::storage::{RaftLogStorage, RaftLogStorageExt, RaftStateMachine};
use openraft::{
    BasicNode, ChangeMembers, CommittedLeaderId, Config, Entry, EntryPayload, LogId, Membership,
    Raft, RaftSnapshotBuilder, ServerState, Vote,
};
use slow::{INSTALL, Slow};
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;
use tokio::time::{Instant, sleep, timeout};

const PORT: u16 = 9000;
const HEARTBEAT: u64 = 50;
const MIN: u64 = 300;
const MAX: u64 = 600;
const TICK: Duration = Duration::from_millis(HEARTBEAT);
const LEASE: Duration = Duration::from_millis(MAX);
/// The lease and the longest election timeout.
const LONGEST_WAIT: Duration = Duration::from_millis(2 * MAX);

const FREEZE: Duration = Duration::from_millis(5 * MAX);

type Outcome<T = ()> = Result<T, Box<dyn std::error::Error>>;

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Stream for S {}

/// How a node reaches the others. One type for all tests, as coverage counts each instantiation of
/// [`elections`] by itself.
#[derive(Clone)]
enum Net {
    /// Over turmoil's simulated network.
    Turmoil,
    /// Voters 1 and 2 as node 3 reaches them.
    Peers(Peers),
}

impl Connector for Net {
    type Stream = Box<dyn Stream>;

    async fn connect(&self, addr: &str) -> std::io::Result<Self::Stream> {
        Ok(match self {
            Self::Turmoil => Box::new(turmoil::net::TcpStream::connect(addr.to_owned()).await?),
            Self::Peers(peers) => Box::new(peers.connect()),
        })
    }
}

/// [`elections`], with one type of `may_elect` for the same reason.
fn call_elections(
    raft: Raft<KvConfig>,
    network: StreamNetworkFactory<KvConfig, Net>,
    may_elect: impl Fn() -> bool + Send + 'static,
    lost: watch::Sender<Option<Vote<u64>>>,
) -> impl Future<Output = ()> + Send {
    let may_elect: Box<dyn Fn() -> bool + Send> = Box::new(may_elect);
    elections(raft, network, may_elect, lost)
}

fn unwatched() -> watch::Sender<Option<Vote<u64>>> {
    watch::Sender::new(None)
}

fn host(id: u64) -> String {
    format!("n{id}")
}

fn members(ids: impl IntoIterator<Item = u64>) -> BTreeMap<u64, BasicNode> {
    let node = |id| BasicNode::new(format!("{}:{PORT}", host(id)));
    ids.into_iter().map(|id| (id, node(id))).collect()
}

/// Which timer calls the elections of a node.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Timer {
    /// openraft's own, as in a product that did not switch.
    Openraft,
    Elections,
    /// None, in a node that closes the connection on each question.
    Deaf,
}

type Ids = Arc<Mutex<BTreeSet<u64>>>;

#[derive(Clone)]
struct Cluster {
    /// The running nodes, by ID.
    nodes: Arc<Mutex<BTreeMap<u64, Raft<KvConfig>>>>,
    /// Those whose `may_elect` is false.
    barred: Ids,
    /// Those that take connections and answer nothing.
    hung: Ids,
    /// Those for which [`FREEZE`] passes at once, as after a pause of their process.
    frozen: Ids,
    /// Hosts to stop, and to start again if true, before the next step.
    switched: Arc<Mutex<Vec<(u64, bool)>>>,
    dir: Arc<TempDir>,
}

impl Cluster {
    fn new() -> Self {
        Self {
            nodes: Arc::default(),
            barred: Arc::default(),
            hung: Arc::default(),
            frozen: Arc::default(),
            switched: Arc::default(),
            dir: Arc::new(tempfile::tempdir().unwrap()),
        }
    }

    fn add(&self, sim: &mut turmoil::Sim<'_>, id: u64, timer: Timer) {
        let (nodes, barred) = (Arc::clone(&self.nodes), Arc::clone(&self.barred));
        let (hung, frozen) = (Arc::clone(&self.hung), Arc::clone(&self.frozen));
        let path = self.dir.path().join(host(id));
        sim.host(host(id), move || {
            let (nodes, path) = (Arc::clone(&nodes), path.clone());
            let (barred, hung) = (Arc::clone(&barred), Arc::clone(&hung));
            let frozen = Arc::clone(&frozen);
            async move {
                let store = RedbLogStore::<KvConfig>::open(&path)?;
                let network = StreamNetworkFactory::new(Net::Turmoil);
                let config = Config {
                    heartbeat_interval: HEARTBEAT,
                    election_timeout_min: MIN,
                    election_timeout_max: MAX,
                    enable_elect: timer == Timer::Openraft,
                    ..Default::default()
                };
                let config = Arc::new(config.validate()?);
                let machine = KvStateMachine::default();
                let raft = Raft::new(id, config, network.clone(), store, machine).await?;
                if timer == Timer::Elections {
                    let may_elect = move || !barred.lock().unwrap().contains(&id);
                    tokio::spawn(call_elections(
                        raft.clone(),
                        network,
                        may_elect,
                        unwatched(),
                    ));
                }
                nodes.lock().unwrap().insert(id, raft.clone());
                tokio::spawn(async move {
                    loop {
                        sleep(TICK).await;
                        if frozen.lock().unwrap().remove(&id) {
                            tokio::time::advance(FREEZE).await;
                        }
                    }
                });
                let listener = turmoil::net::TcpListener::bind(("0.0.0.0", PORT)).await?;
                loop {
                    let (mut stream, _) = listener.accept().await?;
                    let raft = raft.clone();
                    let hangs = hung.lock().unwrap().contains(&id);
                    tokio::spawn(async move {
                        if hangs {
                            std::future::pending::<()>().await;
                        }
                        let envelope: Envelope<KvConfig> = read_frame(&mut stream).await?;
                        if timer == Timer::Deaf && matches!(envelope.request, Request::PreVote(_)) {
                            return Ok(());
                        }
                        let response: Response<KvConfig> = respond(&raft, envelope.request).await;
                        write_frame(&mut stream, &response).await
                    });
                }
            }
        });
    }

    fn raft(&self, id: u64) -> Raft<KvConfig> {
        self.nodes.lock().unwrap().get(&id).unwrap().clone()
    }

    fn term(&self, id: u64) -> u64 {
        self.raft(id).metrics().borrow().current_term
    }

    /// The node of `among` that leads, once a majority of them follows it.
    fn leader(&self, among: &[u64]) -> Option<u64> {
        let follows = |leader| {
            let sees =
                |id: &&u64| self.raft(**id).metrics().borrow().current_leader == Some(leader);
            2 * among.iter().filter(sees).count() > among.len()
        };
        let leads = |id: &u64| self.raft(*id).metrics().borrow().state == ServerState::Leader;
        among.iter().copied().find(|id| leads(id) && follows(*id))
    }

    /// Waits up to a minute for a leader among `among` that is not `old`: who, and after how long.
    async fn elects(&self, among: &[u64], old: Option<u64>) -> Outcome<(u64, Duration)> {
        let begun = Instant::now();
        while begun.elapsed() < Duration::from_mins(1) {
            if let Some(leader) = self.leader(among)
                && Some(leader) != old
            {
                return Ok((leader, begun.elapsed()));
            }
            sleep(Duration::from_millis(1)).await;
        }
        Err("no leader".into())
    }

    async fn started(&self, n: u64) {
        while (self.nodes.lock().unwrap().len() as u64) < n {
            sleep(Duration::from_millis(1)).await;
        }
    }

    /// Makes nodes 1 to `n` a cluster that `first` leads.
    async fn form(&self, n: u64, first: u64) -> Outcome<u64> {
        self.started(n).await;
        // It elects the node at once.
        self.raft(first).initialize(members(1..=n)).await?;
        let all: Vec<u64> = (1..=n).collect();
        assert_eq!(self.elects(&all, None).await?.0, first);
        sleep(LONGEST_WAIT).await;
        Ok(first)
    }

    fn stop(&self, id: u64) {
        self.nodes.lock().unwrap().remove(&id);
        self.switched.lock().unwrap().push((id, false));
    }

    async fn restart_one(&self, id: u64) {
        let running = self.nodes.lock().unwrap().len() as u64;
        self.switched.lock().unwrap().push((id, true));
        self.started(running + 1).await;
    }

    /// The nodes stop, all at once, and those of `again` start again.
    async fn restart(&self, again: &[u64]) {
        self.nodes.lock().unwrap().clear();
        let restarted = again.iter().map(|id| (*id, true));
        self.switched.lock().unwrap().extend(restarted);
        self.started(again.len() as u64).await;
    }

    /// Runs `sim` to its end.
    fn run(&self, mut sim: turmoil::Sim<'_>) -> Outcome {
        while !sim.step()? {
            for (id, again) in std::mem::take(&mut *self.switched.lock().unwrap()) {
                sim.crash(host(id));
                if again {
                    sim.bounce(host(id));
                }
            }
        }
        Ok(())
    }

    fn state(&self, id: u64) -> ServerState {
        self.raft(id).metrics().borrow().state
    }
}

fn sim(seed: u64) -> turmoil::Sim<'static> {
    turmoil::Builder::new()
        .simulation_duration(Duration::from_mins(5))
        .tick_duration(Duration::from_millis(1))
        .min_message_latency(Duration::from_millis(1))
        .max_message_latency(Duration::from_millis(3))
        .rng_seed(seed)
        .build()
}

fn others(n: u64, not: u64) -> Vec<u64> {
    (1..=n).filter(|id| *id != not).collect()
}

/// Runs `test` as a client beside `n` nodes with `timer`.
fn run<F>(seed: u64, n: u64, timer: Timer, test: impl FnOnce(Cluster) -> F)
where
    F: Future<Output = Outcome> + 'static,
{
    let cluster = Cluster::new();
    let mut sim = sim(seed);
    for id in 1..=n {
        cluster.add(&mut sim, id, timer);
    }
    sim.client("test", test(cluster.clone()));
    if let Err(e) = cluster.run(sim) {
        panic!("seed {seed}, {n} nodes: {e}");
    }
}

fn cut_off(id: u64, from: &[u64]) {
    for other in from {
        turmoil::partition(host(id), host(*other));
    }
}

fn reconnect(id: u64, with: &[u64]) {
    for other in with {
        turmoil::repair(host(id), host(*other));
    }
}

// req: RFT-004
#[test]
fn a_voter_that_was_cut_off_deposes_nobody() {
    for n in [3, 5] {
        run(1, n, Timer::Elections, async move |c| {
            let leader = c.form(n, 1).await?;
            let term = c.term(leader);
            let rest = others(n, 2);
            cut_off(2, &rest);
            sleep(10 * LONGEST_WAIT).await;
            reconnect(2, &rest);
            sleep(10 * LONGEST_WAIT).await;
            for id in 1..=n {
                assert_eq!((id, c.term(id)), (id, term));
            }
            assert_eq!(c.leader(&rest), Some(leader));
            Ok(())
        });
    }
}

// req: RFT-004
#[test]
fn nobody_says_yes_while_the_leader_has_a_quorum_nor_to_a_shorter_log() {
    run(1, 3, Timer::Elections, async |c| {
        c.form(3, 1).await?;
        let last = c.raft(1).data_metrics().borrow().last_log;
        let ask = async |id: u64, last: Option<LogId<u64>>| {
            let question = Request::PreVote(VoteRequest::new(Vote::new(99, 7), last));
            match respond(&c.raft(id), question).await {
                Response::PreVote(Ok(yes)) => yes,
                other => panic!("{other:?}"),
            }
        };
        for id in 1..=3 {
            assert!(!ask(id, last).await, "{id}");
        }
        c.barred.lock().unwrap().extend([1, 2, 3]);
        cut_off(1, &[2, 3]);
        // It has no answers for longer than a lease, and leads on.
        sleep(LEASE + 4 * TICK).await;
        assert_eq!(c.state(1), ServerState::Leader);
        for id in 1..=3 {
            assert!(ask(id, last).await, "{id}");
            assert!(!ask(id, None).await, "{id}");
            assert!(c.term(id) < 99);
        }
        Ok(())
    });
}

// The leader has purged what voter 2 lacks.
// req: RFT-004
#[test]
fn a_voter_that_gets_a_snapshot_deposes_nobody() {
    run(16, 3, Timer::Elections, async |c| {
        let leader = c.raft(c.form(3, 1).await?);
        let term = c.term(1);
        c.stop(2);
        let last = leader.client_write(set()).await?.log_id;
        leader.trigger().snapshot().await?;
        sleep(TICK).await;
        leader.trigger().purge_log(last.index).await?;
        leader
            .wait(Some(LONGEST_WAIT))
            .purged(Some(last), "purged")
            .await?;
        c.restart_one(2).await;
        sleep(3 * LONGEST_WAIT).await;
        assert_eq!(c.raft(2).metrics().borrow().snapshot, Some(last));
        assert_eq!((c.term(1), c.term(2), c.term(3)), (term, term, term));
        Ok(())
    });
}

/// How long clusters of 3 need for a new leader when the old one dies, one for each seed.
fn takeovers(timer: Timer) -> Vec<Duration> {
    let took = Arc::new(Mutex::new(Vec::new()));
    for seed in 0..50 {
        let took = Arc::clone(&took);
        run(seed, 3, timer, async move |c| {
            let leader = c.form(3, 1).await?;
            // At another moment between two heartbeats each time.
            sleep(Duration::from_millis(seed)).await;
            c.stop(leader);
            let (_, after) = c.elects(&[2, 3], None).await?;
            took.lock().unwrap().push(after);
            Ok(())
        });
    }
    let mut took = std::mem::take(&mut *took.lock().unwrap());
    took.sort_unstable();
    took
}

// req: RFT-004
#[test]
fn a_leader_that_dies_is_replaced_as_soon_as_by_the_timer_of_openraft() {
    let median = |timer| {
        let took = takeovers(timer);
        println!(
            "{timer:?}: {:?}, median {:?}, {:?}",
            took[0], took[25], took[49]
        );
        took[25]
    };
    let (before, after) = (median(Timer::Openraft), median(Timer::Elections));
    // The question is one more connection and exchange, of up to 3 ms for each message.
    assert!(after < before + 2 * TICK);
    assert!(before < after + 2 * TICK, "the same waits");
}

// Until the last server of a cluster is switched, both kinds are in it.
// req: RFT-004
#[test]
fn servers_with_both_timers_elect_a_leader() {
    for switched in [2, 3] {
        for seed in 0..5 {
            let cluster = Cluster::new();
            let mut sim = sim(seed);
            for id in 1..=3 {
                let timer = if id <= switched {
                    Timer::Elections
                } else {
                    Timer::Openraft
                };
                cluster.add(&mut sim, id, timer);
            }
            let c = cluster.clone();
            sim.client("test", async move {
                let leader = c.form(3, 1).await?;
                c.stop(leader);
                c.elects(&[2, 3], None).await?;
                Ok(())
            });
            cluster.run(sim).unwrap();
        }
    }
}

// req: RFT-004
#[test]
fn a_leader_that_is_cut_off_from_all_is_replaced() {
    for n in [3, 5] {
        run(3, n, Timer::Elections, async move |c| {
            let leader = c.form(n, 1).await?;
            let rest = others(n, leader);
            // A snapshot of its own is no install.
            for id in &rest {
                c.raft(*id).trigger().snapshot().await?;
            }
            sleep(TICK).await;
            assert!(c.raft(rest[0]).metrics().borrow().snapshot.is_some());
            cut_off(leader, &rest);
            c.elects(&rest, None).await?;
            Ok(())
        });
    }
}

// Its own requests are lost, those to it arrive: it has no quorum, so it says yes.
// req: RFT-004
#[test]
fn a_leader_that_answers_but_reaches_nobody_is_replaced() {
    run(4, 3, Timer::Elections, async |c| {
        c.form(3, 1).await?;
        c.stop(3);
        c.raft(1).runtime_config().heartbeat(false);
        let (_, after) = c.elects(&[1, 2], Some(1)).await?;
        assert!(after < 3 * LEASE, "before it steps down itself: {after:?}");
        Ok(())
    });
}

// Voter 2 was away for so long that the leader has no quorum, but its log is longer: a vote would
// only depose it.
// req: RFT-004
#[test]
fn a_leader_without_a_quorum_keeps_its_place_if_its_log_is_longer() {
    run(5, 3, Timer::Elections, async |c| {
        let leader = c.form(3, 1).await?;
        let term = c.term(leader);
        c.stop(3);
        cut_off(2, &[1]);
        let raft = c.raft(leader);
        let write = tokio::spawn(async move { raft.client_write(set()).await });
        sleep(LONGEST_WAIT + LEASE / 2).await;
        reconnect(2, &[1]);
        write.await?.unwrap();
        sleep(LONGEST_WAIT).await;
        assert_eq!((c.term(1), c.term(2)), (term, term));
        Ok(())
    });
}

fn set() -> KvRequest {
    KvRequest::Set {
        key: "k".into(),
        value: "v".into(),
    }
}

// Voter 3 accepts connections, and is the leader that hangs.
// req: RFT-004
#[test]
fn a_voter_that_never_answers_holds_up_no_election() {
    run(6, 3, Timer::Elections, async |c| {
        c.form(3, 3).await?;
        c.hung.lock().unwrap().insert(3);
        c.raft(3).runtime_config().heartbeat(false);
        let (_, after) = c.elects(&[1, 2], None).await?;
        assert!(after < 3 * LONGEST_WAIT, "{after:?}");
        Ok(())
    });
}

// req: RFT-004
#[test]
fn servers_that_all_start_at_once_find_a_leader() {
    for n in [3, 5] {
        for seed in 0..50 {
            run(seed, n, Timer::Elections, async move |c| {
                c.form(n, 1).await?;
                let all: Vec<u64> = (1..=n).collect();
                // The last leader goes on.
                c.restart(&all).await;
                let (_, after) = c.elects(&all, None).await?;
                assert!(after < 5 * LONGEST_WAIT, "{after:?}");
                // And without the last leader.
                let rest = others(n, 1);
                c.stop(1);
                c.restart(&rest).await;
                let (_, after) = c.elects(&rest, None).await?;
                assert!(after < 5 * LONGEST_WAIT, "{after:?}");
                Ok(())
            });
        }
    }
}

// Voter 3 has not got the entry yet that makes it one, and it is needed.
// req: RFT-004
#[test]
fn a_voter_that_does_not_know_it_yet_says_yes() {
    run(7, 3, Timer::Elections, async |c| {
        c.started(3).await;
        c.raft(1).initialize(members(1..=2)).await?;
        c.elects(&[1, 2], None).await?;
        sleep(LONGEST_WAIT).await;
        let raft = c.raft(1);
        raft.add_learner(3, members([3])[&3].clone(), true).await?;
        cut_off(3, &[1, 2]);
        raft.change_membership(ChangeMembers::AddVoterIds([3].into()), true)
            .await?;
        sleep(4 * TICK).await;
        c.stop(1);
        reconnect(3, &[2]);
        assert_eq!(c.elects(&[2, 3], None).await?.0, 2);
        Ok(())
    });
}

// The leader dies after it began to replace itself and another by 4 and 5: 1 to 3 are a majority of
// the old half only.
// req: RFT-004
#[test]
fn a_joint_membership_needs_a_majority_of_both_halves() {
    run(8, 5, Timer::Elections, async |c| {
        c.started(5).await;
        c.raft(1).initialize(members(1..=3)).await?;
        c.elects(&[1, 2, 3], None).await?;
        sleep(LONGEST_WAIT).await;
        let raft = c.raft(1);
        for id in [4, 5] {
            raft.add_learner(id, members([id])[&id].clone(), true)
                .await?;
            cut_off(id, &[1, 2, 3]);
        }
        let voters = ChangeMembers::ReplaceAllVoters([2, 4, 5].into());
        let change = tokio::spawn(async move { raft.change_membership(voters, false).await });
        sleep(4 * TICK).await;
        for id in [2, 3] {
            let metrics = c.raft(id).metrics();
            let config = Arc::clone(&metrics.borrow().membership_config);
            assert_eq!(config.membership().get_joint_config().len(), 2);
        }
        c.stop(1);
        change.abort();
        let term = c.term(2);
        sleep(10 * LONGEST_WAIT).await;
        assert_eq!((c.term(2), c.term(3)), (term, term), "no election");
        reconnect(4, &[2, 3]);
        c.elects(&[2, 3, 4], None).await?;
        Ok(())
    });
}

/// Gives the node `id` of `voters`, which does not run yet, a vote of `term` for itself and entries 0
/// to `last` of term 1.
async fn prepare(dir: &Path, id: u64, term: u64, last: u64, voters: u64) {
    let membership = Membership::new(vec![(1..=voters).collect()], members(1..=voters));
    let log = vec![membership; usize::try_from(last).unwrap() + 1];
    store(dir, id, Vote::new(term, id), &log).await;
}

/// Gives the node `id`, which does not run yet, `vote` and a log of term 1.
async fn store(dir: &Path, id: u64, vote: Vote<u64>, log: &[Membership<u64, BasicNode>]) {
    let mut store = RedbLogStore::<KvConfig>::open(dir.join(host(id))).unwrap();
    store.save_vote(&vote).await.unwrap();
    let entries = (0..).zip(log).map(|(index, membership)| Entry {
        log_id: LogId::new(CommittedLeaderId::new(1, 3), index),
        payload: EntryPayload::Membership(membership.clone()),
    });
    store.blocking_append(entries).await.unwrap();
}

// Voter 1 lost elections up to term 9 and has the shorter log; 3 is dead. Only 2 can win, although
// its term is the lower one.
// req: RFT-004
#[test]
fn the_longest_log_leads_although_another_has_a_higher_term() {
    let cluster = Cluster::new();
    let runtime = tokio::runtime::Builder::new_current_thread().build();
    runtime.unwrap().block_on(async {
        prepare(cluster.dir.path(), 1, 9, 1, 3).await;
        prepare(cluster.dir.path(), 2, 2, 2, 3).await;
    });
    let mut sim = sim(9);
    cluster.add(&mut sim, 1, Timer::Elections);
    cluster.add(&mut sim, 2, Timer::Elections);
    sim.host(host(3), || async { Ok(()) });
    sim.client("test", async move {
        cluster.started(2).await;
        let (leader, after) = cluster.elects(&[1, 2], None).await?;
        assert_eq!(leader, 2);
        assert!(cluster.term(2) > 9);
        assert!(after < 4 * LONGEST_WAIT, "{after:?}");
        Ok(())
    });
    sim.run().unwrap();
}

// It stopped before it won its last election.
// req: RFT-004
#[test]
fn a_single_voter_elects_itself_at_once_and_never_steps_down() {
    let cluster = Cluster::new();
    let runtime = tokio::runtime::Builder::new_current_thread().build();
    let prepared = prepare(cluster.dir.path(), 1, 5, 1, 1);
    runtime.unwrap().block_on(prepared);
    let mut sim = sim(10);
    cluster.add(&mut sim, 1, Timer::Elections);
    sim.client("test", async move {
        cluster.started(1).await;
        let (_, after) = cluster.elects(&[1], None).await?;
        assert!(after < 3 * TICK, "{after:?}");
        sleep(10 * LONGEST_WAIT).await;
        assert_eq!(
            (cluster.state(1), cluster.term(1)),
            (ServerState::Leader, 6)
        );
        Ok(())
    });
    sim.run().unwrap();
}

// The voters would vote for it.
// req: RFT-004
#[test]
fn a_learner_calls_no_election() {
    run(15, 4, Timer::Elections, async |c| {
        c.started(4).await;
        c.raft(1).initialize(members(1..=3)).await?;
        c.elects(&[1, 2, 3], None).await?;
        sleep(LONGEST_WAIT).await;
        let node = members([4])[&4].clone();
        c.raft(1).add_learner(4, node, true).await?;
        c.barred.lock().unwrap().extend([2, 3]);
        let term = c.term(1);
        c.stop(1);
        sleep(10 * LONGEST_WAIT).await;
        for id in 2..=4 {
            assert_eq!(c.term(id), term);
        }
        Ok(())
    });
}

// Of 5 voters one is dead, and the leader reaches only 2, whose lease it renews. 2, 3 and 4 are a
// majority.
// req: RFT-004
#[test]
fn a_leader_that_reaches_too_few_steps_down_for_one_that_reaches_a_majority() {
    run(11, 5, Timer::Elections, async |c| {
        c.form(5, 1).await?;
        c.stop(5);
        cut_off(1, &[3, 4]);
        let (_, after) = c.elects(&[2, 3, 4], Some(1)).await?;
        assert!(after + 2 * TICK > 3 * LEASE, "{after:?}");
        assert!(after < 3 * LEASE + 3 * LONGEST_WAIT, "{after:?}");
        Ok(())
    });
}

// openraft orders votes of one term by node ID, so each order is tried.
// req: RFT-004
#[test]
fn a_leader_that_stepped_down_accepts_the_one_elected_meanwhile() {
    for old in 1..=3 {
        for new in others(3, old) {
            run(12, 3, Timer::Elections, async move |c| {
                c.form(3, old).await?;
                let rest = others(3, old);
                c.barred.lock().unwrap().extend(others(3, new));
                c.barred.lock().unwrap().remove(&old);
                cut_off(old, &rest);
                sleep(2 * LEASE + 10 * TICK).await;
                assert_eq!(c.state(old), ServerState::Leader);
                sleep(5 * TICK).await;
                assert_eq!(c.state(old), ServerState::Follower);
                sleep(10 * LONGEST_WAIT).await;
                assert_eq!(c.leader(&rest), Some(new));
                let term = c.term(new);
                reconnect(old, &rest);
                sleep(10 * LONGEST_WAIT).await;
                for id in 1..=3 {
                    let metrics = c.raft(id).metrics();
                    let metrics = metrics.borrow();
                    assert_eq!(
                        (metrics.current_term, metrics.current_leader),
                        (term, Some(new)),
                        "{id} after {old} and {new}"
                    );
                }
                Ok(())
            });
        }
    }
}

// The process of the leader alone stood still, so no other can have been elected.
// req: RFT-004
#[test]
fn a_leader_that_was_frozen_leads_on() {
    for n in [2, 3] {
        run(15, n, Timer::Elections, async move |c| {
            c.form(n, 1).await?;
            let term = c.term(1);
            for _ in 0..3 {
                c.frozen.lock().unwrap().insert(1);
                for _ in 0..200 {
                    sleep(TICK / 5).await;
                    assert_eq!(c.state(1), ServerState::Leader);
                }
                assert!(c.frozen.lock().unwrap().is_empty());
                assert_eq!(c.term(1), term);
            }
            Ok(())
        });
    }
}

// Only the time between the freezes counts, but all of it.
// req: RFT-004
#[test]
fn a_leader_without_a_quorum_steps_down_however_often_it_was_frozen() {
    run(17, 3, Timer::Elections, async |c| {
        c.form(3, 1).await?;
        cut_off(1, &[2, 3]);
        for _ in 0..3 {
            assert_eq!(c.state(1), ServerState::Leader);
            c.frozen.lock().unwrap().insert(1);
            sleep(3 * LEASE / 2).await;
        }
        assert_eq!(c.state(1), ServerState::Follower);
        Ok(())
    });
}

// Voter 1 alone has the entry that removes 2, and wins with it. The others still know 2, and elect it in
// the same term, as it has not heard of that term.
// req: RFT-004
#[test]
fn a_leader_that_stepped_down_accepts_one_whose_removal_is_not_committed() {
    let cluster = Cluster::new();
    let halves = |halves: &[&[u64]]| {
        let ids: Vec<BTreeSet<u64>> = halves.iter().map(|h| h.iter().copied().collect()).collect();
        let all: BTreeSet<u64> = ids.iter().flatten().copied().collect();
        Membership::new(ids, members(all))
    };
    let log = [
        halves(&[&[1, 2, 3, 4]]),
        halves(&[&[1, 2, 3, 4], &[1, 3, 4]]),
        halves(&[&[1, 3, 4]]),
    ];
    let runtime = tokio::runtime::Builder::new_current_thread().build();
    runtime.unwrap().block_on(async {
        for id in 1..=4 {
            let has = if id == 1 { 3 } else { 2 };
            store(cluster.dir.path(), id, Vote::new(1, 3), &log[..has]).await;
        }
    });
    let mut sim = sim(16);
    for id in 1..=4 {
        cluster.add(&mut sim, id, Timer::Elections);
    }
    let c = cluster.clone();
    sim.client("test", async move {
        c.barred.lock().unwrap().extend([2, 3, 4]);
        cut_off(2, &[1, 3, 4]);
        c.started(4).await;
        while c.state(1) != ServerState::Leader {
            sleep(TICK / 50).await;
        }
        let term = c.term(1);
        // Before its first append is there.
        cut_off(1, &[3, 4]);
        reconnect(2, &[3, 4]);
        c.barred.lock().unwrap().remove(&2);
        assert_eq!(c.elects(&[2, 3, 4], None).await?.0, 2);
        assert_eq!(c.term(2), term);
        sleep(4 * LEASE).await;
        assert_eq!(c.state(1), ServerState::Follower);
        reconnect(1, &[2, 3, 4]);
        for _ in 0..200 {
            sleep(TICK).await;
            assert_eq!((c.state(2), c.term(2)), (ServerState::Leader, term));
        }
        Ok(())
    });
    cluster.run(sim).unwrap();
}

// Leader 2 steps down with a vote that names 3, which still leads in an earlier term. openraft leaves
// 3 a leader then, but with a vote of its own that nobody granted: a state that it does not make itself.
// req: RFT-004
#[test]
fn a_leader_named_by_the_vote_of_a_step_down_holds_up_no_election() {
    let seen = Ids::default();
    for seed in 0..10 {
        let seen = Arc::clone(&seen);
        run(seed, 3, Timer::Elections, async move |c| {
            c.form(3, 3).await?;
            // So that it still leads when 2 has stepped down.
            c.barred.lock().unwrap().extend([1, 3]);
            cut_off(3, &[1, 2]);
            assert_eq!(c.elects(&[1, 2], Some(3)).await?.0, 2);
            c.stop(1);
            while c.state(2) == ServerState::Leader {
                sleep(TICK / 5).await;
            }
            let old = c.raft(3);
            let write = tokio::spawn(async move { old.client_write(set()).await });
            let named = Vote::new(c.term(2), 3);
            assert_eq!(c.raft(2).metrics().borrow().vote, named);
            assert_eq!(c.state(3), ServerState::Leader);
            c.barred.lock().unwrap().remove(&3);
            reconnect(3, &[2]);
            let begun = Instant::now();
            while c.leader(&[2, 3]).is_none() || c.term(2) != c.term(3) {
                let metrics = c.raft(3).metrics().borrow().clone();
                if metrics.state == ServerState::Leader && metrics.vote == named {
                    seen.lock().unwrap().insert(seed);
                }
                assert!(begun.elapsed() < 3 * LEASE + 3 * LONGEST_WAIT);
                sleep(TICK / 50).await;
            }
            sleep(LONGEST_WAIT).await;
            let leader = c.leader(&[2, 3]).unwrap();
            c.raft(leader).client_write(set()).await?;
            timeout(LONGEST_WAIT, write).await??.unwrap_err();
            Ok(())
        });
    }
    let seen = seen.lock().unwrap();
    assert!(
        !seen.is_empty(),
        "the state does not occur any more: this test shows nothing"
    );
}

// Nobody else was elected meanwhile.
// req: RFT-004
#[test]
fn a_cluster_whose_leader_stepped_down_gets_one_when_the_others_are_back() {
    for old in 1..=3 {
        run(13, 3, Timer::Elections, async move |c| {
            c.form(3, old).await?;
            cut_off(1, &[2, 3]);
            cut_off(2, &[3]);
            sleep(10 * LONGEST_WAIT).await;
            assert_ne!(c.state(old), ServerState::Leader);
            reconnect(1, &[2, 3]);
            reconnect(2, &[3]);
            let (_, after) = c.elects(&[1, 2, 3], None).await?;
            assert!(after < 4 * LONGEST_WAIT, "{after:?}");
            Ok(())
        });
    }
}

// req: RFT-004
#[test]
fn a_node_that_may_not_elect_calls_no_election_and_does_not_step_down() {
    run(14, 3, Timer::Elections, async |c| {
        c.form(3, 1).await?;
        let term = c.term(1);
        c.barred.lock().unwrap().extend([1, 2, 3]);
        cut_off(1, &[2, 3]);
        sleep(10 * LONGEST_WAIT).await;
        assert_eq!(c.state(1), ServerState::Leader);
        assert_eq!((c.term(2), c.term(3)), (term, term));
        // It votes all the same.
        c.barred.lock().unwrap().remove(&3);
        assert_eq!(c.elects(&[2, 3], None).await?.0, 3);
        Ok(())
    });
}

/// Collects the WARN events of `kiyome_raft`, each as its fields.
#[derive(Clone, Default)]
struct Warnings(Arc<Mutex<Vec<String>>>);

impl tracing::Subscriber for Warnings {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target().starts_with("kiyome_raft") && *metadata.level() <= tracing::Level::WARN
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        struct Fields(String);
        impl tracing::field::Visit for Fields {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                write!(self.0, "{field}={value:?};").unwrap();
            }
        }
        let mut fields = Fields(String::new());
        event.record(&mut fields);
        self.0.lock().unwrap().push(fields.0);
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

// Of 3 voters one is dead, and one closes the connection on the question, as a server of an older
// version does.
// req: RFT-004
#[test]
fn a_voter_that_does_not_answer_counts_as_no_and_the_log_names_it_once() {
    let warnings = Warnings::default();
    let seen = Arc::clone(&warnings.0);
    tracing::subscriber::with_default(warnings, move || {
        let cluster = Cluster::new();
        let mut sim = sim(8);
        for id in 1..=3 {
            let timer = if id == 3 {
                Timer::Deaf
            } else {
                Timer::Elections
            };
            cluster.add(&mut sim, id, timer);
        }
        let c = cluster.clone();
        sim.client("test", async move {
            c.form(3, 1).await?;
            c.stop(1);
            sleep(10 * LONGEST_WAIT).await;
            assert_eq!(c.leader(&[2, 3]), None);
            Ok(())
        });
        cluster.run(sim).unwrap();
    });
    let seen = seen.lock().unwrap();
    let of = |voter: &str| seen.iter().filter(|w| w.contains(voter)).count();
    assert_eq!((of("voter=3;"), of("voter=1;")), (1, 1), "{seen:#?}");
}

/// What [`Peers`] answer to each question.
#[derive(Clone, Copy, PartialEq)]
enum Answer {
    No,
    /// Yes. After the first one the process of node 3 stands still for a minute.
    YesThenFreeze,
    /// Yes. Before the first one node 3 hears its leader.
    YesAfterLeader,
}

/// See [`Net::Peers`].
#[derive(Clone)]
struct Peers {
    answer: Answer,
    /// The votes of the questions.
    asked: Arc<Mutex<Vec<Vote<u64>>>>,
    asks: Arc<OnceLock<Raft<KvConfig>>>,
}

impl Peers {
    fn new(answer: Answer) -> Self {
        Self {
            answer,
            asked: Arc::default(),
            asks: Arc::default(),
        }
    }

    fn connect(&self) -> tokio::io::DuplexStream {
        let (client, mut peer) = tokio::io::duplex(1 << 16);
        let this = self.clone();
        tokio::spawn(async move {
            let envelope: Envelope<KvConfig> = read_frame(&mut peer).await.unwrap();
            if let Request::PreVote(question) = envelope.request {
                let first = this.asked.lock().unwrap().is_empty();
                this.asked.lock().unwrap().push(question.vote);
                if first && this.answer == Answer::YesAfterLeader {
                    hear(this.asks.get().unwrap(), Vec::new()).await;
                }
                let yes = this.answer != Answer::No;
                write_frame(&mut peer, &Response::<KvConfig>::PreVote(Ok(yes)))
                    .await
                    .unwrap();
                if first && this.answer == Answer::YesThenFreeze {
                    tokio::time::advance(Duration::from_mins(1)).await;
                }
            }
        });
        client
    }
}

/// `raft` hears leader 1 of term 5.
async fn hear(raft: &Raft<KvConfig>, entries: Vec<Entry<KvConfig>>) {
    let request = AppendEntriesRequest {
        vote: Vote::new_committed(5, 1),
        prev_log_id: None,
        leader_commit: None,
        entries,
    };
    assert!(raft.append_entries(request).await.unwrap().is_success());
}

/// A node 3 that has heard leader 1 of term 5, on tokio's paused clock.
async fn node(
    dir: &Path,
    connector: Net,
    enable_elect: bool,
) -> (Raft<KvConfig>, StreamNetworkFactory<KvConfig, Net>) {
    let store = RedbLogStore::<KvConfig>::open(dir.join("raft.redb")).unwrap();
    let config = Config {
        enable_elect,
        ..Config::default()
    };
    let config = Arc::new(config.validate().unwrap());
    let network = StreamNetworkFactory::new(connector);
    let machine = Slow::default();
    let raft = Raft::new(3, config, network.clone(), store, machine)
        .await
        .unwrap();
    let membership = Membership::new(vec![[1, 2, 3].into()], members(1..=3));
    let entry = Entry {
        log_id: LogId::new(CommittedLeaderId::new(5, 1), 0),
        payload: EntryPayload::Membership(membership),
    };
    hear(&raft, vec![entry]).await;
    (raft, network)
}

// Another leader can be elected while a process stands still, and one that is heard counts more than
// answers that came before.
// req: RFT-004
#[tokio::test(start_paused = true)]
async fn answers_from_before_a_freeze_or_a_leader_count_no_more() {
    for answer in [Answer::YesThenFreeze, Answer::YesAfterLeader] {
        let dir = tempfile::tempdir().unwrap();
        let peers = Peers::new(answer);
        let (raft, network) = node(dir.path(), Net::Peers(peers.clone()), false).await;
        assert!(peers.asks.set(raft.clone()).is_ok());
        tokio::spawn(call_elections(raft.clone(), network, || true, unwatched()));
        let candidate = Vote::new(6, 3);
        let elects = raft.wait(Some(Duration::from_mins(2)));
        let elects = elects.metrics(|m| m.vote == candidate, "an election");
        elects.await.unwrap();
        // Each question has the vote that would follow, and the first round was in vain.
        let asked = peers.asked.lock().unwrap().clone();
        assert!(asked.len() > 2, "{asked:?}");
        assert!(asked.iter().all(|vote| *vote == candidate), "{asked:?}");
    }
}

// req: RFT-004
#[tokio::test(start_paused = true)]
async fn a_node_that_may_not_elect_any_more_leaves_a_round_without_an_election() {
    let dir = tempfile::tempdir().unwrap();
    let peers = Peers::new(Answer::YesThenFreeze);
    let (raft, network) = node(dir.path(), Net::Peers(peers.clone()), false).await;
    let asked = Arc::clone(&peers.asked);
    // The first round is in vain, and the next has begun when it turns false.
    let may_elect = move || asked.lock().unwrap().len() < 3;
    tokio::spawn(call_elections(
        raft.clone(),
        network,
        may_elect,
        unwatched(),
    ));
    sleep(Duration::from_mins(2)).await;
    assert!(peers.asked.lock().unwrap().len() >= 3);
    assert_eq!(raft.metrics().borrow().current_term, 5);
}

// Its leader may need it for its quorum, and openraft sends it no heartbeat meanwhile.
// req: RFT-004
#[tokio::test(start_paused = true)]
async fn a_node_that_installs_a_snapshot_asks_nobody() {
    let dir = tempfile::tempdir().unwrap();
    let peers = Peers::new(Answer::No);
    let (raft, network) = node(dir.path(), Net::Peers(peers.clone()), false).await;
    tokio::spawn(call_elections(raft.clone(), network, || true, unwatched()));
    let mut kv = KvStateMachine::default();
    let entry = Entry {
        log_id: LogId::new(CommittedLeaderId::new(5, 1), 9),
        payload: EntryPayload::Membership(Membership::new(vec![[1, 2, 3].into()], members(1..=3))),
    };
    kv.apply([entry]).await.unwrap();
    let snapshot = kv.build_snapshot().await.unwrap();
    let begun = Instant::now();
    let chunk = Request::Snapshot(InstallSnapshotRequest {
        vote: Vote::new_committed(5, 1),
        meta: snapshot.meta,
        offset: 0,
        data: snapshot.snapshot.into_inner(),
        done: true,
    });
    let asked = async {
        // At its very end a question can come before the leader's next word, which then counts more.
        sleep(INSTALL.checked_sub(TICK).unwrap()).await;
        peers.asked.lock().unwrap().len()
    };
    let (answer, asked) = tokio::join!(respond(&raft, chunk), asked);
    assert!(matches!(answer, Response::Snapshot(Ok(_))), "{answer:?}");
    assert!(begun.elapsed() >= INSTALL);
    assert_eq!(asked, 0);
    sleep(LONGEST_WAIT).await;
    assert!(!peers.asked.lock().unwrap().is_empty());
}

// req: RFT-004
#[tokio::test(start_paused = true)]
async fn a_node_that_is_refused_asks_again_after_another_wait() {
    let dir = tempfile::tempdir().unwrap();
    let peers = Peers::new(Answer::No);
    let (raft, network) = node(dir.path(), Net::Peers(peers.clone()), false).await;
    tokio::spawn(call_elections(raft.clone(), network, || true, unwatched()));
    sleep(Duration::from_mins(1)).await;
    // openraft's default waits are 150 to 300 ms, and it looks each 50 ms. Two are asked at a time.
    let rounds = peers.asked.lock().unwrap().len() / 2;
    assert!((60_000 / 400..60_000 / 150).contains(&rounds), "{rounds}");
    assert_eq!(raft.metrics().borrow().current_term, 5);
}

// Its metrics name the leader until another vote comes, and it asks without one.
// req: RFT-004
#[tokio::test(start_paused = true)]
async fn a_node_tells_which_leader_it_lost_until_it_hears_it_again() {
    let dir = tempfile::tempdir().unwrap();
    let peers = Peers::new(Answer::No);
    let (raft, network) = node(dir.path(), Net::Peers(peers.clone()), false).await;
    let lost = unwatched();
    let mut seen = lost.subscribe();
    tokio::spawn(call_elections(raft.clone(), network, || true, lost));
    for _ in 0..2 {
        // openraft's default: a lease of 300 ms, and a wait of 150 ms at least after it.
        sleep(Duration::from_millis(400)).await;
        assert_eq!(*seen.borrow_and_update(), None);
        sleep(Duration::from_secs(1)).await;
        assert_eq!(
            *seen.borrow_and_update(),
            Some(raft.metrics().borrow().vote)
        );
        assert_eq!(raft.metrics().borrow().current_leader, Some(1));
        hear(&raft, Vec::new()).await;
        sleep(2 * TICK).await;
        assert_eq!(*seen.borrow_and_update(), None);
        hear(&raft, Vec::new()).await;
    }
}

// req: RFT-004
#[tokio::test(start_paused = true)]
async fn it_ends_with_raft_and_at_once_beside_the_timer_of_openraft() {
    let dir = tempfile::tempdir().unwrap();
    let (raft, network) = node(dir.path(), Net::Turmoil, true).await;
    let ended = timeout(
        Duration::from_millis(1),
        call_elections(raft, network, || true, unwatched()),
    )
    .await;
    assert!(ended.is_ok());

    let dir = tempfile::tempdir().unwrap();
    let (raft, network) = node(dir.path(), Net::Turmoil, false).await;
    let runs = tokio::spawn(call_elections(raft.clone(), network, || true, unwatched()));
    sleep(Duration::from_millis(100)).await;
    assert!(!runs.is_finished());
    raft.shutdown().await.unwrap();
    timeout(Duration::from_secs(1), runs)
        .await
        .unwrap()
        .unwrap();
    // A question to it fails.
    let question = Request::PreVote(VoteRequest::new(Vote::new(9, 1), None));
    let answer = respond(&raft, question).await;
    assert!(matches!(answer, Response::PreVote(Err(_))), "{answer:?}");
}
