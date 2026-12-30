//! Elections with a question before (pre-vote; Ongaro's Raft dissertation, §9.6).
//!
//! openraft's own timer raises the term when it is over, and a higher term deposes a leader. A
//! voter that was frozen, cut off or removed meanwhile so ends the term of a leader that has its
//! quorum. [`elections`] replaces that timer: a node whose time is over first asks the other voters
//! whether they would vote for it, and calls an election only when a majority says yes. The question
//! and the answers change nothing at any node.
//!
//! # Switching a product to it
//!
//! It is an option, and needs the feature `pre-vote` of this crate. Without that the crate has neither
//! [`elections`] nor its messages. With it a product that does not call [`elections`] and leaves
//! [`Config::enable_elect`] on elects as before and sends nothing new, but it answers. One that wants
//! more:
//!
//! - sets [`Config::enable_elect`] to `false` and runs [`elections`] from the start of Raft to its
//!   end. With one but not the other a node would elect by two timers, or never: [`elections`] ends
//!   at once when the switch is on, and a server whose [`elections`] ended while Raft runs must stop,
//!   as at a Raft error.
//! - holds elections back with `may_elect`: `Raft::runtime_config().tick(false)` no longer does.
//!
//! A server built without the feature, or with a version before 0.20, closes the connection on the
//! question, which counts as a no. So **first bring all servers of a cluster to a build with the
//! feature, which answers** ([`respond`] and [`serve`](crate::network::serve) do), **then switch**.
//! While fewer than a majority answer, a cluster that loses its leader gets no new one. The log names
//! each voter that did not answer, at WARN. A server that is not switched yet can still depose a leader,
//! so switch all of them.
//!
//! # A leader without a quorum
//!
//! openraft lets it lead on: its heartbeats renew the leases of the voters that they reach, and those
//! refuse their votes to every other. With [`elections`] it steps down when no quorum has answered
//! it for three times [`Config::election_timeout_max`]. It takes back its place only by an election,
//! after the same question. A single voter never steps down, and neither does a leader while a node
//! installs its snapshot: until the end of a long install that node answers nothing, and it can be
//! the one that makes the quorum. A node that has got a part of the snapshot and answers none for
//! **ten minutes** hangs, so it counts no longer. A server whose installs take longer than that
//! can lose its leader when the leader has no quorum without it. One that crashes in each install and
//! starts again never reaches the ten minutes, so it keeps such a leader for as long as that goes on.
//!
//! This does not cure slow links. Where every leader loses its quorum again and again, the cluster
//! changes its leader every three such timeouts or more, instead of keeping one that nobody can use.
//!
//! # A leader that is gone
//!
//! With openraft's timer a node forgets its leader when it calls an election, since that takes a vote
//! of its own. A node that only asks keeps its vote, so `RaftMetrics::current_leader` names the old
//! leader for as long as no majority says yes. [`elections`] tells by `lost` which vote that is: while
//! it is that of the metrics, the node has no leader, and a product must not show or call one.
//!
//! `Raft::trigger().elect()` and `Raft::initialize` call an election without the question, as before.
//!
//! [`respond`]: crate::respond

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use openraft::error::Fatal;
use openraft::raft::VoteRequest;
use openraft::{
    AsyncRuntime, BasicNode, Config, EffectiveMembership, Instant as _, LogId, NodeId, Raft,
    RaftNetworkFactory, RaftTypeConfig, ServerState, Vote,
};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::network::{Connector, Response, StreamNetworkFactory};

type InstantOf<C> = <<C as RaftTypeConfig>::AsyncRuntime as AsyncRuntime>::Instant;
type LogIdOf<C> = Option<LogId<<C as RaftTypeConfig>::NodeId>>;

/// What openraft's election timer looks at, and what its metrics tell.
struct Seen<C: RaftTypeConfig> {
    vote: Vote<C::NodeId>,
    /// When the node last took a vote or heard its leader; a leader: when it was elected.
    heard: Option<InstantOf<C>>,
    state: ServerState,
    members: Arc<EffectiveMembership<C::NodeId, C::Node>>,
    /// The last membership that is committed: the same, unless a change of it is under way.
    committed: Arc<EffectiveMembership<C::NodeId, C::Node>>,
    snapshot: LogIdOf<C>,
    applied: LogIdOf<C>,
    last_log: LogIdOf<C>,
    /// A leader's: how long ago a quorum answered it, itself included.
    answered: Option<Duration>,
}

impl<C: RaftTypeConfig> Seen<C> {
    /// `None` once Raft stopped.
    ///
    /// Nothing in it is from before the call: a Raft that hangs, or a process that was frozen, has
    /// old metrics.
    async fn now(raft: &Raft<C>) -> Option<Self> {
        let mut metrics = raft.metrics();
        metrics.borrow_and_update();
        let state = raft.with_raft_state(|state| Self {
            vote: state.vote_ref().clone(),
            heard: state.vote_last_modified(),
            state: state.server_state,
            members: Arc::clone(state.membership_state.effective()),
            committed: Arc::clone(state.membership_state.committed()),
            snapshot: state.snapshot_meta.last_log_id.clone(),
            applied: None,
            last_log: None,
            answered: None,
        });
        let mut seen = state.await.ok()?;
        // openraft publishes them after each round of its queue, these last.
        metrics.changed().await.ok()?;
        let metrics = metrics.borrow();
        seen.applied.clone_from(&metrics.last_applied);
        seen.answered = metrics.millis_since_quorum_ack.map(Duration::from_millis);
        seen.last_log
            .clone_from(&raft.data_metrics().borrow().last_log);
        Some(seen)
    }

    /// Whether the lease of the node's leader is over, or its own since its election, and `wait`
    /// after it.
    fn is_over(&self, config: &Config, wait: Duration) -> bool {
        let lease = if self.vote.is_committed() {
            lease(config)
        } else {
            Duration::ZERO
        };
        self.heard
            .is_none_or(|heard| heard.elapsed() > lease + wait)
    }

    fn is_quorum(&self, yes: &BTreeSet<C::NodeId>) -> bool {
        is_quorum(self.members.membership().get_joint_config(), yes)
    }
}

/// Whether `yes` is a majority, in both halves of a joint membership.
fn is_quorum<N: NodeId>(halves: &[BTreeSet<N>], yes: &BTreeSet<N>) -> bool {
    halves
        .iter()
        .all(|half| half.intersection(yes).count() * 2 > half.len())
}

/// How long a leader that was heard is safe from other candidates: openraft's rule.
fn lease(config: &Config) -> Duration {
    Duration::from_millis(config.election_timeout_max)
}

/// Whether this node would vote for the sender of `question`. Changes nothing.
///
/// Yes whenever the vote itself would be granted, apart from its term. Beyond that only a leader
/// with a quorum says no. So neither terms nor memberships are compared: a voter with a higher term
/// and a shorter log would else refuse the only one that can win, for good, and one that does not
/// know yet that it is a voter would be missing in the majority.
pub(crate) async fn answer<C: RaftTypeConfig>(
    raft: &Raft<C>,
    question: &VoteRequest<C::NodeId>,
) -> Response<C> {
    let Some(seen) = Seen::now(raft).await else {
        return Response::PreVote(Err(Fatal::Stopped));
    };
    let lease = lease(raft.config());
    let hears_leader = seen.vote.is_committed() && !seen.is_over(raft.config(), Duration::ZERO);
    let has_quorum = seen.answered.is_some_and(|ago| ago <= lease);
    Response::PreVote(Ok(!hears_leader
        && !has_quorum
        && question.last_log_id >= seen.last_log))
}

/// The vote with which the leader of `vote`, one of several `nodes`, steps down: the least one, of
/// another node, that is above its own. `nodes` are all that can lead, so also one whose removal is
/// not committed yet: the others may not know of that.
///
/// The node keeps it, so it must not be above that of a leader elected meanwhile, which would then
/// step down in turn. openraft orders votes by term and node ID, so each such leader has the same
/// term and a higher ID, or a higher term, and thus a vote no less than this one.
fn resignation<N: NodeId>(vote: &Vote<N>, nodes: &BTreeSet<N>) -> Vote<N> {
    let term = vote.leader_id().term;
    // The set is in order.
    let above = nodes.iter().find(|id| **id > vote.leader_id().node_id);
    above.map_or_else(
        || Vote::new(term + 1, nodes.first().cloned().unwrap_or_default()),
        |id| Vote::new(term, id.clone()),
    )
}

/// Calls the elections of the node in place of openraft's timer: after the same waits, but only when
/// a majority of the voters would vote for it. A leader without a quorum steps down. See the
/// [module](self) for what else a product must do.
///
/// `factory` is a clone of Raft's own. While `may_elect` is false the node calls no election and does
/// not step down, but it goes on to answer and to vote: for a server that leaves or hands its
/// leadership over. It calls none either while it installs a snapshot, however long that takes.
///
/// `lost` gets the vote of the node's leader once the node has waited for it as long as before an
/// election, and `None` when it hears that leader again, up to a heartbeat interval later. The
/// metrics of Raft are published after each change of it.
///
/// It ends when Raft does, and at once with [`Config::enable_elect`] on.
pub async fn elections<C, K>(
    raft: Raft<C>,
    factory: StreamNetworkFactory<C, K>,
    may_elect: impl Fn() -> bool,
    lost: watch::Sender<Option<Vote<C::NodeId>>>,
) where
    C: RaftTypeConfig<Node = BasicNode>,
    K: Connector,
{
    if raft.config().enable_elect {
        tracing::error!("openraft's own election timer is on: `elections` does not run beside it");
        return;
    }
    run(&raft, factory, may_elect, lost).await;
}

/// [`elections`]: `None` once Raft stopped.
async fn run<C, K>(
    raft: &Raft<C>,
    mut factory: StreamNetworkFactory<C, K>,
    may_elect: impl Fn() -> bool,
    lost: watch::Sender<Option<Vote<C::NodeId>>>,
) -> Option<Infallible>
where
    C: RaftTypeConfig<Node = BasicNode>,
    K: Connector,
{
    let config = raft.config();
    let me = raft.metrics().borrow().id.clone();
    let draw = || Duration::from_millis(config.new_rand_election_timeout::<C::AsyncRuntime>());
    let mut wait = draw();
    let mut asked: Option<InstantOf<C>> = None;
    // The voters that did not answer since the node last had a leader: the log names each once.
    let mut silent = BTreeSet::new();
    let first = Seen::now(raft).await?;
    // When a quorum last answered this leader, or it had a reason not to count.
    let mut supported = InstantOf::<C>::now();
    let mut looked = supported;
    loop {
        C::AsyncRuntime::sleep(Duration::from_millis(config.heartbeat_interval)).await;
        let seen = Seen::now(raft).await?;
        let voters: BTreeSet<_> = seen.members.voter_ids().collect();

        // No voter could answer during a freeze, so that time does not count.
        let gap = looked.elapsed();
        if gap > lease(config) {
            supported += gap;
        }
        looked = InstantOf::<C>::now();
        // openraft sends no heartbeat to a node that takes a snapshot.
        let sends_snapshot = factory.sent_snapshot();
        if seen.state != ServerState::Leader || !may_elect() || sends_snapshot {
            supported = looked;
        } else {
            let answered = seen.answered.map(|ago| looked - ago);
            supported = answered.map_or(supported, |at| at.max(supported));
        }
        if seen.state == ServerState::Leader {
            silent.clear();
            if voters.len() > 1 && supported.elapsed() > 3 * lease(config) {
                let nodes = seen.members.nodes().chain(seen.committed.nodes());
                let nodes = nodes.map(|(id, _)| id.clone()).collect();
                let vote = resignation(&seen.vote, &nodes);
                tracing::info!(%vote, "no quorum has answered this leader for long: it steps down");
                // Refused if it has appended an entry since: the next look tries again.
                let _ = raft.vote(VoteRequest::new(vote, seen.last_log)).await;
            }
            continue;
        }

        if seen.vote.is_committed() && !seen.is_over(config, Duration::ZERO) {
            silent.clear();
            lost.send_replace(None);
            continue;
        }
        // openraft names the snapshot as soon as its install begins. One that it named at its start
        // is no install.
        let installs = seen.snapshot > seen.applied && seen.snapshot != first.snapshot;
        if !voters.contains(&me) || !may_elect() || installs {
            continue;
        }
        let due = if voters.len() == 1 {
            seen.state != ServerState::Candidate
        } else {
            asked.is_none_or(|asked| asked.elapsed() > wait) && seen.is_over(config, wait)
        };
        if !due {
            continue;
        }
        lost.send_replace(Some(seen.vote.clone()));
        let round = InstantOf::<C>::now();
        asked = Some(round);
        wait = draw();
        // Shorter than any wait: a round is over before the next.
        let limit = Duration::from_millis(config.election_timeout_min);
        if !ask(&seen, &me, &mut factory, limit, &mut silent).await || round.elapsed() > limit {
            continue;
        }
        // A leader heard, or a vote given, since the question starts the wait anew.
        let now = Seen::now(raft).await?;
        if now.vote == seen.vote && now.heard == seen.heard && may_elect() {
            raft.trigger().elect().await.ok()?;
        }
    }
}

/// Whether a majority, `me` included, would vote for `me`. Waits for no more answers than that takes.
async fn ask<C, K>(
    seen: &Seen<C>,
    me: &C::NodeId,
    factory: &mut StreamNetworkFactory<C, K>,
    limit: Duration,
    silent: &mut BTreeSet<C::NodeId>,
) -> bool
where
    C: RaftTypeConfig<Node = BasicNode>,
    K: Connector,
{
    // The vote request that would follow: its receiver checks who sends it.
    let vote = Vote::new(seen.vote.leader_id().term + 1, me.clone());
    let question = VoteRequest::new(vote, seen.last_log.clone());
    let mut answers = JoinSet::new();
    let voters: BTreeSet<_> = seen.members.voter_ids().filter(|id| id != me).collect();
    for (voter, node) in seen.members.nodes() {
        if !voters.contains(voter) {
            continue;
        }
        let voter = voter.clone();
        let mut client = factory.new_client(voter.clone(), node).await;
        let question = question.clone();
        answers.spawn(async move { (voter, client.pre_vote(question, limit).await) });
    }
    let mut yes = BTreeSet::from([me.clone()]);
    while !seen.is_quorum(&yes) {
        let Some(answer) = answers.join_next().await else {
            return false;
        };
        match answer {
            Ok((voter, Ok(true))) => {
                yes.insert(voter);
            }
            Ok((voter, Err(error))) => warn_once(silent, voter, &error),
            Ok((_, Ok(false))) | Err(_) => {}
        }
    }
    true
}

fn warn_once<N: NodeId>(silent: &mut BTreeSet<N>, voter: N, error: &io::Error) {
    if silent.contains(&voter) {
        return;
    }
    tracing::warn!(
        %voter,
        // Quoted: it can be the peer's text.
        error = ?error.to_string(),
        "this server has no leader, and a voter did not say whether it would vote for it: that counts as no"
    );
    silent.insert(voter);
}

#[cfg(test)]
mod tests {
    use super::*;

    // req: RFT-004
    #[test]
    fn a_majority_is_more_than_half_of_each_half() {
        let ids = |ids: std::ops::RangeInclusive<u64>| ids.collect::<BTreeSet<_>>();
        for (voters, needed) in [(1, 1), (2, 2), (3, 2), (4, 3), (5, 3), (7, 4)] {
            let voters = [ids(1..=voters)];
            assert!(is_quorum(&voters, &ids(1..=needed)), "{voters:?}");
            assert!(!is_quorum(&voters, &ids(2..=needed)), "{voters:?}");
        }
        let joint = [ids(1..=3), ids(3..=5)];
        assert!(!is_quorum(&joint, &ids(1..=3)));
        assert!(is_quorum(&joint, &ids(2..=4)));
    }

    // req: RFT-004
    #[test]
    fn a_leader_steps_down_below_every_leader_that_can_follow_it() {
        const TERM: u64 = 5;
        for nodes in [vec![1, 2], vec![1, 2, 3], vec![2, 4, 7, 9]].map(BTreeSet::from_iter) {
            for old in &nodes {
                let vote = Vote::new_committed(TERM, *old);
                let down = resignation(&vote, &nodes);
                assert!(down > vote, "{down}");
                assert_ne!(down.leader_id().node_id, *old);
                for new in nodes.iter().filter(|new| *new != old) {
                    for term in TERM..=TERM + 2 {
                        let elected = Vote::new_committed(term, *new);
                        // It needed the vote of one that had voted for the old leader.
                        if elected > vote {
                            assert!(elected >= down, "{elected} after {vote}: {down}");
                        }
                    }
                }
            }
        }
    }
}
