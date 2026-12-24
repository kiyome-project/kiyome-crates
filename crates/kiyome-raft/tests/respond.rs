//! [`respond`] lets a node that receives a snapshot hear its leader (ruling: M4d-Q114).

#![allow(clippy::unwrap_used, clippy::panic)] // test-only crate

use std::collections::BTreeMap;
use std::sync::Arc;

use kiyome_raft::kv::{KvConfig, KvStateMachine};
use kiyome_raft::log_store::RedbLogStore;
use kiyome_raft::network::{
    Envelope, Request, Response, StreamNetworkFactory, TcpConnector, serve, write_frame,
};
use kiyome_raft::respond;
use openraft::raft::{AppendEntriesRequest, InstallSnapshotRequest};
use openraft::storage::SnapshotMeta;
use openraft::{
    BasicNode, CommittedLeaderId, Config, Entry, EntryPayload, LogId, Membership, Raft,
    RaftMetrics, ServerState, Vote,
};
use tempfile::TempDir;

type Metrics = RaftMetrics<u64, BasicNode>;

/// Node 3 without a clock, so only requests change it. Its log holds `membership` at index 0, if
/// any, applied, and a blank entry of term 5 that is not committed.
async fn node(
    membership: Option<Membership<u64, BasicNode>>,
) -> (TempDir, Raft<KvConfig>, KvStateMachine) {
    let dir = tempfile::tempdir().unwrap();
    let store = RedbLogStore::<KvConfig>::open(dir.path().join("raft.redb")).unwrap();
    let config = Config {
        enable_tick: false,
        ..Config::default()
    };
    let config = Arc::new(config.validate().unwrap());
    let network = StreamNetworkFactory::new(TcpConnector);
    let machine = KvStateMachine::default();
    let raft = Raft::new(3, config, network, store, machine.clone())
        .await
        .unwrap();
    if let Some(membership) = membership {
        let log_id = |index| LogId::new(CommittedLeaderId::new(5, 1), index);
        let payloads = [EntryPayload::Membership(membership), EntryPayload::Blank];
        let request = Request::Append(AppendEntriesRequest {
            vote: Vote::new_committed(5, 1),
            prev_log_id: None,
            entries: (0..)
                .zip(payloads)
                .map(|(i, payload)| Entry {
                    log_id: log_id(i),
                    payload,
                })
                .collect(),
            leader_commit: Some(log_id(0)),
        });
        let response = respond(&raft, request).await;
        assert!(matches!(response, Response::Append(Ok(_))), "{response:?}");
        raft.wait(None).applied_index(Some(0), "").await.unwrap();
    }
    (dir, raft, machine)
}

/// A chunk of the snapshot "s" from the leader with `vote`.
fn chunk(vote: Vote<u64>, offset: u64, done: bool) -> Request<KvConfig> {
    Request::Snapshot(InstallSnapshotRequest {
        vote,
        meta: SnapshotMeta {
            last_log_id: Some(LogId::new(CommittedLeaderId::new(5, 1), 9)),
            snapshot_id: "s".to_owned(),
            ..SnapshotMeta::default()
        },
        offset,
        data: vec![0; 4],
        done,
    })
}

/// The vote that answers `request`.
async fn answer(raft: &Raft<KvConfig>, request: Request<KvConfig>) -> Vote<u64> {
    match respond(raft, request).await {
        Response::Snapshot(Ok(response)) => response.vote,
        other => panic!("{other:?}"),
    }
}

/// The metrics once Raft has handled what came before.
async fn metrics(raft: &Raft<KvConfig>) -> Metrics {
    raft.with_raft_state(|_| ()).await.unwrap();
    raft.metrics().borrow().clone()
}

// req: RFT-002
#[tokio::test]
async fn a_chunk_changes_the_vote_and_nothing_else() {
    let nodes = || BTreeMap::from([1, 2, 3].map(|id| (id, BasicNode::default())));
    let voter = Membership::new(vec![[1, 2, 3].into()], nodes());
    let learner = Membership::new(vec![[1, 2].into()], nodes());
    for (membership, state) in [
        (None, ServerState::Learner),
        (Some(learner), ServerState::Learner),
        (Some(voter), ServerState::Follower),
    ] {
        let (_dir, raft, machine) = node(membership).await;
        let before = metrics(&raft).await;
        assert_eq!(before.state, state);
        // The leader of a later term, as in the first chunk after an election.
        let vote = Vote::new_committed(6, 2);
        assert_eq!(answer(&raft, chunk(vote, 0, false)).await, vote);
        let taken = Metrics {
            current_term: 6,
            vote,
            current_leader: Some(2),
            ..before
        };
        assert_eq!(metrics(&raft).await, taken);
        assert_eq!(answer(&raft, chunk(vote, 4, false)).await, vote);
        assert_eq!(metrics(&raft).await, taken);
        assert!(machine.data().is_empty());
    }
}

// req: RFT-002
#[tokio::test]
async fn chunks_of_a_replaced_leader_are_refused() {
    let voter = Membership::new(vec![[1, 2, 3].into()], None);
    let (_dir, raft, machine) = node(Some(voter)).await;
    let before = metrics(&raft).await;
    let applied = machine.last_applied();
    for (offset, done) in [(0, false), (4, true), (0, true)] {
        let old = chunk(Vote::new_committed(4, 2), offset, done);
        assert_eq!(answer(&raft, old).await, Vote::new_committed(5, 1));
    }
    assert_eq!(metrics(&raft).await, before);
    assert_eq!(machine.last_applied(), applied);
}

// req: RFT-002
#[tokio::test]
async fn a_served_chunk_is_a_heartbeat_too() {
    let (_dir, raft, _machine) = node(None).await;
    let (mut client, peer) = tokio::io::duplex(1 << 16);
    let vote = Vote::new_committed(6, 2);
    let request = chunk(vote, 0, false);
    let envelope = Envelope { target: 3, request };
    write_frame(&mut client, &envelope).await.unwrap();
    serve(&raft, peer).await.unwrap();
    assert_eq!(metrics(&raft).await.vote, vote);
}
