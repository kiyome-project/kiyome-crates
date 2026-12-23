//! Raft frames name their target node, and `serve` refuses a frame for another node
//! (ruling: M4d-Q70).

#![allow(clippy::unwrap_used, clippy::panic)] // test-only crate

use std::io;
use std::sync::Arc;

use kiyome_raft::kv::{KvConfig, KvStateMachine};
use kiyome_raft::log_store::RedbLogStore;
use kiyome_raft::network::{
    Envelope, Request, Response, StreamNetworkFactory, TcpConnector, read_frame, serve, write_frame,
};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, VoteRequest,
};
use openraft::storage::SnapshotMeta;
use openraft::{CommittedLeaderId, Config, Entry, EntryPayload, LogId, Raft, Vote};
use tempfile::TempDir;
use tokio::io::AsyncReadExt;

/// The id of the node under test.
const ME: u64 = 3;

/// An uninitialized node `ME`: it never starts an election, so only frames change its vote.
async fn node() -> (TempDir, Raft<KvConfig>) {
    let dir = tempfile::tempdir().unwrap();
    let store = RedbLogStore::<KvConfig>::open(dir.path().join("raft.redb")).unwrap();
    let config = Arc::new(Config::default().validate().unwrap());
    let network = StreamNetworkFactory::new(TcpConnector);
    let raft = Raft::new(ME, config, network, store, KvStateMachine::default())
        .await
        .unwrap();
    (dir, raft)
}

/// Sends `request` addressed to `target` through `serve`: its result and the bytes it answered.
async fn exchange(
    raft: &Raft<KvConfig>,
    target: u64,
    request: Request<KvConfig>,
) -> (io::Result<()>, Vec<u8>) {
    let (mut client, peer) = tokio::io::duplex(1 << 16);
    write_frame(&mut client, &Envelope { target, request })
        .await
        .unwrap();
    let served = serve(raft, peer).await;
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await.unwrap();
    (served, reply)
}

/// Like [`exchange`] for a served frame: the response.
async fn answered(raft: &Raft<KvConfig>, request: Request<KvConfig>) -> Response<KvConfig> {
    let (served, reply) = exchange(raft, ME, request).await;
    served.unwrap();
    read_frame(&mut reply.as_slice()).await.unwrap()
}

fn assert_refused((served, reply): (io::Result<()>, Vec<u8>)) {
    let err = served.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
    assert!(reply.is_empty(), "{reply:?}");
}

fn vote_from(candidate: u64) -> Request<KvConfig> {
    Request::Vote(VoteRequest::new(Vote::new(5, candidate), None))
}

fn log_id(index: u64) -> LogId<u64> {
    LogId::new(CommittedLeaderId::new(5, 1), index)
}

/// Leader 1 of term 5 appends blank entries at `entries` after `prev` (logs start at 0).
fn append(prev: Option<u64>, entries: &[u64]) -> Request<KvConfig> {
    Request::Append(AppendEntriesRequest {
        vote: Vote::new_committed(5, 1),
        prev_log_id: prev.map(log_id),
        entries: entries
            .iter()
            .map(|&i| Entry {
                log_id: log_id(i),
                payload: EntryPayload::Blank,
            })
            .collect(),
        leader_commit: None,
    })
}

fn granted(response: Response<KvConfig>) -> bool {
    match response {
        Response::Vote(Ok(resp)) => resp.vote_granted,
        other => panic!("{other:?}"),
    }
}

// req: RFT-002
#[tokio::test]
async fn frame_for_another_node_is_refused() {
    let (_dir, raft) = node().await;
    assert_refused(exchange(&raft, 2, vote_from(1)).await);
    assert_eq!(raft.metrics().borrow().vote, Vote::default());
    // Had node 3 voted for 1 in term 5, it could not vote for 2 in that term.
    assert!(granted(answered(&raft, vote_from(2)).await));
}

// req: RFT-002
#[tokio::test]
async fn append_for_another_node_is_refused() {
    let (_dir, raft) = node().await;
    assert_refused(exchange(&raft, 2, append(None, &[0])).await);
    assert_eq!(raft.metrics().borrow().last_log_index, None);
    // Entry 0 is absent: an append after it conflicts.
    match answered(&raft, append(Some(0), &[])).await {
        Response::Append(Ok(resp)) => assert_eq!(resp, AppendEntriesResponse::Conflict),
        other => panic!("{other:?}"),
    }
}

// req: RFT-002
#[tokio::test]
async fn frames_for_this_node_are_served() {
    let (_dir, raft) = node().await;
    assert!(granted(answered(&raft, vote_from(1)).await));
    match answered(&raft, append(None, &[0])).await {
        Response::Append(Ok(resp)) => assert_eq!(resp, AppendEntriesResponse::Success),
        other => panic!("{other:?}"),
    }
    // A chunk from an older term is answered with the current vote, not installed.
    let stale = Request::Snapshot(InstallSnapshotRequest {
        vote: Vote::new_committed(1, 1),
        meta: SnapshotMeta::default(),
        offset: 0,
        data: vec![],
        done: true,
    });
    match answered(&raft, stale).await {
        Response::Snapshot(Ok(resp)) => assert_eq!(resp.vote, Vote::new_committed(5, 1)),
        other => panic!("{other:?}"),
    }
}
