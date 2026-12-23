//! Raft frames name their target node, and `serve` refuses a frame for another node
//! (ruling: M4d-Q70) or one without the envelope tag (ruling: M4d-Q74).

#![allow(clippy::unwrap_used, clippy::panic)] // test-only crate

use std::io;
use std::sync::Arc;

use kiyome_raft::kv::{KvConfig, KvStateMachine};
use kiyome_raft::log_store::RedbLogStore;
use kiyome_raft::network::{
    ENVELOPE_TAG, Envelope, Request, Response, StreamNetworkFactory, TcpConnector, check_target,
    read_frame, serve, serve_with, write_frame,
};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, VoteRequest,
};
use openraft::storage::SnapshotMeta;
use openraft::{CommittedLeaderId, Config, Entry, EntryPayload, LogId, Raft, Vote};
use serde::Serialize;
use tempfile::TempDir;
use tokio::io::AsyncReadExt;

/// The id of the node under test.
const ME: u64 = 3;

/// An uninitialized node `ME`: it never starts an election, so only frames change its vote.
async fn node() -> (TempDir, Raft<KvConfig>) {
    node_with(ME).await
}

/// [`node`] with id `id`.
async fn node_with(id: u64) -> (TempDir, Raft<KvConfig>) {
    let dir = tempfile::tempdir().unwrap();
    let store = RedbLogStore::<KvConfig>::open(dir.path().join("raft.redb")).unwrap();
    let config = Arc::new(Config::default().validate().unwrap());
    let network = StreamNetworkFactory::new(TcpConnector);
    let raft = Raft::new(id, config, network, store, KvStateMachine::default())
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
    exchange_frame(raft, &Envelope { target, request }).await
}

/// Sends `frame` through `serve`: its result and the bytes it answered.
async fn exchange_frame(
    raft: &Raft<KvConfig>,
    frame: &impl Serialize,
) -> (io::Result<()>, Vec<u8>) {
    let (mut client, peer) = tokio::io::duplex(1 << 16);
    write_frame(&mut client, frame).await.unwrap();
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
    match answered(&raft, snapshot(Vote::new_committed(1, 1))).await {
        Response::Snapshot(Ok(resp)) => assert_eq!(resp.vote, Vote::new_committed(5, 1)),
        other => panic!("{other:?}"),
    }
}

fn snapshot(vote: Vote<u64>) -> Request<KvConfig> {
    Request::Snapshot(InstallSnapshotRequest {
        vote,
        meta: SnapshotMeta::default(),
        offset: 0,
        data: vec![],
        done: true,
    })
}

// req: RFT-002
#[tokio::test]
async fn snapshot_for_another_node_is_refused() {
    let (_dir, raft) = node().await;
    assert_refused(exchange(&raft, 2, snapshot(Vote::new_committed(5, 1))).await);
    assert_eq!(raft.metrics().borrow().vote, Vote::default());
    // Had node 3 taken leader 1's term-5 vote from the chunk, it could not vote for 2 in term 5.
    assert!(granted(answered(&raft, vote_from(2)).await));
}

/// The envelope before M4d-Q74: target and request, untagged.
#[derive(serde::Deserialize)]
struct Untagged {
    target: u64,
    request: Request<KvConfig>,
}

// req: RFT-002
#[tokio::test]
async fn bare_v0_9_frame_is_refused() {
    let vote = |v, last| Request::<KvConfig>::Vote(VoteRequest::new(v, last));
    let log = |term, node, index| Some(LogId::new(CommittedLeaderId::new(term, node), index));
    // Untagged, this one decoded exactly: as a committed AppendEntries for node 1.
    let exact = vote(Vote::new(0, 1), log(0, 0, 0));
    let payload = postcard::to_stdvec(&exact).unwrap();
    let (untagged, rest) = postcard::take_from_bytes::<Untagged>(&payload).unwrap();
    assert_eq!((untagged.target, rest.len()), (1, 0));
    assert!(matches!(untagged.request, Request::Append(_)));
    // Untagged, this one's prefix decoded as a frame for node 1, with bytes left over.
    let prefix = vote(Vote::new(1, 1), log(0, 7, 9));
    // The term-1 vote without a last log id (M4d-Q74).
    let short = vote(Vote::new(1, 1), None);

    let (_dir, raft) = node_with(1).await;
    for bare in [exact, prefix, short] {
        assert_ne!(postcard::to_stdvec(&bare).unwrap()[0], ENVELOPE_TAG);
        assert_refused(exchange_frame(&raft, &bare).await);
    }
    assert_eq!(raft.metrics().borrow().vote, Vote::default());
    assert_eq!(raft.metrics().borrow().last_log_index, None);
}

// req: RFT-002
#[test]
fn envelope_frames_start_with_the_tag() {
    let envelope = Envelope::<KvConfig> {
        target: ME,
        request: vote_from(1),
    };
    let mut payload = postcard::to_stdvec(&envelope).unwrap();
    assert_eq!(payload[0], ENVELOPE_TAG);
    let decoded: Envelope<KvConfig> = postcard::from_bytes(&payload).unwrap();
    assert_eq!(decoded.target, ME);
    // Any other first byte is refused.
    payload[0] = ENVELOPE_TAG + 1;
    assert!(postcard::from_bytes::<Envelope<KvConfig>>(&payload).is_err());
}

/// Sends `request` addressed to `target` through [`serve_with`]: its result, the bytes it
/// answered and the responses `on_reply` saw.
async fn exchange_with(
    raft: &Raft<KvConfig>,
    target: u64,
    request: Request<KvConfig>,
) -> ((io::Result<()>, Vec<u8>), Vec<Response<KvConfig>>) {
    let (mut client, peer) = tokio::io::duplex(1 << 16);
    write_frame(&mut client, &Envelope { target, request })
        .await
        .unwrap();
    let mut seen = Vec::new();
    let served = serve_with(raft, peer, |response: &Response<KvConfig>| {
        // Round trip through the wire format: `Response` is not `Clone`.
        seen.push(postcard::from_bytes(&postcard::to_stdvec(response).unwrap()).unwrap());
    })
    .await;
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await.unwrap();
    ((served, reply), seen)
}

// req: RFT-002
#[tokio::test]
async fn on_reply_sees_an_accepted_append() {
    let (_dir, raft) = node().await;
    let ((served, reply), seen) = exchange_with(&raft, ME, append(None, &[0])).await;
    served.unwrap();
    assert!(
        matches!(
            seen.as_slice(),
            [Response::Append(Ok(AppendEntriesResponse::Success))]
        ),
        "{seen:?}"
    );
    // The response written is the one `on_reply` saw.
    let written: Response<KvConfig> = read_frame(&mut reply.as_slice()).await.unwrap();
    assert_eq!(format!("{written:?}"), format!("{:?}", seen[0]));
}

// req: RFT-002
#[tokio::test]
async fn on_reply_is_not_called_for_a_refused_frame() {
    let (_dir, raft) = node().await;
    for request in [
        vote_from(1),
        append(None, &[0]),
        snapshot(Vote::new_committed(5, 1)),
    ] {
        let (exchanged, seen) = exchange_with(&raft, 2, request).await;
        assert_refused(exchanged);
        assert!(seen.is_empty(), "{seen:?}");
    }
}

// req: RFT-002
#[test]
fn check_target_accepts_this_node_and_refuses_another() {
    let envelope = Envelope::<KvConfig> {
        target: ME,
        request: vote_from(1),
    };
    check_target(&envelope, &ME).unwrap();
    let err = check_target(&envelope, &2).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert_eq!(err.to_string(), "frame for another node");
}
