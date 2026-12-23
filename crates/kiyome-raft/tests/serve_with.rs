//! `serve_with` hands each response to its hook before writing it (ruling: M4d-Q81).

#![allow(clippy::unwrap_used)] // test-only crate

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Waker};

use kiyome_raft::kv::{KvConfig, KvStateMachine};
use kiyome_raft::log_store::RedbLogStore;
use kiyome_raft::network::{
    Envelope, Request, Response, StreamNetworkFactory, TcpConnector, read_frame, serve_with,
    write_frame,
};
use openraft::raft::{AppendEntriesRequest, AppendEntriesResponse};
use openraft::{CommittedLeaderId, Config, Entry, EntryPayload, LogId, Raft, Vote};
use tempfile::TempDir;
use tokio::io::{AsyncRead, ReadBuf};

/// An uninitialized node 3: it never starts an election.
async fn node() -> (TempDir, Raft<KvConfig>) {
    let dir = tempfile::tempdir().unwrap();
    let store = RedbLogStore::<KvConfig>::open(dir.path().join("raft.redb")).unwrap();
    let config = Arc::new(Config::default().validate().unwrap());
    let network = StreamNetworkFactory::new(TcpConnector);
    let raft = Raft::new(3, config, network, store, KvStateMachine::default())
        .await
        .unwrap();
    (dir, raft)
}

/// Leader 1 of term 5 appends the first log entry of node 3.
fn append() -> Envelope<KvConfig> {
    let request = Request::Append(AppendEntriesRequest {
        vote: Vote::new_committed(5, 1),
        prev_log_id: None,
        entries: vec![Entry {
            log_id: LogId::new(CommittedLeaderId::new(5, 1), 0),
            payload: EntryPayload::Blank,
        }],
        leader_commit: None,
    });
    Envelope { target: 3, request }
}

fn accepted(response: &Response<KvConfig>) -> bool {
    matches!(
        response,
        Response::Append(Ok(AppendEntriesResponse::Success))
    )
}

// req: RFT-002
#[tokio::test]
async fn on_reply_sees_an_accepted_append() {
    let (_dir, raft) = node().await;
    let (mut client, peer) = tokio::io::duplex(1 << 16);
    write_frame(&mut client, &append()).await.unwrap();
    let mut seen = None;
    serve_with(&raft, peer, |response| seen = Some(accepted(response)))
        .await
        .unwrap();
    assert_eq!(seen, Some(true));
    assert!(accepted(&read_frame(&mut client).await.unwrap()));
}

// req: RFT-002
#[tokio::test]
async fn on_reply_runs_before_the_response_is_written() {
    let (_dir, raft) = node().await;
    let (mut client, peer) = tokio::io::duplex(1 << 16);
    write_frame(&mut client, &append()).await.unwrap();
    let mut unanswered = None;
    serve_with(&raft, peer, |_| {
        let mut byte = [0];
        let mut cx = Context::from_waker(Waker::noop());
        let read = Pin::new(&mut client).poll_read(&mut cx, &mut ReadBuf::new(&mut byte));
        unanswered = Some(read.is_pending());
    })
    .await
    .unwrap();
    assert_eq!(unanswered, Some(true), "the client has no byte yet");
    assert!(accepted(&read_frame(&mut client).await.unwrap()));
}
