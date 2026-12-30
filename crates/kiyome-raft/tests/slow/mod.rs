//! A state machine whose installs take long.

#![allow(clippy::result_large_err, clippy::unused_async_trait_impl)] // openraft's traits

use std::io::Cursor;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use kiyome_raft::kv::{KvConfig, KvResponse, KvStateMachine};
use openraft::storage::{RaftStateMachine, Snapshot, SnapshotMeta};
use openraft::{
    AnyError, BasicNode, Entry, LogId, OptionalSend, StorageError, StorageIOError, StoredMembership,
};
use tokio::time::sleep;

/// Longer than the longest election wait, 600 ms at openraft's default timers.
pub const INSTALL: Duration = Duration::from_secs(3);

/// A key-value machine whose installs take [`INSTALL`].
#[derive(Clone, Default)]
pub struct Slow {
    pub kv: KvStateMachine,
    pub fails: bool,
    /// How many installs have begun.
    pub installs: Arc<AtomicUsize>,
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
