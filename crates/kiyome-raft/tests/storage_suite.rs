//! openraft's storage conformance suite against the redb log store (RFT-003).

#![allow(clippy::unwrap_used, clippy::unused_async_trait_impl)] // test-only crate

use kiyome_raft::kv::{KvConfig, KvStateMachine};
use kiyome_raft::log_store::RedbLogStore;
use openraft::StorageError;
use openraft::testing::{StoreBuilder, Suite};
use tempfile::TempDir;

struct RedbBuilder;

impl StoreBuilder<KvConfig, RedbLogStore<KvConfig>, KvStateMachine, TempDir> for RedbBuilder {
    async fn build(
        &self,
    ) -> Result<(TempDir, RedbLogStore<KvConfig>, KvStateMachine), StorageError<u64>> {
        let dir = tempfile::tempdir().unwrap();
        let store = RedbLogStore::open(dir.path().join("raft.redb")).unwrap();
        Ok((dir, store, KvStateMachine::default()))
    }
}

// req: RFT-003
#[test]
fn redb_log_store_passes_openraft_suite() {
    Suite::test_all(RedbBuilder).unwrap();
}
