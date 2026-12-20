//! Durable Raft log, vote and commit pointer on redb (RFT-003, ADR-0003).
//!
//! Every write is one redb transaction committed with immediate durability, so
//! when a method returns (or the flush callback fires) the data is on disk.

use std::fmt::Debug;
use std::marker::PhantomData;
use std::ops::RangeBounds;
use std::path::Path;
use std::sync::Arc;

use openraft::storage::{LogFlushed, LogState, RaftLogReader, RaftLogStorage};
use openraft::{
    AnyError, LogId, OptionalSend, RaftLogId, RaftTypeConfig, StorageError, StorageIOError, Vote,
};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::Serialize;
use serde::de::DeserializeOwned;

const LOGS: TableDefinition<u64, &[u8]> = TableDefinition::new("raft_logs");
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("raft_meta");

const KEY_VOTE: &str = "vote";
const KEY_COMMITTED: &str = "committed";
const KEY_PURGED: &str = "last_purged";

/// Errors of the log store before they are mapped to openraft's [`StorageError`].
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The database failed.
    #[error("redb: {0}")]
    Db(#[from] redb::Error),
    /// A stored value could not be (de)serialised.
    #[error("codec: {0}")]
    Codec(#[from] postcard::Error),
}

macro_rules! from_redb {
    ($($t:ty),*) => {$(
        impl From<$t> for StoreError {
            fn from(e: $t) -> Self {
                Self::Db(e.into())
            }
        }
    )*};
}
from_redb!(
    redb::DatabaseError,
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError
);

fn read_err<NID: openraft::NodeId>(e: &StoreError) -> StorageError<NID> {
    StorageIOError::read_logs(AnyError::new(e)).into()
}

fn write_err<NID: openraft::NodeId>(e: &StoreError) -> StorageError<NID> {
    StorageIOError::write_logs(AnyError::new(e)).into()
}

/// A Raft log store backed by a redb database file.
pub struct RedbLogStore<C> {
    db: Arc<Database>,
    _types: PhantomData<fn() -> C>,
}

impl<C> Clone for RedbLogStore<C> {
    fn clone(&self) -> Self {
        Self {
            db: Arc::clone(&self.db),
            _types: PhantomData,
        }
    }
}

impl<C> Debug for RedbLogStore<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedbLogStore").finish_non_exhaustive()
    }
}

impl<C> RedbLogStore<C>
where
    C: RaftTypeConfig,
    C::Entry: Serialize + DeserializeOwned,
{
    /// Opens (or creates) the store at `path`.
    ///
    /// # Errors
    /// Fails if the database cannot be opened or initialised.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let db = Database::create(path)?;
        let txn = db.begin_write()?;
        txn.open_table(LOGS)?;
        txn.open_table(META)?;
        txn.commit()?;
        Ok(Self {
            db: Arc::new(db),
            _types: PhantomData,
        })
    }

    fn read_meta<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>, StoreError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(META)?;
        match table.get(key)? {
            Some(bytes) => Ok(Some(postcard::from_bytes(bytes.value())?)),
            None => Ok(None),
        }
    }

    fn write_meta<T: Serialize>(&self, key: &str, value: &T) -> Result<(), StoreError> {
        let bytes = postcard::to_stdvec(value)?;
        let txn = self.db.begin_write()?;
        txn.open_table(META)?.insert(key, bytes.as_slice())?;
        txn.commit()?;
        Ok(())
    }

    fn entries<RB: RangeBounds<u64>>(&self, range: RB) -> Result<Vec<C::Entry>, StoreError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(LOGS)?;
        let mut out = Vec::new();
        for item in table.range(range)? {
            let (_, value) = item?;
            out.push(postcard::from_bytes(value.value())?);
        }
        Ok(out)
    }

    fn last_entry(&self) -> Result<Option<C::Entry>, StoreError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(LOGS)?;
        match table.last()? {
            Some((_, value)) => Ok(Some(postcard::from_bytes(value.value())?)),
            None => Ok(None),
        }
    }

    fn append_entries<I: IntoIterator<Item = C::Entry>>(
        &self,
        entries: I,
    ) -> Result<(), StoreError> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(LOGS)?;
            for entry in entries {
                let bytes = postcard::to_stdvec(&entry)?;
                table.insert(entry.get_log_id().index, bytes.as_slice())?;
            }
        }
        txn.commit()?;
        Ok(())
    }

    /// Removes entries from `from` (inclusive) onwards.
    fn truncate_from(&self, from: u64) -> Result<(), StoreError> {
        let txn = self.db.begin_write()?;
        txn.open_table(LOGS)?.retain_in(from.., |_, _| false)?;
        txn.commit()?;
        Ok(())
    }

    /// Removes entries up to `log_id` (inclusive) and records it as purged, atomically.
    fn purge_upto(&self, log_id: &LogId<C::NodeId>) -> Result<(), StoreError> {
        let bytes = postcard::to_stdvec(log_id)?;
        let txn = self.db.begin_write()?;
        txn.open_table(META)?.insert(KEY_PURGED, bytes.as_slice())?;
        txn.open_table(LOGS)?
            .retain_in(..=log_id.index, |_, _| false)?;
        txn.commit()?;
        Ok(())
    }
}

impl<C> RaftLogReader<C> for RedbLogStore<C>
where
    C: RaftTypeConfig,
    C::Entry: Serialize + DeserializeOwned,
{
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + OptionalSend>(
        &mut self,
        range: RB,
    ) -> Result<Vec<C::Entry>, StorageError<C::NodeId>> {
        self.entries(range).map_err(|e| read_err(&e))
    }
}

impl<C> RaftLogStorage<C> for RedbLogStore<C>
where
    C: RaftTypeConfig,
    C::Entry: Serialize + DeserializeOwned,
{
    type LogReader = Self;

    async fn get_log_state(&mut self) -> Result<LogState<C>, StorageError<C::NodeId>> {
        let last_purged_log_id: Option<LogId<C::NodeId>> =
            self.read_meta(KEY_PURGED).map_err(|e| read_err(&e))?;
        let last_log_id = match self.last_entry().map_err(|e| read_err(&e))? {
            Some(entry) => Some(entry.get_log_id().clone()),
            None => last_purged_log_id.clone(),
        };
        Ok(LogState {
            last_purged_log_id,
            last_log_id,
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &Vote<C::NodeId>) -> Result<(), StorageError<C::NodeId>> {
        self.write_meta(KEY_VOTE, vote)
            .map_err(|e| StorageIOError::write_vote(AnyError::new(&e)).into())
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<C::NodeId>>, StorageError<C::NodeId>> {
        self.read_meta(KEY_VOTE)
            .map_err(|e| StorageIOError::read_vote(AnyError::new(&e)).into())
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogId<C::NodeId>>,
    ) -> Result<(), StorageError<C::NodeId>> {
        self.write_meta(KEY_COMMITTED, &committed)
            .map_err(|e| write_err(&e))
    }

    async fn read_committed(
        &mut self,
    ) -> Result<Option<LogId<C::NodeId>>, StorageError<C::NodeId>> {
        Ok(self
            .read_meta::<Option<LogId<C::NodeId>>>(KEY_COMMITTED)
            .map_err(|e| read_err(&e))?
            .flatten())
    }

    async fn append<I>(
        &mut self,
        entries: I,
        callback: LogFlushed<C>,
    ) -> Result<(), StorageError<C::NodeId>>
    where
        I: IntoIterator<Item = C::Entry> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        // The commit is durable when it returns, so the flush is reported immediately.
        let result = self.append_entries(entries);
        callback.log_io_completed(
            result
                .as_ref()
                .copied()
                .map_err(|e| std::io::Error::other(e.to_string())),
        );
        result.map_err(|e| write_err(&e))
    }

    async fn truncate(&mut self, log_id: LogId<C::NodeId>) -> Result<(), StorageError<C::NodeId>> {
        self.truncate_from(log_id.index).map_err(|e| write_err(&e))
    }

    async fn purge(&mut self, log_id: LogId<C::NodeId>) -> Result<(), StorageError<C::NodeId>> {
        self.purge_upto(&log_id).map_err(|e| write_err(&e))
    }
}

#[cfg(test)]
mod tests {
    use openraft::{CommittedLeaderId, Entry, EntryPayload};

    use super::*;
    use crate::kv::KvConfig;

    fn open(dir: &tempfile::TempDir) -> RedbLogStore<KvConfig> {
        RedbLogStore::open(dir.path().join("raft.redb")).unwrap()
    }

    #[test]
    fn opening_a_directory_fails() {
        let dir = tempfile::tempdir().unwrap();
        let err = RedbLogStore::<KvConfig>::open(dir.path()).unwrap_err();
        assert!(matches!(err, StoreError::Db(_)));
        assert!(err.to_string().starts_with("redb: "));
        assert!(format!("{:?}", open(&dir)).starts_with("RedbLogStore"));
    }

    #[tokio::test]
    async fn corrupt_entries_surface_as_read_errors() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = open(&dir);
        let txn = store.db.begin_write().unwrap();
        txn.open_table(LOGS)
            .unwrap()
            .insert(1, [0xff_u8, 0xff].as_slice())
            .unwrap();
        txn.commit().unwrap();

        let err = store.try_get_log_entries(0..5).await.unwrap_err();
        assert!(err.to_string().contains("codec"), "{err}");
        assert!(store.get_log_state().await.is_err());
    }

    #[tokio::test]
    async fn corrupt_metadata_surfaces_as_errors() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = open(&dir);
        for key in [KEY_VOTE, KEY_COMMITTED, KEY_PURGED] {
            let txn = store.db.begin_write().unwrap();
            txn.open_table(META)
                .unwrap()
                .insert(key, [0xff_u8; 3].as_slice())
                .unwrap();
            txn.commit().unwrap();
        }
        assert!(store.read_vote().await.is_err());
        assert!(store.read_committed().await.is_err());
        assert!(store.get_log_state().await.is_err());
    }

    #[test]
    fn errors_map_to_openraft_storage_errors() {
        let codec = StoreError::from(postcard::Error::DeserializeUnexpectedEnd);
        assert!(
            read_err::<u64>(&codec)
                .to_string()
                .starts_with("when Read Logs: ")
        );
        assert!(
            write_err::<u64>(&codec)
                .to_string()
                .starts_with("when Write Logs: ")
        );
    }

    #[tokio::test]
    async fn state_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let log_id = LogId::new(CommittedLeaderId::new(2, 1), 1);
        {
            let mut store = open(&dir);
            store.save_vote(&Vote::new(2, 1)).await.unwrap();
            store.save_committed(Some(log_id)).await.unwrap();
            store
                .append_entries([Entry::<KvConfig> {
                    log_id,
                    payload: EntryPayload::Blank,
                }])
                .unwrap();
        }
        let mut store = open(&dir);
        assert_eq!(store.read_vote().await.unwrap(), Some(Vote::new(2, 1)));
        assert_eq!(store.read_committed().await.unwrap(), Some(log_id));
        assert_eq!(
            store.get_log_state().await.unwrap().last_log_id,
            Some(log_id)
        );
    }
}
