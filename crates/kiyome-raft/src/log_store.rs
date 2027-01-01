//! Durable Raft log, vote and commit pointer on redb (RFT-003, ADR-0003).
//!
//! Every write is one redb transaction committed with immediate durability, so
//! when a method returns (or the flush callback fires) the data is on disk.
//!
//! On a slow disk a commit takes seconds. All reads and writes run in
//! [`tokio::task::block_in_place`], so the other tasks of the runtime go on; those of the same task,
//! say in a `select!` or a `join!` with the store, do not. Nor does anything go on meanwhile on a
//! current-thread runtime, or on one whose blocking threads are all busy. In a `LocalSet` of a
//! multi-thread runtime they panic. Not covered is the end: redb writes and syncs once more when the
//! last clone of the store is dropped, on the thread that drops it.

use std::ffi::OsString;
use std::fmt::Debug;
use std::fs::{self, File, TryLockError};
use std::io;
use std::marker::PhantomData;
use std::ops::RangeBounds;
use std::path::Path;
use std::sync::Arc;

use openraft::storage::{LogFlushed, LogState, RaftLogReader, RaftLogStorage};
use openraft::{
    AnyError, LogId, OptionalSend, RaftLogId, RaftTypeConfig, StorageError, StorageIOError, Vote,
};
use redb::backends::FileBackend;
use redb::{
    Database, DatabaseError, ReadableDatabase, ReadableTable, StorageBackend, TableDefinition,
    WriteTransaction,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::runtime::{Handle, RuntimeFlavor};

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

impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> Self {
        Self::Db(redb::Error::Io(e))
    }
}

/// Whether `path` is there, be it a link to a file that is not, say on a disk not mounted.
fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        found => found.map(|_| true),
    }
}

/// As redb does: a file system without locks is used without one.
fn lock(tried: Result<(), TryLockError>) -> Result<(), StoreError> {
    match tried {
        Err(TryLockError::WouldBlock) => Err(DatabaseError::DatabaseAlreadyOpen.into()),
        Err(TryLockError::Error(e)) if e.kind() != io::ErrorKind::Unsupported => Err(e.into()),
        _ => Ok(()),
    }
}

/// Opens the file at `path`. The error for a link to nothing says where it leads.
fn open_file(path: &Path) -> Result<Database, StoreError> {
    if let Ok(target) = fs::read_link(path)
        && !path.try_exists()?
    {
        let text = format!(
            "{} is a link to {}, which is not there",
            path.display(),
            target.display()
        );
        return Err(io::Error::new(io::ErrorKind::NotFound, text).into());
    }
    let db = Database::open(path)?;
    // One of an older version can be cut short before its tables.
    make_tables(&db)?;
    Ok(db)
}

/// Makes the file under another name first, so that one cut short (a full disk, a crash) is never
/// taken for a damaged log. `None` if another process has just made it.
fn create<B: StorageBackend>(
    path: &Path,
    backend: impl FnOnce(File) -> Result<B, DatabaseError>,
) -> Result<Option<Database>, StoreError> {
    let mut name = path.file_name().map(OsString::from).unwrap_or_default();
    name.push(".new");
    let tmp = path.with_file_name(name);
    let file = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&tmp)?;
    // Held until the file has its name: nobody else empties it.
    lock(file.try_lock())?;
    if exists(path)? {
        return Ok(None);
    }
    file.set_len(0)?;
    let db = Database::builder().create_with_backend(backend(file)?)?;
    make_tables(&db)?;
    fs::rename(&tmp, path)?;
    Ok(Some(db))
}

fn make_tables(db: &Database) -> Result<(), StoreError> {
    let txn = db.begin_write()?;
    txn.open_table(LOGS)?;
    txn.open_table(META)?;
    Ok(txn.commit()?)
}

/// Runs `f`, which waits for the disk. A worker of a multi-thread runtime first hands its other
/// work on: it can be the one that waits for all sockets and timers.
fn blocking<T>(f: impl FnOnce() -> T) -> T {
    match Handle::try_current().map(|h| h.runtime_flavor()) {
        Ok(RuntimeFlavor::MultiThread) => tokio::task::block_in_place(f),
        // No other thread to go on with, or nothing that would wait.
        _ => f(),
    }
}

/// Gives `done`, the result of [`blocking`], back on a worker. Until the task has waited once it goes
/// on outside of them, and what it wakes runs beside it at once: openraft's state machine would
/// answer a write before openraft's core has shown it in the metrics, which was rare before.
async fn returned<T>(done: T) -> T {
    if Handle::try_current().is_ok_and(|h| h.runtime_flavor() == RuntimeFlavor::MultiThread) {
        tokio::task::yield_now().await;
    }
    done
}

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
    /// Opens the store at `path`, or creates it if there is no file: as `<path>.new`, which gets
    /// its name once it is complete. A file that is there is never begun anew, also if it is empty.
    ///
    /// # Errors
    /// Fails if the database cannot be opened or created.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        blocking(|| Self::open_at(path.as_ref()))
    }

    fn open_at(path: &Path) -> Result<Self, StoreError> {
        let new = if exists(path)? {
            None
        } else {
            create(path, FileBackend::new)?
        };
        let db = new.map_or_else(|| open_file(path), Ok)?;
        // Also for a file that was there: a start can end between the rename and this, and if the
        // rename is lost, the next start empties the file with the vote in it.
        let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty());
        File::open(dir.unwrap_or(Path::new(".")))?.sync_all()?;
        Ok(Self {
            db: Arc::new(db),
            _types: PhantomData,
        })
    }

    /// Commits what `f` writes, durably.
    fn write(
        &self,
        f: impl FnOnce(&WriteTransaction) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        blocking(|| {
            let txn = self.db.begin_write()?;
            f(&txn)?;
            Ok(txn.commit()?)
        })
    }

    fn read_meta<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>, StoreError> {
        blocking(|| {
            let txn = self.db.begin_read()?;
            let table = txn.open_table(META)?;
            match table.get(key)? {
                Some(bytes) => Ok(Some(postcard::from_bytes(bytes.value())?)),
                None => Ok(None),
            }
        })
    }

    fn write_meta<T: Serialize>(&self, key: &str, value: &T) -> Result<(), StoreError> {
        let bytes = postcard::to_stdvec(value)?;
        self.write(|txn| {
            txn.open_table(META)?.insert(key, bytes.as_slice())?;
            Ok(())
        })
    }

    fn entries<RB: RangeBounds<u64>>(&self, range: RB) -> Result<Vec<C::Entry>, StoreError> {
        blocking(|| {
            let txn = self.db.begin_read()?;
            let table = txn.open_table(LOGS)?;
            let mut out = Vec::new();
            for item in table.range(range)? {
                let (_, value) = item?;
                out.push(postcard::from_bytes(value.value())?);
            }
            Ok(out)
        })
    }

    fn last_entry(&self) -> Result<Option<C::Entry>, StoreError> {
        blocking(|| {
            let txn = self.db.begin_read()?;
            let table = txn.open_table(LOGS)?;
            match table.last()? {
                Some((_, value)) => Ok(Some(postcard::from_bytes(value.value())?)),
                None => Ok(None),
            }
        })
    }

    fn append_entries<I: IntoIterator<Item = C::Entry>>(
        &self,
        entries: I,
    ) -> Result<(), StoreError> {
        self.write(|txn| {
            let mut table = txn.open_table(LOGS)?;
            for entry in entries {
                let bytes = postcard::to_stdvec(&entry)?;
                table.insert(entry.get_log_id().index, bytes.as_slice())?;
            }
            Ok(())
        })
    }

    /// Removes entries from `from` (inclusive) onwards.
    fn truncate_from(&self, from: u64) -> Result<(), StoreError> {
        self.write(|txn| Ok(txn.open_table(LOGS)?.retain_in(from.., |_, _| false)?))
    }

    /// Removes entries up to `log_id` (inclusive) and records it as purged, atomically.
    fn purge_upto(&self, log_id: &LogId<C::NodeId>) -> Result<(), StoreError> {
        let bytes = postcard::to_stdvec(log_id)?;
        self.write(|txn| {
            txn.open_table(META)?.insert(KEY_PURGED, bytes.as_slice())?;
            txn.open_table(LOGS)?
                .retain_in(..=log_id.index, |_, _| false)?;
            Ok(())
        })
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
        returned(self.entries(range).map_err(|e| read_err(&e))).await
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
        let saved = self.write_meta(KEY_VOTE, vote);
        returned(saved.map_err(|e| StorageIOError::write_vote(AnyError::new(&e)).into())).await
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<C::NodeId>>, StorageError<C::NodeId>> {
        self.read_meta(KEY_VOTE)
            .map_err(|e| StorageIOError::read_vote(AnyError::new(&e)).into())
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogId<C::NodeId>>,
    ) -> Result<(), StorageError<C::NodeId>> {
        let saved = self.write_meta(KEY_COMMITTED, &committed);
        returned(saved.map_err(|e| write_err(&e))).await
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
        returned(result.map_err(|e| write_err(&e))).await
    }

    async fn truncate(&mut self, log_id: LogId<C::NodeId>) -> Result<(), StorageError<C::NodeId>> {
        returned(self.truncate_from(log_id.index).map_err(|e| write_err(&e))).await
    }

    async fn purge(&mut self, log_id: LogId<C::NodeId>) -> Result<(), StorageError<C::NodeId>> {
        returned(self.purge_upto(&log_id).map_err(|e| write_err(&e))).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::Poll;
    use std::time::{Duration, Instant};

    use openraft::storage::RaftLogStorageExt as _;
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
        // Nor does a path whose file cannot even be looked for count as a new one.
        let below = dir.path().join("raft.redb/raft.redb");
        RedbLogStore::<KvConfig>::open(below).unwrap_err();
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

    /// A disk on which each change fails from the `left`th on.
    #[derive(Debug)]
    struct Disk {
        file: FileBackend,
        left: AtomicUsize,
    }

    impl Disk {
        fn change(&self) -> io::Result<()> {
            let left = self.left.load(Ordering::Relaxed);
            if left == 0 {
                return Err(io::ErrorKind::StorageFull.into());
            }
            self.left.store(left - 1, Ordering::Relaxed);
            Ok(())
        }
    }

    impl StorageBackend for Disk {
        fn len(&self) -> io::Result<u64> {
            self.file.len()
        }
        fn read(&self, offset: u64, out: &mut [u8]) -> io::Result<()> {
            self.file.read(offset, out)
        }
        fn set_len(&self, len: u64) -> io::Result<()> {
            self.change()?;
            self.file.set_len(len)
        }
        fn sync_data(&self) -> io::Result<()> {
            self.change()?;
            self.file.sync_data()
        }
        fn write(&self, offset: u64, data: &[u8]) -> io::Result<()> {
            self.change()?;
            self.file.write(offset, data)
        }
    }

    const HANG: Duration = Duration::from_secs(1);

    /// A disk whose next sync or read takes [`HANG`] once `slow` is set.
    #[derive(Debug)]
    struct SlowDisk {
        file: FileBackend,
        slow: Arc<AtomicBool>,
    }

    impl SlowDisk {
        fn hang(&self) {
            if self.slow.swap(false, Ordering::SeqCst) {
                std::thread::sleep(HANG);
            }
        }
    }

    impl StorageBackend for SlowDisk {
        fn len(&self) -> io::Result<u64> {
            self.file.len()
        }
        fn read(&self, offset: u64, out: &mut [u8]) -> io::Result<()> {
            self.hang();
            self.file.read(offset, out)
        }
        fn set_len(&self, len: u64) -> io::Result<()> {
            self.file.set_len(len)
        }
        fn sync_data(&self) -> io::Result<()> {
            self.hang();
            self.file.sync_data()
        }
        fn write(&self, offset: u64, data: &[u8]) -> io::Result<()> {
            self.file.write(offset, data)
        }
    }

    // req: ARC-3 (a slow disk stops no timer and no socket: the one worker here waits for both)
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn a_slow_disk_does_not_stop_the_runtime() {
        type Work = fn(&RedbLogStore<KvConfig>) -> Result<(), StoreError>;
        fn id(index: u64) -> LogId<u64> {
            LogId::new(CommittedLeaderId::new(2, 1), index)
        }
        fn entry(index: u64) -> Entry<KvConfig> {
            Entry {
                log_id: id(index),
                payload: EntryPayload::Blank,
            }
        }
        let work: [(&str, Work); 7] = [
            ("vote", |s| s.write_meta(KEY_VOTE, &Vote::<u64>::new(3, 1))),
            ("append", |s| s.append_entries([entry(4)])),
            ("truncate", |s| s.truncate_from(4)),
            ("purge", |s| s.purge_upto(&id(1))),
            ("read", |s| s.entries(..).map(drop)),
            ("meta", |s| s.read_meta::<Vote<u64>>(KEY_VOTE).map(drop)),
            ("last", |s| s.last_entry().map(drop)),
        ];
        let dir = tempfile::tempdir().unwrap();
        open(&dir).append_entries((1..=3).map(entry)).unwrap();
        let mut file = File::options();
        file.read(true).write(true);
        let file = file.open(dir.path().join("raft.redb")).unwrap();
        let slow = Arc::new(AtomicBool::new(false));
        let disk = SlowDisk {
            file: FileBackend::new(file).unwrap(),
            slow: Arc::clone(&slow),
        };
        // Without a cache the entries are read from the disk.
        let db = Database::builder()
            .set_cache_size(0)
            .create_with_backend(disk);
        let store = RedbLogStore::<KvConfig> {
            db: Arc::new(db.unwrap()),
            _types: PhantomData,
        };
        for (what, work) in work {
            slow.store(true, Ordering::SeqCst);
            let store = store.clone();
            let task = tokio::spawn(async move {
                let start = Instant::now();
                work(&store).unwrap();
                start.elapsed()
            });
            let mut late = Duration::ZERO;
            while !task.is_finished() {
                let start = Instant::now();
                tokio::time::sleep(Duration::from_millis(10)).await;
                late = late.max(start.elapsed());
            }
            let took = task.await.unwrap();
            assert!(took >= HANG, "{what}: {took:?}");
            assert!(late < HANG / 2, "{what}: a timer came after {late:?}");
        }
        assert_eq!(store.entries(..).unwrap(), [entry(2), entry(3)]);
        let purged = store.read_meta::<LogId<u64>>(KEY_PURGED).unwrap();
        assert_eq!(purged, Some(id(1)));
    }

    // The task is on a worker again when a write is over; a current-thread runtime has no other.
    #[test]
    fn a_write_returns_to_a_worker() {
        for (mut runtime, waits) in [
            (tokio::runtime::Builder::new_multi_thread(), true),
            (tokio::runtime::Builder::new_current_thread(), false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let mut store = open(&dir);
            let entry = Entry {
                log_id: LogId::new(CommittedLeaderId::new(2, 1), 1),
                payload: EntryPayload::Blank,
            };
            let (reader, mut log) = (store.clone(), store.clone());
            runtime.build().unwrap().block_on(async move {
                let vote = Vote::new(2, 1);
                let mut saved = std::pin::pin!(store.save_vote(&vote));
                let first = std::future::poll_fn(|cx| Poll::Ready(saved.as_mut().poll(cx)));
                assert_eq!(first.await.is_pending(), waits);
                if waits {
                    saved.await.unwrap();
                }
                // What openraft hears of an append is true when the task first waits.
                let mut saved = std::pin::pin!(log.blocking_append([entry.clone()]));
                let first = std::future::poll_fn(|cx| Poll::Ready(saved.as_mut().poll(cx)));
                assert_eq!(first.await.is_pending(), waits);
                assert_eq!(reader.entries(..).unwrap(), [entry]);
                if waits {
                    saved.await.unwrap();
                }
            });
            let vote = open(&dir).read_meta::<Vote<u64>>(KEY_VOTE).unwrap();
            assert_eq!(vote, Some(Vote::new(2, 1)));
        }
    }

    // req: RFT-003 (a start on a full disk leaves no file that the next one refuses)
    #[test]
    fn a_creation_that_fails_is_begun_anew() {
        for left in 0.. {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("raft.redb");
            let made = create(&path, |file| {
                Ok(Disk {
                    file: FileBackend::new(file)?,
                    left: left.into(),
                })
            });
            let done = made.is_ok();
            assert_eq!(path.exists(), done, "{left}");
            drop(made);
            open(&dir);
            assert!(!dir.path().join("raft.redb.new").exists(), "{left}");
            if done {
                assert!(left > 5, "{left}");
                break;
            }
        }
    }

    // req: RFT-003 (what a start before left unfinished is no log, whatever is in it)
    #[test]
    fn an_unfinished_file_is_begun_anew() {
        for left in [vec![], vec![0; 73_728], vec![0xa5; 100_000]] {
            let dir = tempfile::tempdir().unwrap();
            let tmp = dir.path().join("raft.redb.new");
            fs::write(&tmp, left).unwrap();
            open(&dir);
            assert!(!tmp.exists());
        }
    }

    /// The bytes of a log with a vote and 200 entries.
    fn log_file(dir: &tempfile::TempDir) -> Vec<u8> {
        let store = open(dir);
        store.write_meta(KEY_VOTE, &Vote::<u64>::new(2, 1)).unwrap();
        for index in 1..=200 {
            store
                .append_entries([Entry::<KvConfig> {
                    log_id: LogId::new(CommittedLeaderId::new(2, 1), index),
                    payload: EntryPayload::Blank,
                }])
                .unwrap();
        }
        drop(store);
        fs::read(dir.path().join("raft.redb")).unwrap()
    }

    // req: RFT-003 (a log that is damaged, or lost but for its name, is never begun anew: the
    // server would forget its vote and entries it has confirmed)
    #[test]
    fn a_damaged_log_is_refused_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let whole = log_file(&dir);
        let path = dir.path().join("raft.redb");
        let zeros = |n: usize| [vec![0; n], whole[n..].to_vec()].concat();
        for (what, bytes) in [
            ("empty", vec![]),
            ("no beginning", zeros(4096)),
            ("all zeros", zeros(whole.len())),
            ("half", whole[..whole.len() / 2].to_vec()),
            ("one page", whole[..4096].to_vec()),
        ] {
            fs::write(&path, &bytes).unwrap();
            let err = RedbLogStore::<KvConfig>::open(&path).unwrap_err();
            let why = err.to_string();
            assert!(why.starts_with("redb: "), "{what}: {why}");
            assert_eq!(why.contains("is empty"), bytes.is_empty(), "{what}: {why}");
            assert!(fs::read(&path).unwrap() == bytes, "{what}");
        }

        // redb trusts the pages of a file that was closed cleanly, and panics at such a one.
        let junk: Vec<u8> = (0..=250).cycle().take(24_576).collect();
        let bytes = [&whole[..16_384], &junk, &whole[40_960..]].concat();
        fs::write(&path, bytes).unwrap();
        let opened = std::panic::catch_unwind(|| RedbLogStore::<KvConfig>::open(&path).is_ok());
        assert!(!opened.unwrap_or(false));
        assert_eq!(fs::read(&path).unwrap()[16_384..40_960], junk);
    }

    // req: RFT-003 (a link to a file that is not there, say on a disk not mounted, is not replaced)
    #[cfg(unix)]
    #[test]
    fn a_link_to_a_lost_log_is_refused_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let (path, gone) = (dir.path().join("raft.redb"), dir.path().join("gone"));
        std::os::unix::fs::symlink(&gone, &path).unwrap();
        let why = RedbLogStore::<KvConfig>::open(&path)
            .unwrap_err()
            .to_string();
        for file in [&path, &gone] {
            assert!(why.contains(file.to_str().unwrap()), "{why}");
        }
        assert_eq!(fs::read_link(&path).unwrap(), gone);
        assert!(!gone.exists());
    }

    // req: RFT-003 (a log behind a link, say on another disk, is used there)
    #[cfg(unix)]
    #[test]
    fn a_link_to_a_log_is_followed_and_kept() {
        let (dir, disk) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let [vote, next] = [2, 3].map(|term| Vote::<u64>::new(term, 1));
        open(&disk).write_meta(KEY_VOTE, &vote).unwrap();
        let (path, log) = (dir.path().join("raft.redb"), disk.path().join("raft.redb"));
        std::os::unix::fs::symlink(&log, &path).unwrap();
        assert_eq!(open(&dir).read_meta(KEY_VOTE).unwrap(), Some(vote));
        open(&dir).write_meta(KEY_VOTE, &next).unwrap();
        assert_eq!(fs::read_link(&path).unwrap(), log);
        let stored = open(&disk).read_meta(KEY_VOTE).unwrap();
        assert_eq!(stored, Some(next));
    }

    // req: RFT-003 (of two starts at once one has the log, and the other changes nothing in it)
    #[test]
    fn two_starts_at_once_make_one_log() {
        for round in 0..100 {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("raft.redb");
            let both = Barrier::new(2);
            let start = |id: u64| {
                both.wait();
                let store = RedbLogStore::<KvConfig>::open(&path)?;
                store.write_meta(KEY_VOTE, &Vote::<u64>::new(1, id))?;
                Ok::<_, StoreError>((id, store))
            };
            let stores = std::thread::scope(|s| {
                [1, 2]
                    .map(|id| s.spawn(move || start(id)))
                    .map(|t| t.join().unwrap())
            });
            let in_use =
                |e: &StoreError| matches!(e, StoreError::Db(redb::Error::DatabaseAlreadyOpen));
            let won: Vec<u64> = stores
                .iter()
                .filter_map(|s| match s {
                    Ok((id, _)) => Some(*id),
                    Err(e) => {
                        assert!(in_use(e), "{round}: {e}");
                        None
                    }
                })
                .collect();
            assert_eq!(won.len(), 1, "{round}");
            drop(stores);
            let vote = open(&dir).read_meta::<Vote<u64>>(KEY_VOTE).unwrap();
            assert_eq!(vote, Some(Vote::new(1, won[0])), "{round}");
        }
    }

    // req: RFT-003 (the look under the lock: a start that saw no log just before another made it)
    #[test]
    fn a_log_made_meanwhile_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let whole = log_file(&dir);
        let path = dir.path().join("raft.redb");
        assert!(create(&path, FileBackend::new).unwrap().is_none());
        assert_eq!(fs::read(&path).unwrap(), whole);

        // Nor is one emptied that another process is making.
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().join("raft.redb.new");
        fs::write(&tmp, b"half").unwrap();
        let other = File::open(&tmp).unwrap();
        other.try_lock().unwrap();
        let err = RedbLogStore::<KvConfig>::open(dir.path().join("raft.redb")).unwrap_err();
        assert!(matches!(
            err,
            StoreError::Db(redb::Error::DatabaseAlreadyOpen)
        ));
        assert_eq!(fs::read(&tmp).unwrap(), b"half");
    }

    // req: RFT-003 (a file system without locks takes a log; any other failure of the lock does not)
    #[test]
    fn a_missing_lock_is_no_error_where_there_are_none() {
        let error = |kind: io::ErrorKind| Err(TryLockError::Error(kind.into()));
        assert!(lock(error(io::ErrorKind::Unsupported)).is_ok());
        assert!(lock(error(io::ErrorKind::Other)).is_err());
    }

    // req: RFT-003 (a file that kiyome-raft up to 0.20 made under its final name, also one cut
    // short before its tables were there)
    #[test]
    fn a_file_of_an_older_version_opens() {
        for tables in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let db = Database::create(dir.path().join("raft.redb")).unwrap();
            if tables {
                let txn = db.begin_write().unwrap();
                txn.open_table(LOGS).unwrap();
                let vote = postcard::to_stdvec(&Vote::<u64>::new(3, 1)).unwrap();
                let mut meta = txn.open_table(META).unwrap();
                meta.insert(KEY_VOTE, vote.as_slice()).unwrap();
                drop(meta);
                txn.commit().unwrap();
            }
            drop(db);
            let vote = open(&dir).read_meta::<Vote<u64>>(KEY_VOTE).unwrap();
            assert_eq!(vote, tables.then(|| Vote::new(3, 1)));
        }
    }
}
