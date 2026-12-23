//! A log purge that waits for the snapshot covering it (ruling: M4d-Q84, M4d-Q86).
//!
//! When a snapshot is installed, openraft hands it to the state machine's task and purges the
//! log at once. If the install then fails or is interrupted, the log on disk is purged beyond
//! the newest stored snapshot and the node can never start again. [`pair`] wraps a log store and
//! a state machine so that a purge waits until a snapshot covering it is stored. If the state
//! machine fails or its task ends first, the purge fails and nothing is purged. The node stops, and
//! after a failure that passes (a full disk, a crash) it starts again from its old state and gets
//! the snapshot anew. An `apply` that always fails on the same entry fails again at each start.
//!
//! # What the state machine must do
//!
//! `install_snapshot` and `build_snapshot` may return `Ok` only once the snapshot is durable on
//! disk: the purge follows immediately. `get_current_snapshot` returns the newest stored one, and
//! only a stored one.
//!
//! A build runs beside installs. One that began before an install and ends after it must not
//! replace the installed, newer snapshot: the log may already be purged up to that one.
//!
//! A machine that stores its applied state apart from the snapshot stores the snapshot first.
//! After a crash between the two it opens from the snapshot, the newer one. In the other order
//! the crash leaves a state that no snapshot covers, and [`pair`] refuses it at every start.
//!
//! # What the caller must do
//!
//! Give both wrappers to the same `Raft::new`. The wrapped machine with the plain log store
//! compiles, but nothing waits then. The machine must not change between [`pair`] and
//! `Raft::new`: if a clone applies entries beyond the log in between, `Raft::new` waits for ever.
//!
//! # What waiting costs
//!
//! openraft's core task is blocked for the whole install and for everything queued to the state
//! machine before it: the node answers no votes, heartbeats or appends, its metrics stand still,
//! and `Raft::shutdown` waits too. There is no deadline: an `install_snapshot` (or an `apply`
//! before it) that never returns blocks the node for ever.

use std::fmt::Debug;
use std::ops::RangeBounds;
use std::sync::Arc;

use openraft::storage::{
    LogFlushed, LogState, RaftLogReader, RaftLogStorage, RaftStateMachine, Snapshot, SnapshotMeta,
};
use openraft::{
    AnyError, LogId, NodeId, OptionalSend, RaftSnapshotBuilder, RaftTypeConfig, StorageError,
    StorageIOError, StoredMembership, Vote,
};
use tokio::sync::watch;

/// Why a node cannot start on its stored log and state machine.
#[derive(Debug, thiserror::Error)]
pub enum StartError<NID: NodeId> {
    /// A store could not be read.
    #[error(transparent)]
    Storage(Box<StorageError<NID>>),
    /// The log is purged beyond what the state machine holds.
    #[error(
        "the log is purged beyond the state machine (log purged up to index {}, state machine at \
         index {}): the entries between them are gone",
        index(Some(.purged)),
        index(.applied.as_ref())
    )]
    Purged {
        /// The last purged log id.
        purged: LogId<NID>,
        /// The last log id the state machine holds.
        applied: Option<LogId<NID>>,
    },
    /// The state machine is ahead of the log and no stored snapshot covers it.
    #[error(
        "no stored snapshot covers the state machine (state machine at index {}, log ends at \
         index {}, snapshot at index {})",
        index(Some(.applied)),
        index(.last_log.as_ref()),
        index(.snapshot.as_ref())
    )]
    NoSnapshot {
        /// The last log id the state machine holds.
        applied: LogId<NID>,
        /// The last log id in the log.
        last_log: Option<LogId<NID>>,
        /// The last log id in the stored snapshot.
        snapshot: Option<LogId<NID>>,
    },
}

impl<NID: NodeId> From<StorageError<NID>> for StartError<NID> {
    fn from(e: StorageError<NID>) -> Self {
        Self::Storage(Box::new(e))
    }
}

fn index<NID: NodeId>(id: Option<&LogId<NID>>) -> String {
    id.map_or_else(|| "none".to_owned(), |id| id.index.to_string())
}

/// Checks that a state machine at `applied` can continue from `log`. [`pair`] does this too.
///
/// # Errors
/// [`StartError::Purged`] when entries after `applied` are already purged.
pub fn check_start<C: RaftTypeConfig>(
    log: &LogState<C>,
    applied: Option<&LogId<C::NodeId>>,
) -> Result<(), StartError<C::NodeId>> {
    match &log.last_purged_log_id {
        Some(purged) if Some(purged) > applied => Err(StartError::Purged {
            purged: purged.clone(),
            applied: applied.cloned(),
        }),
        _ => Ok(()),
    }
}

/// Wraps `log` and `machine` for `Raft::new`: the log's purges wait for the machine's snapshots.
///
/// `machine` may have clones elsewhere, but must not change until `Raft::new` has returned; only
/// the wrapper must be owned by openraft.
///
/// If the machine is ahead of the log (a crash after a snapshot was stored and before the log was
/// purged), this reads the stored snapshot, and purges a log that ends before it. Such a log can
/// end in an uncommitted entry of a higher term; `Raft::new` compares log ids, would take that
/// log for the newer one and leave a hole.
///
/// # Errors
/// Fails when a store cannot be read or purged, when [`check_start`] does, and with
/// [`StartError::NoSnapshot`] when the machine is ahead of the log and no stored snapshot covers
/// it.
pub async fn pair<C, LS, SM>(
    mut log: LS,
    mut machine: SM,
) -> Result<(DurableLog<C, LS>, DurableMachine<C, SM>), StartError<C::NodeId>>
where
    C: RaftTypeConfig,
    LS: RaftLogStorage<C>,
    SM: RaftStateMachine<C>,
{
    let state = log.get_log_state().await?;
    let (applied, _) = machine.applied_state().await?;
    check_start(&state, applied.as_ref())?;
    let mut durable = None;
    if let Some(applied) = applied {
        let last_log = state.last_log_id;
        let beyond = last_log.as_ref().is_none_or(|l| applied.index > l.index);
        if beyond || Some(&applied) > last_log.as_ref() {
            let snapshot = machine.get_current_snapshot().await?;
            durable = snapshot.and_then(|s| s.meta.last_log_id);
            if Some(&applied) > durable.as_ref() {
                return Err(StartError::NoSnapshot {
                    applied,
                    last_log,
                    snapshot: durable,
                });
            }
        }
        if beyond {
            log.purge(applied).await?;
        }
    }
    let (tx, status) = watch::channel(Status {
        durable,
        failed: None,
    });
    let report = Report(Arc::new(tx));
    let log = DurableLog { inner: log, status };
    let machine = DurableMachine {
        inner: machine,
        report,
    };
    Ok((log, machine))
}

/// What the state machine has reported so far.
#[derive(Debug)]
struct Status<NID: NodeId> {
    /// The newest stored snapshot's last log id.
    durable: Option<LogId<NID>>,
    /// Why no further snapshot will become durable.
    failed: Option<StorageError<NID>>,
}

/// Tells the log store about the state machine's snapshots.
#[derive(Debug)]
struct Report<NID: NodeId>(Arc<watch::Sender<Status<NID>>>);

impl<NID: NodeId> Report<NID> {
    fn durable(&self, upto: Option<LogId<NID>>) {
        self.0
            .send_modify(|s| s.durable = s.durable.take().max(upto));
    }

    fn failed(&self, e: StorageError<NID>) {
        self.0.send_modify(|s| {
            s.failed.get_or_insert(e);
        });
    }

    /// Reports the error in `result`. Any of them stops the node: openraft ends the state machine's
    /// task, or after a failed build its core.
    fn note<T>(&self, result: &Result<T, StorageError<NID>>) {
        if let Err(e) = result {
            self.failed(e.clone());
        }
    }
}

/// The log store of a [`pair`]: `purge` waits until a snapshot covering it is stored.
#[derive(Debug)]
pub struct DurableLog<C: RaftTypeConfig, LS> {
    inner: LS,
    status: watch::Receiver<Status<C::NodeId>>,
}

impl<C, LS> RaftLogReader<C> for DurableLog<C, LS>
where
    C: RaftTypeConfig,
    LS: RaftLogStorage<C>,
{
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + OptionalSend>(
        &mut self,
        range: RB,
    ) -> Result<Vec<C::Entry>, StorageError<C::NodeId>> {
        self.inner.try_get_log_entries(range).await
    }

    async fn limited_get_log_entries(
        &mut self,
        start: u64,
        end: u64,
    ) -> Result<Vec<C::Entry>, StorageError<C::NodeId>> {
        self.inner.limited_get_log_entries(start, end).await
    }
}

impl<C, LS> RaftLogStorage<C> for DurableLog<C, LS>
where
    C: RaftTypeConfig,
    LS: RaftLogStorage<C>,
{
    type LogReader = LS::LogReader;

    async fn get_log_state(&mut self) -> Result<LogState<C>, StorageError<C::NodeId>> {
        self.inner.get_log_state().await
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.inner.get_log_reader().await
    }

    async fn save_vote(&mut self, vote: &Vote<C::NodeId>) -> Result<(), StorageError<C::NodeId>> {
        self.inner.save_vote(vote).await
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<C::NodeId>>, StorageError<C::NodeId>> {
        self.inner.read_vote().await
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogId<C::NodeId>>,
    ) -> Result<(), StorageError<C::NodeId>> {
        self.inner.save_committed(committed).await
    }

    async fn read_committed(
        &mut self,
    ) -> Result<Option<LogId<C::NodeId>>, StorageError<C::NodeId>> {
        self.inner.read_committed().await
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
        self.inner.append(entries, callback).await
    }

    async fn truncate(&mut self, log_id: LogId<C::NodeId>) -> Result<(), StorageError<C::NodeId>> {
        self.inner.truncate(log_id).await
    }

    async fn purge(&mut self, log_id: LogId<C::NodeId>) -> Result<(), StorageError<C::NodeId>> {
        let covered = |s: &Status<C::NodeId>| s.durable.as_ref() >= Some(&log_id);
        // An error means the machine is gone; its drop has set `failed`.
        let _ = self
            .status
            .wait_for(|s| covered(s) || s.failed.is_some())
            .await;
        let failed = {
            let status = self.status.borrow();
            if covered(&status) {
                None
            } else {
                Some(status.failed.clone().unwrap_or_else(stopped))
            }
        };
        match failed {
            Some(e) => Err(e),
            None => self.inner.purge(log_id).await,
        }
    }
}

fn stopped<NID: NodeId>() -> StorageError<NID> {
    let e = AnyError::error("the state machine stopped before the snapshot was stored");
    StorageIOError::write_snapshot(None, e).into()
}

/// The state machine of a [`pair`]: reports each stored snapshot, and its own end, to the log.
///
/// Not `Clone`: openraft's state machine task owns it, so its drop shows that the task ended,
/// after an error or a panic too.
#[derive(Debug)]
pub struct DurableMachine<C: RaftTypeConfig, SM> {
    inner: SM,
    report: Report<C::NodeId>,
}

impl<C: RaftTypeConfig, SM> Drop for DurableMachine<C, SM> {
    fn drop(&mut self) {
        self.report.failed(stopped());
    }
}

impl<C, SM> RaftStateMachine<C> for DurableMachine<C, SM>
where
    C: RaftTypeConfig,
    SM: RaftStateMachine<C>,
{
    type SnapshotBuilder = DurableBuilder<C, SM::SnapshotBuilder>;

    async fn applied_state(
        &mut self,
    ) -> Result<
        (
            Option<LogId<C::NodeId>>,
            StoredMembership<C::NodeId, C::Node>,
        ),
        StorageError<C::NodeId>,
    > {
        self.inner.applied_state().await
    }

    async fn apply<I>(&mut self, entries: I) -> Result<Vec<C::R>, StorageError<C::NodeId>>
    where
        I: IntoIterator<Item = C::Entry> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let result = self.inner.apply(entries).await;
        self.report.note(&result);
        result
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        DurableBuilder {
            inner: self.inner.get_snapshot_builder().await,
            report: Report(Arc::clone(&self.report.0)),
        }
    }

    async fn begin_receiving_snapshot(
        &mut self,
    ) -> Result<Box<C::SnapshotData>, StorageError<C::NodeId>> {
        let result = self.inner.begin_receiving_snapshot().await;
        self.report.note(&result);
        result
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<C::NodeId, C::Node>,
        snapshot: Box<C::SnapshotData>,
    ) -> Result<(), StorageError<C::NodeId>> {
        let result = self.inner.install_snapshot(meta, snapshot).await;
        self.report.note(&result);
        result?;
        self.report.durable(meta.last_log_id.clone());
        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<Snapshot<C>>, StorageError<C::NodeId>> {
        let result = self.inner.get_current_snapshot().await;
        self.report.note(&result);
        // `Raft::new` takes its purge limit from here; it can be newer than what `pair` saw.
        if let Ok(Some(snapshot)) = &result {
            self.report.durable(snapshot.meta.last_log_id.clone());
        }
        result
    }
}

/// The snapshot builder of a [`DurableMachine`].
#[derive(Debug)]
pub struct DurableBuilder<C: RaftTypeConfig, B> {
    inner: B,
    report: Report<C::NodeId>,
}

impl<C, B> RaftSnapshotBuilder<C> for DurableBuilder<C, B>
where
    C: RaftTypeConfig,
    B: RaftSnapshotBuilder<C>,
{
    async fn build_snapshot(&mut self) -> Result<Snapshot<C>, StorageError<C::NodeId>> {
        let result = self.inner.build_snapshot().await;
        self.report.note(&result);
        let snapshot = result?;
        self.report.durable(snapshot.meta.last_log_id.clone());
        Ok(snapshot)
    }
}
