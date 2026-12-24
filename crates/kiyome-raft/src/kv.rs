//! A reference key-value state machine.
//!
//! It exercises the consensus layer in tests and the Phase 0 spike: storage
//! conformance (openraft's suite), replication, snapshots and recovery. The
//! products' state machines (`ronin-fsm`, `unsu-fsm`) will plug into the same traits.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use openraft::storage::{RaftStateMachine, Snapshot, SnapshotMeta};
use openraft::{
    AnyError, BasicNode, Entry, EntryPayload, LogId, OptionalSend, RaftSnapshotBuilder,
    StorageError, StorageIOError, StoredMembership,
};
use serde::{Deserialize, Serialize};

openraft::declare_raft_types!(
    /// Type configuration of the reference key-value state machine.
    pub KvConfig:
        D = KvRequest,
        R = KvResponse,
);

/// A write to the key-value store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KvRequest {
    /// Sets `key` to `value`.
    Set {
        /// Key.
        key: String,
        /// Value.
        value: String,
    },
    /// Removes `key`.
    Delete {
        /// Key.
        key: String,
    },
}

/// The result of a write: the previous value of the key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvResponse {
    /// The value before the write, if any.
    pub previous: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct KvState {
    last_applied: Option<LogId<u64>>,
    membership: StoredMembership<u64, BasicNode>,
    data: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
struct StoredSnapshot {
    meta: SnapshotMeta<u64, BasicNode>,
    data: Vec<u8>,
}

/// In-memory key-value state machine with snapshots.
///
/// Clones share state, so a test can keep a handle while openraft owns another.
#[derive(Debug, Clone, Default)]
pub struct KvStateMachine {
    state: Arc<Mutex<KvState>>,
    snapshot: Arc<Mutex<Option<StoredSnapshot>>>,
    snapshot_seq: Arc<AtomicU64>,
    snapshot_reads: Arc<AtomicU64>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl KvStateMachine {
    /// Reads a key.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<String> {
        lock(&self.state).data.get(key).cloned()
    }

    /// A copy of all data.
    #[must_use]
    pub fn data(&self) -> BTreeMap<String, String> {
        lock(&self.state).data.clone()
    }

    /// The last applied log id.
    #[must_use]
    pub fn last_applied(&self) -> Option<LogId<u64>> {
        lock(&self.state).last_applied
    }

    /// How often openraft has fetched the current snapshot.
    #[must_use]
    pub fn snapshot_reads(&self) -> u64 {
        self.snapshot_reads.load(Ordering::Relaxed)
    }

    fn apply_one(state: &mut KvState, entry: Entry<KvConfig>) -> KvResponse {
        state.last_applied = Some(entry.log_id);
        match entry.payload {
            EntryPayload::Blank => KvResponse::default(),
            EntryPayload::Normal(KvRequest::Set { key, value }) => KvResponse {
                previous: state.data.insert(key, value),
            },
            EntryPayload::Normal(KvRequest::Delete { key }) => KvResponse {
                previous: state.data.remove(&key),
            },
            EntryPayload::Membership(membership) => {
                state.membership = StoredMembership::new(Some(entry.log_id), membership);
                KvResponse::default()
            }
        }
    }
}

impl RaftSnapshotBuilder<KvConfig> for KvStateMachine {
    async fn build_snapshot(&mut self) -> Result<Snapshot<KvConfig>, StorageError<u64>> {
        let state = lock(&self.state).clone();
        let data = postcard::to_stdvec(&state)
            .map_err(|e| StorageIOError::write_snapshot(None, AnyError::new(&e)))?;
        let seq = self.snapshot_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let snapshot_id = match state.last_applied {
            Some(id) => format!("{}-{}-{seq}", id.leader_id, id.index),
            None => format!("none-{seq}"),
        };
        let meta = SnapshotMeta {
            last_log_id: state.last_applied,
            last_membership: state.membership,
            snapshot_id,
        };
        *lock(&self.snapshot) = Some(StoredSnapshot {
            meta: meta.clone(),
            data: data.clone(),
        });
        Ok(Snapshot {
            meta,
            snapshot: Box::new(Cursor::new(data)),
        })
    }
}

impl RaftStateMachine<KvConfig> for KvStateMachine {
    type SnapshotBuilder = Self;

    async fn applied_state(
        &mut self,
    ) -> Result<(Option<LogId<u64>>, StoredMembership<u64, BasicNode>), StorageError<u64>> {
        let state = lock(&self.state);
        Ok((state.last_applied, state.membership.clone()))
    }

    async fn apply<I>(&mut self, entries: I) -> Result<Vec<KvResponse>, StorageError<u64>>
    where
        I: IntoIterator<Item = Entry<KvConfig>> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let mut state = lock(&self.state);
        Ok(entries
            .into_iter()
            .map(|e| Self::apply_one(&mut state, e))
            .collect())
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn begin_receiving_snapshot(
        &mut self,
    ) -> Result<Box<Cursor<Vec<u8>>>, StorageError<u64>> {
        Ok(Box::new(Cursor::new(Vec::new())))
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<u64, BasicNode>,
        snapshot: Box<Cursor<Vec<u8>>>,
    ) -> Result<(), StorageError<u64>> {
        let data = snapshot.into_inner();
        let state: KvState = postcard::from_bytes(&data).map_err(|e| {
            StorageIOError::read_snapshot(Some(meta.signature()), AnyError::new(&e))
        })?;
        *lock(&self.state) = state;
        *lock(&self.snapshot) = Some(StoredSnapshot {
            meta: meta.clone(),
            data,
        });
        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<Snapshot<KvConfig>>, StorageError<u64>> {
        self.snapshot_reads.fetch_add(1, Ordering::Relaxed);
        Ok(lock(&self.snapshot).clone().map(|s| Snapshot {
            meta: s.meta,
            snapshot: Box::new(Cursor::new(s.data)),
        }))
    }
}

#[cfg(test)]
mod tests {
    use openraft::{CommittedLeaderId, Membership};

    use super::*;

    fn entry(index: u64, payload: EntryPayload<KvConfig>) -> Entry<KvConfig> {
        Entry {
            log_id: LogId::new(CommittedLeaderId::new(1, 1), index),
            payload,
        }
    }

    fn set(key: &str, value: &str) -> EntryPayload<KvConfig> {
        EntryPayload::Normal(KvRequest::Set {
            key: key.into(),
            value: value.into(),
        })
    }

    #[tokio::test]
    async fn applies_writes_and_reports_previous_values() {
        let mut sm = KvStateMachine::default();
        let responses = sm
            .apply(vec![
                entry(1, EntryPayload::Blank),
                entry(2, set("a", "1")),
                entry(3, set("a", "2")),
                entry(
                    4,
                    EntryPayload::Normal(KvRequest::Delete { key: "a".into() }),
                ),
                entry(5, set("b", "3")),
            ])
            .await
            .unwrap();
        let previous: Vec<Option<&str>> = responses.iter().map(|r| r.previous.as_deref()).collect();
        assert_eq!(previous, [None, None, Some("1"), Some("2"), None]);
        assert_eq!(sm.get("a"), None);
        assert_eq!(sm.get("b").as_deref(), Some("3"));
        assert_eq!(sm.last_applied().map(|id| id.index), Some(5));
    }

    #[tokio::test]
    async fn membership_entries_are_recorded() {
        let mut sm = KvStateMachine::default();
        let membership = Membership::new(vec![[1_u64].into()], None);
        sm.apply(vec![entry(1, EntryPayload::Membership(membership.clone()))])
            .await
            .unwrap();
        let (applied, stored) = sm.applied_state().await.unwrap();
        assert_eq!(applied.map(|id| id.index), Some(1));
        assert_eq!(stored.membership(), &membership);
    }

    #[tokio::test]
    async fn snapshots_round_trip_into_another_machine() {
        let mut empty = KvStateMachine::default();
        let first = empty
            .get_snapshot_builder()
            .await
            .build_snapshot()
            .await
            .unwrap();
        assert_eq!(first.meta.snapshot_id, "none-1");

        let mut source = KvStateMachine::default();
        source.apply(vec![entry(1, set("k", "v"))]).await.unwrap();
        let snapshot = source
            .get_snapshot_builder()
            .await
            .build_snapshot()
            .await
            .unwrap();
        assert!(
            snapshot.meta.snapshot_id.ends_with("-1-1"),
            "{}",
            snapshot.meta.snapshot_id
        );
        assert_eq!(
            source.get_current_snapshot().await.unwrap().unwrap().meta,
            snapshot.meta
        );

        let mut target = KvStateMachine::default();
        assert_eq!(
            target.get_current_snapshot().await.unwrap().map(|s| s.meta),
            None
        );
        let mut buffer = target.begin_receiving_snapshot().await.unwrap();
        buffer
            .get_mut()
            .extend_from_slice(snapshot.snapshot.get_ref());
        target
            .install_snapshot(&snapshot.meta, buffer)
            .await
            .unwrap();
        assert_eq!(target.data(), source.data());
        assert_eq!(
            target.get_current_snapshot().await.unwrap().unwrap().meta,
            snapshot.meta
        );
    }

    #[tokio::test]
    async fn corrupt_snapshots_are_rejected() {
        let mut sm = KvStateMachine::default();
        let err = sm
            .install_snapshot(
                &SnapshotMeta::default(),
                Box::new(Cursor::new(vec![0xff; 4])),
            )
            .await;
        assert!(err.is_err());
    }

    #[test]
    fn poisoned_state_is_still_readable() {
        let sm = KvStateMachine::default();
        let shared = sm.clone();
        let _ = std::thread::spawn(move || {
            let _guard = shared.state.lock().unwrap();
            panic!("poison");
        })
        .join();
        assert_eq!(sm.get("x"), None);
    }
}
