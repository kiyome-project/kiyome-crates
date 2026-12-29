//! Snapshot files shared by the products (SNAP-001).
//!
//! - [`archive`]: the tar.gz container with `meta.json`, `state.bin` and
//!   `SHA256SUMS`. It is the same for Nomad and Consul (ronin and unsu
//!   `docs/protocol/snapshot.md` §1).
//! - [`state_bin`]: the `state.bin` framing: a msgpack header, then
//!   `[type u8][msgpack value]` records to end of file.

pub mod archive;
pub mod state_bin;

pub use archive::{
    Archive, ArchiveError, Configuration, EndError, Limits, Server, SnapshotMeta,
    check_archive_end, check_archive_end_streamed, read_archive, read_archive_streamed,
    read_archive_with_limits, snapshot_id, write_archive, write_archive_with,
};
pub use state_bin::{Record, RecordReader, Records, StateBin, StateBinError};
