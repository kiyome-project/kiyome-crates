//! The snapshot archive: what `operator snapshot save` writes and what Raft
//! snapshots are stored as (docs/protocol/snapshot.md §1; SNAP-001, D-04).
//!
//! A gzip-compressed tar archive of `meta.json`, `state.bin` and
//! `SHA256SUMS`. Writing follows the Nomad 2.0.7 capture (the Consul 2.1.1
//! capture has the same form, see `tests/archive.rs`): ustar entries in
//! that order, mode 0600, owner 0, compact JSON with a trailing newline.
//! Reading checks every entry against `SHA256SUMS` and `Size` against
//! `state.bin`, and rejects archives with missing, extra or duplicate files.

use std::cell::Cell;
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::rc::Rc;

use base64::engine::general_purpose::STANDARD as BASE64;
use flate2::Compression;
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const META: &str = "meta.json";
const STATE: &str = "state.bin";
const SUMS: &str = "SHA256SUMS";

/// The `meta.json` format version Nomad 2.0.7 writes.
pub const META_VERSION: u32 = 1;

/// `meta.json`: Raft metadata of the snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct SnapshotMeta {
    /// Format version, [`META_VERSION`].
    pub version: u32,
    /// `<term>-<index>-<unix millis>`, see [`snapshot_id`].
    #[serde(rename = "ID")]
    pub id: String,
    /// Raft index of the last entry the snapshot covers.
    pub index: u64,
    /// Raft term of that entry.
    pub term: u64,
    /// Server addresses in the legacy peer encoding: base64 of a msgpack
    /// array of strings.
    #[serde(with = "peers")]
    pub peers: Vec<String>,
    /// The Raft configuration at the snapshot.
    pub configuration: Configuration,
    /// Raft index of that configuration.
    pub configuration_index: u64,
    /// Byte length of `state.bin`. [`write_archive`] sets it.
    pub size: u64,
}

impl SnapshotMeta {
    /// Metadata for a snapshot at `index`/`term` taken at `unix_millis`.
    ///
    /// `peers` lists the address of every server in `configuration`. The
    /// capture has a single voter, so whether Nomad leaves out non-voters
    /// is open (docs/protocol/snapshot.md).
    #[must_use]
    pub fn new(
        term: u64,
        index: u64,
        unix_millis: u64,
        configuration: Configuration,
        configuration_index: u64,
    ) -> Self {
        Self {
            version: META_VERSION,
            id: snapshot_id(term, index, unix_millis),
            index,
            term,
            peers: configuration
                .servers
                .iter()
                .map(|s| s.address.clone())
                .collect(),
            configuration,
            configuration_index,
            size: 0,
        }
    }
}

/// The snapshot id format: `<term>-<index>-<unix millis>`.
#[must_use]
pub fn snapshot_id(term: u64, index: u64, unix_millis: u64) -> String {
    format!("{term}-{index}-{unix_millis}")
}

/// A Raft configuration: the servers and their votes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Configuration {
    /// The servers.
    pub servers: Vec<Server>,
}

/// One server of a [`Configuration`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Server {
    /// Vote: `0` is a voter (the only value observed so far).
    pub suffrage: u8,
    /// Server node id.
    #[serde(rename = "ID")]
    pub id: String,
    /// RPC address, `host:port`.
    pub address: String,
}

mod peers {
    use super::BASE64;
    use base64::Engine as _;
    use serde::de::Error as _;
    use serde::ser::Error as _;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(peers: &[String], s: S) -> Result<S::Ok, S::Error> {
        let bytes = kiyome_codec::to_vec(&peers).map_err(S::Error::custom)?;
        s.serialize_str(&BASE64.encode(bytes))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
        let text = String::deserialize(d)?;
        let bytes = BASE64.decode(text).map_err(D::Error::custom)?;
        kiyome_codec::from_slice(&bytes).map_err(D::Error::custom)
    }
}

/// A snapshot archive read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Archive {
    /// `meta.json`.
    pub meta: SnapshotMeta,
    /// `state.bin`, split by [`StateBin`](crate::StateBin).
    pub state_bin: Vec<u8>,
}

/// A snapshot archive that cannot be read or written.
#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    /// Writing failed.
    #[error("snapshot archive: {0}")]
    Io(#[from] std::io::Error),
    /// The input is not gzip, or its gzip stream is cut or corrupt.
    #[error("snapshot archive: gzip: {0}")]
    Gzip(std::io::Error),
    /// The gzip stream does not hold a tar archive, or the tar is cut.
    #[error("snapshot archive: tar: {0}")]
    Tar(std::io::Error),
    /// A required file is missing.
    #[error("snapshot archive has no {0}")]
    Missing(&'static str),
    /// A file other than `meta.json`, `state.bin` and `SHA256SUMS`.
    #[error("snapshot archive has an unexpected file {0:?}")]
    Unexpected(String),
    /// A file appears twice.
    #[error("snapshot archive has {0} twice")]
    Duplicate(&'static str),
    /// `SHA256SUMS` is malformed or does not list exactly the two files.
    #[error("snapshot SHA256SUMS: {0}")]
    Sums(String),
    /// A file does not match its checksum.
    #[error("snapshot {0} does not match its SHA-256 checksum")]
    Checksum(&'static str),
    /// `meta.json` is not valid.
    #[error("snapshot meta.json: {0}")]
    Meta(#[from] serde_json::Error),
    /// `meta.json` has a format version other than [`META_VERSION`].
    #[error("snapshot meta.json version {0} is not supported")]
    Version(u32),
    /// A member is larger than its [`Limits`] entry.
    #[error("snapshot {member} is larger than the limit of {limit} bytes")]
    TooLarge {
        /// The member.
        member: &'static str,
        /// The limit it exceeded.
        limit: u64,
    },
    /// `Size` in `meta.json` is not the length of `state.bin`.
    #[error("snapshot meta.json size {meta} but state.bin has {actual} bytes")]
    Size {
        /// `Size` from `meta.json`.
        meta: u64,
        /// Length of `state.bin`.
        actual: u64,
    },
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn len(data: &[u8]) -> u64 {
    u64::try_from(data.len()).unwrap_or(u64::MAX)
}

/// Writes the header checksum as six octal digits, NUL and space, as the
/// capture has it (the `tar` crate writes seven digits and NUL; both are
/// valid ustar).
fn set_checksum(header: &mut tar::Header) {
    // The sum is taken with the checksum field as eight spaces. At most
    // 512 × 255, it always fits six octal digits.
    header.as_old_mut().cksum = [b' '; 8];
    let sum: u32 = header.as_bytes().iter().map(|&b| u32::from(b)).sum();
    let field = format!("{sum:06o}\0 ");
    for (dst, src) in header.as_old_mut().cksum.iter_mut().zip(field.bytes()) {
        *dst = src;
    }
}

/// Writes a snapshot archive of `state_bin` to `out` and returns `out`.
///
/// `meta.size` is replaced by the length of `state_bin`. `mtime` (unix seconds)
/// is the modification time of the tar entries.
///
/// # Errors
/// [`ArchiveError::Io`] if writing fails, [`ArchiveError::Meta`] if the
/// metadata cannot be encoded.
pub fn write_archive<W: Write>(
    out: W,
    meta: &SnapshotMeta,
    state_bin: &[u8],
    mtime: u64,
) -> Result<W, ArchiveError> {
    let meta = SnapshotMeta {
        size: len(state_bin),
        ..meta.clone()
    };
    let mut meta_json = serde_json::to_vec(&meta)?;
    meta_json.push(b'\n');
    let sums = format!(
        "{}  {META}\n{}  {STATE}\n",
        sha256_hex(&meta_json),
        sha256_hex(state_bin)
    );

    let gz = flate2::GzBuilder::new().write(out, Compression::default());
    let mut tar = tar::Builder::new(gz);
    for (name, data) in [
        (META, meta_json.as_slice()),
        (STATE, state_bin),
        (SUMS, sums.as_bytes()),
    ] {
        let mut header = tar::Header::new_ustar();
        header.set_size(len(data));
        header.set_mode(0o600);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(mtime);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_device_major(0)?;
        header.set_device_minor(0)?;
        header.set_path(name)?;
        set_checksum(&mut header);
        tar.append(&header, data)?;
    }
    Ok(tar.into_inner()?.finish()?)
}

/// Bytes the whole decompressed archive may hold beyond its three members'
/// limits: tar headers, padding and end blocks.
const ARCHIVE_OVERHEAD: u64 = 64 * 1024;

/// Size limits for [`read_archive_with_limits`]. Restoring a snapshot is a
/// trust boundary, so a member larger than its limit is refused unread.
///
/// A product passes its own limits when it knows better than
/// [`Limits::DEFAULT`] (for example, the free memory of the server).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Largest `state.bin`, in bytes.
    pub state_bin: u64,
    /// Largest `meta.json` or `SHA256SUMS`, in bytes.
    pub small_member: u64,
}

impl Limits {
    /// 4 GiB for `state.bin`, 1 MiB for each of the other two members.
    pub const DEFAULT: Self = Self {
        state_bin: 4 << 30,
        small_member: 1 << 20,
    };
}

/// Reads and verifies a snapshot archive with [`Limits::DEFAULT`].
///
/// # Errors
/// See [`read_archive_with_limits`].
pub fn read_archive<R: Read>(input: R) -> Result<Archive, ArchiveError> {
    read_archive_with_limits(input, Limits::DEFAULT)
}

/// Reads and verifies a snapshot archive, refusing members over `limits`.
///
/// A member is refused when its tar header size exceeds the limit, before
/// any of it is read. The body is also read through `take(limit + 1)`, so a
/// header that understates it cannot make the reader allocate more. The
/// first entry that is not one of the three members fails the read unread.
///
/// # Errors
/// An [`ArchiveError`] for input that is not gzip/tar, misses or duplicates
/// a file, has extra files, fails a checksum, or has invalid metadata.
pub fn read_archive_with_limits<R: Read>(
    input: R,
    limits: Limits,
) -> Result<Archive, ArchiveError> {
    let mut files: [Option<Vec<u8>>; 3] = [None, None, None];
    let gzip_failed = Rc::new(Cell::new(false));
    let exceeded = Rc::new(Cell::new(false));
    // The tar reader buffers GNU long-name and PAX entries itself, past the
    // per-member checks below, so the whole decompressed stream is capped too.
    let total = limits
        .state_bin
        .saturating_add(limits.small_member.saturating_mul(2))
        .saturating_add(ARCHIVE_OVERHEAD);
    let mut tar = tar::Archive::new(Watched {
        inner: GzDecoder::new(input),
        failed: Rc::clone(&gzip_failed),
        remaining: total,
        exceeded: Rc::clone(&exceeded),
    });
    // An error while reading is gzip's if the decoder failed, else tar's.
    let fail = |e: std::io::Error| {
        if exceeded.get() {
            ArchiveError::TooLarge {
                member: "archive",
                limit: total,
            }
        } else if gzip_failed.get() {
            ArchiveError::Gzip(e)
        } else {
            ArchiveError::Tar(e)
        }
    };
    let mut entries = 0_usize;
    for entry in tar.entries().map_err(fail)? {
        let mut entry = entry.map_err(fail)?;
        entries += 1;
        let name = entry.path().map_err(fail)?.to_string_lossy().into_owned();
        let (slot, name) = match name.as_str() {
            META => (&mut files[0], META),
            STATE => (&mut files[1], STATE),
            SUMS => (&mut files[2], SUMS),
            _ => return Err(ArchiveError::Unexpected(name)),
        };
        if slot.is_some() {
            return Err(ArchiveError::Duplicate(name));
        }
        let limit = if name == STATE {
            limits.state_bin
        } else {
            limits.small_member
        };
        let too_large = || ArchiveError::TooLarge {
            member: name,
            limit,
        };
        if entry.size() > limit {
            return Err(too_large());
        }
        let mut data = Vec::new();
        (&mut entry)
            .take(limit.saturating_add(1))
            .read_to_end(&mut data)
            .map_err(fail)?;
        if len(&data) > limit {
            return Err(too_large());
        }
        *slot = Some(data);
    }
    if entries == 0 {
        // Gzip that holds no tar entry at all: a cut or empty tar.
        return Err(ArchiveError::Tar(std::io::ErrorKind::UnexpectedEof.into()));
    }
    let [meta_json, state, sums] = files;
    let meta_json = meta_json.ok_or(ArchiveError::Missing(META))?;
    let state = state.ok_or(ArchiveError::Missing(STATE))?;
    let sums = sums.ok_or(ArchiveError::Missing(SUMS))?;

    verify_sums(&sums, &meta_json, &state)?;
    let meta: SnapshotMeta = serde_json::from_slice(&meta_json)?;
    if meta.version != META_VERSION {
        return Err(ArchiveError::Version(meta.version));
    }
    if meta.size != len(&state) {
        return Err(ArchiveError::Size {
            meta: meta.size,
            actual: len(&state),
        });
    }
    Ok(Archive {
        meta,
        state_bin: state,
    })
}

/// A reader that notes whether its gzip decoder failed, so that
/// [`read_archive`] can tell a body that is not gzip from gzip that holds
/// no tar (the reference words them differently, plan Q101).
/// It also stops the stream once more than `remaining` bytes were read.
struct Watched<R> {
    inner: GzDecoder<R>,
    failed: Rc<Cell<bool>>,
    remaining: u64,
    exceeded: Rc<Cell<bool>>,
}

impl<R: Read> Read for Watched<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self
            .inner
            .read(buf)
            .inspect_err(|_| self.failed.set(true))?;
        let read = u64::try_from(n).unwrap_or(u64::MAX);
        if read > self.remaining {
            self.exceeded.set(true);
            return Err(std::io::Error::other(
                "snapshot archive exceeds its size limit",
            ));
        }
        self.remaining -= read;
        Ok(n)
    }
}

fn verify_sums(sums: &[u8], meta_json: &[u8], state: &[u8]) -> Result<(), ArchiveError> {
    let text = std::str::from_utf8(sums).map_err(|_| ArchiveError::Sums("not UTF-8".to_owned()))?;
    let mut listed: Vec<(&str, &str)> = Vec::new();
    for line in text.lines() {
        let (hex, name) = line
            .split_once("  ")
            .ok_or_else(|| ArchiveError::Sums(format!("malformed line {line:?}")))?;
        listed.push((name, hex));
    }
    listed.sort_unstable();
    let [(META, meta_hex), (STATE, state_hex)] = listed.as_slice() else {
        return Err(ArchiveError::Sums(format!(
            "lists {:?}, expected {META} and {STATE}",
            listed.iter().map(|(n, _)| *n).collect::<Vec<_>>()
        )));
    };
    if !meta_hex.eq_ignore_ascii_case(&sha256_hex(meta_json)) {
        return Err(ArchiveError::Checksum(META));
    }
    if !state_hex.eq_ignore_ascii_case(&sha256_hex(state)) {
        return Err(ArchiveError::Checksum(STATE));
    }
    Ok(())
}
