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
use std::io::{self, Read, Write};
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
    /// Byte length of `state.bin`. [`write_archive`] and
    /// [`write_archive_with`] set it.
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
    /// A file other than `meta.json`, `state.bin` and `SHA256SUMS`, or an entry of a type that
    /// [`read_archive_with_limits`] refuses, under any name.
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
    /// `Size` in `meta.json` is not the length of `state.bin`. When writing,
    /// [`write_archive_with`] was not given the length it was told.
    #[error("snapshot meta.json size {meta} but state.bin has {actual} bytes")]
    Size {
        /// `Size` from `meta.json`.
        meta: u64,
        /// Length of `state.bin`. When writing too much, the length up to
        /// the first piece that did not fit.
        actual: u64,
    },
}

fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn hex(digest: &[u8]) -> String {
    digest.iter().fold(String::with_capacity(64), |mut s, b| {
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

/// The tar header of a member of `size` bytes.
fn header(name: &str, size: u64, mtime: u64) -> io::Result<tar::Header> {
    let mut header = tar::Header::new_ustar();
    header.set_size(size);
    header.set_mode(0o600);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(mtime);
    header.set_entry_type(tar::EntryType::Regular);
    header.set_device_major(0)?;
    header.set_device_minor(0)?;
    header.set_path(name)?;
    set_checksum(&mut header);
    Ok(header)
}

/// Why [`StateWriter`] stopped taking bytes.
enum Failure {
    /// Given more than the announced length: this many bytes so far.
    Long(u64),
    /// Writing to the sink failed.
    Io(io::Error),
}

/// The writer [`write_archive_with`] hands out: hashes and counts `state.bin`
/// on its way into the archive. A failure is kept, so a producer that ignores
/// it cannot end up with an `Ok`.
struct StateWriter<'a, W: Write> {
    out: &'a mut W,
    hash: Sha256,
    announced: u64,
    written: u64,
    failure: Option<Failure>,
}

impl<W: Write> StateWriter<'_, W> {
    fn check(&self) -> io::Result<()> {
        match &self.failure {
            None => Ok(()),
            Some(Failure::Long(_)) => Err(io::Error::other("state.bin is too long")),
            Some(Failure::Io(e)) => Err(io::Error::new(e.kind(), e.to_string())),
        }
    }
}

impl<W: Write> Write for StateWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.check()?;
        if len(buf) > self.announced - self.written {
            self.failure = Some(Failure::Long(self.written.saturating_add(len(buf))));
        } else if let Err(e) = self.out.write_all(buf) {
            self.failure = Some(Failure::Io(e));
        } else {
            self.hash.update(buf);
            self.written += len(buf);
        }
        self.check().map(|()| buf.len())
    }

    /// Does not flush the sink: that would change the compressed bytes.
    fn flush(&mut self) -> io::Result<()> {
        self.check()
    }
}

/// Writes a snapshot archive of `state_bin` to `out` and returns `out`.
///
/// `meta.size` is replaced by the length of `state_bin`. `mtime` (unix seconds)
/// is the modification time of the tar entries.
///
/// # Errors
/// [`ArchiveError::Io`] if writing fails, [`ArchiveError::Meta`] if the
/// metadata cannot be encoded. After an error, `out` holds a partial archive
/// that must be thrown away.
pub fn write_archive<W: Write>(
    out: W,
    meta: &SnapshotMeta,
    state_bin: &[u8],
    mtime: u64,
) -> Result<W, ArchiveError> {
    write_archive_with(out, meta, len(state_bin), mtime, |w| w.write_all(state_bin))
}

/// [`write_archive`] for a `state.bin` that is not held in memory: `write`
/// gives its `state_bin_len` bytes, in any number of pieces. The tar stream is
/// the same. The compressed bytes are the same only with flate2's default
/// backend (`miniz_oxide`): another one, which any crate in the build can
/// enable, may compress pieces differently.
///
/// `meta.size` is replaced by `state_bin_len`. Flushing the writer handed to
/// `write` does not flush `out`.
///
/// # Errors
/// [`ArchiveError::Size`] if `write` gives more or fewer than `state_bin_len`
/// bytes, [`ArchiveError::Io`] if writing to `out` or `write` itself fails,
/// [`ArchiveError::Meta`] if the metadata cannot be encoded. After an error,
/// `out` holds a partial archive (it may even end like a whole gzip or tar
/// stream) that must be thrown away.
pub fn write_archive_with<W: Write>(
    out: W,
    meta: &SnapshotMeta,
    state_bin_len: u64,
    mtime: u64,
    write: impl FnOnce(&mut dyn Write) -> io::Result<()>,
) -> Result<W, ArchiveError> {
    let meta = SnapshotMeta {
        size: state_bin_len,
        ..meta.clone()
    };
    let mut meta_json = serde_json::to_vec(&meta)?;
    meta_json.push(b'\n');

    let gz = flate2::GzBuilder::new().write(out, Compression::default());
    let mut tar = tar::Builder::new(gz);
    tar.append(&header(META, len(&meta_json), mtime)?, meta_json.as_slice())?;

    // `tar::Builder` only takes a reader, so this entry is written by hand:
    // header, data, zeros to the next 512-byte block.
    let gz = tar.get_mut();
    gz.write_all(header(STATE, state_bin_len, mtime)?.as_bytes())?;
    let mut state = StateWriter {
        out: gz,
        hash: Sha256::new(),
        announced: state_bin_len,
        written: 0,
        failure: None,
    };
    let produced = write(&mut state);
    match state.failure {
        Some(Failure::Long(actual)) => {
            return Err(ArchiveError::Size {
                meta: state_bin_len,
                actual,
            });
        }
        Some(Failure::Io(e)) => return Err(e.into()),
        None => produced?,
    }
    if state.written != state_bin_len {
        return Err(ArchiveError::Size {
            meta: state_bin_len,
            actual: state.written,
        });
    }
    let state_hash = hex(&state.hash.finalize());
    let padding = (512 - state_bin_len % 512) % 512;
    io::copy(&mut io::repeat(0).take(padding), state.out)?;

    let sums = format!(
        "{}  {META}\n{state_hash}  {STATE}\n",
        sha256_hex(&meta_json)
    );
    tar.append(&header(SUMS, len(sums.as_bytes()), mtime)?, sums.as_bytes())?;
    Ok(tar.into_inner()?.finish()?)
}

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
/// So does an entry that describes others or a sparse file (GNU `L`, `K` and
/// `S`, PAX `x` and `g`), whatever its name: the tar reader would hold its data
/// in memory. Ours have none; Go's tar writer, by which others may be made, adds an
/// `x` entry only to a member of 8 GiB or more.
///
/// # Errors
/// An [`ArchiveError`] for input that is not gzip/tar, misses or duplicates
/// a file, has extra files, fails a checksum, or has invalid metadata.
pub fn read_archive_with_limits<R: Read>(
    input: R,
    limits: Limits,
) -> Result<Archive, ArchiveError> {
    let (meta, state_bin) = read_archive_streamed(input, limits, |state| {
        let mut data = Vec::new();
        state.read_to_end(&mut data)?;
        Ok::<_, ArchiveError>(data)
    })?;
    Ok(Archive { meta, state_bin })
}

/// Reads and verifies as [`read_archive_with_limits`], and gives `state.bin` to `state` as a
/// stream instead of holding it ([`RecordReader`](crate::RecordReader) splits it).
///
/// `state` runs before the checksums are known, and before `meta.json` is read if that member
/// comes later: what it returns counts only when the whole archive holds. It need not read to
/// the end, and is not called for an archive without a `state.bin` or with one over its limit.
///
/// # Errors
/// As [`read_archive_with_limits`], also when `state` fails; the error of `state` for an archive
/// that is valid. When the input fails inside `state.bin`, the stream fails with an error of the
/// same kind, and the answer is the archive's error, whatever `state` makes of it.
pub fn read_archive_streamed<R: Read, T, E: From<ArchiveError>>(
    input: R,
    limits: Limits,
    state: impl FnOnce(&mut dyn Read) -> Result<T, E>,
) -> Result<(SnapshotMeta, T), E> {
    let (meta, state) = read_members(input, limits, state)?;
    Ok((meta, state?))
}

/// The member `state.bin` on its way to its reader: hashed, counted, and with the failure of the
/// input kept, so that a reader cannot hide it.
struct StateReader<R> {
    inner: R,
    hash: Sha256,
    read: u64,
    failure: Option<io::Error>,
}

impl<R: Read> Read for StateReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            // The tar reader would take the 0 for the end of the member.
            return Ok(0);
        }
        let copy = |e: &io::Error| io::Error::new(e.kind(), e.to_string());
        if let Some(e) = &self.failure {
            return Err(copy(e));
        }
        let read = self.inner.read(buf);
        match &read {
            Ok(n) => {
                let data = buf.get(..*n).unwrap_or_default();
                self.hash.update(data);
                self.read = self.read.saturating_add(len(data));
            }
            // Whoever reads tries again.
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => {
                let copy = copy(e);
                self.failure = read.err();
                return Err(copy);
            }
        }
        read
    }
}

/// `meta.json` of a valid archive, and what `state` made of `state.bin`.
fn read_members<R: Read, T>(
    input: R,
    limits: Limits,
    state: impl FnOnce(&mut dyn Read) -> T,
) -> Result<(SnapshotMeta, T), ArchiveError> {
    let mut state = Some(state);
    // What `state` returned, and the length and checksum of `state.bin`.
    let mut read_state = None;
    let mut small: [Option<Vec<u8>>; 2] = [None, None];
    let gzip_failed = Rc::new(Cell::new(false));
    let mut tar = tar::Archive::new(Watched {
        inner: GzDecoder::new(input),
        failed: Rc::clone(&gzip_failed),
    });
    // An error while reading is gzip's if the decoder failed, else tar's.
    let fail = |e: std::io::Error| {
        if gzip_failed.get() {
            ArchiveError::Gzip(e)
        } else {
            ArchiveError::Tar(e)
        }
    };
    let mut entries = 0_usize;
    // Raw: the reader takes no entry together with others that describe it.
    for entry in tar.entries().map_err(fail)?.raw(true) {
        let mut entry = entry.map_err(fail)?;
        entries += 1;
        let name = entry.path().map_err(fail)?.to_string_lossy().into_owned();
        let kind = entry.header().entry_type();
        if matches!(kind.as_byte(), b'L' | b'K' | b'S' | b'x' | b'g') {
            return Err(ArchiveError::Unexpected(name));
        }
        let too_large = |member, limit| ArchiveError::TooLarge { member, limit };
        if name == STATE {
            let state = state.take().ok_or(ArchiveError::Duplicate(STATE))?;
            let limit = limits.state_bin;
            if entry.size() > limit {
                return Err(too_large(STATE, limit));
            }
            let mut data = StateReader {
                inner: entry.take(limit.saturating_add(1)),
                hash: Sha256::new(),
                read: 0,
                failure: None,
            };
            let answer = state(&mut data);
            // The rest counts too; a failure is kept in `data`.
            let _ = io::copy(&mut data, &mut io::sink());
            if let Some(e) = data.failure {
                return Err(fail(e));
            }
            if data.read > limit {
                return Err(too_large(STATE, limit));
            }
            read_state = Some((answer, data.read, hex(&data.hash.finalize())));
            continue;
        }
        let (slot, name) = match name.as_str() {
            META => (&mut small[0], META),
            SUMS => (&mut small[1], SUMS),
            _ => return Err(ArchiveError::Unexpected(name)),
        };
        if slot.is_some() {
            return Err(ArchiveError::Duplicate(name));
        }
        let limit = limits.small_member;
        if entry.size() > limit {
            return Err(too_large(name, limit));
        }
        let mut data = Vec::new();
        (&mut entry)
            .take(limit.saturating_add(1))
            .read_to_end(&mut data)
            .map_err(fail)?;
        if len(&data) > limit {
            return Err(too_large(name, limit));
        }
        *slot = Some(data);
    }
    if entries == 0 {
        // Gzip that holds no tar entry at all: a cut or empty tar.
        return Err(ArchiveError::Tar(std::io::ErrorKind::UnexpectedEof.into()));
    }
    let [meta_json, sums] = small;
    let meta_json = meta_json.ok_or(ArchiveError::Missing(META))?;
    let (state, actual, state_hash) = read_state.ok_or(ArchiveError::Missing(STATE))?;
    let sums = sums.ok_or(ArchiveError::Missing(SUMS))?;

    verify_sums(&sums, &meta_json, &state_hash)?;
    let meta: SnapshotMeta = serde_json::from_slice(&meta_json)?;
    if meta.version != META_VERSION {
        return Err(ArchiveError::Version(meta.version));
    }
    if meta.size != actual {
        return Err(ArchiveError::Size {
            meta: meta.size,
            actual,
        });
    }
    Ok((meta, state))
}

/// A reader that notes whether its gzip decoder failed, so that
/// [`read_archive`] can tell a body that is not gzip from gzip that holds
/// no tar (the reference words them differently, plan Q101).
struct Watched<R> {
    inner: GzDecoder<R>,
    failed: Rc<Cell<bool>>,
}

impl<R: Read> Read for Watched<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buf);
        read.inspect_err(|_| self.failed.set(true))
    }
}

fn verify_sums(sums: &[u8], meta_json: &[u8], state_hash: &str) -> Result<(), ArchiveError> {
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
    if !state_hex.eq_ignore_ascii_case(state_hash) {
        return Err(ArchiveError::Checksum(STATE));
    }
    Ok(())
}

/// Why [`check_archive_end`] or [`check_archive_end_streamed`] refused an archive.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EndError {
    /// The decompressed stream is longer than `bound` plus 1 MiB.
    #[error("snapshot archive decompresses to more than {limit} bytes")]
    TooLarge {
        /// `bound` plus 1 MiB.
        limit: u64,
    },
    /// A tar entry that is not the next member as a regular file without a prefix.
    #[error(
        "snapshot archive member {found:?} of tar type {:?} is not the regular file {expected}",
        char::from(*kind)
    )]
    Member {
        /// The member due at this place.
        expected: &'static str,
        /// The entry's name field.
        found: String,
        /// The entry's tar type byte.
        kind: u8,
    },
    /// A member's tar size field does not read.
    #[error("snapshot archive member {0} has an invalid tar size")]
    Size(&'static str),
    /// A non-zero block where the tar's first end block belongs.
    #[error("snapshot archive has a member after meta.json, state.bin and SHA256SUMS")]
    AfterMembers,
    /// Decompressed bytes after the tar's two end blocks.
    #[error("snapshot archive has {0} bytes after its tar end blocks")]
    Unread(u64),
    /// Bytes after the gzip stream.
    #[error("snapshot archive has {0} bytes after its gzip stream")]
    AfterGzip(u64),
    /// The input is not gzip, or the gzip or the tar is cut or corrupt.
    #[error("snapshot archive: {0}")]
    Io(#[from] std::io::Error),
}

/// Refuses an `archive` unless its tar is exactly `meta.json`, `state.bin` and `SHA256SUMS` as
/// regular files in that order, and nothing follows the tar's end blocks or its gzip stream
/// (unsu M4c-Q115, Q116). Everything decompressed is capped at `bound` (the members and the
/// tar's overhead) plus 1 MiB. It checks the layout only: [`read_archive_with_limits`] checks
/// the members. A tar that ends after its last member, without one or both of its end blocks,
/// passes: as unsu's own check did, so unsu's answers do not change (ruling M4d-Q8).
///
/// # Errors
/// An [`EndError`] naming the first thing that does not hold.
pub fn check_archive_end(archive: &[u8], bound: u64) -> Result<(), EndError> {
    check_archive_end_streamed(archive, bound)
}

/// Checks as [`check_archive_end`], for an `archive` that comes as a stream, such as a file, and
/// holds none of it. It reads `archive` to its end if the tar holds, so that it can count the bytes
/// behind the gzip stream. `bound` does not count those: who reads from a peer limits the stream.
///
/// # Errors
/// As [`check_archive_end`]. An error of `archive` itself is [`EndError::Io`] with the same kind.
pub fn check_archive_end_streamed<R: Read>(archive: R, bound: u64) -> Result<(), EndError> {
    let cap = bound.saturating_add(1 << 20);
    let mut gz = flate2::bufread::GzDecoder::new(io::BufReader::new(archive));
    let mut tar = (&mut gz).take(cap.saturating_add(1));
    // An error once the cap is used up is the cap's.
    let fail = |left: u64, e: io::Error| {
        if left == 0 {
            EndError::TooLarge { limit: cap }
        } else {
            EndError::Io(e)
        }
    };
    let mut block = [0_u8; 512];
    for name in [META, STATE, SUMS] {
        let read = tar.read_exact(&mut block);
        read.map_err(|e| fail(tar.limit(), e))?;
        let found = field(&block, 0..100);
        let kind = block.get(156).copied().unwrap_or(0);
        // No PAX (`x`, `g`) or GNU (`L`, `K`, `S`) entries, which a reader may apply to the
        // next member; `0` and NUL are regular files.
        if !matches!(kind, b'0' | 0) || found != name || !field(&block, 345..500).is_empty() {
            return Err(EndError::Member {
                expected: name,
                found,
                kind,
            });
        }
        let padded = tar_size(&block)
            .and_then(|size| size.checked_next_multiple_of(512))
            .ok_or(EndError::Size(name))?;
        let copied = io::copy(&mut (&mut tar).take(padded), &mut io::sink());
        if copied.map_err(|e| fail(tar.limit(), e))? != padded {
            return Err(fail(tar.limit(), io::ErrorKind::UnexpectedEof.into()));
        }
    }
    // A tar ends at two zero blocks.
    let mut end = Vec::new();
    let read = (&mut tar).take(1024).read_to_end(&mut end);
    read.map_err(|e| fail(tar.limit(), e))?;
    let (first, second) = end.split_at(end.len().min(512));
    if first.iter().any(|&b| b != 0) {
        return Err(EndError::AfterMembers);
    }
    let rest = io::copy(&mut tar, &mut io::sink());
    let mut unread = rest.map_err(|e| fail(tar.limit(), e))?;
    if tar.limit() == 0 {
        return Err(EndError::TooLarge { limit: cap });
    }
    if second.iter().any(|&b| b != 0) {
        unread = unread.saturating_add(len(second));
    }
    if unread > 0 {
        return Err(EndError::Unread(unread));
    }
    match io::copy(&mut gz.into_inner(), &mut io::sink())? {
        0 => Ok(()),
        n => Err(EndError::AfterGzip(n)),
    }
}

/// A NUL-terminated tar header field.
fn field(header: &[u8; 512], at: std::ops::Range<usize>) -> String {
    let field = header.get(at).unwrap_or_default();
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(field.get(..end).unwrap_or_default()).into_owned()
}

/// The data size in a tar header: octal, or base-256 when the first byte has its high bit.
fn tar_size(header: &[u8; 512]) -> Option<u64> {
    let field = header.get(124..136)?;
    let (&first, rest) = field.split_first()?;
    if first & 0x80 != 0 {
        return rest.iter().try_fold(u64::from(first & 0x7f), |n, &b| {
            n.checked_mul(256)?.checked_add(u64::from(b))
        });
    }
    let text = std::str::from_utf8(field).ok()?.trim_matches(['\0', ' ']);
    if text.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(text, 8).ok()
}
