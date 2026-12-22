//! The Serf snapshot file (gossip.md §14): append-only text lines, replayed at start.
//!
//! Synchronous `std::fs` I/O: the `Pool` runs every call in `spawn_blocking`, outside every
//! lock. The file is the node's own, but its content is read as untrusted: lines over
//! [`SerfLimits::snapshot_line`] are skipped, the replayed alive set holds at most
//! [`SerfLimits::max_state_entries`] names, and a file over [`SerfLimits::snapshot_size`] is
//! refused (rulings M4b-Q79, M4b-Q114).

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::config::SerfLimits;

/// Buffered writes reach the file at most this often (gossip.md §14).
const FLUSH: Duration = Duration::from_millis(500);
/// After a failed append or compaction, the next compaction waits this long (gossip.md §14).
const RETRY: Duration = Duration::from_secs(30);
/// Bytes per alive member in the compaction threshold (gossip.md §14).
const BYTES_PER_MEMBER: u64 = 2 * 128;

/// One line of the snapshot file (gossip.md §14).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotRecord {
    /// `alive: <name> <ip:port>`: a member joined.
    Alive {
        /// Node name.
        name: String,
        /// Its address.
        addr: SocketAddr,
    },
    /// `not-alive: <name>`: a member left or failed.
    NotAlive {
        /// Node name.
        name: String,
    },
    /// `clock: <u64>`: the member clock minus 1.
    Clock(u64),
    /// `event-clock: <u64>`: the time of a delivered user event.
    EventClock(u64),
    /// `query-clock: <u64>`: the time of a delivered query.
    QueryClock(u64),
    /// `leave`: the node left on purpose.
    Leave,
}

/// The line for `r`, without its newline; `None` for an empty name, which replay would refuse,
/// and for a name holding CR or LF, so no line can be injected (ruling M4b-Q79).
#[must_use]
pub fn format_record(r: &SnapshotRecord) -> Option<String> {
    let safe = |name: &str| !name.is_empty() && !name.contains(['\r', '\n']);
    match r {
        SnapshotRecord::Alive { name, addr } => safe(name).then(|| format!("alive: {name} {addr}")),
        SnapshotRecord::NotAlive { name } => safe(name).then(|| format!("not-alive: {name}")),
        SnapshotRecord::Clock(v) => Some(format!("clock: {v}")),
        SnapshotRecord::EventClock(v) => Some(format!("event-clock: {v}")),
        SnapshotRecord::QueryClock(v) => Some(format!("query-clock: {v}")),
        SnapshotRecord::Leave => Some("leave".to_owned()),
    }
}

/// Parses one line without its newline (gossip.md §14). `alive` splits at the last space, so a
/// name may hold spaces and an IPv6 address is in brackets. A comment, a `coordinate:` line,
/// an unknown or malformed line, an empty name or one holding CR gives `None`.
#[must_use]
pub fn parse_line(line: &str) -> Option<SnapshotRecord> {
    let name = |n: &str| (!n.is_empty() && !n.contains('\r')).then(|| n.to_owned());
    if line == "leave" {
        return Some(SnapshotRecord::Leave);
    }
    let (key, rest) = line.split_once(": ")?;
    match key {
        "alive" => {
            let (n, addr) = rest.rsplit_once(' ')?;
            Some(SnapshotRecord::Alive {
                name: name(n)?,
                addr: addr.parse().ok()?,
            })
        }
        "not-alive" => Some(SnapshotRecord::NotAlive { name: name(rest)? }),
        "clock" => rest.parse().ok().map(SnapshotRecord::Clock),
        "event-clock" => rest.parse().ok().map(SnapshotRecord::EventClock),
        "query-clock" => rest.parse().ok().map(SnapshotRecord::QueryClock),
        _ => None,
    }
}

/// What a snapshot replay restores (gossip.md §14): the alive set, which is the rejoin list of
/// §13.6, and the last member, event and query clock values.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Replay {
    /// Alive members by name.
    pub alive: BTreeMap<String, SocketAddr>,
    /// The last `clock:` value.
    pub clock: u64,
    /// The last `event-clock:` value.
    pub event_clock: u64,
    /// The last `query-clock:` value.
    pub query_clock: u64,
}

impl Replay {
    fn apply(&mut self, r: SnapshotRecord, max_alive: usize) {
        match r {
            SnapshotRecord::Alive { name, addr } => {
                // ruling: M4b-Q79 — at most `max_state_entries` names.
                if self.alive.len() < max_alive || self.alive.contains_key(&name) {
                    self.alive.insert(name, addr);
                }
            }
            SnapshotRecord::NotAlive { name } => {
                self.alive.remove(&name);
            }
            SnapshotRecord::Clock(v) => self.clock = v,
            SnapshotRecord::EventClock(v) => self.event_clock = v,
            SnapshotRecord::QueryClock(v) => self.query_clock = v,
            // gossip.md §14, rulings M4b-Q79, M4b-Q117: no rejoin after leave; the clocks stay.
            SnapshotRecord::Leave => self.alive.clear(),
        }
    }
}

/// An open snapshot file (gossip.md §14).
#[derive(Debug)]
pub struct Snapshot {
    path: PathBuf,
    file: File,
    /// Bytes in the file.
    size: u64,
    /// Lines not yet written.
    buf: Vec<u8>,
    /// What a compaction writes.
    state: Replay,
    line_max: usize,
    min_compact: u64,
    /// The file size after the last compaction (ruling M4b-Q116).
    compacted: u64,
    next_flush: Duration,
    /// An append failed or the replayed file ended in a torn line, so the file may end in a
    /// partial line until a compaction (ruling M4b-Q117).
    broken: bool,
    /// After a failed append or compaction, no compaction before this time.
    retry_at: Option<Duration>,
    left: bool,
}

impl Snapshot {
    /// Opens or creates (mode 0600) the snapshot at `path` and replays it. A missing file is
    /// empty; lines over `snapshot_line` bytes, malformed lines and a last line without its
    /// newline (a write cut short, which forces a compaction before the next append) are
    /// skipped; the alive set holds at most `max_state_entries` names; `leave` clears the
    /// alive set but not the clocks (rulings M4b-Q79, M4b-Q117: no rejoin after leave).
    ///
    /// # Errors
    /// Any I/O error, [`io::ErrorKind::InvalidInput`] when `path` is not a regular file and
    /// [`io::ErrorKind::InvalidData`] for a file over `snapshot_size` (ruling M4b-Q114).
    pub fn open(path: &Path, limits: &SerfLimits) -> io::Result<(Self, Replay)> {
        let not_regular = || io::Error::new(io::ErrorKind::InvalidInput, "snapshot is not a file");
        // ruling: M4b-Q114 — checked before the open too, which could block on a FIFO.
        if std::fs::metadata(path).is_ok_and(|m| !m.is_file()) {
            return Err(not_regular());
        }
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .mode(0o600)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(not_regular());
        }
        let size = meta.len();
        // ruling: M4b-Q114 — a file over `snapshot_size` is refused whole.
        let max = u64::try_from(limits.snapshot_size).unwrap_or(u64::MAX);
        if size > max {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("snapshot is {size} bytes, over {max}"),
            ));
        }
        let (replay, torn) = replay(BufReader::new((&file).take(max)), limits)?;
        let snap = Self {
            path: path.to_owned(),
            file,
            size,
            buf: Vec::new(),
            state: replay.clone(),
            line_max: limits.snapshot_line,
            min_compact: u64::try_from(limits.snapshot_min_compact).unwrap_or(u64::MAX),
            compacted: 0,
            next_flush: FLUSH,
            // ruling: M4b-Q117 — a torn last line is compacted away before any append.
            broken: torn,
            retry_at: None,
            left: false,
        };
        Ok((snap, replay))
    }

    /// Buffers `r` for the next flush. Nothing is recorded after [`Snapshot::leave`], nor a
    /// name that is empty or holds CR or LF, nor a line over `snapshot_line` (ruling M4b-Q79),
    /// nor `Leave`, which only [`Snapshot::leave`] writes.
    pub fn record(&mut self, r: SnapshotRecord) {
        if self.left || r == SnapshotRecord::Leave {
            return;
        }
        let Some(line) = format_record(&r).filter(|l| l.len() <= self.line_max) else {
            return;
        };
        self.buf.extend_from_slice(line.as_bytes());
        self.buf.push(b'\n');
        self.state.apply(r, usize::MAX);
    }

    /// Writes the buffer once 500 ms have passed since the last flush, then compacts above
    /// `max(2 x 128 x alive, snapshot_min_compact, 2 x the size after the last compaction)`
    /// bytes (gossip.md §14, ruling M4b-Q116). After a failed
    /// append the file is only compacted, at most every 30 s, until a compaction succeeds.
    ///
    /// # Errors
    /// The error of a failed compaction; a failed append that a compaction repairs is not
    /// reported.
    pub fn tick(&mut self, now: Duration, alive: usize) -> io::Result<()> {
        if self.left || now < self.next_flush {
            return Ok(());
        }
        self.next_flush = now.saturating_add(FLUSH);
        if self.broken {
            self.buf.clear();
        } else if self.append().is_err() {
            self.broken = true;
        }
        let members = u64::try_from(alive).unwrap_or(u64::MAX);
        let over = self.size
            > BYTES_PER_MEMBER
                .saturating_mul(members)
                .max(self.min_compact)
                .max(self.compacted.saturating_mul(2));
        if !(self.broken || over) || self.retry_at.is_some_and(|t| now < t) {
            return Ok(());
        }
        self.compact().inspect_err(|_| {
            self.retry_at = Some(now.saturating_add(RETRY));
        })
    }

    /// Writes `leave` and syncs the file (gossip.md §14); nothing is recorded after it, and the
    /// alive set is cleared (ruling M4b-Q79).
    ///
    /// # Errors
    /// Any I/O error.
    pub fn leave(&mut self) -> io::Result<()> {
        if self.left {
            return Ok(());
        }
        self.state.alive.clear();
        // A partial last line would swallow the `leave`.
        if self.broken {
            self.compact()?;
        }
        self.buf.extend_from_slice(b"leave\n");
        self.append()?;
        self.file.sync_all()?;
        // Only now: until the line is durable, a tick may still compact or append.
        self.left = true;
        Ok(())
    }

    /// Writes what is buffered, or compacts after a failed append, and syncs the file
    /// (gossip.md §14: at shutdown).
    ///
    /// # Errors
    /// Any I/O error.
    pub fn close(mut self) -> io::Result<()> {
        if self.broken {
            self.compact()?;
        } else {
            self.append()?;
        }
        self.file.sync_all()
    }

    fn append(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        self.file.write_all(&self.buf)?;
        self.size = self
            .size
            .saturating_add(u64::try_from(self.buf.len()).unwrap_or(u64::MAX));
        self.buf.clear();
        Ok(())
    }

    /// One `alive:` line per alive member, then the three clocks, to `<path>.compact`, synced,
    /// renamed over the file and the directory synced (gossip.md §14). The new file is then
    /// appended to.
    fn compact(&mut self) -> io::Result<()> {
        let s = &self.state;
        let mut out = Vec::new();
        let alive = s
            .alive
            .iter()
            .map(|(name, addr)| SnapshotRecord::Alive {
                name: name.clone(),
                addr: *addr,
            })
            .chain([
                SnapshotRecord::Clock(s.clock),
                SnapshotRecord::EventClock(s.event_clock),
                SnapshotRecord::QueryClock(s.query_clock),
            ]);
        for line in alive.filter_map(|r| format_record(&r)) {
            out.extend_from_slice(line.as_bytes());
            out.push(b'\n');
        }
        let mut tmp = self.path.as_os_str().to_owned();
        tmp.push(".compact");
        let create = || {
            OpenOptions::new()
                .append(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
        };
        // A stale file from a crash is removed once: `mode` applies only on creation.
        let mut file = match create() {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                std::fs::remove_file(&tmp)?;
                create()?
            }
            other => other?,
        };
        let written = file
            .write_all(&out)
            .and_then(|()| file.sync_all())
            .and_then(|()| std::fs::rename(&tmp, &self.path));
        if let Err(e) = written {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        self.file = file;
        self.size = u64::try_from(out.len()).unwrap_or(u64::MAX);
        self.compacted = self.size;
        self.buf.clear();
        self.broken = false;
        self.retry_at = None;
        // The rename is durable only once the directory is synced.
        let dir = match self.path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        File::open(dir)?.sync_all()
    }
}

/// Replays snapshot lines, each read up to `snapshot_line` bytes plus its newline; true when
/// the last line has no newline (ruling M4b-Q117).
fn replay(mut r: impl BufRead, limits: &SerfLimits) -> io::Result<(Replay, bool)> {
    let limit = u64::try_from(limits.snapshot_line)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut out = Replay::default();
    let mut line = Vec::new();
    let mut torn = false;
    loop {
        line.clear();
        let n = (&mut r).take(limit).read_until(b'\n', &mut line)?;
        if n == 0 {
            return Ok((out, torn));
        }
        if line.pop() != Some(b'\n') {
            // Over the limit: the rest of the line is skipped. Otherwise the last line lacks
            // its newline, so a write was cut short.
            let over = u64::try_from(n).unwrap_or(u64::MAX) == limit;
            torn = !(over && skip_line(&mut r)?);
            continue;
        }
        if let Some(rec) = std::str::from_utf8(&line).ok().and_then(parse_line) {
            out.apply(rec, limits.max_state_entries);
        }
    }
}

/// Consumes up to and including the next newline; false when the input ends first.
fn skip_line(r: &mut impl BufRead) -> io::Result<bool> {
    loop {
        let buf = r.fill_buf()?;
        if buf.is_empty() {
            return Ok(false);
        }
        if let Some(i) = buf.iter().position(|b| *b == b'\n') {
            r.consume(i.saturating_add(1));
            return Ok(true);
        }
        let n = buf.len();
        r.consume(n);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn failed_append_is_repaired_by_compaction_at_most_every_30_s() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        let (mut snap, _) = Snapshot::open(&path, &SerfLimits::default()).unwrap();
        snap.record(SnapshotRecord::Clock(1));
        snap.tick(FLUSH, 0).unwrap();
        // A read-only handle makes the next append fail, and a directory in the way makes the
        // compaction fail.
        snap.file = File::open(&path).unwrap();
        std::fs::create_dir(dir.path().join("s.compact")).unwrap();
        snap.record(SnapshotRecord::Clock(2));
        assert!(snap.tick(2 * FLUSH, 0).is_err());
        assert!(snap.broken);
        // No new attempt within 30 s, and the buffer does not grow meanwhile.
        std::fs::remove_dir(dir.path().join("s.compact")).unwrap();
        snap.record(SnapshotRecord::Clock(3));
        snap.tick(10 * FLUSH, 0).unwrap();
        assert!(snap.broken && snap.buf.is_empty());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "clock: 1\n");
        // At 30 s the compaction repairs the file, and appends resume.
        snap.record(SnapshotRecord::Clock(4));
        snap.tick(2 * FLUSH + RETRY, 0).unwrap();
        assert!(!snap.broken);
        snap.record(SnapshotRecord::EventClock(5));
        snap.close().unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "clock: 4\nevent-clock: 0\nquery-clock: 0\nevent-clock: 5\n"
        );
    }
}
