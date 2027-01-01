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
/// The `leave` line (gossip.md §14).
const LEAVE: &[u8] = b"leave\n";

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
            // gossip.md §14, rulings M4b-Q79, M4b-Q117: the clocks stay.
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
    /// `max_state_entries`: names recorded alive.
    max_alive: usize,
    /// `snapshot_size`: the file never grows past it (ruling M4b-Q114).
    max_size: u64,
    min_compact: u64,
    /// The file size after the last compaction (ruling M4b-Q116).
    compacted: u64,
    next_flush: Duration,
    /// An append failed or the replayed file ended in a torn line, so the file may end in a
    /// partial line until a compaction (ruling M4b-Q117).
    broken: bool,
    /// After a failed append or compaction, no compaction before this time.
    retry_at: Option<Duration>,
    /// `leave` was called: nothing more is recorded and every compaction ends in `leave`.
    leaving: bool,
    /// The `leave` line is synced.
    left: bool,
}

impl Snapshot {
    /// Opens or creates (mode 0600) the snapshot at `path` and replays it. A missing file is
    /// empty; lines over `snapshot_line` bytes, malformed lines and a last line without its
    /// newline (a write cut short, which forces a compaction before the next append) are
    /// skipped; the alive set holds at most `max_state_entries` names; `leave` clears the
    /// alive set but not the clocks (rulings M4b-Q79, M4b-Q117: no rejoin after leave, unless
    /// with [`Snapshot::open_with`]).
    ///
    /// # Errors
    /// Any I/O error, [`io::ErrorKind::InvalidInput`] when `path` is not a regular file and
    /// [`io::ErrorKind::InvalidData`] for a file over `snapshot_size` (ruling M4b-Q114).
    pub fn open(path: &Path, limits: &SerfLimits) -> io::Result<(Self, Replay)> {
        Self::open_with(path, limits, false)
    }

    /// As [`Snapshot::open`]; with `rejoin_after_leave` a `leave` in the file is skipped, so the
    /// alive set stays (gossip.md §14).
    ///
    /// # Errors
    /// As [`Snapshot::open`].
    pub fn open_with(
        path: &Path,
        limits: &SerfLimits,
        rejoin_after_leave: bool,
    ) -> io::Result<(Self, Replay)> {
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
        let lines = BufReader::new((&file).take(max));
        let (replay, torn) = replay(lines, limits, rejoin_after_leave)?;
        let snap = Self {
            path: path.to_owned(),
            file,
            size,
            buf: Vec::new(),
            state: replay.clone(),
            line_max: limits.snapshot_line,
            max_alive: limits.max_state_entries,
            max_size: max,
            min_compact: u64::try_from(limits.snapshot_min_compact).unwrap_or(u64::MAX),
            compacted: 0,
            next_flush: FLUSH,
            // ruling: M4b-Q117 — a torn last line is compacted away before any append.
            broken: torn,
            retry_at: None,
            leaving: false,
            left: false,
        };
        Ok((snap, replay))
    }

    /// Buffers `r` for the next flush. Nothing is recorded once [`Snapshot::leave`] was
    /// called, nor a name that is empty or holds CR or LF, nor a line over `snapshot_line`
    /// (ruling M4b-Q79), nor a new alive name past `max_state_entries` (rulings M4b-Q79,
    /// M4b-Q114), nor `Leave`, which only [`Snapshot::leave`] writes.
    pub fn record(&mut self, r: SnapshotRecord) {
        if self.leaving || r == SnapshotRecord::Leave {
            return;
        }
        // `sync_query` can be ahead.
        if matches!(r, SnapshotRecord::QueryClock(v) if v <= self.state.query_clock) {
            return;
        }
        if let SnapshotRecord::Alive { name, .. } = &r
            && self.state.alive.len() >= self.max_alive
            && !self.state.alive.contains_key(name)
        {
            return;
        }
        let Some(line) = format_record(&r).filter(|l| l.len() <= self.line_max) else {
            return;
        };
        self.buf.extend_from_slice(line.as_bytes());
        self.buf.push(b'\n');
        self.state.apply(r, self.max_alive);
    }

    /// Writes the buffer once 500 ms have passed since the last flush, then compacts above
    /// `max(2 x 128 x alive, snapshot_min_compact, 2 x the size after the last compaction)`
    /// bytes, at most `snapshot_size / 2` (gossip.md §14, rulings M4b-Q114, M4b-Q116). A
    /// buffer that would take the file past `snapshot_size` is compacted instead of appended.
    /// After a failed append the file is only compacted, at most every 30 s, until a
    /// compaction succeeds.
    ///
    /// # Errors
    /// The error of a failed compaction; a failed append that a compaction repairs is not
    /// reported.
    pub fn tick(&mut self, now: Duration, alive: usize) -> io::Result<()> {
        if self.left || now < self.next_flush {
            return Ok(());
        }
        self.next_flush = now.saturating_add(FLUSH);
        let fits = self.fits(0);
        if self.broken || !fits {
            // The compaction below covers the buffered records; until one succeeds they exist
            // only in memory, so `close` must compact too.
            self.buf.clear();
            self.broken = true;
        } else if self.append().is_err() {
            self.broken = true;
        }
        let members = u64::try_from(alive).unwrap_or(u64::MAX);
        // ruling: M4b-Q116 — at most half the size the file may reach (M4b-Q114); compactions
        // write at most a quarter of it in alive lines, so a compacted file plus the appends
        // up to the threshold stay below `snapshot_size`, and appends that would pass it are
        // compacted instead, so the node never writes a file it would refuse at start.
        let threshold = BYTES_PER_MEMBER
            .saturating_mul(members)
            .max(self.min_compact)
            .max(self.compacted.saturating_mul(2))
            .min(self.max_size / 2);
        let over = !fits || self.size > threshold;
        if !(self.broken || over) || self.retry_at.is_some_and(|t| now < t) {
            return Ok(());
        }
        self.compact().inspect_err(|_| {
            self.retry_at = Some(now.saturating_add(RETRY));
        })
    }

    /// Records the query time `ltime`, writes all that is buffered and syncs the file, so that no
    /// start from now on takes a query of this time again. Also after [`Snapshot::leave`].
    ///
    /// # Errors
    /// Any I/O error; a later tick or [`Snapshot::close`] tries again.
    pub fn sync_query(&mut self, ltime: u64) -> io::Result<()> {
        self.record(SnapshotRecord::QueryClock(ltime));
        self.state.query_clock = self.state.query_clock.max(ltime);
        // `leave` stays the last line: only a compaction writes before it.
        if self.leaving || self.broken || !self.fits(0) {
            return self.compact();
        }
        let written = self.append().and_then(|()| self.file.sync_all());
        self.broken = written.is_err();
        written
    }

    /// Writes `leave` and syncs the file (gossip.md §14); nothing is recorded after it. The alive
    /// set stays in the file before it: the next start says whether the `leave` clears it.
    ///
    /// ruling: M4b-Q117 — a requested leave survives I/O errors: when this fails, every later
    /// compaction (the next due tick, or [`Snapshot::close`]) ends in `leave`.
    ///
    /// # Errors
    /// Any I/O error.
    pub fn leave(&mut self) -> io::Result<()> {
        if self.left {
            return Ok(());
        }
        self.leaving = true;
        // A partial last line would swallow the `leave`; a compaction writes it.
        let written = if self.broken || !self.fits(LEAVE.len()) {
            self.compact()
        } else {
            self.buf.extend_from_slice(LEAVE);
            self.append().and_then(|()| self.file.sync_all())
        };
        if let Err(e) = written {
            // The next compaction, at a tick or `close`, writes the `leave`.
            self.broken = true;
            return Err(e);
        }
        // Only now: until the line is durable, a tick may still compact.
        self.left = true;
        Ok(())
    }

    /// Whether no record waits in the buffer for the next flush.
    #[must_use]
    pub fn is_flushed(&self) -> bool {
        self.buf.is_empty()
    }

    /// Whether the buffer plus `extra` bytes fit the file under `snapshot_size`.
    fn fits(&self, extra: usize) -> bool {
        let add = u64::try_from(self.buf.len().saturating_add(extra)).unwrap_or(u64::MAX);
        self.size.saturating_add(add) <= self.max_size
    }

    /// Writes what is buffered, or compacts after a failed append, and syncs the file
    /// (gossip.md §14: at shutdown).
    ///
    /// # Errors
    /// Any I/O error.
    pub fn close(mut self) -> io::Result<()> {
        if self.broken || !self.fits(0) {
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

    /// One `alive:` line per alive member, in name order while they fit a quarter of
    /// `snapshot_size`, then the three clocks and, once [`Snapshot::leave`] was called,
    /// `leave`, to `<path>.compact`, synced, renamed over the file and the directory synced
    /// (gossip.md §14, rulings M4b-Q114, M4b-Q116, M4b-Q117). The new file is then appended
    /// to.
    fn compact(&mut self) -> io::Result<()> {
        let s = &self.state;
        let budget = usize::try_from(self.max_size / 4).unwrap_or(usize::MAX);
        let mut out = Vec::new();
        let alive = s.alive.iter().filter_map(|(name, addr)| {
            format_record(&SnapshotRecord::Alive {
                name: name.clone(),
                addr: *addr,
            })
        });
        for line in alive {
            // Dropping a name only shortens the rejoin list (gossip.md §13.6: one join will do).
            if out.len().saturating_add(line.len()).saturating_add(1) > budget {
                break;
            }
            out.extend_from_slice(line.as_bytes());
            out.push(b'\n');
        }
        let clocks = [
            SnapshotRecord::Clock(s.clock),
            SnapshotRecord::EventClock(s.event_clock),
            SnapshotRecord::QueryClock(s.query_clock),
        ];
        for line in clocks.iter().filter_map(format_record) {
            out.extend_from_slice(line.as_bytes());
            out.push(b'\n');
        }
        if self.leaving {
            out.extend_from_slice(LEAVE);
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
        // The rename is durable only once the directory is synced; until then the file stays
        // broken, so the next due tick or `close` compacts again (not tested: a directory sync
        // failure cannot be injected without a filesystem fault).
        let dir = match self.path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let synced = File::open(dir).and_then(|d| d.sync_all());
        self.broken = synced.is_err();
        if synced.is_ok() {
            self.retry_at = None;
        }
        synced
    }
}

/// Replays snapshot lines, each read up to `snapshot_line` bytes plus its newline; true when
/// the last line has no newline (ruling M4b-Q117). With `rejoin_after_leave`, `leave` is skipped.
fn replay(
    mut r: impl BufRead,
    limits: &SerfLimits,
    rejoin_after_leave: bool,
) -> io::Result<(Replay, bool)> {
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
        if let Some(rec) = std::str::from_utf8(&line).ok().and_then(parse_line)
            && !(rejoin_after_leave && rec == SnapshotRecord::Leave)
        {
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
    fn requested_leave_survives_a_failed_append() {
        // ruling: M4b-Q117 — a leave whose append fails, even part way, is still written.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        let compact = dir.path().join("s.compact");
        let (mut snap, _) = Snapshot::open(&path, &SerfLimits::default()).unwrap();
        snap.record(SnapshotRecord::Alive {
            name: "n1".into(),
            addr: "10.0.0.2:7000".parse().unwrap(),
        });
        snap.tick(FLUSH, 1).unwrap();
        snap.file = File::open(&path).unwrap();
        std::fs::create_dir(&compact).unwrap();
        assert!(snap.leave().is_err());
        assert!(snap.broken && !snap.left);
        // As if the append wrote `lea` before it failed.
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"lea")
            .unwrap();
        // Nothing more is recorded; the compaction fails while `.compact` is in the way.
        snap.record(SnapshotRecord::Alive {
            name: "n2".into(),
            addr: "10.0.0.3:7000".parse().unwrap(),
        });
        assert!(snap.tick(2 * FLUSH, 1).is_err());
        std::fs::remove_dir(&compact).unwrap();
        snap.tick(2 * FLUSH + RETRY, 1).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            text,
            "alive: n1 10.0.0.2:7000\nclock: 0\nevent-clock: 0\nquery-clock: 0\nleave\n"
        );
        snap.close().unwrap();
        let (_, r) = Snapshot::open(&path, &SerfLimits::default()).unwrap();
        assert!(r.alive.is_empty());
        // The compaction kept the members for a start with `rejoin_after_leave`.
        let (_, r) = Snapshot::open_with(&path, &SerfLimits::default(), true).unwrap();
        assert_eq!(r.alive.keys().collect::<Vec<_>>(), ["n1"]);

        // The same through `close` after a failed `leave`.
        let path = dir.path().join("t");
        let (mut snap, _) = Snapshot::open(&path, &SerfLimits::default()).unwrap();
        snap.file = File::open(&path).unwrap();
        assert!(snap.leave().is_err());
        snap.close().unwrap();
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .ends_with("query-clock: 0\nleave\n")
        );
    }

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
