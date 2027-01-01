//! The Serf snapshot file (unsu `docs/protocol/gossip.md` §12.3, §13.6, §14; rulings M4b-Q79,
//! M4b-Q102, M4b-Q114 to M4b-Q117).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only crate

mod support;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use kiyome_gossip::MemberEvent;
use kiyome_gossip::internals::members::{Member, MemberState};
use kiyome_gossip::internals::serf::{
    QUERY_FLAG_ACK, Query, Replay, Serf, SerfConfig, SerfEvent, SerfLimits, SerfMsg, Snapshot,
    SnapshotRecord, UserEvent, decode_state, encode_serf, format_record, parse_line,
};
use kiyome_testkit::SeededRng;
use proptest::prelude::*;
use support::{MS, PORT, S, VSN, addr, ip_bytes, test_lan, test_serf};

const LOCAL: &str = "n0";
/// The highest clock time accepted (ruling M4b-Q102).
const TOP: u64 = u64::MAX - (1 << 32);

/// A Serf for `n0` that has seen its own join, without a snapshot.
fn bare() -> Serf {
    let cfg = SerfConfig::new(BTreeMap::new(), test_serf()).unwrap();
    let mut s = Serf::new(
        LOCAL.into(),
        cfg,
        &test_lan(),
        Arc::new(SeededRng::new(1)),
        Duration::ZERO,
    );
    ml(&mut s, MemberEvent::Join, LOCAL, 1);
    while s.poll_event().is_some() {}
    s
}

/// As [`bare`], with an empty snapshot restored, so snapshotting is on.
fn serf() -> Serf {
    let mut s = bare();
    s.restore(&Replay::default());
    while s.poll_event().is_some() {}
    while s.poll_snapshot().is_some() {}
    s
}

fn ml(s: &mut Serf, kind: fn(Member) -> MemberEvent, name: &str, last: u8) {
    let m = Member::new(
        name.into(),
        addr(last),
        Vec::new(),
        VSN,
        1,
        MemberState::Alive,
        Duration::ZERO,
    );
    s.on_member_event(&kind(m), Duration::ZERO);
}

fn clocks(s: &Serf) -> (u64, u64, u64) {
    let st = decode_state(&s.local_state(), &SerfLimits::default()).unwrap();
    (st.ltime, st.event_ltime, st.query_ltime)
}

fn user_event(ltime: u64) -> Vec<u8> {
    encode_serf(&SerfMsg::UserEvent(UserEvent {
        ltime,
        name: "e".into(),
        payload: Vec::new(),
        cc: false,
    }))
}

fn query(ltime: u64) -> Vec<u8> {
    encode_serf(&SerfMsg::Query(Query {
        ltime,
        id: 1,
        addr: ip_bytes(addr(9)),
        port: PORT,
        source_node: "origin".into(),
        filters: Vec::new(),
        flags: QUERY_FLAG_ACK,
        relay_factor: 0,
        timeout: 1_000_000_000,
        name: "q".into(),
        payload: Vec::new(),
    }))
}

fn delivered(s: &mut Serf) -> usize {
    std::iter::from_fn(|| s.poll_event())
        .filter(|e| matches!(e, SerfEvent::User(_) | SerfEvent::Query(_)))
        .count()
}

fn drain(s: &mut Serf) -> Vec<SnapshotRecord> {
    std::iter::from_fn(|| s.poll_snapshot()).collect()
}

fn sock(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn alive(name: &str, a: &str) -> SnapshotRecord {
    SnapshotRecord::Alive {
        name: name.into(),
        addr: sock(a),
    }
}

/// A file `local.snapshot` holding `content` in a fresh directory.
fn file_with(content: &[u8]) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("local.snapshot");
    std::fs::write(&path, content).unwrap();
    (dir, path)
}

fn replay(content: &[u8], limits: &SerfLimits) -> Replay {
    let (_dir, path) = file_with(content);
    Snapshot::open(&path, limits).unwrap().1
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

// req: WIRE-002
#[test]
fn records_format_as_section_14() {
    let cases = [
        (alive("n1", "10.0.0.1:8301"), "alive: n1 10.0.0.1:8301"),
        (alive("n6", "[::1]:8301"), "alive: n6 [::1]:8301"),
        (
            SnapshotRecord::NotAlive { name: "n1".into() },
            "not-alive: n1",
        ),
        (SnapshotRecord::Clock(7), "clock: 7"),
        (SnapshotRecord::EventClock(3), "event-clock: 3"),
        (SnapshotRecord::QueryClock(2), "query-clock: 2"),
        (SnapshotRecord::Leave, "leave"),
    ];
    for (record, line) in cases {
        assert_eq!(format_record(&record).as_deref(), Some(line));
        assert_eq!(parse_line(line), Some(record));
    }
}

// req: WIRE-002
#[test]
fn replay_splits_alive_at_the_last_space() {
    assert_eq!(
        parse_line("alive: a b 10.0.0.1:8301"),
        Some(alive("a b", "10.0.0.1:8301"))
    );
    assert_eq!(
        parse_line("alive: a b [::1]:8301"),
        Some(alive("a b", "[::1]:8301"))
    );
    let r = replay(b"alive: a b 10.0.0.1:8301\n", &SerfLimits::default());
    assert_eq!(r.alive.get("a b"), Some(&sock("10.0.0.1:8301")));
    // No name, no address or a bad address is not a record.
    for bad in [
        "alive: 10.0.0.1:8301",
        "alive: n1",
        "alive: n1 10.0.0.1",
        "alive:",
    ] {
        assert_eq!(parse_line(bad), None, "{bad}");
    }
}

// req: WIRE-002
#[test]
fn snapshot_replay_restores_clocks_and_rejoin_list() {
    let r = replay(
        b"alive: n1 10.0.0.2:7000\nalive: n2 10.0.0.3:7000\nalive: n0 10.0.0.1:7000\n\
          not-alive: n2\nclock: 7\nevent-clock: 3\nquery-clock: 2\n",
        &SerfLimits::default(),
    );
    let want: BTreeMap<_, _> = [("n0", addr(1)), ("n1", addr(2))]
        .into_iter()
        .map(|(n, a)| (n.to_owned(), a))
        .collect();
    assert_eq!(r.alive, want);
    assert_eq!((r.clock, r.event_clock, r.query_clock), (7, 3, 2));

    let mut s = serf();
    s.restore(&r);
    // gossip.md §12.3: each clock witnesses its restored value.
    assert_eq!(clocks(&s), (8, 4, 3));
    // gossip.md §13.6: the alive set without the local node.
    assert_eq!(s.rejoin_list(), vec![("n1".to_owned(), addr(2))]);
    // The restored values are not written again.
    assert_eq!(s.poll_snapshot(), None);
}

// req: WIRE-002
#[test]
fn leave_line_clears_the_rejoin_list_but_keeps_the_clocks() {
    // ruling: M4b-Q117 — the minimum accepted times survive a leave and restart.
    let r = replay(
        b"alive: n1 10.0.0.2:7000\nclock: 7\nevent-clock: 3\nquery-clock: 2\nleave\n",
        &SerfLimits::default(),
    );
    assert!(r.alive.is_empty());
    assert_eq!((r.clock, r.event_clock, r.query_clock), (7, 3, 2));
    // Records after the leave count again.
    let r = replay(
        b"alive: n1 10.0.0.2:7000\nclock: 7\nleave\nalive: n2 10.0.0.3:7000\nclock: 9\n",
        &SerfLimits::default(),
    );
    assert_eq!(r.alive.keys().collect::<Vec<_>>(), ["n2"]);
    assert_eq!((r.clock, r.event_clock, r.query_clock), (9, 0, 0));
}

// req: WIRE-002
#[test]
fn torn_last_line_is_compacted_before_the_next_append() {
    // ruling: M4b-Q117 — `leave` appended to `clock: 12` would read `clock: 12leave`.
    let (_dir, path) = file_with(b"alive: n1 10.0.0.2:7000\nclock: 3\nclock: 12");
    let (mut snap, r) = Snapshot::open(&path, &SerfLimits::default()).unwrap();
    assert_eq!(r.clock, 3);
    snap.leave().unwrap();
    let text = read(&path);
    assert!(text.ends_with("\nleave\n"), "{text}");
    let r = replay(text.as_bytes(), &SerfLimits::default());
    assert!(r.alive.is_empty());
    assert_eq!(r.clock, 3);
    // So does an overlong last line, and the next tick compacts first.
    let mut limits = SerfLimits::default();
    limits.snapshot_line = 16;
    let (_dir, path) = file_with(b"clock: 3\nalive: n1-very-long 10.0.0.2:7000");
    let (mut snap, _) = Snapshot::open(&path, &limits).unwrap();
    snap.record(SnapshotRecord::Clock(4));
    snap.tick(S, 0).unwrap();
    assert_eq!(read(&path), "clock: 4\nevent-clock: 0\nquery-clock: 0\n");
}

// req: WIRE-002
#[test]
fn compaction_grows_with_the_last_compacted_size() {
    // ruling: M4b-Q116 — alive lines over 256 bytes do not force a rewrite every flush.
    let (_dir, path) = file_with(b"");
    let mut limits = SerfLimits::default();
    limits.snapshot_min_compact = 1;
    let (mut snap, _) = Snapshot::open(&path, &limits).unwrap();
    for i in 1..=2_u8 {
        snap.record(alive(&format!("{i}{}", "x".repeat(300)), "10.0.0.1:7000"));
    }
    snap.tick(S, 2).unwrap();
    let compacted = read(&path);
    assert!(compacted.ends_with("query-clock: 0\n") && compacted.len() > 2 * 256);
    snap.record(SnapshotRecord::Clock(5));
    snap.tick(2 * S, 2).unwrap();
    assert_eq!(read(&path), format!("{compacted}clock: 5\n"));
}

// req: WIRE-002
#[test]
fn written_file_never_exceeds_the_size_it_would_refuse() {
    // rulings: M4b-Q114, M4b-Q116 — the node never writes a file it refuses at start.
    let (_dir, path) = file_with(b"");
    let mut limits = SerfLimits::default();
    limits.snapshot_size = 512;
    limits.snapshot_min_compact = 1;
    limits.max_state_entries = 3;
    let (mut snap, _) = Snapshot::open(&path, &limits).unwrap();
    let size = || std::fs::metadata(&path).unwrap().len();
    // At most `max_state_entries` names are recorded.
    for i in 1..=5_u8 {
        snap.record(alive(&format!("n{i}"), "10.0.0.1:7000"));
    }
    snap.tick(S, 5).unwrap();
    assert!(size() <= 512);
    let r = replay(read(&path).as_bytes(), &limits);
    assert_eq!(r.alive.keys().collect::<Vec<_>>(), ["n1", "n2", "n3"]);
    // A burst over the size in one flush window is compacted instead of appended.
    for v in 0..100 {
        snap.record(SnapshotRecord::Clock(v));
    }
    snap.tick(2 * S, 3).unwrap();
    assert!(size() <= 512);
    assert_eq!(replay(read(&path).as_bytes(), &limits).clock, 99);
    // Long names: the compacted alive lines stay within a quarter of the size.
    snap.record(SnapshotRecord::NotAlive { name: "n1".into() });
    snap.record(SnapshotRecord::NotAlive { name: "n2".into() });
    snap.record(SnapshotRecord::NotAlive { name: "n3".into() });
    for i in 1..=3_u8 {
        snap.record(alive(&format!("{i}{}", "x".repeat(60)), "10.0.0.1:7000"));
    }
    for t in 3..10_u32 {
        snap.record(SnapshotRecord::Clock(100 + u64::from(t)));
        snap.tick(t * S, 3).unwrap();
        assert!(size() <= 512);
    }
    snap.close().unwrap();
    assert!(Snapshot::open(&path, &limits).is_ok());
}

// req: WIRE-002
#[test]
fn failed_leave_is_written_by_close() {
    // ruling: M4b-Q117 — every error in `leave` leaves the next compaction to write it.
    let pad = format!("# {}\n", "x".repeat(500));
    let (dir, path) = file_with(format!("clock: 1\n{pad}").as_bytes());
    let mut limits = SerfLimits::default();
    limits.snapshot_size = 512;
    let (mut snap, _) = Snapshot::open(&path, &limits).unwrap();
    // `leave` does not fit, and its compaction fails while `.compact` is in the way.
    let compact = dir.path().join("local.snapshot.compact");
    std::fs::create_dir(&compact).unwrap();
    assert!(snap.leave().is_err());
    std::fs::remove_dir(&compact).unwrap();
    snap.close().unwrap();
    assert_eq!(
        read(&path),
        "clock: 1\nevent-clock: 0\nquery-clock: 0\nleave\n"
    );
}

// req: WIRE-002
#[test]
fn records_dropped_for_size_are_written_by_close() {
    // A buffer that does not fit is dropped for a compaction; when that compaction fails,
    // `close` still compacts, so the records are not lost.
    let (dir, path) = file_with(b"");
    let mut limits = SerfLimits::default();
    limits.snapshot_size = 512;
    let (mut snap, _) = Snapshot::open(&path, &limits).unwrap();
    let compact = dir.path().join("local.snapshot.compact");
    std::fs::create_dir(&compact).unwrap();
    for v in 0..100 {
        snap.record(SnapshotRecord::Clock(v));
    }
    assert!(snap.tick(S, 0).is_err());
    std::fs::remove_dir(&compact).unwrap();
    snap.close().unwrap();
    assert_eq!(read(&path), "clock: 99\nevent-clock: 0\nquery-clock: 0\n");
}

// req: WIRE-002
#[test]
fn snapshot_path_must_be_a_regular_file() {
    // ruling: M4b-Q114
    let dir = tempfile::tempdir().unwrap();
    let err = Snapshot::open(dir.path(), &SerfLimits::default())
        .err()
        .unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    let fifo = dir.path().join("fifo");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status();
    if made.is_ok_and(|s| s.success()) {
        let err = Snapshot::open(&fifo, &SerfLimits::default()).err().unwrap();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }
}

// req: WIRE-002
#[test]
fn compaction_keeps_only_alive_and_clocks() {
    let (dir, path) = file_with(b"alive: n9 10.0.0.9:7000\nclock: 4\n");
    // A stale compaction file from a crash does not stop the next one.
    let compact = dir.path().join("local.snapshot.compact");
    std::fs::write(&compact, b"stale").unwrap();
    let mut limits = SerfLimits::default();
    limits.snapshot_min_compact = 150;
    let (mut snap, _) = Snapshot::open(&path, &limits).unwrap();
    for i in 0..4_u8 {
        snap.record(alive(&format!("n{}", 4 - i), &format!("10.0.0.{i}:7000")));
    }
    snap.record(SnapshotRecord::NotAlive { name: "n9".into() });
    snap.record(SnapshotRecord::NotAlive { name: "n2".into() });
    snap.record(SnapshotRecord::Clock(11));
    snap.record(SnapshotRecord::EventClock(5));
    snap.record(SnapshotRecord::QueryClock(6));
    // 2 x 128 x 3 = 768 bytes is above the file, so it only grows.
    snap.tick(S, 3).unwrap();
    let appended = read(&path);
    assert!(appended.len() > 150 && appended.len() < 768, "{appended}");
    assert!(appended.ends_with("query-clock: 6\n"));
    // Over max(2 x 128 x 0, 150) it is compacted.
    snap.record(SnapshotRecord::QueryClock(8));
    snap.tick(2 * S, 0).unwrap();
    assert_eq!(
        read(&path),
        "alive: n1 10.0.0.3:7000\nalive: n3 10.0.0.1:7000\nalive: n4 10.0.0.0:7000\n\
         clock: 11\nevent-clock: 5\nquery-clock: 8\n"
    );
    assert!(!compact.exists());
    // Appends go on in the compacted file.
    snap.record(SnapshotRecord::Clock(12));
    snap.close().unwrap();
    assert!(read(&path).ends_with("query-clock: 8\nclock: 12\n"));
}

// req: WIRE-002
#[test]
fn writes_are_flushed_at_most_every_500_ms() {
    let (_dir, path) = file_with(b"");
    let (mut snap, _) = Snapshot::open(&path, &SerfLimits::default()).unwrap();
    snap.record(SnapshotRecord::Clock(1));
    snap.tick(499 * MS, 1).unwrap();
    assert_eq!(read(&path), "");
    snap.tick(500 * MS, 1).unwrap();
    assert_eq!(read(&path), "clock: 1\n");
    snap.record(SnapshotRecord::Clock(2));
    snap.tick(999 * MS, 1).unwrap();
    assert_eq!(read(&path), "clock: 1\n");
    snap.tick(1000 * MS, 1).unwrap();
    assert_eq!(read(&path), "clock: 1\nclock: 2\n");
    // close flushes what is buffered.
    snap.record(SnapshotRecord::Clock(3));
    snap.close().unwrap();
    assert_eq!(read(&path), "clock: 1\nclock: 2\nclock: 3\n");
}

// req: WIRE-002
#[test]
fn leave_is_synced_and_ends_recording() {
    let (_dir, path) = file_with(b"");
    let mut limits = SerfLimits::default();
    limits.snapshot_min_compact = 1;
    let (mut snap, _) = Snapshot::open(&path, &limits).unwrap();
    snap.record(alive("n1", "10.0.0.2:7000"));
    snap.leave().unwrap();
    assert_eq!(read(&path), "alive: n1 10.0.0.2:7000\nleave\n");
    // Nothing more is recorded, and no compaction drops the leave line.
    snap.record(alive("n2", "10.0.0.3:7000"));
    snap.tick(S, 0).unwrap();
    snap.leave().unwrap();
    snap.close().unwrap();
    assert_eq!(read(&path), "alive: n1 10.0.0.2:7000\nleave\n");
    let r = replay(read(&path).as_bytes(), &limits);
    assert!(r.alive.is_empty());
}

// req: WIRE-002
#[test]
fn a_query_time_is_in_the_file_at_once() {
    let (_dir, path) = file_with(b"");
    let limits = SerfLimits::default();
    let (mut snap, _) = Snapshot::open(&path, &limits).unwrap();
    let seen = |path: &Path| Snapshot::open(path, &limits).unwrap().1.query_clock;
    snap.sync_query(7).unwrap();
    assert_eq!(seen(&path), 7);
    // What the pool records later can be older.
    snap.record(SnapshotRecord::QueryClock(6));
    snap.tick(S, 0).unwrap();
    assert_eq!(seen(&path), 7);
    // `leave` stays the last line.
    snap.leave().unwrap();
    snap.sync_query(9).unwrap();
    assert_eq!(seen(&path), 9);
    assert!(read(&path).ends_with("leave\n"));
}

#[test]
fn rejoin_after_leave_ignores_the_leave_line() {
    // gossip.md §14: a `leave` in the middle and one at the end.
    let middle = "alive: n1 10.0.0.2:7000\nclock: 7\nevent-clock: 3\nleave\n\
                  alive: n2 10.0.0.3:7000\nnot-alive: n3\nquery-clock: 2\n";
    let end = format!("{middle}leave\n");
    for (text, without, with) in [
        (middle, &["n2"][..], ["n1", "n2"]),
        (&end, &[], ["n1", "n2"]),
    ] {
        for (rejoin, names) in [(false, without), (true, &with)] {
            let (_dir, path) = file_with(text.as_bytes());
            let (_, r) = Snapshot::open_with(&path, &SerfLimits::default(), rejoin).unwrap();
            assert_eq!(r.alive.keys().collect::<Vec<_>>(), names, "{rejoin} {text}");
            assert_eq!((r.clock, r.event_clock, r.query_clock), (7, 3, 2));
        }
    }
}

// req: WIRE-002
#[test]
fn name_with_a_newline_is_never_written() {
    for name in ["", "a\nb", "a\rb", "a\r\nalive: x 10.0.0.1:1"] {
        assert_eq!(format_record(&alive(name, "10.0.0.1:7000")), None);
        assert_eq!(
            format_record(&SnapshotRecord::NotAlive { name: name.into() }),
            None
        );
    }
    let (_dir, path) = file_with(b"");
    let (mut snap, _) = Snapshot::open(&path, &SerfLimits::default()).unwrap();
    snap.record(alive("a\nleave", "10.0.0.1:7000"));
    snap.record(SnapshotRecord::NotAlive {
        name: "b\rc".into(),
    });
    snap.close().unwrap();
    assert_eq!(read(&path), "");
}

// req: WIRE-002
#[test]
fn overlong_lines_are_skipped_on_replay() {
    let line = |len: usize| {
        let mut l = "alive: ".to_owned();
        let tail = " 10.0.0.1:7000";
        l.push_str(&"x".repeat(len - l.len() - tail.len()));
        l.push_str(tail);
        assert_eq!(l.len(), len);
        l
    };
    let content = format!("{}\n{}\nclock: 5\n", line(4097), line(4096));
    let r = replay(content.as_bytes(), &SerfLimits::default());
    assert_eq!(r.alive.len(), 1);
    assert_eq!(r.alive.keys().next().unwrap().len(), 4096 - 21);
    assert_eq!(r.clock, 5);
    // A line over the limit is not written either.
    let (_dir, path) = file_with(b"");
    let (mut snap, _) = Snapshot::open(&path, &SerfLimits::default()).unwrap();
    snap.record(alive(&"x".repeat(4097 - 21), "10.0.0.1:7000"));
    snap.close().unwrap();
    assert_eq!(read(&path), "");
}

// req: WIRE-002
#[test]
fn unknown_and_coordinate_lines_are_skipped() {
    let r = replay(
        b"# comment\ncoordinate: {\"Vec\":[0]}\nbogus\n\xff\xfe\nclock: x\nclock: -1\n\
          alive: n1 10.0.0.2:7000\nleaveX\n\nclock: 3\n",
        &SerfLimits::default(),
    );
    assert_eq!(r.alive.keys().collect::<Vec<_>>(), ["n1"]);
    assert_eq!(r.clock, 3);
    for line in ["# c", "coordinate: 1", "", "leave ", "clock:3"] {
        assert_eq!(parse_line(line), None, "{line}");
    }
    // A last line without its newline was cut short and is skipped.
    let r = replay(b"clock: 3\nclock: 12", &SerfLimits::default());
    assert_eq!(r.clock, 3);
}

// req: WIRE-002
#[test]
fn snapshot_file_is_owner_only() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("local.snapshot");
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let mut limits = SerfLimits::default();
    limits.snapshot_min_compact = 1;
    // A missing file starts empty.
    let (mut snap, r) = Snapshot::open(&path, &limits).unwrap();
    assert_eq!(r, Replay::default());
    assert_eq!(mode(&path), 0o600);
    // The compacted file too.
    snap.record(SnapshotRecord::Clock(1));
    snap.tick(S, 0).unwrap();
    assert_eq!(read(&path), "clock: 1\nevent-clock: 0\nquery-clock: 0\n");
    assert_eq!(mode(&path), 0o600);
}

// req: WIRE-002
#[test]
fn replay_bounds_the_alive_set_and_the_file() {
    let mut limits = SerfLimits::default();
    limits.max_state_entries = 2;
    let r = replay(
        b"alive: n1 10.0.0.2:7000\nalive: n2 10.0.0.3:7000\nalive: n3 10.0.0.4:7000\n\
          alive: n1 10.0.0.5:7000\nnot-alive: n2\nalive: n4 10.0.0.6:7000\n",
        &limits,
    );
    assert_eq!(r.alive.len(), 2);
    assert_eq!(r.alive["n1"], sock("10.0.0.5:7000"));
    assert_eq!(r.alive["n4"], sock("10.0.0.6:7000"));
    // A file over `snapshot_size` is refused, not read.
    limits.snapshot_size = 9;
    let (_dir, path) = file_with(b"clock: 12\n");
    let err = Snapshot::open(&path, &limits).err().unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    let (_dir, path) = file_with(b"clock: 1\n");
    assert!(Snapshot::open(&path, &limits).is_ok());
}

// req: WIRE-002
#[test]
fn restore_refuses_clocks_in_the_top_range_and_bounds_the_rejoin_list() {
    let mut s = serf();
    // ruling: M4b-Q115 — `v` is applied as a state clock `v + 1`: nothing above the top.
    let mut r = Replay {
        clock: TOP,
        event_clock: TOP + 1,
        query_clock: u64::MAX,
        ..Replay::default()
    };
    s.restore(&r);
    assert_eq!(clocks(&s), (1, 1, 1));
    // Below it, at most 2^32 ahead: witnessed as 1 + 2^32.
    r = Replay {
        clock: TOP - 1,
        event_clock: 1 << 40,
        query_clock: 5,
        ..Replay::default()
    };
    s.restore(&r);
    let jump = (1 << 32) + 2;
    assert_eq!(clocks(&s), (jump, jump, 6));
    // The restored values count as written.
    assert_eq!(s.poll_snapshot(), None);
    // The minimum event time is the clock, never above it.
    s.on_message(&user_event(jump - 1), S);
    assert_eq!(delivered(&mut s), 0);
    s.on_message(&user_event(jump), S);
    assert_eq!(delivered(&mut s), 1);

    let mut cfg = SerfConfig::new(BTreeMap::new(), test_serf()).unwrap();
    cfg.limits.max_state_entries = 2;
    let mut s = Serf::new(
        LOCAL.into(),
        cfg,
        &test_lan(),
        Arc::new(SeededRng::new(1)),
        Duration::ZERO,
    );
    r.alive = (1..=5).map(|i| (format!("n{i}"), addr(i))).collect();
    s.restore(&r);
    assert_eq!(s.rejoin_list().len(), 2);
}

// req: WIRE-002
#[test]
fn restore_sets_minimum_event_and_query_times() {
    let r = replay(b"event-clock: 9\nquery-clock: 4\n", &SerfLimits::default());
    let mut s = serf();
    s.restore(&r);
    s.on_message(&user_event(9), S);
    assert_eq!(delivered(&mut s), 0);
    s.on_message(&user_event(10), S);
    assert_eq!(delivered(&mut s), 1);
}

// req: WIRE-002
#[test]
fn query_below_the_minimum_time_is_dropped() {
    let r = replay(b"query-clock: 4\n", &SerfLimits::default());
    let mut s = serf();
    s.restore(&r);
    // gossip.md §13.5: dropped, so neither delivered, acked nor rebroadcast.
    s.on_message(&query(4), S);
    assert_eq!(delivered(&mut s), 0);
    assert_eq!(s.take_sends(), []);
    assert_eq!(s.broadcasts(2, usize::MAX), Vec::<Vec<u8>>::new());
    s.on_message(&query(5), S);
    assert_eq!(delivered(&mut s), 1);
    assert_eq!(s.take_sends().len(), 1);
}

// req: WIRE-002
#[test]
fn serf_without_a_snapshot_records_nothing() {
    let mut s = bare();
    ml(&mut s, MemberEvent::Join, "n1", 2);
    s.join_intent(S).unwrap();
    s.on_message(&user_event(5), S);
    assert_eq!(s.poll_snapshot(), None);
}

// req: WIRE-002
#[test]
fn serf_emits_records_for_member_events_and_clock_increases() {
    let mut s = serf();
    assert_eq!(drain(&mut s), []);
    ml(&mut s, MemberEvent::Join, "n1", 2);
    assert_eq!(drain(&mut s), [alive("n1", "10.0.0.2:7000")]);
    // gossip.md §14: the member clock minus 1, when above the last written.
    s.join_intent(S).unwrap();
    let (member, _, _) = clocks(&s);
    assert_eq!(drain(&mut s), [SnapshotRecord::Clock(member - 1)]);
    ml(&mut s, MemberEvent::Leave, "n1", 2);
    assert_eq!(
        drain(&mut s),
        [SnapshotRecord::NotAlive { name: "n1".into() }]
    );
    // The LTime of a delivered event or query, when above the last written.
    s.on_message(&user_event(5), S);
    s.on_message(&user_event(3), S);
    s.on_message(&query(4), S);
    s.on_message(&query(2), S);
    assert_eq!(
        drain(&mut s),
        [SnapshotRecord::EventClock(5), SnapshotRecord::QueryClock(4)]
    );
}

proptest! {
    // req: WIRE-002
    #[test]
    fn arbitrary_snapshot_lines_never_panic(
        bytes in proptest::collection::vec(any::<u8>(), 0..2048),
        lines in proptest::collection::vec("(alive|not-alive|clock|event-clock|query-clock|leave)?:? ?[ -~\\[\\]:]{0,40}", 0..16),
    ) {
        let mut limits = SerfLimits::default();
        limits.snapshot_line = 64;
        limits.max_state_entries = 4;
        let r = replay(&bytes, &limits);
        prop_assert!(r.alive.len() <= 4);
        let text = lines.join("\n");
        let r = replay(text.as_bytes(), &limits);
        prop_assert!(r.alive.len() <= 4);
        for l in &lines {
            if let Some(rec) = parse_line(l) {
                // What parses formats back to a line that parses the same.
                let again = format_record(&rec).and_then(|f| parse_line(&f));
                prop_assert_eq!(again, Some(rec));
            }
        }
        let mut s = serf();
        s.restore(&r);
        prop_assert!(s.rejoin_list().len() <= 4);
    }
}
