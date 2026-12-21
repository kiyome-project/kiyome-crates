//! The snapshot archive against the Consul 2.1.1 capture, and every way an
//! archive can be invalid (SNAP-001, SNAP-002). Ported from ronin-fsm
//! (ronin `c2f8405`), whose tests used the Nomad 2.0.7 capture.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only

use std::io::Read;

use kiyome_snapshot::{
    ArchiveError, Configuration, Limits, Server, SnapshotMeta, StateBin, read_archive,
    read_archive_with_limits, snapshot_id, write_archive,
};
use sha2::{Digest, Sha256};

/// Tar entry time of the captured archive (2026-12-21 11:21 UTC, to the
/// minute; read from the entries, see `captured_mtime`).
fn captured() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/snapshot.snap"
    ))
    .unwrap()
}

/// The `mtime` of the first tar entry.
fn captured_mtime(tar: &[u8]) -> u64 {
    let mut archive = tar::Archive::new(tar);
    let first = archive.entries().unwrap().next().unwrap().unwrap();
    first.header().mtime().unwrap()
}

fn gunzip(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(data)
        .read_to_end(&mut out)
        .unwrap();
    out
}

fn tar_entry(tar: &[u8], name: &str) -> Vec<u8> {
    let mut archive = tar::Archive::new(tar);
    for e in archive.entries().unwrap() {
        let mut e = e.unwrap();
        if e.path().unwrap().to_str() == Some(name) {
            let mut out = Vec::new();
            e.read_to_end(&mut out).unwrap();
            return out;
        }
    }
    panic!("no {name}");
}

fn hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().fold(String::new(), |mut s, b| {
        std::fmt::Write::write_fmt(&mut s, format_args!("{b:02x}")).unwrap();
        s
    })
}

/// A gzip tar of `files`, in order.
fn targz(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    for (name, data) in files {
        let mut h = tar::Header::new_ustar();
        h.set_size(data.len() as u64);
        h.set_mode(0o600);
        tar.append_data(&mut h, name, *data).unwrap();
    }
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    std::io::Write::write_all(&mut gz, &tar.into_inner().unwrap()).unwrap();
    gz.finish().unwrap()
}

fn sums(meta: &[u8], state: &[u8]) -> String {
    format!("{}  meta.json\n{}  state.bin\n", hex(meta), hex(state))
}

fn meta_json(size: usize) -> Vec<u8> {
    format!(
        r#"{{"Version":1,"ID":"1-5-0","Index":5,"Term":1,"Peers":"kA==","Configuration":{{"Servers":[]}},"ConfigurationIndex":1,"Size":{size}}}"#
    )
    .into_bytes()
}

/// A valid archive with `meta` and `state`, checksummed.
fn valid(meta: &[u8], state: &[u8]) -> Vec<u8> {
    targz(&[
        ("meta.json", meta),
        ("state.bin", state),
        ("SHA256SUMS", sums(meta, state).as_bytes()),
    ])
}

fn err(archive: &[u8]) -> ArchiveError {
    read_archive(archive).unwrap_err()
}

// req: SNAP-001
#[test]
fn consul_fixture_archive_reads() {
    let a = read_archive(captured().as_slice()).unwrap();
    assert_eq!(a.meta.version, 1);
    assert_eq!(a.meta.id, "2-55-1797848504396");
    assert_eq!((a.meta.index, a.meta.term), (55, 2));
    assert_eq!(a.meta.peers.len(), 3);
    assert_eq!(a.meta.configuration.servers.len(), 3);
    assert_eq!(a.meta.configuration_index, 1);
    assert_eq!(a.meta.size, a.state_bin.len() as u64);
    assert_eq!(a.state_bin.len(), 22490);
}

// req: SNAP-002
#[test]
fn writes_the_consul_fixture_back_byte_for_byte() {
    let captured = captured();
    let a = read_archive(captured.as_slice()).unwrap();
    let mtime = captured_mtime(&gunzip(&captured));
    let written = write_archive(Vec::new(), &a.meta, &a.state_bin, mtime).unwrap();

    // The tar stream is identical; only the gzip compression may differ.
    let (ours, go) = (gunzip(&written), gunzip(&captured));
    assert_eq!(tar_entry(&ours, "meta.json"), tar_entry(&go, "meta.json"));
    assert_eq!(tar_entry(&ours, "SHA256SUMS"), tar_entry(&go, "SHA256SUMS"));
    assert_eq!(ours, go);
    assert_eq!(read_archive(written.as_slice()).unwrap(), a);
}

// req: SNAP-002
#[test]
fn new_metadata_and_size() {
    let config = Configuration {
        servers: vec![
            Server {
                suffrage: 0,
                id: "a".into(),
                address: "10.0.0.1:4647".into(),
            },
            Server {
                suffrage: 0,
                id: "b".into(),
                address: "10.0.0.2:4647".into(),
            },
        ],
    };
    let meta = SnapshotMeta::new(3, 70, 1_700_000_000_123, config.clone(), 12);
    assert_eq!(meta.id, "3-70-1700000000123");
    assert_eq!(snapshot_id(3, 70, 1_700_000_000_123), meta.id);
    assert_eq!(meta.peers, ["10.0.0.1:4647", "10.0.0.2:4647"]);
    assert_eq!(meta.size, 0);

    let state = [0x80, 0, 0x80];
    let a = read_archive(
        write_archive(Vec::new(), &meta, &state, 0)
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    assert_eq!(a.meta.size, 3);
    assert_eq!(a.meta.configuration, config);
    assert_eq!(a.state_bin, state);
}

// req: SNAP-001
#[test]
fn checksums_may_be_upper_case_and_in_any_order() {
    let (meta, state) = (meta_json(1), [0x80]);
    let s = format!(
        "{}  state.bin\n{}  meta.json\n",
        hex(&state).to_uppercase(),
        hex(&meta)
    );
    let a = targz(&[
        ("SHA256SUMS", s.as_bytes()),
        ("state.bin", &state),
        ("meta.json", &meta),
    ]);
    assert_eq!(read_archive(a.as_slice()).unwrap().state_bin, state);
}

// req: SNAP-001
#[test]
fn rejects_broken_archives() {
    let (meta, state) = (meta_json(1), [0x80u8]);
    let good_sums = sums(&meta, &state);

    assert!(matches!(err(b"not gzip"), ArchiveError::Gzip(_)));

    for (missing, files) in [
        (
            "meta.json",
            vec![
                ("state.bin", &state[..]),
                ("SHA256SUMS", good_sums.as_bytes()),
            ],
        ),
        (
            "state.bin",
            vec![
                ("meta.json", &meta[..]),
                ("SHA256SUMS", good_sums.as_bytes()),
            ],
        ),
        (
            "SHA256SUMS",
            vec![("meta.json", &meta[..]), ("state.bin", &state[..])],
        ),
    ] {
        let e = err(&targz(&files));
        assert_eq!(e.to_string(), format!("snapshot archive has no {missing}"));
    }

    let e = err(&targz(&[("meta.json", &meta), ("extra", b"x")]));
    assert_eq!(
        e.to_string(),
        "snapshot archive has an unexpected file \"extra\""
    );
    let e = err(&targz(&[("state.bin", &state), ("state.bin", &state)]));
    assert_eq!(e.to_string(), "snapshot archive has state.bin twice");
}

// req: SNAP-001
#[test]
fn rejects_bad_checksums() {
    let (meta, state) = (meta_json(1), [0x80u8]);
    let with_sums = |s: &[u8]| {
        err(&targz(&[
            ("meta.json", &meta),
            ("state.bin", &state),
            ("SHA256SUMS", s),
        ]))
        .to_string()
    };
    assert_eq!(with_sums(&[0xff]), "snapshot SHA256SUMS: not UTF-8");
    assert_eq!(
        with_sums(b"abc meta.json\n"),
        "snapshot SHA256SUMS: malformed line \"abc meta.json\""
    );
    assert_eq!(
        with_sums(format!("{}  meta.json\n", hex(&meta)).as_bytes()),
        "snapshot SHA256SUMS: lists [\"meta.json\"], expected meta.json and state.bin"
    );
    let wrong = hex(b"other");
    assert_eq!(
        with_sums(format!("{wrong}  meta.json\n{}  state.bin\n", hex(&state)).as_bytes()),
        "snapshot meta.json does not match its SHA-256 checksum"
    );
    assert_eq!(
        with_sums(format!("{}  meta.json\n{wrong}  state.bin\n", hex(&meta)).as_bytes()),
        "snapshot state.bin does not match its SHA-256 checksum"
    );
}

// req: SNAP-001
#[test]
fn rejects_bad_metadata() {
    let state = [0x80u8];
    let meta_err = |meta: &[u8]| err(&valid(meta, &state));

    assert!(matches!(meta_err(b"{"), ArchiveError::Meta(_)));
    let bad_peers = String::from_utf8(meta_json(1))
        .unwrap()
        .replace("kA==", "!!");
    assert!(
        meta_err(bad_peers.as_bytes())
            .to_string()
            .starts_with("snapshot meta.json: ")
    );
    // Base64 of a msgpack integer, not an array of strings.
    let not_array = String::from_utf8(meta_json(1))
        .unwrap()
        .replace("kA==", "AQ==");
    assert!(matches!(
        meta_err(not_array.as_bytes()),
        ArchiveError::Meta(_)
    ));

    let v2 = String::from_utf8(meta_json(1))
        .unwrap()
        .replace("\"Version\":1", "\"Version\":2");
    assert_eq!(
        meta_err(v2.as_bytes()).to_string(),
        "snapshot meta.json version 2 is not supported"
    );
    assert_eq!(
        meta_err(&meta_json(9)).to_string(),
        "snapshot meta.json size 9 but state.bin has 1 bytes"
    );
}

#[derive(Debug)]
struct FailingWriter;

impl std::io::Write for FailingWriter {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("disk full"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// req: SNAP-002
#[test]
fn write_errors_are_reported() {
    let meta = SnapshotMeta::new(1, 1, 0, Configuration::default(), 1);
    // Larger than the gzip encoder's buffer, so the write reaches the sink.
    let state: Vec<u8> = (0..200_000u32).map(|i| (i * 7919 % 251) as u8).collect();
    let e = write_archive(FailingWriter, &meta, &state, 0).unwrap_err();
    assert_eq!(e.to_string(), "snapshot archive: disk full");
}

/// `data` gzipped.
fn gz(data: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

// req: SNAP-001 (a restore tells a body that is not gzip from gzip that is
// not a tar, as the reference's texts do; plan Q101)
#[test]
fn archive_errors_tell_gzip_from_tar() {
    use std::io::ErrorKind;
    let gzip_kind = |input: &[u8]| match read_archive(input).unwrap_err() {
        ArchiveError::Gzip(e) => e.kind(),
        other => panic!("not a gzip error: {other}"),
    };
    assert_eq!(gzip_kind(b""), ErrorKind::UnexpectedEof);
    assert_eq!(gzip_kind(b"garbage"), ErrorKind::UnexpectedEof);
    assert_ne!(
        gzip_kind(b"this is not a snapshot archive, only text"),
        ErrorKind::UnexpectedEof
    );
    // Gzip that holds no tar: too short for a tar header, or not one.
    for text in [&b"hello\n"[..], &[b'x'; 1024][..]] {
        assert!(
            matches!(
                read_archive(gz(text).as_slice()).unwrap_err(),
                ArchiveError::Tar(_)
            ),
            "{}",
            text.len()
        );
    }
    // An empty tar (its end-of-archive blocks only) holds no entry.
    assert!(matches!(
        read_archive(gz(&[0; 1024]).as_slice()).unwrap_err(),
        ArchiveError::Tar(_)
    ));
    // A cut archive fails in gzip, never as a missing file.
    let whole = captured();
    let cut = &whole[..whole.len() / 2];
    assert!(matches!(
        read_archive(cut).unwrap_err(),
        ArchiveError::Gzip(_)
    ));
}

/// A gzip tar whose entries carry raw names and types (the `tar` builder
/// refuses `..` in paths).
fn targz_raw(entries: &[(&[u8], tar::EntryType, &[u8])]) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    for (name, kind, data) in entries {
        let mut h = tar::Header::new_ustar();
        h.as_old_mut().name[..name.len()].copy_from_slice(name);
        h.set_size(data.len() as u64);
        h.set_mode(0o600);
        h.set_entry_type(*kind);
        if *kind == tar::EntryType::Symlink || *kind == tar::EntryType::Link {
            h.set_link_name("state.bin").unwrap();
        }
        h.set_cksum();
        tar.append(&h, *data).unwrap();
    }
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    std::io::Write::write_all(&mut gz, &tar.into_inner().unwrap()).unwrap();
    gz.finish().unwrap()
}

// req: SNAP-001 (H16 review minor: names that only resolve to an archive
// file, and links named like one, are refused; plan Review Focus "Big and
// hostile bodies")
#[test]
fn path_tricks_and_links_are_refused() {
    let (meta, state) = (meta_json(1), [0x80u8]);
    let good_sums = sums(&meta, &state);
    let regular = tar::EntryType::Regular;
    for (trick, kind) in [
        (&b"../meta.json"[..], regular),
        (&b"./meta.json"[..], regular),
        (&b"/meta.json"[..], regular),
        (&b"meta.json"[..], tar::EntryType::Symlink),
        (&b"meta.json"[..], tar::EntryType::Link),
    ] {
        let data: &[u8] = if kind == regular { &meta } else { b"" };
        let a = targz_raw(&[
            (trick, kind, data),
            (b"state.bin", regular, &state),
            (b"SHA256SUMS", regular, good_sums.as_bytes()),
        ]);
        assert!(
            read_archive(a.as_slice()).is_err(),
            "{} {kind:?}",
            String::from_utf8_lossy(trick)
        );
    }
    // The same files without tricks read.
    let a = targz_raw(&[
        (b"meta.json", regular, &meta),
        (b"state.bin", regular, &state),
        (b"SHA256SUMS", regular, good_sums.as_bytes()),
    ]);
    assert!(read_archive(a.as_slice()).is_ok());
}

// req: SNAP-002
#[test]
fn write_then_read_round_trips() {
    let config = Configuration {
        servers: vec![Server {
            suffrage: 0,
            id: "00000000-0000-4000-8000-000000000001".into(),
            address: "10.0.0.1:8300".into(),
        }],
    };
    let meta = SnapshotMeta::new(2, 30, 1_797_794_284_728, config, 1);
    let mut state = Vec::new();
    StateBin::write_header(&mut state, 30).unwrap();
    StateBin::write_record(&mut state, 2, &[0x81, 0xa1, b'k', 0x01]);
    StateBin::write_record(&mut state, 16, &[0xc0]);

    let bytes = write_archive(Vec::new(), &meta, &state, 7).unwrap();
    let a = read_archive(bytes.as_slice()).unwrap();
    assert_eq!(a.state_bin, state);
    assert_eq!(a.meta.size, state.len() as u64);
    assert_eq!(a.meta.id, "2-30-1797794284728");
    let (last, records) = StateBin::parse(&a.state_bin).unwrap();
    assert_eq!(last, 30);
    let kinds: Vec<u8> = records.map(|r| r.unwrap().kind).collect();
    assert_eq!(kinds, [2, 16]);
}

// req: SNAP-001
#[test]
fn oversized_member_is_rejected() {
    let captured = captured();
    let fits = Limits {
        state_bin: 22_490,
        small_member: 1 << 20,
    };
    assert!(read_archive_with_limits(captured.as_slice(), fits).is_ok());
    let e = read_archive_with_limits(
        captured.as_slice(),
        Limits {
            state_bin: 22_489,
            ..fits
        },
    )
    .unwrap_err();
    assert!(matches!(
        e,
        ArchiveError::TooLarge {
            member: "state.bin",
            limit: 22_489
        }
    ));
    assert!(e.to_string().contains("22489"));
    let e = read_archive_with_limits(
        captured.as_slice(),
        Limits {
            small_member: 100,
            ..fits
        },
    )
    .unwrap_err();
    assert!(matches!(
        e,
        ArchiveError::TooLarge {
            member: "meta.json",
            ..
        }
    ));
}

// req: SNAP-001 (the tar reader hands out at most `size` bytes of an entry,
// so a body longer than its header says cannot be read past the header; the
// surplus is parsed as the next header and fails. The `take(limit + 1)` is
// defence in depth and is not reachable with this tar crate.)
#[test]
fn lying_header_is_bounded() {
    let mut tar = Vec::new();
    let mut h = tar::Header::new_ustar();
    h.set_path("meta.json").unwrap();
    h.set_size(5); // the body below is 100000 bytes
    h.set_mode(0o600);
    h.set_cksum();
    tar.extend_from_slice(h.as_bytes());
    tar.extend(std::iter::repeat_n(b'x', 100_000));
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    std::io::Write::write_all(&mut gz, &tar).unwrap();
    let archive = gz.finish().unwrap();
    let limits = Limits {
        state_bin: 10,
        small_member: 10,
    };
    let e = read_archive_with_limits(archive.as_slice(), limits).unwrap_err();
    assert!(
        matches!(e, ArchiveError::Tar(_) | ArchiveError::Meta(_)),
        "{e}"
    );
}

#[test]
fn long_name_entry_is_capped() {
    // req: SNAP-001
    // A GNU long-name entry is buffered by the tar reader before any member
    // check; the cap on the whole stream stops it.
    let mut tar = Vec::new();
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(tar::EntryType::GNULongName);
    h.set_size(200_000);
    h.set_cksum();
    tar.extend_from_slice(h.as_bytes());
    tar.extend(std::iter::repeat_n(b'a', 200_000));
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    std::io::Write::write_all(&mut gz, &tar).unwrap();
    let archive = gz.finish().unwrap();
    let limits = Limits {
        state_bin: 10,
        small_member: 10,
    };
    let e = read_archive_with_limits(archive.as_slice(), limits).unwrap_err();
    assert!(
        matches!(
            e,
            ArchiveError::TooLarge {
                member: "archive",
                ..
            }
        ),
        "{e}"
    );
}
