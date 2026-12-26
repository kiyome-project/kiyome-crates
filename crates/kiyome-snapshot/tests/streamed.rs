//! `read_archive_streamed` answers as `read_archive_with_limits` does, whatever becomes of
//! `state.bin` (SNAP-001, ARC-6).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only

use std::io::{self, Read, Write as _};

use kiyome_snapshot::{
    ArchiveError, Configuration, Limits, RecordReader, SnapshotMeta, StateBin, StateBinError,
    read_archive_streamed, read_archive_with_limits, write_archive,
};

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error(transparent)]
    Archive(#[from] ArchiveError),
    #[error(transparent)]
    State(#[from] StateBinError),
    #[error("the state's own")]
    Own,
}

const LIMITS: Limits = Limits {
    state_bin: 100_000,
    small_member: 1000,
};

fn state_bin() -> Vec<u8> {
    let mut state = Vec::new();
    StateBin::write_header(&mut state, 7).unwrap();
    for n in 0..200_u8 {
        StateBin::write_record(&mut state, n, &[0x92, n & 0x7f, 0xa1, b'x']);
    }
    state
}

fn meta() -> SnapshotMeta {
    SnapshotMeta::new(2, 7, 0, Configuration::default(), 1)
}

fn archive(state: &[u8]) -> Vec<u8> {
    write_archive(Vec::new(), &meta(), state, 0).unwrap()
}

fn gunzip(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(data)
        .read_to_end(&mut out)
        .unwrap();
    out
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(data).unwrap();
    gz.finish().unwrap()
}

/// The members of `tar` as `edit` leaves them, in an archive again.
fn edited(tar: &[u8], edit: impl FnOnce(&mut Vec<(String, Vec<u8>)>)) -> Vec<u8> {
    let mut members: Vec<_> = tar::Archive::new(tar)
        .entries()
        .unwrap()
        .map(|e| {
            let mut e = e.unwrap();
            let mut data = Vec::new();
            e.read_to_end(&mut data).unwrap();
            (e.path().unwrap().to_str().unwrap().to_owned(), data)
        })
        .collect();
    edit(&mut members);
    let mut tar = tar::Builder::new(Vec::new());
    for (name, data) in members {
        let mut header = tar::Header::new_ustar();
        header.set_size(data.len() as u64);
        tar.append_data(&mut header, name, data.as_slice()).unwrap();
    }
    gzip(&tar.into_inner().unwrap())
}

type State = fn(&mut dyn Read) -> Result<u64, Error>;

/// Ways to treat `state.bin`, none of which may change the archive's answer.
const STATES: [(&str, State); 6] = [
    ("reads all", |r| {
        Ok(io::copy(r, &mut io::sink()).map_err(ArchiveError::Io)?)
    }),
    ("reads nothing", |_| Ok(0)),
    ("fails at once", |_| Err(Error::Own)),
    ("fails after a byte", |r| {
        let _ = r.read(&mut [0]);
        Err(Error::Own)
    }),
    ("reads on after failures", |r| {
        (0..1000).for_each(|_| _ = r.read(&mut [0; 7]));
        Ok(0)
    }),
    ("reads into nothing", |r| {
        assert_eq!(r.read(&mut []).unwrap(), 0);
        Ok(0)
    }),
];

// req: SNAP-001, ARC-6 (an error of the archive comes before one of the state)
#[test]
fn the_archives_error_is_the_same_whatever_the_state_does() {
    let state = state_bin();
    let good = archive(&state);
    let tar = gunzip(&good);
    // `Size` in meta.json and the checksums are those of the good archive.
    let mut inputs = vec![
        good.clone(),
        b"not gzip".to_vec(),
        gzip(b"no tar"),
        gzip(&[0; 1024]),
        archive(&vec![0; 100_001]),
        edited(&tar, |m| m[1].1[9] ^= 1),
        edited(&tar, |m| m[1].1.truncate(9)),
        edited(&tar, |m| m[0].1[3] ^= 1),
        edited(&tar, |m| m[2].1.clear()),
        edited(&tar, |m| m[2].1.resize(1001, b' ')),
        edited(&tar, |m| m[2].0 = "extra".into()),
        edited(&tar, |m| m.reverse()),
        edited(&tar, |m| m.swap(0, 1)),
        edited(&tar, |m| m.push(m[1].clone())),
    ];
    for missing in 0..3 {
        inputs.push(edited(&tar, |m| _ = m.remove(missing)));
    }
    // A flipped bit in the middle of the gzip, and one in its tar headers.
    let mut flipped = good.clone();
    flipped[good.len() / 2] ^= 0x10;
    inputs.push(flipped);
    for at in [0, 124, 512, 512 + 124] {
        let mut tar = tar.clone();
        tar[at] ^= 1;
        inputs.push(gzip(&tar));
    }
    inputs.extend((0..good.len()).map(|cut| good[..cut].to_vec()));
    inputs.extend((0..tar.len()).step_by(100).map(|cut| gzip(&tar[..cut])));

    let mut errors = std::collections::BTreeSet::new();
    for (i, input) in inputs.iter().enumerate() {
        let whole = read_archive_with_limits(input.as_slice(), LIMITS);
        for (name, state) in STATES {
            let streamed = read_archive_streamed(input.as_slice(), LIMITS, state);
            match (&whole, streamed) {
                (Ok(whole), Ok((meta, _))) => assert_eq!(whole.meta, meta),
                (Ok(_), Err(Error::Own)) => assert!(name.starts_with("fails"), "{i}, {name}"),
                (Err(whole), Err(Error::Archive(streamed))) => {
                    assert_eq!(format!("{whole:?}"), format!("{streamed:?}"), "{i}, {name}");
                    let kind = format!("{whole:?}");
                    errors.insert(kind.split(['(', ' ']).next().unwrap().to_owned());
                }
                (whole, streamed) => panic!("{i}, {name}: {whole:?}, but {streamed:?}"),
            }
        }
    }
    let errors: Vec<_> = errors.iter().map(String::as_str).collect();
    let all = [
        "Checksum",
        "Duplicate",
        "Gzip",
        "Missing",
        "Sums",
        "Tar",
        "TooLarge",
        "Unexpected",
    ];
    assert_eq!(errors, all);
}

// req: SNAP-001 (what `meta.json` says is checked before the state's error counts)
#[test]
fn a_wrong_size_or_version_comes_before_the_states_error() {
    let tar = gunzip(&archive(b"state"));
    let with = |from: &str, to: &str| {
        edited(&tar, |m| {
            use sha2::{Digest as _, Sha256};
            m[0].1 = String::from_utf8(m[0].1.clone())
                .unwrap()
                .replace(from, to)
                .into_bytes();
            let hex = |data: &[u8]| {
                Sha256::digest(data)
                    .iter()
                    .fold(String::new(), |hex, b| format!("{hex}{b:02x}"))
            };
            m[2].1 =
                format!("{}  meta.json\n{}  state.bin\n", hex(&m[0].1), hex(&m[1].1)).into_bytes();
        })
    };
    let err = |archive: &[u8]| {
        read_archive_streamed(archive, LIMITS, |_| Err::<(), _>(Error::Own))
            .unwrap_err()
            .to_string()
    };
    assert_eq!(err(&with("", "")), "the state's own");
    assert_eq!(
        err(&with("\"Size\":5", "\"Size\":6")),
        "snapshot meta.json size 6 but state.bin has 5 bytes"
    );
    assert_eq!(
        err(&with("\"Version\":1", "\"Version\":2")),
        "snapshot meta.json version 2 is not supported"
    );
}

// req: SNAP-001, ARC-6 (a cut gzip is an `io::Error` for the state, and stays the archive's)
#[test]
fn a_failure_of_the_input_reaches_the_state() {
    // Random enough for more gzip than the decoder reads at once.
    let state: Vec<u8> = (0..90_000_u32)
        .map(|n| n.wrapping_mul(2_654_435_761).to_be_bytes()[0])
        .collect();
    let archive = archive(&state);
    let mut seen = None;
    let result = read_archive_streamed(&archive[..archive.len() / 2], LIMITS, |r| {
        let mut data = Vec::new();
        seen = r.read_to_end(&mut data).err().map(|e| e.kind());
        assert!(!data.is_empty() && state.starts_with(&data));
        Ok::<_, Error>(())
    });
    assert_eq!(seen, Some(io::ErrorKind::UnexpectedEof));
    assert!(
        matches!(result, Err(Error::Archive(ArchiveError::Gzip(_)))),
        "{result:?}"
    );
}

/// Fails with `Interrupted` before each read.
struct Interrupted<R>(R, bool);

impl<R: Read> Read for Interrupted<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.1 = !self.1;
        if self.1 {
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.0.read(buf)
    }
}

// req: SNAP-001 (the records of the archive's `state.bin`, straight from it)
#[test]
fn records_are_read_from_the_archive() {
    let state = state_bin();
    let (_, all) = StateBin::parse(&state).unwrap();
    let all: Vec<_> = all.map(|r| r.unwrap()).map(|r| (r.kind, r.raw)).collect();
    let input = archive(&state);
    let (meta, (last_index, records)) = read_archive_streamed(input.as_slice(), LIMITS, |r| {
        let mut reader = RecordReader::new(Interrupted(r, false));
        let last_index = StateBin::read_header(&mut reader)?;
        let mut records = Vec::new();
        while let Some(record) = reader.next() {
            let record = record?;
            records.push((record.kind, record.raw.to_vec()));
        }
        Ok::<_, Error>((last_index, records))
    })
    .unwrap();
    assert_eq!((meta.index, last_index), (7, 7));
    assert_eq!(meta.size, state.len() as u64);
    assert!(
        records
            .iter()
            .map(|(kind, raw)| (*kind, raw.as_slice()))
            .eq(all)
    );
}
