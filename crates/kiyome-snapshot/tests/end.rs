//! `check_archive_end`: the tar of an archive is exactly its three regular
//! files and nothing follows them (SNAP-001, ARC-6). Ported from unsu's
//! `check_end` tests (unsu M4c-Q115, Q116).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only

use std::io::{self, Read, Write as _};

use kiyome_snapshot::{
    Configuration, EndError, SnapshotMeta, check_archive_end_streamed, write_archive,
};

const MIB: u64 = 1 << 20;
const BOUND: u64 = 64 << 10;

/// A stream that gives a few bytes at a time, and at its end what `end` says.
struct Trickle<'a> {
    data: &'a [u8],
    end: Option<io::ErrorKind>,
}

impl Read for Trickle<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let few = buf.len().min(7);
        match (self.data.read(&mut buf[..few])?, self.end) {
            (0, Some(kind)) if few > 0 => Err(kind.into()),
            (n, _) => Ok(n),
        }
    }
}

/// The answer for `archive`, the same for a slice and for a stream of it.
fn check_archive_end(archive: &[u8], bound: u64) -> Result<(), EndError> {
    let answer = kiyome_snapshot::check_archive_end(archive, bound);
    let end = None;
    let streamed = check_archive_end_streamed(Trickle { data: archive, end }, bound);
    assert_eq!(format!("{streamed:?}"), format!("{answer:?}"));
    answer
}

fn archive(state_bin: &[u8]) -> Vec<u8> {
    let meta = SnapshotMeta::new(2, 5, 0, Configuration::default(), 0);
    write_archive(Vec::new(), &meta, state_bin, 0).unwrap()
}

fn gunzip(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(data)
        .read_to_end(&mut out)
        .unwrap();
    out
}

fn gzip(tar: &[u8]) -> Vec<u8> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(tar).unwrap();
    gz.finish().unwrap()
}

/// A tar of `entries` (name, tar type, data), with its two end blocks.
fn tar(entries: &[(&str, u8, &[u8])]) -> Vec<u8> {
    let mut tar = Vec::new();
    for (name, kind, data) in entries {
        let mut h = [0_u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..108].copy_from_slice(b"0000600\0");
        h[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        h[156] = *kind;
        h[257..263].copy_from_slice(b"ustar\0");
        tar.extend_from_slice(&h);
        tar.extend_from_slice(data);
        tar.resize(tar.len().next_multiple_of(512), 0);
    }
    tar.resize(tar.len() + 1024, 0);
    tar
}

/// The three members of `archive`, as (name, data).
fn members(archive: &[u8]) -> Vec<(String, Vec<u8>)> {
    let tar = gunzip(archive);
    let mut t = tar::Archive::new(&tar[..]);
    t.entries()
        .unwrap()
        .map(|e| {
            let mut e = e.unwrap();
            let name = e.path().unwrap().to_string_lossy().into_owned();
            let mut data = Vec::new();
            e.read_to_end(&mut data).unwrap();
            (name, data)
        })
        .collect()
}

/// The members of a written archive, rebuilt as `layout` lists them.
fn rebuilt(layout: &[(&str, u8)]) -> Vec<u8> {
    let m = members(&archive(b"state"));
    let data = |name: &str| {
        m.iter()
            .find(|(n, _)| n == name)
            .map_or(&b"x"[..], |(_, d)| &d[..])
    };
    let entries: Vec<_> = layout.iter().map(|&(n, k)| (n, k, data(n))).collect();
    gzip(&tar(&entries))
}

const GOOD: [(&str, u8); 3] = [
    ("meta.json", b'0'),
    ("state.bin", b'0'),
    ("SHA256SUMS", b'0'),
];

// req: SNAP-001, ARC-6
#[test]
fn written_archive_passes() {
    check_archive_end(&archive(b"state"), BOUND).unwrap();
    // The rebuilt layout passes, so each refusal below is the layout's.
    check_archive_end(&rebuilt(&GOOD), BOUND).unwrap();
    // NUL is a regular file too.
    let nul = [("meta.json", 0), ("state.bin", 0), ("SHA256SUMS", 0)];
    check_archive_end(&rebuilt(&nul), BOUND).unwrap();
}

// req: SNAP-001, ARC-6
#[test]
fn pax_member_is_refused() {
    let pax = rebuilt(&[
        ("PaxHeaders/meta.json", b'x'),
        ("meta.json", b'0'),
        ("state.bin", b'0'),
        ("SHA256SUMS", b'0'),
    ]);
    let err = check_archive_end(&pax, BOUND).unwrap_err();
    assert!(
        matches!(
            &err,
            EndError::Member { expected: "meta.json", found, kind: b'x' }
                if found == "PaxHeaders/meta.json"
        ),
        "{err:?}"
    );
    // A GNU long name, under the expected name, is refused too.
    let gnu = rebuilt(&[
        ("meta.json", b'L'),
        ("state.bin", b'0'),
        ("SHA256SUMS", b'0'),
    ]);
    let err = check_archive_end(&gnu, BOUND).unwrap_err();
    assert!(
        matches!(&err, EndError::Member { kind: b'L', .. }),
        "{err:?}"
    );
}

// req: SNAP-001, ARC-6
#[test]
fn member_out_of_order_is_refused() {
    let reordered = rebuilt(&[
        ("meta.json", b'0'),
        ("SHA256SUMS", b'0'),
        ("state.bin", b'0'),
    ]);
    let err = check_archive_end(&reordered, BOUND).unwrap_err();
    assert!(
        matches!(
            &err,
            EndError::Member { expected: "state.bin", found, kind: b'0' } if found == "SHA256SUMS"
        ),
        "{err:?}"
    );
    // The order of the names, as `tar c *` has it.
    let sorted = rebuilt(&[
        ("SHA256SUMS", b'0'),
        ("meta.json", b'0'),
        ("state.bin", b'0'),
    ]);
    let err = check_archive_end(&sorted, BOUND).unwrap_err();
    assert!(
        matches!(
            &err,
            EndError::Member { expected: "meta.json", found, kind: b'0' } if found == "SHA256SUMS"
        ),
        "{err:?}"
    );
    let missing = rebuilt(&[("meta.json", b'0'), ("state.bin", b'0')]);
    let err = check_archive_end(&missing, BOUND).unwrap_err();
    assert!(
        matches!(&err, EndError::Member { expected: "SHA256SUMS", found, kind: 0 } if found.is_empty()),
        "{err:?}"
    );
}

// req: SNAP-001, ARC-6
#[test]
fn a_member_that_is_no_regular_file_is_refused() {
    // Links, devices, a directory, a FIFO and a contiguous file, under each name.
    for wanted in b'1'..=b'7' {
        for at in 0..GOOD.len() {
            let mut layout = GOOD;
            layout[at].1 = wanted;
            let err = check_archive_end(&rebuilt(&layout), BOUND).unwrap_err();
            assert!(
                matches!(
                    &err,
                    EndError::Member { expected, found, kind }
                        if *expected == GOOD[at].0 && found == expected && *kind == wanted
                ),
                "{err:?}"
            );
        }
    }
}

// req: SNAP-001, ARC-6
#[test]
fn an_error_of_the_stream_is_kept() {
    let whole = archive(b"state");
    // In the header of gzip, in the members, and behind the last byte.
    for cut in [0, 5, 100, whole.len()] {
        let data = &whole[..cut];
        let end = Some(io::ErrorKind::PermissionDenied);
        let err = check_archive_end_streamed(Trickle { data, end }, BOUND).unwrap_err();
        assert!(
            matches!(&err, EndError::Io(e) if e.kind() == io::ErrorKind::PermissionDenied),
            "{cut}: {err:?}"
        );
    }
}

// req: SNAP-001, ARC-6
#[test]
fn member_with_a_prefix_is_refused() {
    let mut t = gunzip(&archive(b"state"));
    // The ustar prefix field of the first header.
    t[345..348].copy_from_slice(b"dir");
    let err = check_archive_end(&gzip(&t), BOUND).unwrap_err();
    assert!(
        matches!(&err, EndError::Member { expected: "meta.json", found, .. } if found == "meta.json"),
        "{err:?}"
    );
}

// req: SNAP-001, ARC-6
#[test]
fn bad_tar_size_is_refused() {
    let mut t = gunzip(&archive(b"state"));
    t[124..136].copy_from_slice(b"99999999999\0");
    let err = check_archive_end(&gzip(&t), BOUND).unwrap_err();
    assert!(matches!(err, EndError::Size("meta.json")), "{err:?}");
    // Base-256 that overflows u64.
    t[124..136].copy_from_slice(&[0xff; 12]);
    let err = check_archive_end(&gzip(&t), BOUND).unwrap_err();
    assert!(matches!(err, EndError::Size("meta.json")), "{err:?}");
}

// req: SNAP-001, ARC-6
#[test]
fn base256_and_empty_sizes_are_read() {
    let mut t = gunzip(&archive(b"state"));
    let size = members(&archive(b"state"))[0].1.len();
    let mut field = [0_u8; 12];
    field[0] = 0x80;
    field[8..].copy_from_slice(&u32::try_from(size).unwrap().to_be_bytes());
    t[124..136].copy_from_slice(&field);
    check_archive_end(&gzip(&t), BOUND).unwrap();
    // An empty size field is size 0.
    let mut empty = tar(&[
        ("meta.json", b'0', b""),
        ("state.bin", b'0', b""),
        ("SHA256SUMS", b'0', b""),
    ]);
    empty[124..136].fill(0);
    check_archive_end(&gzip(&empty), BOUND).unwrap();
}

// req: SNAP-001, ARC-6
#[test]
fn bytes_after_the_tar_are_counted() {
    // A tar padded with zero blocks after its end (unsu rpc.md §9.17 r).
    let mut t = gunzip(&archive(b"state"));
    t.resize(t.len() + 3072, 0);
    let err = check_archive_end(&gzip(&t), BOUND).unwrap_err();
    assert!(matches!(err, EndError::Unread(3072)), "{err:?}");
    // A non-zero second end block counts whole.
    let mut t = gunzip(&archive(b"state"));
    let second = t.len() - 512;
    t[second] = 1;
    t.extend_from_slice(b"junk");
    let err = check_archive_end(&gzip(&t), BOUND).unwrap_err();
    assert!(matches!(err, EndError::Unread(516)), "{err:?}");
}

// req: SNAP-001, ARC-6
#[test]
fn tar_without_its_end_blocks_passes() {
    // Ruling M4d-Q8: as unsu's check did, so its answers do not change.
    for cut in [512, 1024] {
        let mut t = gunzip(&archive(b"state"));
        assert!(
            t[t.len() - 1024..].iter().all(|&b| b == 0),
            "two end blocks"
        );
        t.truncate(t.len() - cut);
        check_archive_end(&gzip(&t), BOUND).unwrap();
    }
}

// req: SNAP-001, ARC-6
#[test]
fn bytes_after_the_gzip_stream_are_refused() {
    let mut a = archive(b"state");
    a.extend_from_slice(b"junk");
    let err = check_archive_end(&a, BOUND).unwrap_err();
    assert!(matches!(err, EndError::AfterGzip(4)), "{err:?}");
    // A second gzip member is bytes after the first stream.
    let one = archive(b"state");
    let mut two = one.clone();
    two.extend_from_slice(&one);
    let err = check_archive_end(&two, BOUND).unwrap_err();
    assert!(
        matches!(err, EndError::AfterGzip(n) if n == u64::try_from(one.len()).unwrap()),
        "{err:?}"
    );
}

// req: SNAP-001, ARC-6
#[test]
fn decompressed_stream_is_capped() {
    // 32 MiB of zeros after the tar, in about 32 KiB of gzip (unsu M4c-Q116).
    let mut t = gunzip(&archive(b"state"));
    t.resize(t.len() + (32 << 20), 0);
    let bomb = gzip(&t);
    assert!(bomb.len() < 1 << 20, "{}", bomb.len());
    let start = std::time::Instant::now();
    let err = check_archive_end(&bomb, BOUND).unwrap_err();
    assert!(start.elapsed() < std::time::Duration::from_secs(2));
    assert!(
        matches!(err, EndError::TooLarge { limit } if limit == BOUND + MIB),
        "{err:?}"
    );
    // A member over the cap is refused inside it.
    let big = archive(&vec![0; 2 << 20]);
    let err = check_archive_end(&big, 0).unwrap_err();
    assert!(matches!(err, EndError::TooLarge { limit: MIB }), "{err:?}");
    // The bound saturates.
    check_archive_end(&archive(b"state"), u64::MAX).unwrap();
}

// req: SNAP-001, ARC-6
#[test]
fn a_member_after_the_three_is_refused() {
    let extra = rebuilt(&[
        ("meta.json", b'0'),
        ("state.bin", b'0'),
        ("SHA256SUMS", b'0'),
        ("extra", b'0'),
    ]);
    let err = check_archive_end(&extra, BOUND).unwrap_err();
    assert!(matches!(err, EndError::AfterMembers), "{err:?}");
}

// req: SNAP-001, ARC-6
#[test]
fn cut_or_foreign_input_is_an_io_error() {
    let a = archive(b"state");
    for input in [&b""[..], b"not gzip", &a[..20]] {
        let err = check_archive_end(input, BOUND).unwrap_err();
        assert!(matches!(err, EndError::Io(_)), "{err:?}");
    }
    // A member cut short.
    let t = gunzip(&a);
    let err = check_archive_end(&gzip(&t[..700]), BOUND).unwrap_err();
    assert!(matches!(err, EndError::Io(_)), "{err:?}");
}

// req: SNAP-001
#[test]
fn errors_have_kiyome_texts() {
    let cases = [
        (
            EndError::TooLarge { limit: 7 },
            "snapshot archive decompresses to more than 7 bytes",
        ),
        (
            EndError::Member {
                expected: "state.bin",
                found: "x".into(),
                kind: b'x',
            },
            "snapshot archive member \"x\" of tar type 'x' is not the regular file state.bin",
        ),
        (
            EndError::Size("meta.json"),
            "snapshot archive member meta.json has an invalid tar size",
        ),
        (
            EndError::AfterMembers,
            "snapshot archive has a member after meta.json, state.bin and SHA256SUMS",
        ),
        (
            EndError::Unread(3),
            "snapshot archive has 3 bytes after its tar end blocks",
        ),
        (
            EndError::AfterGzip(4),
            "snapshot archive has 4 bytes after its gzip stream",
        ),
    ];
    for (err, text) in cases {
        assert_eq!(err.to_string(), text);
    }
}
