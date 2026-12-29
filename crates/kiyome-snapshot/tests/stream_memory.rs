//! What reading an archive record by record holds (ARC-6). Its own test binary, so `dhat` can be
//! the global allocator.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test-only

use std::io::{self, Read, Write as _};

use kiyome_snapshot::{
    ArchiveError, Configuration, Limits, RecordReader, SnapshotMeta, StateBin, StateBinError,
    check_archive_end_streamed, read_archive, read_archive_streamed, write_archive_with,
};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

const MIB: usize = 1 << 20;

/// What `read` answers, and by how many bytes the heap grows at the most meanwhile.
fn growth<T>(read: impl FnOnce() -> T) -> (T, usize) {
    let _profiler = dhat::Profiler::builder().testing().build();
    let answer = read();
    (answer, dhat::HeapStats::get().max_bytes)
}

// req: ARC-6 (one test: only one profiler may run at a time)
#[test]
fn the_stream_is_not_held() {
    // 256 MiB of records of 64 KiB, header included.
    let mut record = vec![2, 0xda, 0xff, 0xfc];
    record.resize(64 << 10, b'x');
    let mut header = Vec::new();
    StateBin::write_header(&mut header, 5).unwrap();
    let len = header.len() + 256 * MIB;
    let meta = SnapshotMeta::new(1, 5, 0, Configuration::default(), 0);
    let archive = write_archive_with(Vec::new(), &meta, len as u64, 0, |w| {
        w.write_all(&header)?;
        (0..4096).try_for_each(|_| w.write_all(&record))
    })
    .unwrap();
    let (read, held) = growth(|| {
        read_archive_streamed(archive.as_slice(), Limits::DEFAULT, |r| {
            let mut records = RecordReader::new(r);
            StateBin::read_header(&mut records).unwrap();
            let mut n = 0;
            while let Some(record) = records.next() {
                record.unwrap();
                n += 1;
            }
            Ok::<_, ArchiveError>(n)
        })
    });
    assert_eq!(read.unwrap().1, 4096);
    assert!(held < 2 * MIB, "{held} bytes");
    let (end, held) = growth(|| check_archive_end_streamed(archive.as_slice(), 257 << 20));
    end.unwrap();
    assert!(held < MIB, "{held} bytes");

    // A GNU long link of 1 GiB before the members.
    let mut link = tar::Header::new_gnu();
    link.set_entry_type(tar::EntryType::GNULongLink);
    link.set_size(1 << 30);
    link.set_cksum();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(link.as_bytes()).unwrap();
    io::copy(&mut io::repeat(b'x').take(1 << 30), &mut gz).unwrap();
    let hostile = gz.finish().unwrap();
    let (read, held) = growth(|| read_archive(hostile.as_slice()));
    assert!(matches!(read, Err(ArchiveError::Unexpected(_))), "{read:?}");
    assert!(held < 2 * MIB, "{held} bytes");

    // A record of 8 MiB, and a small one after it.
    let start = [2, 0xdb, 0, 0x80, 0, 0];
    let big = start
        .chain(io::repeat(b'x').take(8 << 20))
        .chain(&[3, 1][..]);
    let (lens, held) = growth(|| {
        let mut records = RecordReader::new(big);
        let mut lens = [0; 2];
        for len in &mut lens {
            *len = records.next().unwrap().unwrap().raw.len();
        }
        assert!(records.next().is_none());
        lens
    });
    assert_eq!(lens, [5 + 8 * MIB, 1]);
    assert!(held < 17 * MIB, "{held} bytes");

    // Lengths of 4 GiB, with 10 bytes there.
    for tag in [0xc6, 0xdb, 0xdd, 0xdf] {
        let mut cut = vec![2, tag, 0xff, 0xff, 0xff, 0xff];
        cut.resize(16, 1);
        let (error, held) = growth(|| {
            RecordReader::new(cut.as_slice())
                .next()
                .unwrap()
                .unwrap_err()
        });
        assert!(
            matches!(
                error,
                StateBinError::Record {
                    offset: 0,
                    source: kiyome_codec::Error::Truncated
                }
            ),
            "{error}"
        );
        assert!(held < MIB, "{held} bytes");
    }
}
