//! The `state.bin` framing: a msgpack header, then `[type u8][msgpack
//! value]` records until end of file (SNAP-001; unsu
//! `docs/protocol/snapshot.md` §4, ronin `docs/protocol/snapshot.md` §2).
//!
//! The headers differ by product, so only the Consul one lives here: the
//! msgpack map `{LastIndex: uint}`. Nomad's header is an empty map (`0x80`)
//! and stays in ronin; [`Records::new`] splits the records after any header.
//!
//! [`RecordReader`] splits a stream in the same way, without holding all of it.

use std::io::{self, Read};

use kiyome_codec::{Error as CodecError, from_slice_partial};
use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Serialize};

/// A `state.bin` that cannot be split.
#[derive(Debug, thiserror::Error)]
pub enum StateBinError {
    /// The header is not a msgpack map `{LastIndex}`.
    #[error("snapshot state.bin header: {0}")]
    Header(CodecError),
    /// A record's msgpack value is malformed or cut.
    #[error("snapshot state.bin record at offset {offset}: {source}")]
    Record {
        /// Offset of the record's type byte.
        offset: usize,
        /// Why the value could not be split off.
        source: CodecError,
    },
    /// The stream of a [`RecordReader`] failed.
    #[error("snapshot state.bin: {0}")]
    Io(io::Error),
}

/// One record: its type byte and the raw bytes of its msgpack value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record<'a> {
    /// The record type (the Raft message type ID).
    pub kind: u8,
    /// The msgpack value, byte for byte as stored.
    pub raw: &'a [u8],
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Header {
    last_index: u64,
}

/// Entry points for the Consul `state.bin` framing.
#[derive(Debug, Clone, Copy)]
pub struct StateBin;

impl StateBin {
    /// Reads the header and returns `LastIndex` and the records after it.
    ///
    /// # Errors
    /// [`StateBinError::Header`] if the header is not `{LastIndex}`.
    pub fn parse(bytes: &[u8]) -> Result<(u64, Records<'_>), StateBinError> {
        let (header, used) = from_slice_partial::<Header>(bytes).map_err(StateBinError::Header)?;
        Ok((header.last_index, Records::new(bytes, used)))
    }

    /// Reads the header from the start of a stream and returns `LastIndex`.
    ///
    /// # Errors
    /// [`StateBinError::Header`] if the header is not `{LastIndex}`,
    /// [`StateBinError::Io`] if the stream fails before its end.
    pub fn read_header<R: Read>(records: &mut RecordReader<R>) -> Result<u64, StateBinError> {
        records.value::<Header>().map(|header| header.last_index)
    }

    /// Appends the header `{LastIndex: last_index}` to `out`.
    ///
    /// # Errors
    /// Never in practice: a map of one integer always encodes.
    pub fn write_header(out: &mut Vec<u8>, last_index: u64) -> Result<(), CodecError> {
        out.extend(kiyome_codec::to_vec(&Header { last_index })?);
        Ok(())
    }

    /// Appends one record, `[kind][raw]`, to `out`. `raw` is one msgpack value.
    pub fn write_record(out: &mut Vec<u8>, kind: u8, raw: &[u8]) {
        out.push(kind);
        out.extend_from_slice(raw);
    }
}

/// The records of a `state.bin`, in order. After an error it yields nothing.
#[derive(Debug, Clone)]
pub struct Records<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Records<'a> {
    /// Records of `bytes` starting at offset `start` (after the header). A
    /// `start` past the end yields an empty iterator.
    #[must_use]
    pub fn new(bytes: &'a [u8], start: usize) -> Self {
        Self { bytes, pos: start }
    }
}

impl<'a> Iterator for Records<'a> {
    type Item = Result<Record<'a>, StateBinError>;

    fn next(&mut self) -> Option<Self::Item> {
        let rest = self.bytes.get(self.pos..)?;
        let (&kind, value) = rest.split_first()?;
        // The value is skipped as an unspecified msgpack value, so any shape splits.
        match from_slice_partial::<IgnoredAny>(value) {
            Ok((_, used)) => {
                let Some(raw) = value.get(..used) else {
                    return Some(Err(self.fail(CodecError::Truncated)));
                };
                self.pos += 1 + used;
                Some(Ok(Record { kind, raw }))
            }
            Err(source) => Some(Err(self.fail(source))),
        }
    }
}

impl Records<'_> {
    /// The error for the record at the current offset; ends the iteration.
    fn fail(&mut self, source: CodecError) -> StateBinError {
        let offset = self.pos;
        self.pos = self.bytes.len();
        StateBinError::Record { offset, source }
    }
}

/// The size a [`RecordReader`]'s buffer begins with.
const BUFFER: usize = 64 * 1024;

/// Splits a stream into the records [`Records`] has for the same bytes.
///
/// It holds a buffer of 64 KiB, or of up to twice the largest record. A length that a record
/// claims takes no memory before that many bytes came.
#[derive(Debug)]
pub struct RecordReader<R> {
    input: R,
    /// What was read; its capacity is the size of the buffer.
    buf: Vec<u8>,
    /// The current place in `buf`.
    pos: usize,
    /// Where `buf` begins in the stream.
    offset: usize,
    /// Whether `input` is at its end or failed.
    ended: bool,
    /// The failure, until all that came before it is split.
    failure: Option<io::Error>,
}

impl<R: Read> RecordReader<R> {
    /// The records of `input`, from its start; a header comes off with [`RecordReader::value`].
    pub fn new(input: R) -> Self {
        Self::with_buffer(input, BUFFER)
    }

    fn with_buffer(input: R, size: usize) -> Self {
        Self {
            input,
            buf: Vec::with_capacity(size),
            pos: 0,
            offset: 0,
            ended: false,
            failure: None,
        }
    }

    /// One msgpack value from the current place: a product's header.
    ///
    /// One of more than 64 KiB needs a `T` that passes [`CodecError::Truncated`] on as it is, for
    /// this is what makes the reader read on.
    ///
    /// # Errors
    /// [`StateBinError::Header`] if the value is malformed, cut or no `T`,
    /// [`StateBinError::Io`] if the stream fails inside it. No record follows an error.
    pub fn value<T: DeserializeOwned>(&mut self) -> Result<T, StateBinError> {
        self.fill_empty();
        let (value, used) = self.decode(0, |_, source| StateBinError::Header(source))?;
        self.pos += used;
        Ok(value)
    }

    /// The next record; `None` at the end. After an error always `None`.
    ///
    /// The records before a failure of the stream come first, then [`StateBinError::Io`].
    #[expect(
        clippy::should_implement_trait,
        reason = "a record borrows from the reader, which no `Iterator` can say"
    )]
    pub fn next(&mut self) -> Option<Result<Record<'_>, StateBinError>> {
        self.fill_empty();
        let Some(&kind) = self.buf.get(self.pos) else {
            return self.failure.take().map(|e| Err(StateBinError::Io(e)));
        };
        let record = |offset, source| StateBinError::Record { offset, source };
        let used = match self.decode::<IgnoredAny>(1, record) {
            Ok((_, used)) => used,
            Err(e) => return Some(Err(e)),
        };
        let start = self.pos + 1;
        self.pos = start + used;
        let raw = self.buf.get(start..self.pos).unwrap_or_default();
        Some(Ok(Record { kind, raw }))
    }

    /// Decodes the value `skip` bytes after the current place, and says how long it is. `error`
    /// gets the offset of the current place.
    fn decode<T: DeserializeOwned>(
        &mut self,
        skip: usize,
        error: impl FnOnce(usize, CodecError) -> StateBinError,
    ) -> Result<(T, usize), StateBinError> {
        let source = loop {
            let rest = self.buf.get(self.pos + skip..).unwrap_or_default();
            match from_slice_partial(rest) {
                Ok(value) => return Ok(value),
                Err(CodecError::Truncated) if !self.ended => self.fill(),
                Err(source) => break source,
            }
        };
        let offset = self.offset + self.pos;
        self.buf.clear();
        self.pos = 0;
        self.ended = true;
        Err(match self.failure.take() {
            Some(e) if source == CodecError::Truncated => StateBinError::Io(e),
            _ => error(offset, source),
        })
    }

    /// Reads on if all that came is used.
    fn fill_empty(&mut self) {
        if self.pos == self.buf.len() && !self.ended {
            self.fill();
        }
    }

    /// Reads on until the buffer is full, which it doubles first if what is left of it is all in
    /// use. A cut value is so scanned again only for as many bytes as came since.
    fn fill(&mut self) {
        self.buf.drain(..self.pos);
        self.offset += self.pos;
        self.pos = 0;
        if self.buf.len() == self.buf.capacity() {
            self.buf.reserve_exact(self.buf.len());
        }
        let free = self.buf.capacity() - self.buf.len();
        let free = u64::try_from(free).unwrap_or(u64::MAX);
        match (&mut self.input).take(free).read_to_end(&mut self.buf) {
            Ok(read) => self.ended = u64::try_from(read).unwrap_or(u64::MAX) < free,
            Err(e) => {
                self.ended = true;
                self.failure = Some(e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// Gives at most `most` bytes for each read, and fails at the end if `broken`.
    struct Slow<'a> {
        bytes: &'a [u8],
        most: usize,
        broken: bool,
    }

    impl Read for Slow<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.bytes.is_empty() && self.broken {
                return Err(io::Error::other("broken"));
            }
            let most = self.most.min(buf.len());
            self.bytes.read(&mut buf[..most])
        }
    }

    type Split = Vec<Result<(u8, Vec<u8>), String>>;

    fn whole(bytes: &[u8], start: usize) -> Split {
        Records::new(bytes, start)
            .map(|r| r.map(|r| (r.kind, r.raw.to_vec())))
            .map(|r| r.map_err(|e| format!("{e:?}")))
            .collect()
    }

    fn streamed<R: Read>(records: &mut RecordReader<R>) -> Split {
        let mut split = Vec::new();
        while let Some(r) = records.next() {
            let r = r.map(|r| (r.kind, r.raw.to_vec()));
            split.push(r.map_err(|e| format!("{e:?}")));
        }
        assert!(records.next().is_none());
        split
    }

    /// A msgpack value, or what is none: a deep one, an extension, an invalid tag.
    fn value() -> impl Strategy<Value = Vec<u8>> {
        let leaf = prop_oneof![
            8 => (0..0x80_u8).prop_map(|n| vec![n]),
            8 => prop::collection::vec(any::<u8>(), 0..32).prop_map(|text| {
                let mut value = vec![0xda, 0, u8::try_from(text.len()).unwrap()];
                value.extend(text);
                value
            }),
            1 => Just(vec![0x91; 300]),
            1 => Just(vec![0xd4, 1, 2]),
            1 => Just(vec![0xc1]),
            1 => Just(vec![0xdb, 0xff, 0xff, 0xff, 0xff, 1]),
        ];
        leaf.prop_recursive(3, 12, 4, |inner| {
            prop::collection::vec(inner, 0..4)
                .prop_map(|items| {
                    [
                        vec![0x90 | u8::try_from(items.len()).unwrap()],
                        items.concat(),
                    ]
                })
                .prop_map(|parts| parts.concat())
        })
    }

    proptest! {
        // req: SNAP-001, ARC-6 (the same records, errors and offsets as `Records`, for a stream
        // that is cut anywhere and comes in pieces)
        #[test]
        fn a_stream_splits_as_a_slice_does(
            records in prop::collection::vec((any::<u8>(), value()), 0..5),
            most in 1..40_usize,
            buffer in 1..40_usize,
        ) {
            let mut bytes = Vec::new();
            StateBin::write_header(&mut bytes, 300).unwrap();
            let start = bytes.len();
            for (kind, raw) in &records {
                StateBin::write_record(&mut bytes, *kind, raw);
            }
            for cut in 0..=bytes.len() {
                let bytes = &bytes[..cut];
                let read = |broken| {
                    RecordReader::with_buffer(Slow { bytes, most, broken }, buffer)
                };
                let mut stream = read(false);
                match (StateBin::parse(bytes), StateBin::read_header(&mut stream)) {
                    (Ok((index, _)), Ok(streamed)) => prop_assert_eq!(index, streamed),
                    (Err(e), Err(streamed)) => {
                        prop_assert_eq!(format!("{e:?}"), format!("{streamed:?}"));
                        prop_assert!(stream.next().is_none());
                        continue;
                    }
                    (whole, streamed) => {
                        prop_assert!(false, "{:?}, but {:?}", whole.is_ok(), streamed);
                    }
                }
                let split = whole(bytes, start);
                prop_assert_eq!(&streamed(&mut stream), &split);

                // A stream that fails there has the same records, and its own error for a cut one.
                let mut stream = read(true);
                StateBin::read_header(&mut stream).unwrap();
                let mut failed = split;
                match failed.last() {
                    Some(Err(e)) if !e.contains("Truncated") => {}
                    Some(Err(_)) => _ = failed.pop(),
                    _ => {}
                }
                if !matches!(failed.last(), Some(Err(_))) {
                    failed.push(Err(format!("{:?}", StateBinError::Io(io::Error::other("broken")))));
                }
                prop_assert_eq!(streamed(&mut stream), failed);
            }
        }
    }

    // req: SNAP-001 (records around the size of the buffer that `new` takes)
    #[test]
    fn records_as_long_as_the_buffer_are_split() {
        let mut bytes = Vec::new();
        for len in (BUFFER - 5..BUFFER + 5).chain([1, 3 * BUFFER, 7]) {
            let len = u32::try_from(len).unwrap();
            bytes.extend([9, 0xdb]);
            bytes.extend(len.to_be_bytes());
            bytes.resize(bytes.len() + usize::try_from(len).unwrap(), b'x');
        }
        for most in [4099, usize::MAX] {
            let slow = Slow {
                bytes: &bytes,
                most,
                broken: false,
            };
            let split = streamed(&mut RecordReader::new(slow));
            assert_eq!(split.len(), 13);
            assert!(split == whole(&bytes, 0), "{most} at a time");
        }
    }

    /// Counts how often it is decoded.
    struct Counted;

    thread_local!(static DECODED: std::cell::Cell<u32> = const { std::cell::Cell::new(0) });

    impl<'de> Deserialize<'de> for Counted {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            DECODED.set(DECODED.get() + 1);
            IgnoredAny::deserialize(d).map(|_| Self)
        }
    }

    // req: ARC-6 (a long value is scanned again when the buffer doubled, not for each read)
    #[test]
    fn a_long_value_is_not_scanned_for_each_read() {
        let mut bytes = vec![0xdb, 0, 0x10, 0, 0];
        bytes.resize(5 + (1 << 20), b'x');
        let mut records = RecordReader::new(Slow {
            bytes: &bytes,
            most: 1,
            broken: false,
        });
        records.value::<Counted>().unwrap();
        // With 64 KiB, 128 KiB and so on to 2 MiB.
        assert_eq!(DECODED.get(), 6);
    }

    /// A header whose errors do not say that it is cut.
    #[derive(Debug, PartialEq)]
    struct Worded(u64);

    impl<'de> Deserialize<'de> for Worded {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            let value = u64::deserialize(d);
            let worded = |e| serde::de::Error::custom(format!("bad header: {e}"));
            value.map(Self).map_err(worded)
        }
    }

    // req: SNAP-001
    #[test]
    fn a_header_may_word_its_own_errors() {
        let bytes = [0xcd, 1, 0, 1, 1];
        let mut records = RecordReader::new(Slow {
            bytes: &bytes,
            most: 1,
            broken: false,
        });
        assert_eq!(records.value::<Worded>().unwrap(), Worded(256));
        assert_eq!(streamed(&mut records), [Ok((1, vec![1]))]);
    }

    // req: SNAP-001 (a header of a product's own, and a stream that fails inside it)
    #[test]
    fn a_header_is_any_value() {
        let mut records = RecordReader::new(&[0x80, 4, 0x01][..]);
        let header: std::collections::BTreeMap<String, u64> = records.value().unwrap();
        assert!(header.is_empty());
        assert_eq!(streamed(&mut records), [Ok((4, vec![1]))]);

        let mut records = RecordReader::new(Slow {
            bytes: &[0x81, 0xa9],
            most: 1,
            broken: true,
        });
        let error = StateBin::read_header(&mut records).unwrap_err();
        assert_eq!(error.to_string(), "snapshot state.bin: broken");
        assert!(records.next().is_none());
        // Nothing is left for another value.
        assert!(matches!(
            records.value::<u64>(),
            Err(StateBinError::Header(CodecError::Truncated))
        ));
    }
}
