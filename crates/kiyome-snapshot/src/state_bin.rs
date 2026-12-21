//! The `state.bin` framing: a msgpack header, then `[type u8][msgpack
//! value]` records until end of file (SNAP-001; unsu
//! `docs/protocol/snapshot.md` §4, ronin `docs/protocol/snapshot.md` §2).
//!
//! The headers differ by product, so only the Consul one lives here: the
//! msgpack map `{LastIndex: uint}`. Nomad's header is an empty map (`0x80`)
//! and stays in ronin; [`Records::new`] splits the records after any header.

use kiyome_codec::{Error as CodecError, from_slice_partial};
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
        match from_slice_partial::<serde::de::IgnoredAny>(value) {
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
