//! msgpack-RPC framing (unsu `docs/protocol/rpc.md` §3): the headers, and a reader that cuts a
//! byte stream into whole msgpack values under a size cap.

use std::io;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt};

/// The body of an error reply: an empty map (`rpc.md` §3.1).
pub const EMPTY_MAP: [u8; 1] = [0x80];

/// A request header, `{Seq, ServiceMethod}` (`rpc.md` §3). Other keys are ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct RequestHeader {
    /// The call's sequence number, echoed in the response.
    pub seq: u64,
    /// `Service.Method`.
    pub service_method: String,
}

/// A response header, `{Error, Seq, ServiceMethod}`: keys sorted, so `Error` comes first
/// (`rpc.md` §3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ResponseHeader {
    /// Empty on success; otherwise the error text, and the body is [`EMPTY_MAP`].
    pub error: String,
    /// The request's `Seq`.
    pub seq: u64,
    /// The request's `ServiceMethod`.
    pub service_method: String,
}

/// Why [`ValueReader::next`] produced no value.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ReadError {
    /// The value is (or announces itself as) larger than the cap.
    #[error("msgpack value larger than {limit} bytes")]
    TooLarge {
        /// The cap.
        limit: usize,
    },
    /// The stream ended inside a value.
    #[error("stream ended inside a msgpack value")]
    Truncated,
    /// A byte that starts no msgpack value of the wire format.
    #[error("malformed msgpack: {0}")]
    Invalid(kiyome_codec::Error),
    /// The stream failed.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Bytes asked of the stream per read.
const READ_CHUNK: usize = 8 * 1024;

/// Reads consecutive msgpack values from a stream, each at most `max_value` bytes.
///
/// The values are scanned as the bytes arrive, so a value is never re-parsed from its start and
/// a size announced past the cap fails before its bytes are read. Values are not decoded: the
/// caller decodes headers, and the product decodes bodies with its own limits.
#[derive(Debug)]
pub struct ValueReader<R> {
    io: R,
    max_value: usize,
    /// The current value's prefix, then bytes not scanned yet.
    buf: Vec<u8>,
    /// Bytes of `buf` scanned as part of the current value.
    pos: usize,
    /// Values still to be scanned: the current one and the items its open arrays and maps owe.
    left: u64,
    /// Payload bytes of the last tag still to be skipped.
    skip: u64,
}

impl<R: AsyncRead + Unpin> ValueReader<R> {
    /// A reader over `io` that refuses values above `max_value` bytes.
    pub fn new(io: R, max_value: usize) -> Self {
        Self {
            io,
            max_value,
            buf: Vec::new(),
            pos: 0,
            left: 1,
            skip: 0,
        }
    }

    /// The stream, for writing replies.
    pub fn get_mut(&mut self) -> &mut R {
        &mut self.io
    }

    /// The next complete value, or `None` on a clean EOF between values.
    ///
    /// # Errors
    /// See [`ReadError`]. After an error the stream is out of step: drop the reader.
    pub async fn next(&mut self) -> Result<Option<Vec<u8>>, ReadError> {
        loop {
            if self.scan()? {
                let rest = self.buf.split_off(self.pos);
                let value = std::mem::replace(&mut self.buf, rest);
                (self.pos, self.left, self.skip) = (0, 1, 0);
                return Ok(Some(value));
            }
            self.buf.reserve(READ_CHUNK);
            if self.io.read_buf(&mut self.buf).await? == 0 {
                return if self.buf.is_empty() {
                    Ok(None)
                } else {
                    Err(ReadError::Truncated)
                };
            }
        }
    }

    /// Scans the buffered bytes; `true` once the current value is complete.
    fn scan(&mut self) -> Result<bool, ReadError> {
        loop {
            let avail = self.buf.len() - self.pos;
            let n = usize::try_from(self.skip).map_or(avail, |s| s.min(avail));
            self.pos += n;
            self.skip -= n as u64;
            if self.skip > 0 {
                return Ok(false);
            }
            if self.left == 0 {
                return Ok(true);
            }
            let rest = self.buf.get(self.pos..).unwrap_or_default();
            let Some(&tag) = rest.first() else {
                return Ok(false);
            };
            let (len_bytes, fixed, kind) =
                tag_shape(tag).ok_or(ReadError::Invalid(kiyome_codec::Error::InvalidTag(tag)))?;
            let Some(len) = rest.get(1..=len_bytes) else {
                return Ok(false);
            };
            let n = len.iter().fold(fixed, |n, &b| n << 8 | u64::from(b));
            self.pos += 1 + len_bytes;
            self.left -= 1;
            match kind {
                Kind::Bytes => self.skip = n,
                Kind::Items(per) => self.left += n * per,
            }
            // Every value owed takes at least one byte, so this bounds the value before it arrives.
            if self.pos as u64 + self.skip + self.left > self.max_value as u64 {
                return Err(ReadError::TooLarge {
                    limit: self.max_value,
                });
            }
        }
    }
}

/// What follows a tag: payload bytes to skip, or items (one per array entry, two per map entry).
enum Kind {
    Bytes,
    Items(u64),
}

/// A msgpack tag's shape: the size of its big-endian length field, the count when the tag holds
/// it (or the payload size of a fixed-size form), and the kind. `None` for `0xc1`, which no
/// value uses, and for extensions, which the codec does not decode (kiyome-codec
/// `UnsupportedExt`; Consul writes none, `rpc.md` §4).
fn tag_shape(tag: u8) -> Option<(usize, u64, Kind)> {
    use Kind::{Bytes, Items};
    Some(match tag {
        0x00..=0x7f | 0xc0 | 0xc2 | 0xc3 | 0xe0..=0xff => (0, 0, Bytes),
        0x80..=0x8f => (0, u64::from(tag & 0x0f), Items(2)),
        0x90..=0x9f => (0, u64::from(tag & 0x0f), Items(1)),
        0xa0..=0xbf => (0, u64::from(tag & 0x1f), Bytes),
        0xcc | 0xd0 => (0, 1, Bytes),
        0xcd | 0xd1 => (0, 2, Bytes),
        0xca | 0xce | 0xd2 => (0, 4, Bytes),
        0xcb | 0xcf | 0xd3 => (0, 8, Bytes),
        0xc4 | 0xd9 => (1, 0, Bytes),
        0xc5 | 0xda => (2, 0, Bytes),
        0xc6 | 0xdb => (4, 0, Bytes),
        0xdc => (2, 0, Items(1)),
        0xdd => (4, 0, Items(1)),
        0xde => (2, 0, Items(2)),
        0xdf => (4, 0, Items(2)),
        _ => return None,
    })
}
