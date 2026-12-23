//! msgpack-RPC framing (unsu `docs/protocol/rpc.md` §3): the headers, and a reader that cuts a
//! byte stream into whole msgpack values under a size cap.

use std::io;
use std::sync::Arc;

use kiyome_codec::Value;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// The body of an error reply: an empty map (`rpc.md` §3.1).
pub const EMPTY_MAP: [u8; 1] = [0x80];

/// A request header, `{Seq, ServiceMethod}` (`rpc.md` §3). Other keys are ignored.
///
/// It decodes leniently, by the rules of unsu `rpc.md` §9.2 (ruling M4c-Q3): a missing `Seq` is
/// 0, a missing or nil `ServiceMethod` is `""`, and a map with a nil key gives both defaults.
/// A header that is not a map, or whose `Seq` is not a non-negative integer or whose
/// `ServiceMethod` is not a string, fails.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct RequestHeader {
    /// The call's sequence number, echoed in the response.
    pub seq: u64,
    /// `Service.Method`.
    pub service_method: String,
}

impl<'de> Deserialize<'de> for RequestHeader {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let Value::Map(entries) = Value::deserialize(d)? else {
            return Err(D::Error::custom("request header is not a map"));
        };
        let mut head = Self::default();
        if entries.iter().any(|(k, _)| matches!(k, Value::Nil)) {
            return Ok(head);
        }
        for (k, v) in &entries {
            match (k.as_str(), v) {
                (Some("Seq"), v) => {
                    head.seq = v
                        .as_u64()
                        .ok_or_else(|| D::Error::custom("Seq is not an unsigned integer"))?;
                }
                (Some("ServiceMethod"), Value::Nil) => head.service_method.clear(),
                (Some("ServiceMethod"), v) => {
                    v.as_str()
                        .ok_or_else(|| D::Error::custom("ServiceMethod is not a string"))?
                        .clone_into(&mut head.service_method);
                }
                _ => {}
            }
        }
        Ok(head)
    }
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
    /// The shared buffer budget cannot cover the bytes read ([`ValueReader::with_budget`]).
    #[error("buffer budget exhausted")]
    OverBudget,
}

/// The most bytes one read takes from the stream.
pub(crate) const READ_CHUNK: usize = 8 * 1024;

/// Reads consecutive msgpack values from a stream, each at most `max_value` bytes.
///
/// The values are scanned as the bytes arrive, so a value is never re-parsed from its start and
/// a size announced past the cap fails before its bytes are read. Values are not decoded: the
/// caller decodes headers, and the product decodes bodies with its own limits.
#[derive(Debug)]
pub struct ValueReader<R> {
    io: R,
    max_value: usize,
    /// Values already returned, the current value's prefix, then bytes not scanned yet.
    buf: Vec<u8>,
    /// Where the current value starts in `buf`.
    start: usize,
    /// Where the scan of the current value stands in `buf`.
    pos: usize,
    /// Values still to be scanned: the current one and the items its open arrays and maps owe.
    left: u64,
    /// Payload bytes of the last tag still to be skipped.
    skip: u64,
    /// The budget, and the part of it this reader holds.
    budget: Option<Arc<Semaphore>>,
    held: Option<OwnedSemaphorePermit>,
    /// Bytes returned since the last read; the caller's copies, counted until then.
    handed: usize,
    /// Bytes moved by compaction, for the linear-cost test.
    #[cfg(test)]
    moved: usize,
}

impl<R: AsyncRead + Unpin> ValueReader<R> {
    /// A reader over `io` that refuses values above `max_value` bytes.
    pub fn new(io: R, max_value: usize) -> Self {
        Self {
            io,
            max_value,
            buf: Vec::new(),
            start: 0,
            pos: 0,
            left: 1,
            skip: 0,
            budget: None,
            held: None,
            handed: 0,
            #[cfg(test)]
            moved: 0,
        }
    }

    /// Counts what this reader buffers against `budget`, one permit per byte: the bytes read and
    /// not yet released, plus each returned value until the next read from the stream (the
    /// caller is expected to drop it by then). Until that read, a returned value's bytes are also
    /// still in the buffer, so both are counted: while a value is read, the reader needs up to
    /// about twice its size, and one reader may hold up to `2 × (max_value + 8 KiB)`.
    /// The crate's `take_charge` hands a returned value's part to the caller instead. When the
    /// budget cannot cover a read, [`next`] fails with [`ReadError::OverBudget`] at once rather than
    /// wait, so readers sharing a budget cannot deadlock on each other. A read takes at most
    /// 8 KiB, which may be buffered before it is counted.
    ///
    /// [`next`]: ValueReader::next
    #[must_use]
    pub fn with_budget(mut self, budget: Arc<Semaphore>) -> Self {
        self.budget = Some(budget);
        self
    }

    /// Starts the buffer with `bytes` already read from the stream, counted at the next read.
    pub(crate) fn with_prefix(mut self, bytes: &[u8]) -> Self {
        self.buf.extend_from_slice(bytes);
        self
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
        self.read(self.max_value).await
    }

    /// As [`next`](ValueReader::next), but the value may be at most `limit` bytes, or
    /// `max_value` when that is smaller. A larger value fails with [`ReadError::TooLarge`] as soon
    /// as it announces its size, before its bytes are buffered.
    ///
    /// # Errors
    /// See [`ReadError`]. After an error the stream is out of step: drop the reader.
    pub async fn next_within(&mut self, limit: usize) -> Result<Option<Vec<u8>>, ReadError> {
        self.read(limit.min(self.max_value)).await
    }

    /// Hands the caller the budget the last returned value holds, `len` bytes (its length), so
    /// it stays counted while the caller keeps the value. Drops every returned value from the
    /// buffer, as the next read would, and releases the charge of the others: after it the reader
    /// holds charge only for unread buffered bytes. `None` without a budget, or when `len`
    /// exceeds the charge held; `len` must be the last value's length.
    pub(crate) fn take_charge(&mut self, len: usize) -> Option<OwnedSemaphorePermit> {
        self.budget.as_ref()?;
        self.compact();
        let taken = self.held.as_mut()?.split(len);
        // Only releases: the reader held the returned values and the unread bytes.
        let _ = self.charge();
        taken
    }

    /// `true` when nothing is buffered past the values returned: a stream between calls with
    /// unread bytes is out of step (ruling: M4c-Q106).
    pub(crate) fn is_drained(&self) -> bool {
        self.start == self.buf.len()
    }

    /// Reads into the buffer without scanning until it holds `limit` bytes (or `max_value`, when
    /// smaller), each read charged as in [`next`](ValueReader::next): `true` at EOF, `false` once
    /// full. Drops the returned values first; their copies must be gone or handed off
    /// ([`take_charge`](ValueReader::take_charge)). Cancel-safe.
    pub(crate) async fn fill(&mut self, limit: usize) -> Result<bool, ReadError> {
        let limit = limit.min(self.max_value);
        self.compact();
        loop {
            let room = limit.saturating_sub(self.buf.len()).min(READ_CHUNK);
            if room == 0 {
                return Ok(false);
            }
            self.buf.reserve(room);
            let mut read = (&mut self.io).take(room as u64);
            if read.read_buf(&mut self.buf).await? == 0 {
                return Ok(true);
            }
            self.charge()?;
        }
    }

    async fn read(&mut self, limit: usize) -> Result<Option<Vec<u8>>, ReadError> {
        loop {
            if self.scan(limit)? {
                let value = self
                    .buf
                    .get(self.start..self.pos)
                    .unwrap_or_default()
                    .to_vec();
                self.start = self.pos;
                (self.left, self.skip) = (1, 0);
                self.handed += value.len();
                self.charge()?;
                return Ok(Some(value));
            }
            self.compact();
            self.charge()?;
            self.buf.reserve(READ_CHUNK);
            let mut read = (&mut self.io).take(READ_CHUNK as u64);
            if read.read_buf(&mut self.buf).await? == 0 {
                return if self.buf.is_empty() {
                    Ok(None)
                } else {
                    Err(ReadError::Truncated)
                };
            }
            self.charge()?;
        }
    }

    /// Drops the returned values from the buffer; called only before a read, so each byte is
    /// moved at most once per value it belongs to.
    fn compact(&mut self) {
        if self.start > 0 {
            #[cfg(test)]
            {
                self.moved += self.buf.len() - self.start;
            }
            self.buf.drain(..self.start);
            self.pos -= self.start;
            self.start = 0;
            // After a large value, give its memory back.
            let keep = self.buf.len() + READ_CHUNK;
            if self.buf.capacity() > 2 * keep {
                self.buf.shrink_to(keep);
            }
        }
        self.handed = 0;
    }

    /// Holds exactly the budget the buffer and the returned values need.
    fn charge(&mut self) -> Result<(), ReadError> {
        let Some(budget) = &self.budget else {
            return Ok(());
        };
        let need = self.buf.len() + self.handed;
        let held = self
            .held
            .as_ref()
            .map_or(0, OwnedSemaphorePermit::num_permits);
        if need > held {
            let more = u32::try_from(need - held).map_err(|_| ReadError::OverBudget)?;
            let permit = Arc::clone(budget)
                .try_acquire_many_owned(more)
                .map_err(|_| ReadError::OverBudget)?;
            match &mut self.held {
                Some(h) => h.merge(permit),
                None => self.held = Some(permit),
            }
        } else if let Some(h) = &mut self.held {
            drop(h.split(held - need));
        }
        Ok(())
    }

    /// Scans the buffered bytes under `limit`; `true` once the current value is complete.
    fn scan(&mut self, limit: usize) -> Result<bool, ReadError> {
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
            if (self.pos - self.start) as u64 + self.skip + self.left > limit as u64 {
                return Err(ReadError::TooLarge { limit });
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

#[cfg(test)]
mod tests {
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use super::ValueReader;

    // req: ARC-6
    #[test]
    fn pipelined_small_values_move_each_byte_once() {
        // 20000 three-byte values ([1, 2]) arriving in 8 KiB reads.
        let data = [0x92, 1, 2].repeat(20_000);
        let mut r = ValueReader::new(&data[..], 16);
        let mut values = 0;
        loop {
            let mut next = pin!(r.next());
            let Poll::Ready(v) = next.as_mut().poll(&mut Context::from_waker(Waker::noop())) else {
                panic!("a slice never blocks");
            };
            if v.unwrap().is_none() {
                break;
            }
            values += 1;
        }
        assert_eq!(values, 20_000);
        // Compaction moves only the partial value at the end of a read: at most 2 bytes per
        // read. Copying the unread tail after every value would move about 600 MB here.
        assert!(
            r.moved <= 2 * data.len().div_ceil(super::READ_CHUNK),
            "{}",
            r.moved
        );
    }
}
