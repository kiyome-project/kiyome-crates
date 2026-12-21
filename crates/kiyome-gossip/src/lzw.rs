//! LZW as `gossip.md` §8.4 describes the `compress` buffer: least-significant-bit-first packing,
//! 8-bit literals, codes from 9 to 12 bits, 256 clears and 257 ends.
//!
//! The decoder never sizes a buffer from its input: its output grows only as codes produce bytes,
//! and never past the caller's `max`.

use std::collections::HashMap;

/// gossip.md §8.4: code 256 clears the table.
const CLEAR: u16 = 256;
/// gossip.md §8.4: code 257 ends the stream.
const END: u16 = 257;
/// The first table code, after the 256 literals and the two control codes.
const FIRST: u16 = 258;
/// gossip.md §8.4: codes widen up to 12 bits, so the table holds 4096 codes.
const TABLE: usize = 1 << 12;

/// A `compress` buffer that cannot be decompressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DecompressError {
    /// The output would exceed the limit.
    #[error("decompressed message over the limit")]
    TooLarge,
    /// A code that is not defined yet, or the input ended before the end code.
    #[error("invalid LZW stream")]
    Invalid,
}

/// The code width once the table defines codes below `next`: the bits `next` needs, so the
/// code being defined (`next` itself) fits, from 9 to 12 (gossip.md §8.4).
fn width(next: usize) -> u32 {
    next.bit_width().clamp(9, 12)
}

/// Decompresses an LZW buffer (gossip.md §8.4).
///
/// # Errors
/// [`DecompressError::TooLarge`] as soon as the output would pass `max` bytes, and
/// [`DecompressError::Invalid`] for an undefined code or a missing end code. Bytes after the
/// end code are ignored.
pub fn lzw_decompress(buf: &[u8], max: usize) -> Result<Vec<u8>, DecompressError> {
    let mut out = Vec::new();
    decode_into(buf, max, &mut out)?;
    Ok(out)
}

/// The decoder. Every string is a range of `out`: a code's string is the previous code's string
/// plus the first byte of the string that follows it in `out`, so the table holds ranges only.
fn decode_into(buf: &[u8], max: usize, out: &mut Vec<u8>) -> Result<(), DecompressError> {
    let mut bits = BitReader { buf, acc: 0, n: 0 };
    // `table[i]` is the (start, len) in `out` of code FIRST + i.
    let mut table: Vec<(usize, usize)> = Vec::new();
    let mut prev: Option<(usize, usize)> = None;
    loop {
        let next = usize::from(FIRST) + table.len();
        // ruling: M4b-Q26 — input that ends before the end code is invalid; §8.4 says 257 ends
        // but not what a missing end means, and refusing it is the safe choice.
        let code = bits.read(width(next)).ok_or(DecompressError::Invalid)?;
        let start = out.len();
        let len = match code {
            CLEAR => {
                table.clear();
                prev = None;
                continue;
            }
            END => return Ok(()),
            0..=255 => {
                grow(out, 1, max)?;
                out.extend(u8::try_from(code));
                1
            }
            _ => match (table.get(usize::from(code - FIRST)), prev) {
                (Some(&(s, l)), _) => {
                    grow(out, l, max)?;
                    out.extend_from_within(s..s + l);
                    l
                }
                // The code being defined: the previous string plus its own first byte.
                (None, Some((s, l))) if usize::from(code) == next => {
                    let first = *out.get(s).ok_or(DecompressError::Invalid)?;
                    grow(out, l + 1, max)?;
                    out.extend_from_within(s..s + l);
                    out.push(first);
                    l + 1
                }
                _ => return Err(DecompressError::Invalid),
            },
        };
        // A full table stays as it is until a clear.
        if let Some((s, l)) = prev
            && next < TABLE
        {
            table.push((s, l + 1));
        }
        prev = Some((start, len));
    }
}

/// Makes room for `n` more bytes, refusing to pass `max`. Grows by doubling, capped at `max`, so
/// the buffer never holds more than `max` bytes.
fn grow(out: &mut Vec<u8>, n: usize, max: usize) -> Result<(), DecompressError> {
    let need = out
        .len()
        .checked_add(n)
        .filter(|&need| need <= max)
        .ok_or(DecompressError::TooLarge)?;
    if need > out.capacity() {
        let target = need.max(out.capacity().saturating_mul(2)).min(max);
        out.reserve_exact(target - out.len());
    }
    Ok(())
}

struct BitReader<'a> {
    buf: &'a [u8],
    acc: u32,
    n: u32,
}

impl BitReader<'_> {
    /// The next `width`-bit code, least significant bit first; `None` at the end of input.
    fn read(&mut self, width: u32) -> Option<u16> {
        while self.n < width {
            let (&b, rest) = self.buf.split_first()?;
            self.buf = rest;
            self.acc |= u32::from(b) << self.n;
            self.n += 8;
        }
        let code = self.acc & ((1 << width) - 1);
        self.acc >>= width;
        self.n -= width;
        u16::try_from(code).ok()
    }
}

/// Compresses `buf` into the LZW layout of gossip.md §8.4. Starts with a clear code and clears
/// again whenever the table is full.
#[must_use]
pub fn lzw_compress(buf: &[u8]) -> Vec<u8> {
    let mut w = BitWriter::default();
    let mut dict: HashMap<(u16, u8), u16> = HashMap::new();
    let mut next = usize::from(FIRST);
    w.put(CLEAR, width(next));
    let mut cur: Option<u16> = None;
    for &b in buf {
        let Some(p) = cur else {
            cur = Some(u16::from(b));
            continue;
        };
        if let Some(&c) = dict.get(&(p, b)) {
            cur = Some(c);
            continue;
        }
        // The decoder defines each code one step later, so it reads this one at `next - 1`.
        w.put(p, width(next - 1));
        match u16::try_from(next) {
            Ok(code) if next < TABLE => {
                dict.insert((p, b), code);
                next += 1;
            }
            _ => {
                w.put(CLEAR, width(next - 1));
                dict.clear();
                next = usize::from(FIRST);
            }
        }
        cur = Some(u16::from(b));
    }
    if let Some(p) = cur {
        w.put(p, width(next - 1));
    }
    // After the last code the decoder has defined one more entry; with no code after the
    // clear, `width(next)` is 9 all the same.
    w.put(END, width(next));
    w.finish()
}

#[derive(Default)]
struct BitWriter {
    out: Vec<u8>,
    acc: u32,
    n: u32,
}

impl BitWriter {
    fn put(&mut self, code: u16, width: u32) {
        self.acc |= u32::from(code) << self.n;
        self.n += width;
        while self.n >= 8 {
            let [low, ..] = self.acc.to_le_bytes();
            self.out.push(low);
            self.acc >>= 8;
            self.n -= 8;
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.n > 0 {
            let [low, ..] = self.acc.to_le_bytes();
            self.out.push(low);
        }
        self.out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // req: ARC-6
    #[test]
    fn decoder_buffer_never_grows_past_the_limit() {
        // 8 MiB of zeros packs into a few kilobytes; decoding stops at `max` with the buffer
        // capacity at most `max`, within one string (4096 bytes) of it as the plan requires.
        let bomb = lzw_compress(&vec![0u8; 8 << 20]);
        for max in [0, 1, 1000, 65_536, 1 << 20] {
            let mut out = Vec::new();
            assert_eq!(
                decode_into(&bomb, max, &mut out),
                Err(DecompressError::TooLarge)
            );
            assert!(out.capacity() <= max, "{max}: {}", out.capacity());
            assert!(
                out.len() + 4096 > max,
                "{max}: stopped early at {}",
                out.len()
            );
        }
    }
}
