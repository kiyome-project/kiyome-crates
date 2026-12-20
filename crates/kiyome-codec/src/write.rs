//! Low-level writers for go-msgpack's encoding rules (docs/protocol/rpc.md §3).

use crate::error::{Error, Result};

/// Positive integers in Go's unsigned types: the smallest unsigned form.
pub(crate) fn uint(out: &mut Vec<u8>, u: u64) {
    if let Ok(b @ 0..0x80) = u8::try_from(u) {
        out.push(b);
    } else if let Ok(b) = u8::try_from(u) {
        out.extend_from_slice(&[0xcc, b]);
    } else if let Ok(h) = u16::try_from(u) {
        out.push(0xcd);
        out.extend_from_slice(&h.to_be_bytes());
    } else if let Ok(w) = u32::try_from(u) {
        out.push(0xce);
        out.extend_from_slice(&w.to_be_bytes());
    } else {
        out.push(0xcf);
        out.extend_from_slice(&u.to_be_bytes());
    }
}

/// Go's signed types: positive fixint up to 127, otherwise the smallest
/// *signed* form, also for positive values (300 → `d1 01 2c`).
pub(crate) fn int(out: &mut Vec<u8>, i: i64) {
    if let Ok(b @ -32..=127) = i8::try_from(i) {
        out.push(b.cast_unsigned());
    } else if let Ok(b) = i8::try_from(i) {
        out.extend_from_slice(&[0xd0, b.cast_unsigned()]);
    } else if let Ok(h) = i16::try_from(i) {
        out.push(0xd1);
        out.extend_from_slice(&h.to_be_bytes());
    } else if let Ok(w) = i32::try_from(i) {
        out.push(0xd2);
        out.extend_from_slice(&w.to_be_bytes());
    } else {
        out.push(0xd3);
        out.extend_from_slice(&i.to_be_bytes());
    }
}

pub(crate) fn f32(out: &mut Vec<u8>, f: f32) {
    out.push(0xca);
    out.extend_from_slice(&f.to_bits().to_be_bytes());
}

pub(crate) fn f64(out: &mut Vec<u8>, f: f64) {
    out.push(0xcb);
    out.extend_from_slice(&f.to_bits().to_be_bytes());
}

/// Strings and byte slices alike: old-spec raw (fixraw, raw16, raw32).
pub(crate) fn raw(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let n = bytes.len();
    if let Ok(b @ 0..32) = u8::try_from(n) {
        out.push(0xa0 | b);
    } else if let Ok(h) = u16::try_from(n) {
        out.push(0xda);
        out.extend_from_slice(&h.to_be_bytes());
    } else {
        let w = u32::try_from(n).map_err(|_| Error::OutOfRange("string length"))?;
        out.push(0xdb);
        out.extend_from_slice(&w.to_be_bytes());
    }
    out.extend_from_slice(bytes);
    Ok(())
}

/// Array (`fix = 0x90`) or map (`fix = 0x80`) header.
pub(crate) fn header(out: &mut Vec<u8>, n: usize, fix: u8, m16: u8, m32: u8) -> Result<()> {
    if let Ok(b @ 0..16) = u8::try_from(n) {
        out.push(fix | b);
    } else if let Ok(h) = u16::try_from(n) {
        out.push(m16);
        out.extend_from_slice(&h.to_be_bytes());
    } else {
        let w = u32::try_from(n).map_err(|_| Error::OutOfRange("collection length"))?;
        out.push(m32);
        out.extend_from_slice(&w.to_be_bytes());
    }
    Ok(())
}

pub(crate) fn array_header(out: &mut Vec<u8>, n: usize) -> Result<()> {
    header(out, n, 0x90, 0xdc, 0xdd)
}

pub(crate) fn map_header(out: &mut Vec<u8>, n: usize) -> Result<()> {
    header(out, n, 0x80, 0xde, 0xdf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let mut v = Vec::new();
        f(&mut v);
        v
    }

    #[test]
    fn unsigned_boundaries() {
        assert_eq!(bytes(|o| uint(o, 0x7f)), [0x7f]);
        assert_eq!(bytes(|o| uint(o, 0x80)), [0xcc, 0x80]);
        assert_eq!(bytes(|o| uint(o, 0x100)), [0xcd, 1, 0]);
        assert_eq!(bytes(|o| uint(o, 0x1_0000)), [0xce, 0, 1, 0, 0]);
        assert_eq!(
            bytes(|o| uint(o, 0x1_0000_0000)),
            [0xcf, 0, 0, 0, 1, 0, 0, 0, 0]
        );
    }

    #[test]
    fn signed_boundaries() {
        assert_eq!(bytes(|o| int(o, 127)), [0x7f]);
        assert_eq!(bytes(|o| int(o, 128)), [0xd1, 0, 0x80]);
        assert_eq!(bytes(|o| int(o, -32)), [0xe0]);
        assert_eq!(bytes(|o| int(o, -33)), [0xd0, 0xdf]);
        assert_eq!(bytes(|o| int(o, -129)), [0xd1, 0xff, 0x7f]);
        assert_eq!(bytes(|o| int(o, 40_000)), [0xd2, 0, 0, 0x9c, 0x40]);
        assert_eq!(bytes(|o| int(o, i64::MIN))[0], 0xd3);
    }

    #[test]
    fn raw_and_header_boundaries() {
        assert_eq!(bytes(|o| raw(o, &[b'a'; 31]).unwrap())[0], 0xbf);
        assert_eq!(&bytes(|o| raw(o, &[b'a'; 32]).unwrap())[..3], [0xda, 0, 32]);
        assert_eq!(
            &bytes(|o| raw(o, &vec![0; 70_000]).unwrap())[..5],
            [0xdb, 0, 1, 0x11, 0x70]
        );
        assert_eq!(bytes(|o| array_header(o, 15).unwrap()), [0x9f]);
        assert_eq!(bytes(|o| array_header(o, 16).unwrap()), [0xdc, 0, 16]);
        assert_eq!(
            bytes(|o| map_header(o, 70_000).unwrap()),
            [0xdf, 0, 1, 0x11, 0x70]
        );
        assert_eq!(bytes(|o| f32(o, 1.5)), [0xca, 0x3f, 0xc0, 0, 0]);
        assert_eq!(bytes(|o| f64(o, 1.5))[..3], [0xcb, 0x3f, 0xf8]);
    }
}
