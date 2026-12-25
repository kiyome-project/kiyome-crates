//! Content codings: what a client accepts, and the encoded body.

use std::io::{self, Write as _};

use flate2::Compression;
use flate2::write::{DeflateEncoder, GzEncoder};

/// A content coding an answer can be compressed with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coding {
    /// gzip.
    Gzip,
    /// Raw DEFLATE (RFC 1951), without the zlib header that RFC 9110 asks for: some Go
    /// servers send this as `deflate`.
    Deflate,
}

impl Coding {
    /// The coding's name in `Accept-Encoding` and `Content-Encoding`.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
        }
    }

    /// `body` in this coding, at the default level.
    ///
    /// # Errors
    /// What the encoder reports; writing to memory gives no error of its own.
    pub fn encode(self, body: &[u8]) -> io::Result<Vec<u8>> {
        let level = Compression::default();
        match self {
            Self::Gzip => {
                let mut e = GzEncoder::new(Vec::new(), level);
                e.write_all(body)?;
                e.finish()
            }
            Self::Deflate => {
                let mut e = DeflateEncoder::new(Vec::new(), level);
                e.write_all(body)?;
                e.finish()
            }
        }
    }
}

/// A q-value in thousandths (`1` → 1000, `0.5` → 500): at most one digit
/// before the point and three after (RFC 9110); anything else is `None`.
fn thousandths(q: &str) -> Option<u32> {
    let (whole, fraction) = q.split_once('.').unwrap_or((q, ""));
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if whole.len() != 1 || fraction.len() > 3 || !digits(whole) || !digits(fraction) {
        return None;
    }
    let padded = format!("{whole}{fraction:0<3}");
    padded.parse().ok().filter(|q| *q <= 1000)
}

/// The coding `accept` (the request's `Accept-Encoding` values, joined)
/// asks for: `gzip` or `deflate`, matched case-sensitively, with
/// their q-values (`q` or `Q`, RFC 9110; default 1; 0 or a malformed q
/// refuses); the highest q wins, gzip on a tie; `*` and other codings are
/// ignored.
#[must_use]
pub fn negotiate(accept: &str) -> Option<Coding> {
    accept
        .split(',')
        .filter_map(|item| {
            let mut parts = item.split(';').map(str::trim);
            let coding = match parts.next() {
                Some("gzip") => Coding::Gzip,
                Some("deflate") => Coding::Deflate,
                _ => return None,
            };
            let q = parts
                .filter_map(|p| p.split_once('='))
                .find(|(name, _)| name.trim().eq_ignore_ascii_case("q"))
                .map_or(Some(1000), |(_, v)| thousandths(v.trim()))
                .unwrap_or(0);
            (q > 0).then_some((q, coding == Coding::Gzip, coding))
        })
        .max_by_key(|(q, gzip, _)| (*q, *gzip))
        .map(|(_, _, coding)| coding)
}
