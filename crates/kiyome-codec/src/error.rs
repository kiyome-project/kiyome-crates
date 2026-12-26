//! Codec errors.

use std::fmt::{self, Display, Write};

/// An encoding or decoding failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The input ended inside a value. For streaming readers this means
    /// "read more bytes", not corruption.
    #[error("unexpected end of input")]
    Truncated,
    /// A byte that is not a valid msgpack type tag here.
    #[error("invalid msgpack tag 0x{0:02x}")]
    InvalidTag(u8),
    /// An extension value; the Nomad wire format does not use them.
    #[error("unsupported msgpack extension type {0}")]
    UnsupportedExt(i8),
    /// Input left over after a complete value.
    #[error("{0} trailing bytes after the value")]
    TrailingBytes(usize),
    /// Nesting deeper than the decoder allows.
    #[error("nesting deeper than {0} levels")]
    TooDeep(usize),
    /// More structs inside each other than
    /// [`Options::max_struct_depth`](crate::Options::max_struct_depth) allows.
    #[error("more than {0} structs inside each other")]
    StructDepth(usize),
    /// A value outside msgpack's integer range, or a length above `u32::MAX`.
    #[error("{0} does not fit in msgpack")]
    OutOfRange(&'static str),
    /// The decode counted more units than
    /// [`Options::max_elements`](crate::Options::max_elements) or a
    /// [`Budget`](crate::Budget) allows.
    #[error("input exceeds the decode budget of {limit} units")]
    Budget {
        /// The budget.
        limit: u64,
    },
    /// The decode would take more memory than
    /// [`Options::max_bytes`](crate::Options::max_bytes) or a
    /// [`Budget`](crate::Budget) allows.
    #[error("input decodes to more than the budget of {limit} bytes")]
    ByteBudget {
        /// The budget.
        limit: u64,
    },
    /// Any other error, including those raised by serde implementations. Their
    /// text can quote the input: it is cut at 1 KiB, and then ends with `…`.
    #[error("{0}")]
    Message(String),
}

/// Takes the first KiB of a text and stops its writer there.
struct Cut(String);

impl Write for Cut {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = s.floor_char_boundary(1024 - self.0.len());
        self.0.push_str(&s[..end]);
        if end < s.len() {
            return Err(fmt::Error);
        }
        Ok(())
    }
}

fn message(msg: &impl Display) -> Error {
    let mut text = Cut(String::new());
    if write!(text, "{msg}").is_err() {
        text.0.push('…');
    }
    Error::Message(text.0)
}

impl serde::ser::Error for Error {
    fn custom<T: Display>(msg: T) -> Self {
        message(&msg)
    }
}

impl serde::de::Error for Error {
    fn custom<T: Display>(msg: T) -> Self {
        message(&msg)
    }
}

/// Codec result.
pub type Result<T> = std::result::Result<T, Error>;
