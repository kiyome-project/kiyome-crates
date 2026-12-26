//! Codec errors.

use std::fmt::Display;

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
    /// Any other error, including those raised by serde implementations.
    #[error("{0}")]
    Message(String),
}

impl serde::ser::Error for Error {
    fn custom<T: Display>(msg: T) -> Self {
        Error::Message(msg.to_string())
    }
}

impl serde::de::Error for Error {
    fn custom<T: Display>(msg: T) -> Self {
        Error::Message(msg.to_string())
    }
}

/// Codec result.
pub type Result<T> = std::result::Result<T, Error>;
