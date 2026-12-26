//! `MessagePack` codec matching the Nomad wire encoding (ADR-0013,
//! `docs/protocol/rpc.md` §3).
//!
//! Nomad writes msgpack with go-msgpack v2. This crate's serde
//! [`Serializer`] follows the same rules, so values the product encodes are read by
//! Go peers and values decoded from Go re-encode to the same bytes:
//!
//! - strings and byte slices are old-spec raw (no `str8`, no `bin`);
//! - unsigned integers take the smallest unsigned form; signed integers a
//!   positive fixint up to 127 and otherwise the smallest *signed* form, so a
//!   field's Rust signedness must match the Go field;
//! - structs are maps with their fields sorted by name;
//! - maps keep their iteration order (Go writes its maps in random order, so
//!   decode them into an order-preserving map to re-encode identically).
//!
//! [`Options`] switches the encoder to Consul's rule: non-negative signed
//! integers take the unsigned forms (`to_vec_with`), and sets a decode
//! budget for untrusted input ([`Options::max_elements`], `from_slice_with`).
//! A [`Budget`] shares one budget across several `from_slice_partial_budget`
//! calls.
//!
//! The budget bounds decoded elements, not memory. Well-formed input costs
//! at most 2 units per byte, so a budget of `2 · len` never fires. `len` is
//! a floor, not a safe default: dense valid input costs more than its length
//! (`[[],[],[]]` is 4 bytes and 7 units), so `len` can reject it. Use an
//! absolute cap sized to the type, or a factor chosen with that tradeoff in
//! mind. A one-byte `{}` still builds a defaulted struct:
//! [`Options::max_bytes`] is a budget of the memory that a decode takes.
//!
//! [`Value`] is a generic value that keeps all of this, for framing layers,
//! unknown snapshot records and tooling.
//!
//! ```
//! #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
//! #[serde(rename_all = "PascalCase")]
//! struct Ping { service_method: String, seq: u64 }
//!
//! let bytes = kiyome_codec::to_vec(&Ping { service_method: "Status.Ping".into(), seq: 1 }).unwrap();
//! // Fields sorted by name: Seq before ServiceMethod.
//! assert_eq!(&bytes[..5], &[0x82, 0xa3, b'S', b'e', b'q']);
//! assert_eq!(kiyome_codec::from_slice::<Ping>(&bytes).unwrap().seq, 1);
//! ```

mod de;
mod error;
mod ser;
mod value;
mod write;

pub use de::{Budget, Deserializer, MAX_DEPTH};
pub use error::{Error, Result};
pub use ser::{Options, Serializer};
pub use value::Value;

use serde::{Deserialize, Serialize};

/// Encodes a value.
///
/// # Errors
/// Fails if the value has no msgpack form (a 128-bit integer beyond 64 bits,
/// a collection longer than `u32::MAX`) or its `Serialize` impl fails.
pub fn to_vec<T: ?Sized + Serialize>(value: &T) -> Result<Vec<u8>> {
    to_vec_with(value, Options::default())
}

/// Encodes a value with the given [`Options`] (Consul: unsigned forms for
/// non-negative signed integers).
///
/// # Errors
/// As [`to_vec`].
pub fn to_vec_with<T: ?Sized + Serialize>(value: &T, opts: Options) -> Result<Vec<u8>> {
    let mut s = Serializer::with_options(opts);
    value.serialize(&mut s)?;
    Ok(s.into_inner())
}

/// Decodes exactly one value occupying all of `input`.
///
/// # Errors
/// Fails on malformed or truncated input, a type mismatch, or trailing bytes.
pub fn from_slice<'de, T: Deserialize<'de>>(input: &'de [u8]) -> Result<T> {
    from_slice_with(input, Options::default())
}

/// [`from_slice`] with the decode budget of `opts`
/// ([`Options::max_elements`]). The budget bounds decoded elements, not
/// memory. `2 · len` never fires, and `len` can reject dense valid input
/// (`[[],[],[]]` is 4 bytes and 7 units): use an absolute cap sized to the
/// type, or a factor chosen with that tradeoff in mind.
///
/// # Errors
/// As [`from_slice`], and [`Error::Budget`], [`Error::ByteBudget`] or
/// [`Error::StructDepth`] over a limit.
pub fn from_slice_with<'de, T: Deserialize<'de>>(input: &'de [u8], opts: Options) -> Result<T> {
    let (value, used) = from_slice_partial_with(input, opts)?;
    match input.len() - used {
        0 => Ok(value),
        n => Err(Error::TrailingBytes(n)),
    }
}

/// Decodes one value from the front of `input`; returns it and the number of
/// bytes it used. [`Error::Truncated`] means more input is needed.
///
/// # Errors
/// Fails on malformed or truncated input or a type mismatch.
pub fn from_slice_partial<'de, T: Deserialize<'de>>(input: &'de [u8]) -> Result<(T, usize)> {
    from_slice_partial_with(input, Options::default())
}

/// [`from_slice_partial`] with the decode budget of `opts`
/// ([`Options::max_elements`]). The budget is per call; to share one across
/// calls, use [`from_slice_partial_budget`]. It bounds decoded elements, not
/// memory. `2 · len` never fires, and `len` can reject dense valid input
/// (`[[],[],[]]` is 4 bytes and 7 units): use an absolute cap sized to the
/// type, or a factor chosen with that tradeoff in mind.
///
/// # Errors
/// As [`from_slice_partial`], and [`Error::Budget`], [`Error::ByteBudget`] or
/// [`Error::StructDepth`] over a limit.
pub fn from_slice_partial_with<'de, T: Deserialize<'de>>(
    input: &'de [u8],
    opts: Options,
) -> Result<(T, usize)> {
    let mut d = Deserializer::with_options(input, opts);
    let value = T::deserialize(&mut d)?;
    Ok((value, d.position()))
}

/// [`from_slice_partial`] charging the units and the bytes it uses to `budget`,
/// so one budget bounds several calls (the values of one frame or stream).
/// After [`Error::Budget`] or [`Error::ByteBudget`] that budget is 0. The other
/// limits of [`Options`] come with [`Budget::with_options`].
///
/// A failed call keeps its charge. After [`Error::Truncated`], either buffer
/// until the value is complete before calling again, or clone the [`Budget`]
/// before the call and restore the clone before the retry.
///
/// # Errors
/// As [`from_slice_partial`], and [`Error::Budget`], [`Error::ByteBudget`] or
/// [`Error::StructDepth`] over a limit.
pub fn from_slice_partial_budget<'de, T: Deserialize<'de>>(
    input: &'de [u8],
    budget: &mut Budget,
) -> Result<(T, usize)> {
    let mut d = Deserializer::with_budget(input, budget.clone());
    let value = T::deserialize(&mut d);
    let used = d.position();
    *budget = d.into_budget();
    Ok((value?, used))
}
