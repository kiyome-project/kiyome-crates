//! serde `Deserializer` reading msgpack as Nomad writes it.
//!
//! Accepts both the old spec (raw strings) and the new one (`str8`, `bin`).
//! Raw data is a string when it is valid UTF-8 and a byte slice otherwise,
//! unless the target asks for bytes or a string explicitly. Integers of any
//! encoding convert to any Rust integer type that holds the value. Structs
//! accept their fields in any order and ignore unknown ones (unless the type
//! says otherwise). Extension values are rejected: Nomad does not send them.

use serde::de::{self, DeserializeSeed, IntoDeserializer, Visitor};

use crate::error::{Error, Result};
use crate::ser::Options;

/// Nesting limit, so hostile input cannot exhaust the stack.
pub const MAX_DEPTH: usize = 256;

/// A decode budget shared across calls of
/// [`from_slice_partial_budget`](crate::from_slice_partial_budget), in the
/// units of [`Options::max_elements`]. Each call takes the units it uses,
/// also when it fails; after [`Error::Budget`] none are left. Passing
/// `&mut Budget` shares it; a clone is an independent snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Budget {
    left: u64,
    limit: u64,
}

impl Budget {
    /// A budget of `units`.
    #[must_use]
    pub const fn new(units: u64) -> Self {
        Self {
            left: units,
            limit: units,
        }
    }

    /// Units not used yet.
    #[must_use]
    pub const fn remaining(&self) -> u64 {
        self.left
    }
}

/// Deserializes from a byte slice, borrowing strings and bytes from it.
#[derive(Debug)]
pub struct Deserializer<'de> {
    input: &'de [u8],
    pos: usize,
    depth: usize,
    /// No limit is a budget of `u64::MAX`, which input cannot reach.
    budget: Budget,
    /// The structs around the current position.
    structs: usize,
    /// The most of them; no limit is `usize::MAX`, which input cannot reach.
    max_structs: usize,
}

impl<'de> Deserializer<'de> {
    /// A deserializer at the start of `input`.
    #[must_use]
    pub fn from_slice(input: &'de [u8]) -> Self {
        Self::with_options(input, Options::default())
    }

    /// A deserializer at the start of `input` with the decode budget of
    /// `opts` ([`Options::max_elements`]) and its limit on structs inside each
    /// other. The budget belongs to the deserializer and covers every value
    /// decoded through it, not one value each.
    #[must_use]
    pub fn with_options(input: &'de [u8], opts: Options) -> Self {
        Self {
            max_structs: opts.max_struct_depth.unwrap_or(usize::MAX),
            ..Self::with_budget(input, Budget::new(opts.max_elements.unwrap_or(u64::MAX)))
        }
    }

    /// A deserializer at the start of `input` that counts against `budget`.
    pub(crate) fn with_budget(input: &'de [u8], budget: Budget) -> Self {
        Deserializer {
            input,
            pos: 0,
            depth: 0,
            budget,
            structs: 0,
            max_structs: usize::MAX,
        }
    }

    /// The budget left after decoding.
    pub(crate) fn into_budget(self) -> Budget {
        self.budget
    }

    /// Bytes consumed so far.
    #[must_use]
    pub fn position(&self) -> usize {
        self.pos
    }

    fn peek(&self) -> Result<u8> {
        self.input.get(self.pos).copied().ok_or(Error::Truncated)
    }

    fn take(&mut self, n: usize) -> Result<&'de [u8]> {
        let end = self.pos.checked_add(n).ok_or(Error::Truncated)?;
        let bytes = self.input.get(self.pos..end).ok_or(Error::Truncated)?;
        self.pos = end;
        Ok(bytes)
    }

    fn byte(&mut self) -> Result<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Ok(b)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let bytes = self.take(N)?;
        <[u8; N]>::try_from(bytes).map_err(|_| Error::Truncated)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// A length field of `n` bytes.
    fn len(&mut self, n: usize) -> Result<usize> {
        let len = match n {
            1 => u32::from(self.u8()?),
            2 => u32::from(self.u16()?),
            _ => self.u32()?,
        };
        usize::try_from(len).map_err(|_| Error::OutOfRange("length"))
    }

    /// Reads the payload of raw data (string or binary) whose tag is `tag`.
    fn raw_payload(&mut self, tag: u8) -> Result<Option<&'de [u8]>> {
        let n = match tag {
            0xa0..=0xbf => usize::from(tag & 0x1f),
            0xc4 | 0xd9 => self.len(1)?,
            0xc5 | 0xda => self.len(2)?,
            0xc6 | 0xdb => self.len(4)?,
            _ => return Ok(None),
        };
        self.take(n).map(Some)
    }

    /// Units left of the budget, as a pre-allocation cap.
    fn budget_left(&self) -> usize {
        usize::try_from(self.budget.left).unwrap_or(usize::MAX)
    }

    /// Counts one unit against the budget.
    fn charge(&mut self) -> Result<()> {
        let b = &mut self.budget;
        b.left = b
            .left
            .checked_sub(1)
            .ok_or(Error::Budget { limit: b.limit })?;
        Ok(())
    }

    /// Enters a map, array or enum map: one unit and one level.
    fn enter(&mut self) -> Result<()> {
        self.charge()?;
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(Error::TooDeep(MAX_DEPTH));
        }
        Ok(())
    }

    fn collection<V: Visitor<'de>>(&mut self, visitor: V, n: usize, map: bool) -> Result<V::Value> {
        self.enter()?;
        let value = if map {
            visitor.visit_map(Access {
                de: self,
                remaining: n,
            })?
        } else {
            visitor.visit_seq(Access {
                de: self,
                remaining: n,
            })?
        };
        self.depth -= 1;
        Ok(value)
    }

    fn ext_type(&mut self, tag: u8) -> Result<Error> {
        let n = match tag {
            0xc7 => self.len(1)?,
            0xc8 => self.len(2)?,
            0xc9 => self.len(4)?,
            _ => 1 << (tag - 0xd4),
        };
        let t = self.byte()?.cast_signed();
        self.take(n)?;
        Ok(Error::UnsupportedExt(t))
    }
}

/// Elements of an array, or entries of a map.
struct Access<'a, 'de> {
    de: &'a mut Deserializer<'de>,
    remaining: usize,
}

impl<'de> de::SeqAccess<'de> for Access<'_, 'de> {
    type Error = Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>> {
        if self.remaining == 0 {
            return Ok(None);
        }
        self.remaining -= 1;
        self.de.charge()?;
        seed.deserialize(&mut *self.de).map(Some)
    }

    fn size_hint(&self) -> Option<usize> {
        // Each element needs at least one byte and one unit: bound
        // pre-allocation by the input and the budget.
        Some(
            self.remaining
                .min(self.de.input.len().saturating_sub(self.de.pos))
                .min(self.de.budget_left()),
        )
    }
}

impl<'de> de::MapAccess<'de> for Access<'_, 'de> {
    type Error = Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>> {
        if self.remaining == 0 {
            return Ok(None);
        }
        self.remaining -= 1;
        self.de.charge()?;
        seed.deserialize(&mut *self.de).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value> {
        seed.deserialize(&mut *self.de)
    }

    fn size_hint(&self) -> Option<usize> {
        Some(
            self.remaining
                .min(self.de.input.len().saturating_sub(self.de.pos) / 2)
                .min(self.de.budget_left()),
        )
    }
}

/// An externally tagged enum value: `{variant: value}`.
struct Enum<'a, 'de> {
    de: &'a mut Deserializer<'de>,
}

impl<'de> de::EnumAccess<'de> for Enum<'_, 'de> {
    type Error = Error;
    type Variant = Self;

    fn variant_seed<V: DeserializeSeed<'de>>(self, seed: V) -> Result<(V::Value, Self)> {
        let variant = seed.deserialize(&mut *self.de)?;
        Ok((variant, self))
    }
}

impl<'de> de::VariantAccess<'de> for Enum<'_, 'de> {
    type Error = Error;

    fn unit_variant(self) -> Result<()> {
        de::Deserialize::deserialize(&mut *self.de)
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value> {
        seed.deserialize(&mut *self.de)
    }

    fn tuple_variant<V: Visitor<'de>>(self, _len: usize, visitor: V) -> Result<V::Value> {
        de::Deserializer::deserialize_seq(&mut *self.de, visitor)
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value> {
        de::Deserializer::deserialize_map(&mut *self.de, visitor)
    }
}

macro_rules! forward_to_any {
    ($($method:ident)*) => {
        $(fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
            self.deserialize_any(visitor)
        })*
    };
}

impl<'de> de::Deserializer<'de> for &mut Deserializer<'de> {
    type Error = Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        let tag = self.byte()?;
        if let Some(raw) = self.raw_payload(tag)? {
            // bin is always bytes; raw is a string when it is UTF-8.
            if matches!(tag, 0xc4..=0xc6) {
                return visitor.visit_borrowed_bytes(raw);
            }
            return match std::str::from_utf8(raw) {
                Ok(s) => visitor.visit_borrowed_str(s),
                Err(_) => visitor.visit_borrowed_bytes(raw),
            };
        }
        match tag {
            0x00..=0x7f => visitor.visit_u64(u64::from(tag)),
            0x80..=0x8f => self.collection(visitor, usize::from(tag & 0x0f), true),
            0x90..=0x9f => self.collection(visitor, usize::from(tag & 0x0f), false),
            0xc0 => visitor.visit_unit(),
            0xc2 => visitor.visit_bool(false),
            0xc3 => visitor.visit_bool(true),
            0xca => visitor.visit_f32(f32::from_bits(self.u32()?)),
            0xcb => visitor.visit_f64(f64::from_bits(self.u64()?)),
            0xcc => visitor.visit_u64(u64::from(self.u8()?)),
            0xcd => visitor.visit_u64(u64::from(self.u16()?)),
            0xce => visitor.visit_u64(u64::from(self.u32()?)),
            0xcf => visitor.visit_u64(self.u64()?),
            0xd0 => visitor.visit_i64(i64::from(self.u8()?.cast_signed())),
            0xd1 => visitor.visit_i64(i64::from(self.u16()?.cast_signed())),
            0xd2 => visitor.visit_i64(i64::from(self.u32()?.cast_signed())),
            0xd3 => visitor.visit_i64(self.u64()?.cast_signed()),
            0xdc => {
                let n = self.len(2)?;
                self.collection(visitor, n, false)
            }
            0xdd => {
                let n = self.len(4)?;
                self.collection(visitor, n, false)
            }
            0xde => {
                let n = self.len(2)?;
                self.collection(visitor, n, true)
            }
            0xdf => {
                let n = self.len(4)?;
                self.collection(visitor, n, true)
            }
            0xe0..=0xff => visitor.visit_i64(i64::from(tag.cast_signed())),
            0xc7..=0xc9 | 0xd4..=0xd8 => Err(self.ext_type(tag)?),
            other => Err(Error::InvalidTag(other)),
        }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        if self.peek()? == 0xc0 {
            self.pos += 1;
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        let tag = self.peek()?;
        let start = self.pos;
        self.pos += 1;
        if let Some(raw) = self.raw_payload(tag)? {
            return visitor.visit_borrowed_bytes(raw);
        }
        self.pos = start;
        self.deserialize_any(visitor)
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.deserialize_bytes(visitor)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value> {
        if self.peek()? == 0x81 {
            self.pos += 1;
            self.enter()?;
            let value = visitor.visit_enum(Enum { de: self })?;
            self.depth -= 1;
            return Ok(value);
        }
        let name: &'de str = de::Deserialize::deserialize(&mut *self)?;
        visitor.visit_enum(name.into_deserializer())
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        de::Deserializer::deserialize_any(&mut *self, de::IgnoredAny)?;
        visitor.visit_unit()
    }

    fn is_human_readable(&self) -> bool {
        false
    }

    forward_to_any! {
        deserialize_bool deserialize_i8 deserialize_i16 deserialize_i32 deserialize_i64 deserialize_i128
        deserialize_u8 deserialize_u16 deserialize_u32 deserialize_u64 deserialize_u128
        deserialize_f32 deserialize_f64 deserialize_char deserialize_str deserialize_string
        deserialize_unit deserialize_seq deserialize_map deserialize_identifier
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value> {
        self.deserialize_any(visitor)
    }

    fn deserialize_tuple<V: Visitor<'de>>(self, _len: usize, visitor: V) -> Result<V::Value> {
        self.deserialize_any(visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value> {
        self.deserialize_any(visitor)
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value> {
        if self.structs == self.max_structs {
            return Err(Error::StructDepth(self.max_structs));
        }
        self.structs += 1;
        let value = self.deserialize_any(visitor)?;
        self.structs -= 1;
        Ok(value)
    }
}
