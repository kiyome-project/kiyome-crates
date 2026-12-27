//! serde `Serializer` writing go-msgpack's encoding.
//!
//! - Signed Rust integers use Go's signed rules, unsigned ones the unsigned
//!   rules (`write::int`, `write::uint`); `i128`/`u128` must fit in 64 bits.
//! - Strings, `char`s and byte slices are old-spec raw.
//! - `None` and unit are nil; `Some(x)` is `x`.
//! - Structs are maps with fields sorted by name (byte order), as go-msgpack
//!   writes them; skipped fields are left out.
//! - Maps keep their iteration order, so an order-preserving map re-encodes a
//!   decoded Go map byte-identically.
//! - Enums are externally tagged: unit variants as their name, others as a
//!   one-entry map.

use serde::ser::{self, Serialize};

use crate::error::{Error, Result};
use crate::write;

/// Codec options. The default is Nomad's (ronin's) rules and no decode
/// budget.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Options {
    /// Write non-negative values of signed integers in the smallest
    /// *unsigned* form, as Consul does (`docs/protocol/rpc.md` §4).
    pub positive_signed_as_unsigned: bool,
    /// Decode budget: the most units one decode call may count, or `None`
    /// for no limit. Read by [`from_slice_with`](crate::from_slice_with) and
    /// [`from_slice_partial_with`](crate::from_slice_partial_with); the
    /// encoder ignores it.
    ///
    /// A unit is counted for each map, array and enum map (`{variant:
    /// value}`) entered, and for each map entry and array element read,
    /// including those of ignored fields. Scalars, strings and byte slices
    /// cost nothing: their size is bounded by the input. Over the limit, the
    /// decode stops with [`Error::Budget`](crate::Error::Budget) before it
    /// reads the next value.
    ///
    /// The deserializer cannot see the struct fields serde fills from
    /// defaults when their keys are absent. It bounds them instead: such a
    /// struct is built only from a map or array it entered, so a decode
    /// that counts `u` units builds at most `u` structs, and at most
    /// `u * (1 + F)` values, where `F` is the largest number of values a
    /// type's defaults fill in one struct (a constant per type, if its
    /// `Default` impls are). A one-byte `{}` that expands into a large
    /// default-filled struct costs two units (the element and the map). The
    /// bound holds for derived `Deserialize` impls without `flatten`,
    /// `transparent` or `from`/`try_from`; hand-written impls, and those
    /// attributes, may build values the deserializer does not see.
    ///
    /// The budget bounds decoded elements, not memory. Well-formed input
    /// costs at most 2 units per byte, so `Some(2 · len)` never fires.
    /// `Some(len)` is a floor, not a safe default: dense valid input costs
    /// more than its length (`[[],[],[]]` is 4 bytes and 7 units), so it can
    /// reject valid input. Use an absolute cap sized to the type, or a factor
    /// chosen with that tradeoff in mind. Pre-allocation is capped by the input
    /// and the budget either way, but a one-byte `{}` still builds a
    /// defaulted struct, so the memory one input byte produces depends on
    /// the target type: [`Options::max_bytes`] bounds it.
    pub max_elements: Option<u64>,
    /// Decode budget in bytes of memory, or `None` for no limit. Over it the
    /// decode stops with [`Error::ByteBudget`](crate::Error::ByteBudget)
    /// before it takes the memory. Read where [`Options::max_elements`] is.
    ///
    /// **This does not protect a type with a flattened field, or with an enum
    /// that is not externally tagged**: serde decodes those from a buffer
    /// of its own, and what it builds from there is not charged. A list of
    /// `{}` there takes many times the budget.
    ///
    /// Charged are, by their size in Rust and not on the wire:
    /// - each element of a list, and each value behind a pointer (a `T` in an
    ///   `Option<Box<T>>`), once: what lies inside another value, as a field
    ///   does in its struct, is not charged again, but the elements of an array
    ///   or a tuple are;
    /// - each entry of a map twice, and its first one six times, with key and
    ///   value rounded up to 8 bytes, for a map takes more than its entries,
    ///   above all a small one;
    /// - the length of each string and byte slice, but not of field names and
    ///   of what is ignored.
    ///
    /// The heap that a decode takes, as the allocator is asked for it, stays
    /// within twice the budget and what open lists hold room for, for derived
    /// types of structs, `Vec`, `IndexMap`, `HashMap`, `BTreeMap`, boxes and
    /// [`Value`](crate::Value). That room is for four elements in each list
    /// (eight in a `HashMap`), or one for each 4 KiB of the budget over all of
    /// them. It can be more for sets, for a `LinkedList`, for boxes of 8 bytes
    /// or less, for what a type's defaults put on the heap, and a little more
    /// for an `IndexMap` with keys and values of 8 bytes. An allocator adds
    /// some bytes to each allocation, which are not counted, and neither is the
    /// text of an error, which is cut at 1 KiB.
    pub max_bytes: Option<u64>,
    /// The most structs inside each other that one decode may build, or
    /// `None` for no limit but [`MAX_DEPTH`](crate::MAX_DEPTH). One more stops
    /// the decode with [`Error::StructDepth`](crate::Error::StructDepth) before
    /// any of it is read. Read where [`Options::max_elements`] is.
    ///
    /// For a type that contains itself: each level of it takes far more stack
    /// than one of a free value. Maps, arrays and options between two structs
    /// do not count, and neither do types whose `Deserialize` does not ask for
    /// a struct, such as enums and structs with a `flatten` field, nor anything
    /// inside an untagged or internally tagged enum or a flattened field, which
    /// serde decodes from a buffer of its own.
    pub max_struct_depth: Option<usize>,
    /// The most levels (lists, maps, structs and enums with content) inside
    /// each other that one decode may read, also in what it skips. `None` and
    /// anything larger are [`MAX_DEPTH`](crate::MAX_DEPTH). One more stops the
    /// decode with [`Error::TooDeep`](crate::Error::TooDeep). Read where
    /// [`Options::max_elements`] is.
    ///
    /// For a product that sends what it has read inside levels of its own,
    /// which the reader must still take.
    pub max_depth: Option<usize>,
}

impl Options {
    /// Consul's rules: non-negative signed integers in unsigned forms.
    #[must_use]
    pub const fn consul() -> Self {
        Self {
            positive_signed_as_unsigned: true,
            max_elements: None,
            max_bytes: None,
            max_struct_depth: None,
            max_depth: None,
        }
    }
}

/// Serializes into a byte buffer.
#[derive(Debug, Default)]
pub struct Serializer {
    out: Vec<u8>,
    opts: Options,
}

impl Serializer {
    /// A serializer with an empty buffer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A serializer with an empty buffer and the given options.
    #[must_use]
    pub fn with_options(opts: Options) -> Self {
        Self {
            out: Vec::new(),
            opts,
        }
    }

    /// The encoded bytes.
    #[must_use]
    pub fn into_inner(self) -> Vec<u8> {
        self.out
    }
}

fn encode<T: ?Sized + Serialize>(value: &T, opts: Options) -> Result<Vec<u8>> {
    let mut s = Serializer::with_options(opts);
    value.serialize(&mut s)?;
    Ok(s.out)
}

/// Collects array or map elements; writes the header once the count is known.
pub struct Collection<'a> {
    ser: &'a mut Serializer,
    map: bool,
    count: usize,
    body: Vec<u8>,
}

impl Collection<'_> {
    fn push<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<()> {
        let mut inner = Serializer {
            out: std::mem::take(&mut self.body),
            opts: self.ser.opts,
        };
        let result = value.serialize(&mut inner);
        self.body = inner.out;
        result
    }

    fn finish(self) -> Result<()> {
        if self.map {
            write::map_header(&mut self.ser.out, self.count)?;
        } else {
            write::array_header(&mut self.ser.out, self.count)?;
        }
        self.ser.out.extend_from_slice(&self.body);
        Ok(())
    }
}

/// Collects struct fields and writes them sorted by name.
pub struct Struct<'a> {
    ser: &'a mut Serializer,
    /// For struct variants: the variant name wrapping the struct.
    variant: Option<&'static str>,
    fields: Vec<(&'static str, Vec<u8>)>,
}

impl Struct<'_> {
    fn finish(mut self) -> Result<()> {
        self.fields
            .sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        if let Some(variant) = self.variant {
            write::map_header(&mut self.ser.out, 1)?;
            write::raw(&mut self.ser.out, variant.as_bytes())?;
        }
        write::map_header(&mut self.ser.out, self.fields.len())?;
        for (name, value) in self.fields {
            write::raw(&mut self.ser.out, name.as_bytes())?;
            self.ser.out.extend_from_slice(&value);
        }
        Ok(())
    }
}

impl<'a> ser::Serializer for &'a mut Serializer {
    type Ok = ();
    type Error = Error;
    type SerializeSeq = Collection<'a>;
    type SerializeTuple = Collection<'a>;
    type SerializeTupleStruct = Collection<'a>;
    type SerializeTupleVariant = Collection<'a>;
    type SerializeMap = Collection<'a>;
    type SerializeStruct = Struct<'a>;
    type SerializeStructVariant = Struct<'a>;

    /// msgpack is a binary format: types with a text form (times, byte
    /// slices, addresses) use their binary form.
    fn is_human_readable(&self) -> bool {
        false
    }

    fn serialize_bool(self, v: bool) -> Result<()> {
        self.out.push(if v { 0xc3 } else { 0xc2 });
        Ok(())
    }

    fn serialize_i8(self, v: i8) -> Result<()> {
        self.serialize_i64(i64::from(v))
    }

    fn serialize_i16(self, v: i16) -> Result<()> {
        self.serialize_i64(i64::from(v))
    }

    fn serialize_i32(self, v: i32) -> Result<()> {
        self.serialize_i64(i64::from(v))
    }

    fn serialize_i64(self, v: i64) -> Result<()> {
        match u64::try_from(v) {
            Ok(u) if self.opts.positive_signed_as_unsigned => write::uint(&mut self.out, u),
            _ => write::int(&mut self.out, v),
        }
        Ok(())
    }

    fn serialize_i128(self, v: i128) -> Result<()> {
        let v = i64::try_from(v).map_err(|_| Error::OutOfRange("i128"))?;
        self.serialize_i64(v)
    }

    fn serialize_u8(self, v: u8) -> Result<()> {
        self.serialize_u64(u64::from(v))
    }

    fn serialize_u16(self, v: u16) -> Result<()> {
        self.serialize_u64(u64::from(v))
    }

    fn serialize_u32(self, v: u32) -> Result<()> {
        self.serialize_u64(u64::from(v))
    }

    fn serialize_u64(self, v: u64) -> Result<()> {
        write::uint(&mut self.out, v);
        Ok(())
    }

    fn serialize_u128(self, v: u128) -> Result<()> {
        let v = u64::try_from(v).map_err(|_| Error::OutOfRange("u128"))?;
        self.serialize_u64(v)
    }

    fn serialize_f32(self, v: f32) -> Result<()> {
        write::f32(&mut self.out, v);
        Ok(())
    }

    fn serialize_f64(self, v: f64) -> Result<()> {
        write::f64(&mut self.out, v);
        Ok(())
    }

    fn serialize_char(self, v: char) -> Result<()> {
        let mut buf = [0u8; 4];
        self.serialize_str(v.encode_utf8(&mut buf))
    }

    fn serialize_str(self, v: &str) -> Result<()> {
        write::raw(&mut self.out, v.as_bytes())
    }

    fn serialize_bytes(self, v: &[u8]) -> Result<()> {
        write::raw(&mut self.out, v)
    }

    fn serialize_none(self) -> Result<()> {
        self.serialize_unit()
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<()> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<()> {
        self.out.push(0xc0);
        Ok(())
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<()> {
        self.serialize_unit()
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
    ) -> Result<()> {
        self.serialize_str(variant)
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<()> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<()> {
        write::map_header(&mut self.out, 1)?;
        write::raw(&mut self.out, variant.as_bytes())?;
        value.serialize(self)
    }

    fn serialize_seq(self, _len: Option<usize>) -> Result<Collection<'a>> {
        Ok(Collection {
            ser: self,
            map: false,
            count: 0,
            body: Vec::new(),
        })
    }

    fn serialize_tuple(self, len: usize) -> Result<Collection<'a>> {
        self.serialize_seq(Some(len))
    }

    fn serialize_tuple_struct(self, _name: &'static str, len: usize) -> Result<Collection<'a>> {
        self.serialize_seq(Some(len))
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Collection<'a>> {
        write::map_header(&mut self.out, 1)?;
        write::raw(&mut self.out, variant.as_bytes())?;
        self.serialize_seq(Some(len))
    }

    fn serialize_map(self, _len: Option<usize>) -> Result<Collection<'a>> {
        Ok(Collection {
            ser: self,
            map: true,
            count: 0,
            body: Vec::new(),
        })
    }

    fn serialize_struct(self, _name: &'static str, len: usize) -> Result<Struct<'a>> {
        Ok(Struct {
            ser: self,
            variant: None,
            fields: Vec::with_capacity(len),
        })
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Struct<'a>> {
        Ok(Struct {
            ser: self,
            variant: Some(variant),
            fields: Vec::with_capacity(len),
        })
    }
}

impl ser::SerializeSeq for Collection<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<()> {
        self.count += 1;
        self.push(value)
    }

    fn end(self) -> Result<()> {
        self.finish()
    }
}

impl ser::SerializeTuple for Collection<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<()> {
        ser::SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> Result<()> {
        self.finish()
    }
}

impl ser::SerializeTupleStruct for Collection<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<()> {
        ser::SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> Result<()> {
        self.finish()
    }
}

impl ser::SerializeTupleVariant for Collection<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<()> {
        ser::SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> Result<()> {
        self.finish()
    }
}

impl ser::SerializeMap for Collection<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<()> {
        self.count += 1;
        self.push(key)
    }

    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<()> {
        self.push(value)
    }

    fn end(self) -> Result<()> {
        self.finish()
    }
}

impl ser::SerializeStruct for Struct<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<()> {
        self.fields.push((key, encode(value, self.ser.opts)?));
        Ok(())
    }

    fn end(self) -> Result<()> {
        self.finish()
    }
}

impl ser::SerializeStructVariant for Struct<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<()> {
        ser::SerializeStruct::serialize_field(self, key, value)
    }

    fn end(self) -> Result<()> {
        self.finish()
    }
}
