//! Go value semantics the generated types need (docs/protocol/rpc.md §3,
//! docs/protocol/http-api.md "Encoding").
//!
//! - [`GoZero`]: Go's zero-value test, which decides `omitempty`.
//! - [`GoTime`]: `time.Time`, 15 raw bytes on the msgpack wire, RFC 3339 (or
//!   `null` when zero) in JSON.
//! - [`Bytes`]: `[]byte`, raw on the wire, base64 in JSON.
//! - [`IpBytes`]: `net.IP`, raw on the wire, text in JSON.
//! - [`Opaque`]: a value whose Go type is not documented yet, kept losslessly.

pub mod duration;

use std::fmt;
use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use indexmap::IndexMap;
use serde::de::{self, Deserializer, Visitor};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};

/// A value of a field whose type is not documented yet; it round-trips unchanged.
pub type Opaque = kiyome_codec::Value;

/// Go's zero-value test.
pub trait GoZero {
    /// Whether the value is Go's zero value for its type (what `omitempty` omits).
    fn is_go_zero(&self) -> bool;

    /// Whether the value is an empty slice, map or byte slice: Go omits those
    /// even when they are not nil.
    fn is_empty_collection(&self) -> bool {
        false
    }
}

/// `skip_serializing_if` helper.
pub fn is_go_zero<T: GoZero>(value: &T) -> bool {
    value.is_go_zero()
}

macro_rules! zero_numbers {
    ($($t:ty),*) => {$(
        impl GoZero for $t {
            fn is_go_zero(&self) -> bool {
                *self == 0
            }
        }
    )*};
}

zero_numbers!(i8, i16, i32, i64, u8, u16, u32, u64);

impl GoZero for f32 {
    fn is_go_zero(&self) -> bool {
        *self == 0.0
    }
}

impl GoZero for f64 {
    fn is_go_zero(&self) -> bool {
        *self == 0.0
    }
}

impl GoZero for bool {
    fn is_go_zero(&self) -> bool {
        !*self
    }
}

impl GoZero for String {
    fn is_go_zero(&self) -> bool {
        self.is_empty()
    }
}

impl GoZero for Opaque {
    fn is_go_zero(&self) -> bool {
        *self == Opaque::Nil
    }
}

impl<T> GoZero for Vec<T> {
    fn is_go_zero(&self) -> bool {
        self.is_empty()
    }

    fn is_empty_collection(&self) -> bool {
        self.is_empty()
    }
}

impl<K, V> GoZero for IndexMap<K, V> {
    fn is_go_zero(&self) -> bool {
        self.is_empty()
    }

    fn is_empty_collection(&self) -> bool {
        self.is_empty()
    }
}

/// `None` is nil. `Some` is a non-nil pointer (never zero) or a slice or map
/// (zero when empty).
impl<T: GoZero> GoZero for Option<T> {
    fn is_go_zero(&self) -> bool {
        self.as_ref().is_none_or(GoZero::is_empty_collection)
    }
}

impl<T: GoZero> GoZero for Box<T> {
    fn is_go_zero(&self) -> bool {
        (**self).is_go_zero()
    }

    fn is_empty_collection(&self) -> bool {
        (**self).is_empty_collection()
    }
}

/// Seconds from 0001-01-01 to 1970-01-01, the offset of Go's internal epoch.
const UNIX_TO_GO: i64 = 62_135_596_800;

/// Go's `time.Time` as it travels: seconds since year 1, nanoseconds, and
/// the zone offset in minutes (`-1` for UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GoTime {
    /// Seconds since 0001-01-01T00:00:00Z.
    pub sec: i64,
    /// Nanoseconds within the second.
    pub nsec: u32,
    /// Zone offset in minutes; `-1` means UTC.
    pub offset_min: i16,
}

impl Default for GoTime {
    /// Go's zero time: 0001-01-01T00:00:00Z.
    fn default() -> Self {
        GoTime {
            sec: 0,
            nsec: 0,
            offset_min: -1,
        }
    }
}

impl GoZero for GoTime {
    fn is_go_zero(&self) -> bool {
        self.sec == 0 && self.nsec == 0
    }
}

impl GoTime {
    /// From Unix seconds and nanoseconds, in UTC (saturating at the ends
    /// of Go's range).
    #[must_use]
    pub fn from_unix(secs: i64, nsec: u32) -> Self {
        GoTime {
            sec: secs.saturating_add(UNIX_TO_GO),
            nsec,
            offset_min: -1,
        }
    }

    /// Unix seconds (saturating for times outside `i64` Unix seconds).
    #[must_use]
    pub fn unix_secs(&self) -> i64 {
        self.sec.saturating_sub(UNIX_TO_GO)
    }

    /// Go's binary form (version 1).
    #[must_use]
    pub fn to_binary(&self) -> [u8; 15] {
        let mut out = [0u8; 15];
        out[0] = 1;
        out[1..9].copy_from_slice(&self.sec.to_be_bytes());
        out[9..13].copy_from_slice(&self.nsec.to_be_bytes());
        out[13..15].copy_from_slice(&self.offset_min.to_be_bytes());
        out
    }

    /// Parses Go's binary form (version 1).
    ///
    /// # Errors
    /// Fails on another length or version.
    pub fn from_binary(bytes: &[u8]) -> Result<Self, String> {
        let b: &[u8; 15] = bytes
            .try_into()
            .map_err(|_| format!("time: {} bytes, want 15", bytes.len()))?;
        let [v, s0, s1, s2, s3, s4, s5, s6, s7, n0, n1, n2, n3, o0, o1] = *b;
        if v != 1 {
            return Err(format!("time: unsupported binary version {v}"));
        }
        Ok(GoTime {
            sec: i64::from_be_bytes([s0, s1, s2, s3, s4, s5, s6, s7]),
            nsec: u32::from_be_bytes([n0, n1, n2, n3]),
            offset_min: i16::from_be_bytes([o0, o1]),
        })
    }

    /// RFC 3339 with nanoseconds, as Go's `time.RFC3339Nano` writes it.
    ///
    /// # Errors
    /// Fails for times outside the range the calendar library supports.
    pub fn to_rfc3339(&self) -> Result<String, String> {
        let offset_secs = if self.offset_min == -1 {
            0
        } else {
            i32::from(self.offset_min) * 60
        };
        let offset = jiff::tz::Offset::from_seconds(offset_secs).map_err(|e| e.to_string())?;
        let nanos = i32::try_from(self.nsec).map_err(|e| e.to_string())?;
        let ts = jiff::Timestamp::new(self.unix_secs(), nanos).map_err(|e| e.to_string())?;
        let dt = offset.to_datetime(ts);
        let mut out = dt.strftime("%Y-%m-%dT%H:%M:%S").to_string();
        if self.nsec != 0 {
            let frac = format!("{:09}", self.nsec);
            out.push('.');
            out.push_str(frac.trim_end_matches('0'));
        }
        if offset_secs == 0 {
            out.push('Z');
        } else {
            let sign = if offset_secs < 0 { '-' } else { '+' };
            let m = offset_secs.unsigned_abs() / 60;
            let _ = write!(out, "{sign}{:02}:{:02}", m / 60, m % 60);
        }
        Ok(out)
    }

    /// Parses RFC 3339; `Z` maps to UTC (`offset_min = -1`).
    ///
    /// # Errors
    /// Fails on malformed text.
    pub fn from_rfc3339(text: &str) -> Result<Self, String> {
        let ts: jiff::Timestamp = text.parse().map_err(|e: jiff::Error| e.to_string())?;
        let offset_min = if text.ends_with('Z') || text.ends_with('z') {
            -1
        } else {
            let tail = text.get(text.len().saturating_sub(6)..).unwrap_or_default();
            let sign: i16 = if tail.starts_with('-') { -1 } else { 1 };
            let hours: i16 = tail
                .get(1..3)
                .and_then(|h| h.parse().ok())
                .ok_or("time: bad offset")?;
            let mins: i16 = tail
                .get(4..6)
                .and_then(|m| m.parse().ok())
                .ok_or("time: bad offset")?;
            sign * (hours * 60 + mins)
        };
        let nsec = u32::try_from(ts.subsec_nanosecond()).map_err(|e| e.to_string())?;
        Ok(GoTime {
            sec: ts.as_second() + UNIX_TO_GO,
            nsec,
            offset_min,
        })
    }
}

impl Serialize for GoTime {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if !s.is_human_readable() {
            return s.serialize_bytes(&self.to_binary());
        }
        if self.is_go_zero() {
            return s.serialize_none();
        }
        s.serialize_str(&self.to_rfc3339().map_err(serde::ser::Error::custom)?)
    }
}

struct TimeVisitor;

impl Visitor<'_> for TimeVisitor {
    type Value = GoTime;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a Go time (15 bytes, RFC 3339 text, or null)")
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<GoTime, E> {
        GoTime::from_binary(v).map_err(E::custom)
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<GoTime, E> {
        GoTime::from_rfc3339(v).map_err(E::custom)
    }

    fn visit_unit<E>(self) -> Result<GoTime, E> {
        Ok(GoTime::default())
    }
}

impl<'de> Deserialize<'de> for GoTime {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() {
            d.deserialize_any(TimeVisitor)
        } else {
            d.deserialize_bytes(TimeVisitor)
        }
    }
}

/// Go `[]byte`: raw on the msgpack wire, base64 text in JSON.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Bytes(pub Vec<u8>);

impl GoZero for Bytes {
    fn is_go_zero(&self) -> bool {
        self.0.is_empty()
    }

    fn is_empty_collection(&self) -> bool {
        self.0.is_empty()
    }
}

impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.serialize_str(&BASE64.encode(&self.0))
        } else {
            s.serialize_bytes(&self.0)
        }
    }
}

struct BytesVisitor {
    base64: bool,
}

impl Visitor<'_> for BytesVisitor {
    type Value = Bytes;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bytes")
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Bytes, E> {
        if self.base64 {
            return BASE64.decode(v).map(Bytes).map_err(E::custom);
        }
        Ok(Bytes(v.to_vec()))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Bytes, E> {
        self.visit_bytes(v.as_bytes())
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let base64 = d.is_human_readable();
        d.deserialize_bytes(BytesVisitor { base64 })
    }
}

/// Go `net.IP`: raw bytes (4 or 16) on the msgpack wire, text in JSON.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct IpBytes(pub Vec<u8>);

impl GoZero for IpBytes {
    fn is_go_zero(&self) -> bool {
        self.0.is_empty()
    }

    fn is_empty_collection(&self) -> bool {
        self.0.is_empty()
    }
}

impl IpBytes {
    /// The address, if the bytes are a valid IPv4 or IPv6 address. IPv4-mapped
    /// IPv6 addresses read as IPv4, as Go prints them.
    #[must_use]
    pub fn addr(&self) -> Option<std::net::IpAddr> {
        match self.0.len() {
            4 => <[u8; 4]>::try_from(self.0.as_slice())
                .ok()
                .map(std::net::IpAddr::from),
            16 => {
                let v6 = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(self.0.as_slice()).ok()?);
                Some(
                    v6.to_ipv4_mapped()
                        .map_or(std::net::IpAddr::V6(v6), std::net::IpAddr::V4),
                )
            }
            _ => None,
        }
    }
}

impl Serialize for IpBytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if !s.is_human_readable() {
            return s.serialize_bytes(&self.0);
        }
        match self.addr() {
            Some(ip) => s.collect_str(&ip),
            None if self.0.is_empty() => s.serialize_str(""),
            None => Err(serde::ser::Error::custom("net.IP of invalid length")),
        }
    }
}

struct IpVisitor {
    text: bool,
}

impl Visitor<'_> for IpVisitor {
    type Value = IpBytes;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an IP address")
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<IpBytes, E> {
        if !self.text {
            return Ok(IpBytes(v.to_vec()));
        }
        let text = std::str::from_utf8(v).map_err(E::custom)?;
        if text.is_empty() {
            return Ok(IpBytes::default());
        }
        // Go's net.ParseIP returns the 16-byte form for IPv4 too.
        match text.parse::<std::net::IpAddr>().map_err(E::custom)? {
            std::net::IpAddr::V4(v4) => Ok(IpBytes(v4.to_ipv6_mapped().octets().to_vec())),
            std::net::IpAddr::V6(v6) => Ok(IpBytes(v6.octets().to_vec())),
        }
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<IpBytes, E> {
        self.visit_bytes(v.as_bytes())
    }
}

impl<'de> Deserialize<'de> for IpBytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = d.is_human_readable();
        d.deserialize_bytes(IpVisitor { text })
    }
}

/// `s` quoted as Go's `strconv.Quote` (`%q`) writes it: in `"`, with `\"`
/// and `\\`, the C escapes `\a \b \f \n \r \t \v`, other control
/// characters as `\xNN`, other unprintable ones as `\uNNNN`; printable
/// characters as they are (public Go docs,
/// <https://pkg.go.dev/strconv#Quote>; observed: `invalid path "a\x00b"`).
#[must_use]
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{b}' => out.push_str("\\v"),
            c if u32::from(c) < 0x20 || c == '\u{7f}' => {
                let _ = write!(out, "\\x{:02x}", u32::from(c));
            }
            // The other control and space characters are all below
            // U+10000.
            c if c.is_control() || c.is_whitespace() && c != ' ' => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json<T: Serialize>(v: &T) -> String {
        serde_json::to_string(v).unwrap()
    }

    fn mp<T: Serialize>(v: &T) -> Vec<u8> {
        kiyome_codec::to_vec(v).unwrap()
    }

    #[test]
    fn time_binary_form_round_trips() {
        let t = GoTime::from_unix(1_792_085_194, 676_865_431);
        let bin = t.to_binary();
        assert_eq!(bin[0], 1);
        assert_eq!(GoTime::from_binary(&bin).unwrap(), t);
        assert_eq!(mp(&t)[0], 0xaf, "15-byte raw");
        assert_eq!(kiyome_codec::from_slice::<GoTime>(&mp(&t)).unwrap(), t);
        assert!(
            GoTime::from_binary(&[1; 3])
                .unwrap_err()
                .contains("3 bytes")
        );
        let mut v2 = bin;
        v2[0] = 2;
        assert!(GoTime::from_binary(&v2).unwrap_err().contains("version 2"));
        assert_eq!(t.unix_secs(), 1_792_085_194);
    }

    #[test]
    fn unix_conversions_saturate_at_the_ends() {
        let low = GoTime {
            sec: i64::MIN,
            ..GoTime::default()
        };
        assert_eq!(low.unix_secs(), i64::MIN);
        assert_eq!(GoTime::from_unix(i64::MAX, 0).sec, i64::MAX);
    }

    #[test]
    fn time_text_form_matches_go() {
        let t = GoTime::from_unix(1_792_085_194, 676_865_000);
        assert_eq!(json(&t), "\"2026-10-15T17:26:34.676865Z\"");
        assert_eq!(serde_json::from_str::<GoTime>(&json(&t)).unwrap(), t);
        let whole = GoTime::from_unix(0, 0);
        assert_eq!(json(&whole), "\"1970-01-01T00:00:00Z\"");
        let offset = GoTime {
            offset_min: 90,
            ..GoTime::from_unix(0, 5)
        };
        assert_eq!(
            offset.to_rfc3339().unwrap(),
            "1970-01-01T01:30:00.000000005+01:30"
        );
        assert_eq!(
            GoTime::from_rfc3339("1970-01-01T01:30:00.000000005+01:30").unwrap(),
            offset
        );
        let negative = GoTime {
            offset_min: -300,
            ..GoTime::from_unix(0, 0)
        };
        assert_eq!(negative.to_rfc3339().unwrap(), "1969-12-31T19:00:00-05:00");
        assert_eq!(
            GoTime::from_rfc3339("1969-12-31T19:00:00-05:00").unwrap(),
            negative
        );
        // Zero is null in JSON and reads back as zero.
        assert_eq!(json(&GoTime::default()), "null");
        assert_eq!(
            serde_json::from_str::<GoTime>("null").unwrap(),
            GoTime::default()
        );
        assert!(serde_json::from_str::<GoTime>("\"yesterday\"").is_err());
        assert!(serde_json::from_str::<GoTime>("3").is_err());
        assert!(
            GoTime {
                sec: i64::MAX,
                nsec: 0,
                offset_min: -1
            }
            .to_rfc3339()
            .is_err()
        );
        assert!(GoTime::from_rfc3339("2026-10-15T17:26:34+zz:00").is_err());
    }

    #[test]
    fn bytes_are_raw_or_base64() {
        let b = Bytes(vec![0, 159, 255]);
        assert_eq!(mp(&b), [0xa3, 0, 159, 255]);
        assert_eq!(json(&b), "\"AJ//\"");
        assert_eq!(kiyome_codec::from_slice::<Bytes>(&mp(&b)).unwrap(), b);
        assert_eq!(serde_json::from_str::<Bytes>("\"AJ//\"").unwrap(), b);
        assert!(serde_json::from_str::<Bytes>("\"!!\"").is_err());
        assert!(serde_json::from_str::<Bytes>("1").is_err());
    }

    #[test]
    fn ip_addresses_are_raw_or_text() {
        let v4 = IpBytes(vec![10, 0, 0, 1]);
        assert_eq!(json(&v4), "\"10.0.0.1\"");
        assert_eq!(mp(&v4), [0xa4, 10, 0, 0, 1]);
        assert_eq!(kiyome_codec::from_slice::<IpBytes>(&mp(&v4)).unwrap(), v4);
        // Go's ParseIP gives 16 bytes for IPv4, which print as IPv4 again.
        let parsed: IpBytes = serde_json::from_str("\"10.0.0.1\"").unwrap();
        assert_eq!(parsed.0.len(), 16);
        assert_eq!(json(&parsed), "\"10.0.0.1\"");
        let v6: IpBytes = serde_json::from_str("\"::1\"").unwrap();
        assert_eq!(json(&v6), "\"::1\"");
        assert_eq!(json(&IpBytes::default()), "\"\"");
        assert_eq!(
            serde_json::from_str::<IpBytes>("\"\"").unwrap(),
            IpBytes::default()
        );
        assert!(serde_json::from_str::<IpBytes>("\"nope\"").is_err());
        assert!(serde_json::to_string(&IpBytes(vec![1, 2, 3])).is_err());
        assert_eq!(IpBytes(vec![1, 2, 3]).addr(), None);
        assert!(serde_json::from_str::<IpBytes>("1").is_err());
        assert!(kiyome_codec::from_slice::<IpBytes>(&[0xa2, 0xff, 0xfe]).is_ok());
    }

    #[test]
    fn text_deserializers_reach_the_string_paths() {
        use serde::de::IntoDeserializer;
        let de = |s: &'static str| -> serde::de::value::StrDeserializer<'static, serde::de::value::Error> {
            s.into_deserializer()
        };
        assert_eq!(
            Bytes::deserialize(de("AJ//")).unwrap(),
            Bytes(vec![0, 159, 255])
        );
        assert_eq!(
            IpBytes::deserialize(de("::1")).unwrap().addr(),
            "::1".parse().ok()
        );
        assert_eq!(
            GoTime::deserialize(de("1970-01-01T00:00:00Z")).unwrap(),
            GoTime::from_unix(0, 0)
        );
    }

    #[test]
    fn go_zero_values() {
        assert!(0i8.is_go_zero());
        assert!(!1i8.is_go_zero());
        assert!(0i16.is_go_zero());
        assert!(!1i16.is_go_zero());
        assert!(0i32.is_go_zero());
        assert!(!1i32.is_go_zero());
        assert!(0i64.is_go_zero());
        assert!(!1i64.is_go_zero());
        assert!(0u8.is_go_zero());
        assert!(!1u8.is_go_zero());
        assert!(0u16.is_go_zero());
        assert!(!1u16.is_go_zero());
        assert!(0u32.is_go_zero());
        assert!(!1u32.is_go_zero());
        assert!(0u64.is_go_zero());
        assert!(!1u64.is_go_zero());
        assert!(Vec::<u8>::new().is_go_zero());
        assert!(!vec![1u8].is_go_zero());
        assert!(IndexMap::<u8, u8>::new().is_go_zero());
        assert!(!IndexMap::from([(1u8, 1u8)]).is_go_zero());
        assert!(!Bytes(vec![1]).is_go_zero());
        assert!(!IpBytes(vec![1]).is_go_zero());
        assert!(!0.0f32.is_empty_collection());
        assert!(0.0f64.is_go_zero());
        assert!(0.0f32.is_go_zero());
        assert!(!1.5f64.is_go_zero());
        assert!(false.is_go_zero());
        assert!(!true.is_go_zero());
        assert!(String::new().is_go_zero());
        assert!(!"x".to_owned().is_go_zero());
        assert!(Opaque::Nil.is_go_zero());
        assert!(!Opaque::Bool(false).is_go_zero());
        // Nil is zero; a non-nil pointer never is; empty slices and maps are.
        assert!(None::<u8>.is_go_zero());
        assert!(!Some(0u8).is_go_zero());
        assert!(Some(Vec::<u8>::new()).is_go_zero());
        assert!(!Some(vec![1u8]).is_go_zero());
        assert!(Some(IndexMap::<String, u8>::new()).is_go_zero());
        assert!(Some(Bytes::default()).is_go_zero());
        assert!(Some(IpBytes::default()).is_go_zero());
        assert!(Some(Box::new(Vec::<u8>::new())).is_go_zero());
        assert!(Box::new(0u16).is_go_zero());
        assert!(Bytes::default().is_go_zero());
        assert!(IpBytes::default().is_go_zero());
        assert!(is_go_zero(&0u32));
        assert!(GoTime::default().is_go_zero());
        assert!(!GoTime::from_unix(1, 0).is_go_zero());
    }
}
