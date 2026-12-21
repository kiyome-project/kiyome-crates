//! Serf tags in the memberlist `Meta` (gossip.md §4, §12.2).

use std::collections::BTreeMap;

use super::messages::partial;

/// The first byte of an encoded tag map (gossip.md §12.2).
const TAGS_PREFIX: u8 = 0xff; // gossip.md §12.2

/// Tags that could not be encoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TagsError {
    /// The encoded tags exceed the meta limit.
    #[error("tags encode to {len} bytes, over the limit of {max}")]
    TooLong {
        /// Encoded length.
        len: usize,
        /// The limit.
        max: usize,
    },
}

/// Encodes `[0xff]` + the msgpack map (gossip.md §4, §12.2), refused over `max` bytes.
///
/// # Errors
/// [`TagsError::TooLong`] when the encoding is over `max` bytes.
pub fn encode_tags(tags: &BTreeMap<String, String>, max: usize) -> Result<Vec<u8>, TagsError> {
    let mut out = vec![TAGS_PREFIX];
    // shortcut: the codec fails only on a string over 4 GiB, far over any meta limit; such
    // tags encode as the bare prefix, which decodes as no tags.
    out.extend(kiyome_codec::to_vec(tags).unwrap_or_default());
    if out.len() > max {
        return Err(TagsError::TooLong {
            len: out.len(),
            max,
        });
    }
    Ok(out)
}

/// Decodes a `Meta`: `[0xff]` + a map, otherwise the whole `Meta` is the `role` tag
/// (gossip.md §12.2).
///
/// ruling: M4b-Q72 — an empty `Meta` gives no tags, one without the prefix that is not UTF-8
/// becomes `role` through a lossy conversion, and a map that does not decode gives no tags.
#[must_use]
pub fn decode_tags(meta: &[u8]) -> BTreeMap<String, String> {
    match meta.split_first() {
        None => BTreeMap::new(),
        Some((&TAGS_PREFIX, map)) => partial(map).map(|(t, _)| t).unwrap_or_default(),
        Some(_) => BTreeMap::from([(
            "role".to_owned(),
            String::from_utf8_lossy(meta).into_owned(),
        )]),
    }
}
