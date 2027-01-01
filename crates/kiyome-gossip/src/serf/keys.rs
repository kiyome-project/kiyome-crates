//! The keyring queries (unsu `docs/protocol/agent-operations.md` §8, gossip.md §12.2): what is
//! asked, what is answered, and what came back.
//!
//! No error, message or `Debug` here holds a key (SEC-004).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::messages::partial;
use crate::keyring::{KeyringError, SecretKey};
use crate::wire::raw;

/// The payload of a key query (gossip.md §12.2).
pub const KEY_REQUEST: u8 = 7; // gossip.md §12.2
/// The payload of the answer.
pub const KEY_RESPONSE: u8 = 8; // gossip.md §12.2

// agent-operations.md §8.1
const LIST: &str = "_serf_list-keys";
const INSTALL: &str = "_serf_install-key";
const USE: &str = "_serf_use-key";
const REMOVE: &str = "_serf_remove-key";

/// The most keys a ring takes by a query: their list fits an answer of 1024 bytes.
// ruling: M13 plan (unsu), Task 1.
pub(crate) const MAX_KEYS: usize = 16;

// agent-operations.md §8.1
const KEY_SIZE: &str = "key size must be 16, 24 or 32 bytes";
const NOT_FOUND: &str = "requested key is not in the keyring";
const PRIMARY: &str = "removing the primary key is not allowed";

/// One operation on the keyrings of a pool, for [`crate::Pool::key_op`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyOp {
    /// Ask for the keys.
    List,
    /// Add a key.
    Install(SecretKey),
    /// Make an installed key the primary one, which seals. Of two at once each node keeps the one
    /// that came last, and both can report that all have done it: list the keys before the next
    /// step.
    Use(SecretKey),
    /// Remove a key that is not the primary one; an unknown one counts as removed.
    Remove(SecretKey),
}

impl KeyOp {
    /// The query that asks for this.
    pub(crate) fn query(&self) -> &'static str {
        match self {
            Self::List => LIST,
            Self::Install(_) => INSTALL,
            Self::Use(_) => USE,
            Self::Remove(_) => REMOVE,
        }
    }

    /// Whether `name` is one of the four.
    pub(crate) fn is_query(name: &str) -> bool {
        [LIST, INSTALL, USE, REMOVE].contains(&name)
    }

    /// Whether the query `name` changes the keyring.
    pub(crate) fn is_change(name: &str) -> bool {
        name != LIST && Self::is_query(name)
    }

    /// Whether the query `name` changes the key that seals.
    pub(crate) fn is_use(name: &str) -> bool {
        name == USE
    }

    /// `[7]` + `{Key}`: the raw key, empty for a list (agent-operations.md §8.1).
    pub(crate) fn payload(&self) -> Zeroizing<Vec<u8>> {
        let key = match self {
            Self::List => &[][..],
            Self::Install(k) | Self::Use(k) | Self::Remove(k) => k.bytes(),
        };
        let body = KeyRequest {
            key: Zeroizing::new(key.to_vec()),
        };
        encode(KEY_REQUEST, &body)
    }

    /// Reads a query, or gives the text that refuses it. `None` when `name` is no key query.
    pub(crate) fn read(name: &str, payload: &[u8]) -> Option<Result<Self, String>> {
        let (op, bad_key): (fn(SecretKey) -> Self, _) = match name {
            LIST => return Some(Ok(Self::List)),
            INSTALL => (Self::Install, KEY_SIZE),
            USE => (Self::Use, NOT_FOUND),
            // Not recorded: no ring holds such a key.
            REMOVE => (Self::Remove, KEY_SIZE),
            _ => return None,
        };
        let Some(KeyRequest { key }) = decode(KEY_REQUEST, payload) else {
            // unsu text
            return Some(Err("the key query does not decode".to_owned()));
        };
        Some(
            SecretKey::try_from(key.to_vec())
                .map(op)
                .map_err(|_| bad_key.to_owned()),
        )
    }
}

/// What the members of a pool answered to a [`KeyOp`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyReport {
    /// The members that were alive when the query went out, this one included.
    pub nodes: usize,
    /// The answers by member name.
    pub replies: BTreeMap<String, KeyReply>,
    /// Those of `nodes` that did not answer in time. They may still do what was asked.
    pub silent: Vec<String>,
}

/// One member's answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyReply {
    /// It did what was asked.
    pub ok: bool,
    /// Why not. Text of that member, so untrusted.
    pub message: String,
    /// For a list: its keys, primary first.
    pub keys: Vec<SecretKey>,
    /// For a list: the key that seals.
    pub primary: Option<SecretKey>,
}

impl KeyReply {
    /// It was done.
    pub(crate) fn done() -> Self {
        Self {
            ok: true,
            ..Self::default()
        }
    }

    /// A refusal.
    pub(crate) fn refused(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            ..Self::default()
        }
    }

    /// The text of agent-operations.md §8.1 for `e`.
    pub(crate) fn refused_by(e: &KeyringError) -> Self {
        match e {
            KeyringError::NotFound => Self::refused(NOT_FOUND),
            KeyringError::RemovePrimary => Self::refused(PRIMARY),
            KeyringError::Full | KeyringError::Empty | KeyringError::Unverified(_) => {
                Self::refused(e.to_string())
            }
        }
    }

    /// The answer to a list of `keys`, primary first.
    pub(crate) fn list(keys: Vec<SecretKey>) -> Self {
        Self {
            primary: keys.first().cloned(),
            keys,
            ..Self::done()
        }
    }

    /// `[8]` + `{Keys, Message, PrimaryKey, Result}`, the keys in base64 (§8.1).
    pub(crate) fn payload(&self) -> Zeroizing<Vec<u8>> {
        let text = |k: &SecretKey| k.to_base64().to_string();
        let body = KeyResponse {
            keys: (!self.keys.is_empty())
                .then(|| Zeroizing::new(self.keys.iter().map(text).collect())),
            message: self.message.clone(),
            primary_key: Zeroizing::new(self.primary.as_ref().map(text).unwrap_or_default()),
            result: self.ok,
        };
        encode(KEY_RESPONSE, &body)
    }

    /// Reads an answer; one that does not decode is a refusal.
    pub(crate) fn read(payload: &[u8]) -> Self {
        let parse = || {
            let body: KeyResponse = decode(KEY_RESPONSE, payload)?;
            let key = |text: &String| SecretKey::from_base64(text).ok();
            let keys = body.keys.unwrap_or_default();
            let primary = Some(&*body.primary_key).filter(|k| !k.is_empty());
            Some(Self {
                ok: body.result,
                message: body.message,
                keys: keys.iter().map(key).collect::<Option<_>>()?,
                primary: primary.map(key).map_or(Some(None), |k| k.map(Some))?,
            })
        };
        // unsu text
        parse().unwrap_or_else(|| Self::refused("the answer does not decode"))
    }
}

/// keyRequest.
#[derive(Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct KeyRequest {
    #[serde(serialize_with = "raw_key", deserialize_with = "secret")]
    key: Zeroizing<Vec<u8>>,
}

/// keyResponse.
#[derive(Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct KeyResponse {
    keys: Option<Zeroizing<Vec<String>>>,
    message: String,
    primary_key: Zeroizing<String>,
    result: bool,
}

fn raw_key<S: serde::Serializer>(key: &Zeroizing<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
    raw::serialize(key, s)
}

fn secret<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Zeroizing<Vec<u8>>, D::Error> {
    raw::deserialize(d).map(Zeroizing::new)
}

fn encode(kind: u8, body: &impl Serialize) -> Zeroizing<Vec<u8>> {
    // shortcut: as in `encode_serf`, the codec fails only over 4 GiB.
    let body = Zeroizing::new(kiyome_codec::to_vec(body).unwrap_or_default());
    Zeroizing::new([&[kind][..], &body].concat())
}

fn decode<'de, T: Deserialize<'de>>(kind: u8, payload: &'de [u8]) -> Option<T> {
    let (first, body) = payload.split_first()?;
    (*first == kind)
        .then(|| partial(body).ok())?
        .map(|(v, _)| v)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    // unsu fixtures/server/m13/logs/e3-1.txt
    const K1: &[u8] = b"unsu-test-key-not-a-secret-00001";
    const K2: &[u8] = b"unsu-test-key-not-a-secret-00002";
    const LIST_OF_K1: &str = "0884a44b65797391da002c6457357a645331305a584e304c57746c65533175623351745953317a5a574e795a5851744d4441774d44453da74d657373616765a0aa5072696d6172794b6579da002c6457357a645331305a584e304c57746c65533175623351745953317a5a574e795a5851744d4441774d44453da6526573756c74c3";
    const DONE: &str = "0884a44b657973c0a74d657373616765a0aa5072696d6172794b6579a0a6526573756c74c3";
    const BAD_SIZE: &str = "0884a44b657973c0a74d657373616765da00236b65792073697a65206d7573742062652031362c203234206f72203332206279746573aa5072696d6172794b6579a0a6526573756c74c2";
    const UNKNOWN: &str = "0884a44b657973c0a74d657373616765da0023726571756573746564206b6579206973206e6f7420696e20746865206b657972696e67aa5072696d6172794b6579a0a6526573756c74c2";
    const IS_PRIMARY: &str = "0884a44b657973c0a74d657373616765da002772656d6f76696e6720746865207072696d617279206b6579206973206e6f7420616c6c6f776564aa5072696d6172794b6579a0a6526573756c74c2";

    fn key(raw: &[u8]) -> SecretKey {
        SecretKey::try_from(raw.to_vec()).unwrap()
    }

    fn unhex(s: &str) -> Vec<u8> {
        let at = |i| u8::from_str_radix(&s[i..i + 2], 16).unwrap();
        (0..s.len()).step_by(2).map(at).collect()
    }

    // req: SEC-002
    #[test]
    fn payloads_are_the_recorded_bytes() {
        assert_eq!(*KeyOp::List.payload(), b"\x07\x81\xa3Key\xa0");
        for (op, name) in [
            (KeyOp::Install(key(K2)), "_serf_install-key"),
            (KeyOp::Use(key(K2)), "_serf_use-key"),
            (KeyOp::Remove(key(K2)), "_serf_remove-key"),
        ] {
            let sent = [b"\x07\x81\xa3Key\xda\x00\x20", K2].concat();
            assert_eq!(*op.payload(), sent);
            assert_eq!(op.query(), name);
            assert_eq!(KeyOp::read(name, &sent), Some(Ok(op)));
        }
        assert_eq!(KeyOp::List.query(), "_serf_list-keys");
        assert_eq!(KeyOp::read("_serf_ping", b""), None);
    }

    // req: SEC-002
    #[test]
    fn answers_are_the_recorded_bytes() {
        for (reply, hex) in [
            (KeyReply::list(vec![key(K1)]), LIST_OF_K1),
            (KeyReply::done(), DONE),
            (KeyReply::refused(KEY_SIZE), BAD_SIZE),
            (KeyReply::refused_by(&KeyringError::NotFound), UNKNOWN),
            (
                KeyReply::refused_by(&KeyringError::RemovePrimary),
                IS_PRIMARY,
            ),
        ] {
            assert_eq!(*reply.payload(), unhex(hex));
            assert_eq!(KeyReply::read(&unhex(hex)), reply);
        }
    }

    // req: SEC-002
    #[test]
    fn a_key_query_that_makes_no_sense_is_refused() {
        let short = b"\x07\x81\xa3Key\xa5short";
        for (name, why) in [(INSTALL, KEY_SIZE), (USE, NOT_FOUND), (REMOVE, KEY_SIZE)] {
            assert_eq!(KeyOp::read(name, short), Some(Err(why.to_owned())));
            let text = "the key query does not decode".to_owned();
            assert_eq!(KeyOp::read(name, b"\x08\x80"), Some(Err(text)));
        }
        let bad_key = b"\x08\x81\xa4Keys\x91\xa5short";
        assert!(!KeyReply::read(bad_key).ok);
    }

    // req: SEC-002, SEC-004
    #[test]
    fn no_debug_shows_a_key() {
        use super::super::messages::{Query, QueryResponse, RelayHeader, SerfMsg, encode_serf};
        let list = KeyReply::list(vec![key(K1)]);
        let query = Query {
            payload: KeyOp::Install(key(K1)).payload().to_vec(),
            ..Query::default()
        };
        let answer = QueryResponse {
            payload: list.payload().to_vec(),
            ..QueryResponse::default()
        };
        let relayed = encode_serf(&SerfMsg::QueryResponse(answer.clone()));
        let text = format!(
            "{list:?} {:?} {:?} {:?} {:?}",
            KeyOp::Use(key(K1)),
            SerfMsg::Query(query),
            SerfMsg::QueryResponse(answer),
            SerfMsg::Relay(RelayHeader::default(), relayed),
        );
        assert!(text.contains("redacted"), "{text}");
        assert!(text.contains("bytes>"), "{text}");
        let start = |bytes: &[u8]| format!("{bytes:?}").trim_matches(['[', ']']).to_owned();
        let base64 = key(K1).to_base64();
        for shown in [
            "unsu-test".to_owned(),
            start(&K1[..4]),
            base64[..8].to_owned(),
            start(&base64.as_bytes()[..4]),
        ] {
            assert!(!text.contains(&shown), "{shown} in {text}");
        }
    }

    proptest! {
        // req: SEC-002
        #[test]
        fn a_payload_never_panics(kind in 7u8..=8, rest in proptest::collection::vec(any::<u8>(), 0..200)) {
            let bytes = [&[kind][..], &rest].concat();
            for name in [LIST, INSTALL, USE, REMOVE] {
                prop_assert!(KeyOp::read(name, &bytes).is_some());
            }
            let _ = KeyReply::read(&bytes);
        }
    }
}
