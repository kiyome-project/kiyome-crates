//! The keyring, AES-GCM sealing and the keyring file (gossip.md §8.5).
//!
//! Key material lives only in [`SecretKey`], which zeroizes on drop and never prints (SEC-004).
//! No error carries key bytes or keyring-file text.

use std::fmt;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use aws_lc_rs::aead::{AES_128_GCM, AES_192_GCM, AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

/// gossip.md §8.5: the nonce is 12 bytes.
const NONCE: usize = 12;
/// gossip.md §8.5: the tag is 16 bytes.
const TAG: usize = 16;
/// gossip.md §8.5: version 0 pads with PKCS#7 to 16 bytes.
const BLOCK: usize = 16;

/// A gossip encryption key of 16, 24 or 32 bytes (gossip.md §8.5).
///
/// Zeroized on drop. `Debug` prints `SecretKey(<redacted>)`; there is no `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretKey(Zeroizing<Vec<u8>>);

impl SecretKey {
    /// Decodes one standard-base64 key, the form of `consul keygen` and `-encrypt`
    /// (gossip.md §8.5, §7).
    ///
    /// # Errors
    /// [`KeyError::Base64`] for text that is not standard base64, [`KeyError::Length`] for a
    /// key that is not 16, 24 or 32 bytes.
    pub fn from_base64(s: &str) -> Result<Self, KeyError> {
        let bytes = Zeroizing::new(STANDARD.decode(s).map_err(|_| KeyError::Base64)?);
        Self::try_from(bytes.to_vec())
    }

    /// The key in standard base64, for who shows or stores it on purpose.
    #[must_use]
    pub fn to_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(STANDARD.encode(&*self.0))
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }

    fn cipher(&self) -> Option<LessSafeKey> {
        // gossip.md §8.5: the key length picks AES-128, 192 or 256.
        let alg = match self.0.len() {
            16 => &AES_128_GCM,
            24 => &AES_192_GCM,
            _ => &AES_256_GCM,
        };
        UnboundKey::new(alg, &self.0).ok().map(LessSafeKey::new)
    }
}

impl TryFrom<Vec<u8>> for SecretKey {
    type Error = KeyError;

    /// Accepts 16, 24 or 32 bytes (gossip.md §8.5).
    fn try_from(bytes: Vec<u8>) -> Result<Self, KeyError> {
        let bytes = Zeroizing::new(bytes);
        match bytes.len() {
            16 | 24 | 32 => Ok(Self(bytes)),
            n => Err(KeyError::Length(n)),
        }
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

/// A key that cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KeyError {
    /// Not 16, 24 or 32 bytes (gossip.md §8.5).
    #[error("a gossip key must be 16, 24 or 32 bytes, not {0}")]
    Length(usize),
    /// Not standard base64.
    #[error("a gossip key is not valid standard base64")]
    Base64,
}

/// A keyring operation the rules of gossip.md §8.5 refuse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KeyringError {
    /// `use_key` of a key that is not in the keyring.
    #[error("the key is not in the keyring")]
    NotFound,
    /// `remove` of the primary key.
    #[error("the primary key cannot be removed")]
    RemovePrimary,
    /// A keyring query would add a key to a keyring of 16: their list must fit one answer.
    #[error("the keyring holds 16 keys already; remove one first")]
    Full,
    /// A keyring query of a node without a key (gossip.md §7): it would go out in plaintext.
    #[error("Keyring is empty (encryption not enabled)")]
    Empty,
    /// A keyring query while the setting named is off: `encrypt_verify_incoming`
    /// ([`Framing::verify_incoming`](crate::Framing::verify_incoming)) or `encrypt_verify_outgoing`
    /// ([`Framing::verify_outgoing`](crate::Framing::verify_outgoing)).
    // ruling: M13-Q19a (unsu)
    #[error("key queries need {0} = true: without it, keys can be read or changed without a key")]
    Unverified(&'static str),
}

/// Sealing failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SealError {
    /// The keyring is empty.
    #[error("the keyring holds no key")]
    NoKey,
    /// Not encryption version 0 or 1 (gossip.md §8.5).
    #[error("unsupported encryption version {0}")]
    UnknownVersion(u8),
    /// The OS random source failed.
    #[error("no nonce from the OS random source")]
    Random,
    /// The cipher refused the input.
    #[error("AES-GCM sealing failed")]
    Cipher,
    /// A sealed stream message over the encrypted stream limit, which no receiver accepts
    /// (gossip.md §8.5).
    #[error("sealed stream message over the size limit")]
    TooLarge,
}

/// Opening failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum OpenError {
    /// Shorter than version, nonce and tag (gossip.md §8.5).
    #[error("encrypted payload too short")]
    TooShort,
    /// Not encryption version 0 or 1 (gossip.md §8.5).
    #[error("unsupported encryption version {0}")]
    UnknownVersion(u8),
    /// No key of the keyring opened it, or the keyring is empty. The text is gossip.md §8.5's.
    #[error("no installed keys could decrypt the message")]
    NoKeyOpened,
    /// Version 0 without valid PKCS#7 padding (gossip.md §8.5).
    #[error("bad PKCS#7 padding")]
    BadPadding,
}

/// The sealed size added to a message: 29 bytes for version 1, and 45 for version 0 in the
/// worst case (gossip.md §8.5).
#[must_use]
pub const fn overhead(version: u8) -> usize {
    match version {
        0 => 1 + NONCE + BLOCK + TAG,
        _ => 1 + NONCE + TAG,
    }
}

/// A shared, live keyring: changes apply to the next datagram and stream (gossip.md §8.5,
/// ruling M4b-Q16). [`crate::Memberlist::keyring`] returns the one a running pool uses.
#[derive(Debug, Clone, Default)]
pub struct KeyringHandle(Arc<RwLock<Keyring>>);

impl KeyringHandle {
    /// A handle on `ring`.
    #[must_use]
    pub fn new(ring: Keyring) -> Self {
        Self(Arc::new(RwLock::new(ring)))
    }

    /// A poisoned lock still holds a whole keyring, since its writers only add, move or remove
    /// keys.
    pub(crate) fn read(&self) -> RwLockReadGuard<'_, Keyring> {
        self.0.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Keyring> {
        self.0.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds a key; it becomes primary only when the keyring was empty (gossip.md §8.5).
    pub fn install(&self, key: SecretKey) {
        self.write().add(key);
    }

    /// Makes a present key primary (gossip.md §8.5).
    ///
    /// # Errors
    /// [`KeyringError::NotFound`].
    pub fn use_key(&self, key: &SecretKey) -> Result<(), KeyringError> {
        self.write().use_key(key)
    }

    /// Removes a key that is not primary (gossip.md §8.5).
    ///
    /// # Errors
    /// [`KeyringError::RemovePrimary`].
    pub fn remove(&self, key: &SecretKey) -> Result<(), KeyringError> {
        self.write().remove(key)
    }

    /// The keys, primary first.
    #[must_use]
    pub fn list(&self) -> Vec<SecretKey> {
        self.read().keys().to_vec()
    }
}

#[cfg(test)]
thread_local! {
    /// Counts AES-GCM open attempts, for `wrong_key_fails_after_trying_each_key_once`.
    static OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// An ordered list of keys; the first is the primary and seals (gossip.md §8.5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Keyring {
    keys: Vec<SecretKey>,
}

impl Keyring {
    /// A keyring of `keys` with `primary` added and made primary: when both a key and a keyring
    /// are given, the key is added and made primary (gossip.md §8.5). Duplicates are dropped.
    #[must_use]
    pub fn new(keys: Vec<SecretKey>, primary: SecretKey) -> Self {
        let mut ring = Self::default();
        ring.add(primary);
        for k in keys {
            ring.add(k);
        }
        ring
    }

    /// Appends a key that is not yet present; it is primary only when the keyring was empty
    /// (gossip.md §8.5).
    pub fn add(&mut self, key: SecretKey) {
        if !self.keys.contains(&key) {
            self.keys.push(key);
        }
    }

    /// Moves a present key to the front, making it primary (gossip.md §8.5).
    ///
    /// # Errors
    /// [`KeyringError::NotFound`] when the key is absent.
    pub fn use_key(&mut self, key: &SecretKey) -> Result<(), KeyringError> {
        let at = self.position(key).ok_or(KeyringError::NotFound)?;
        let key = self.keys.remove(at);
        self.keys.insert(0, key);
        Ok(())
    }

    /// Removes a key; an unknown key is ignored (gossip.md §8.5).
    ///
    /// # Errors
    /// [`KeyringError::RemovePrimary`] for the primary key.
    pub fn remove(&mut self, key: &SecretKey) -> Result<(), KeyringError> {
        match self.position(key) {
            Some(0) => Err(KeyringError::RemovePrimary),
            Some(at) => {
                self.keys.remove(at);
                Ok(())
            }
            None => Ok(()),
        }
    }

    /// The keys in keyring order, primary first.
    #[must_use]
    pub fn keys(&self) -> &[SecretKey] {
        &self.keys
    }

    /// The primary key, which seals; `None` for an empty keyring.
    #[must_use]
    pub fn primary(&self) -> Option<&SecretKey> {
        self.keys.first()
    }

    fn position(&self, key: &SecretKey) -> Option<usize> {
        self.keys.iter().position(|k| k == key)
    }

    /// Seals with the primary key: `[version][nonce 12][ciphertext][tag 16]` (gossip.md §8.5).
    /// Version 0 pads with PKCS#7 to 16 bytes, version 1 does not. The nonce comes from the OS
    /// CSPRNG (M4b-Q6).
    ///
    /// # Errors
    /// [`SealError`] for an empty keyring, a version other than 0 or 1, or a failed random source.
    #[doc(hidden)]
    pub fn seal(&self, version: u8, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, SealError> {
        let mut nonce = [0u8; NONCE];
        getrandom::fill(&mut nonce).map_err(|_| SealError::Random)?;
        self.seal_with_nonce(version, nonce, plaintext, aad)
    }

    /// [`Keyring::seal`] with a given nonce, for byte-exact tests (M4b-Q6).
    pub(crate) fn seal_with_nonce(
        &self,
        version: u8,
        nonce: [u8; NONCE],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, SealError> {
        let mut out = Vec::with_capacity(plaintext.len() + overhead(version));
        out.push(version);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(plaintext);
        match version {
            0 => {
                // gossip.md §8.5: PKCS#7 to 16 bytes; a full block when already aligned.
                let pad = BLOCK - plaintext.len() % BLOCK;
                #[allow(clippy::cast_possible_truncation)] // pad is 1..=16
                out.resize(out.len() + pad, pad as u8);
            }
            1 => {}
            v => return Err(SealError::UnknownVersion(v)),
        }
        let cipher = self.primary().ok_or(SealError::NoKey)?.cipher();
        let mut body = out.split_off(1 + NONCE);
        cipher
            .ok_or(SealError::Cipher)?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut body,
            )
            .map_err(|_| SealError::Cipher)?;
        out.append(&mut body);
        Ok(out)
    }

    /// Opens a sealed message, trying the keys in keyring order (gossip.md §8.5). Accepts
    /// versions 0 and 1.
    ///
    /// # Errors
    /// [`OpenError`]; never panics on any input.
    #[doc(hidden)]
    pub fn open(&self, sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, OpenError> {
        let (&version, rest) = sealed.split_first().ok_or(OpenError::TooShort)?;
        if rest.len() < NONCE + TAG {
            return Err(OpenError::TooShort);
        }
        if version > 1 {
            return Err(OpenError::UnknownVersion(version));
        }
        let (nonce, body) = rest.split_at(NONCE);
        let nonce: [u8; NONCE] = nonce.try_into().map_err(|_| OpenError::TooShort)?;
        for key in &self.keys {
            #[cfg(test)]
            OPENS.set(OPENS.get() + 1);
            let Some(cipher) = key.cipher() else { continue };
            let mut buf = body.to_vec();
            let Ok(plain) = cipher.open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut buf,
            ) else {
                continue;
            };
            let len = plain.len();
            buf.truncate(len);
            if version == 0 {
                unpad(&mut buf)?;
            }
            return Ok(buf);
        }
        Err(OpenError::NoKeyOpened)
    }
}

/// Strips PKCS#7 padding to 16 bytes (gossip.md §8.5).
fn unpad(buf: &mut Vec<u8>) -> Result<(), OpenError> {
    let pad = buf.last().copied().ok_or(OpenError::BadPadding)?;
    let n = usize::from(pad);
    if n == 0 || n > BLOCK || n > buf.len() {
        return Err(OpenError::BadPadding);
    }
    let start = buf.len() - n;
    if buf.iter().skip(start).any(|&b| b != pad) {
        return Err(OpenError::BadPadding);
    }
    buf.truncate(start);
    Ok(())
}

/// A keyring file that cannot be loaded. Never carries the file's text.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KeyringFileError {
    /// The file cannot be read.
    #[error("keyring file: {0}")]
    Io(#[from] io::Error),
    /// Not a JSON array of strings. Only the position is kept, since serde's message can quote
    /// the text.
    #[error("keyring file is not a JSON array of strings (line {line}, column {column})")]
    Json {
        /// 1-based line of the error.
        line: usize,
        /// 1-based column of the error.
        column: usize,
    },
    /// The entry at `index` is not a usable key.
    #[error("keyring file entry {index}: {source}")]
    Key {
        /// 0-based position in the array.
        index: usize,
        /// Why the key is refused.
        source: KeyError,
    },
    /// An empty array: a keyring built from a key list needs a primary key (gossip.md §8.5).
    #[error("keyring file holds no key")]
    Empty,
}

/// Reads a keyring file: a JSON array of standard-base64 keys, primary first (gossip.md §8.5).
///
/// # Errors
/// [`KeyringFileError`] for an unreadable file, bad JSON, a bad key or no key.
pub fn read_keyring_file(path: &Path) -> Result<Keyring, KeyringFileError> {
    let text = Zeroizing::new(std::fs::read(path)?);
    let entries: Zeroizing<Vec<String>> = Zeroizing::new(serde_json::from_slice(&text).map_err(
        |e| KeyringFileError::Json {
            line: e.line(),
            column: e.column(),
        },
    )?);
    let mut keys = entries
        .iter()
        .enumerate()
        .map(|(index, s)| {
            SecretKey::from_base64(s).map_err(|source| KeyringFileError::Key { index, source })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if keys.is_empty() {
        return Err(KeyringFileError::Empty);
    }
    let primary = keys.remove(0);
    Ok(Keyring::new(keys, primary))
}

/// Writes a keyring file: a JSON array of standard-base64 keys, primary first, two-space indent,
/// mode 0600 (gossip.md §8.5), no trailing newline (config.md §9.6). Writes `<path>.tmp`, syncs
/// it, renames it over `path` and syncs the directory.
///
/// # Errors
/// [`io::ErrorKind::InvalidInput`] for an empty ring, which [`read_keyring_file`] would refuse;
/// any I/O error. Before the rename, `path` is then unchanged and `<path>.tmp` removed; when
/// only the final directory sync fails, `path` is already replaced but may not be durable.
pub fn write_keyring_file(path: &Path, ring: &Keyring) -> io::Result<()> {
    if ring.keys().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "keyring holds no key",
        ));
    }
    let entries: Zeroizing<Vec<String>> = Zeroizing::new(
        ring.keys()
            .iter()
            .map(|k| k.to_base64().to_string())
            .collect(),
    );
    let json = Zeroizing::new(serde_json::to_vec_pretty(&*entries).map_err(io::Error::other)?);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let create = || {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
    };
    // A stale temporary file from a crash is removed once: `mode` applies only on creation, so
    // reusing it could keep another mode.
    let mut file = match create() {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            std::fs::remove_file(&tmp)?;
            create()?
        }
        other => other?,
    };
    let written = file
        .write_all(&json)
        .and_then(|()| file.sync_all())
        .and_then(|()| {
            drop(file);
            std::fs::rename(&tmp, path)
        });
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    // The rename is durable only once the directory is synced.
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    std::fs::File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    fn key(len: usize) -> SecretKey {
        let mut bytes = vec![0u8; len];
        getrandom::fill(&mut bytes).unwrap();
        SecretKey::try_from(bytes).unwrap()
    }

    // req: WIRE-006
    #[test]
    fn wrong_key_fails_after_trying_each_key_once() {
        // gossip.md §8.5: keys are tried in keyring order, so a failure costs one open per key.
        let sealed = Keyring::new(vec![], key(32)).seal(1, b"m", b"").unwrap();
        let ring = Keyring::new(vec![key(16), key(24)], key(32));
        OPENS.set(0);
        assert_eq!(ring.open(&sealed, b""), Err(OpenError::NoKeyOpened));
        assert_eq!(OPENS.get(), 3);
        // A key that opens stops the search.
        let first = ring.seal(1, b"m", b"").unwrap();
        OPENS.set(0);
        assert_eq!(ring.open(&first, b"").unwrap(), b"m");
        assert_eq!(OPENS.get(), 1);
    }

    // req: WIRE-006
    #[test]
    fn seal_with_nonce_lays_out_version_nonce_ciphertext_tag() {
        // gossip.md §8.5: [version u8][nonce 12][ciphertext][tag 16].
        let ring = Keyring::new(vec![], key(16));
        let nonce = [7u8; 12];
        let a = ring.seal_with_nonce(1, nonce, b"abc", b"l").unwrap();
        assert_eq!(a, ring.seal_with_nonce(1, nonce, b"abc", b"l").unwrap());
        assert_eq!(a[0], 1);
        assert_eq!(a[1..13], nonce);
        assert_eq!(a.len(), 1 + 12 + 3 + 16);
        assert_eq!(ring.open(&a, b"l").unwrap(), b"abc");
        // Version 0 with a 16-byte message adds a full block of padding (PKCS#7, §8.5).
        let b = ring.seal_with_nonce(0, nonce, &[0u8; 16], b"").unwrap();
        assert_eq!(b.len(), 1 + 12 + 32 + 16);
        assert_eq!(ring.open(&b, b"").unwrap(), [0u8; 16]);
    }

    // req: WIRE-006
    #[test]
    fn bad_padding_is_a_typed_error() {
        // gossip.md §8.5: version 0 carries PKCS#7 padding; a sealed body without it is refused.
        let ring = Keyring::new(vec![], key(16));
        let mut v1 = ring.seal_with_nonce(1, [1u8; 12], &[0u8; 16], b"").unwrap();
        v1[0] = 0;
        // The version byte is not authenticated, so this opens and then fails the padding.
        assert_eq!(ring.open(&v1, b""), Err(OpenError::BadPadding));
        let mut v1 = ring.seal_with_nonce(1, [1u8; 12], &[], b"").unwrap();
        v1[0] = 0;
        assert_eq!(ring.open(&v1, b""), Err(OpenError::BadPadding));
        let mut v1 = ring.seal_with_nonce(1, [1u8; 12], &[1, 2], b"").unwrap();
        v1[0] = 0;
        assert_eq!(ring.open(&v1, b""), Err(OpenError::BadPadding));
    }
}
