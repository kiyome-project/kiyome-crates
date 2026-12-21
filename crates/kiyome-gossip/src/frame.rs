//! Packet and stream framing: label, encryption, CRC, compound and compress (`gossip.md`
//! §8.2–§8.6).
//!
//! [`Framing::open_packet`] turns a received datagram into its leaf messages, each starting with
//! its type byte, and [`Framing::seal_packet`] does the reverse. Streams carry one request and at
//! most one reply (§8.6): [`Framing::seal_stream`] and [`Framing::read_stream`] for the request,
//! which carries the label header, and the `_reply` forms, which do not.

use std::io;
use std::sync::RwLockReadGuard;

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::keyring::{Keyring, KeyringHandle, OpenError, SealError, overhead};
use crate::limits::Limits;
use crate::lzw::{DecompressError, lzw_compress, lzw_decompress};
use crate::wire::{
    COMPOUND, COMPRESS, Compress, ENCRYPT, HAS_CRC, HAS_LABEL, PUSH_PULL, PushPullHeader, USER,
    UserMsgHeader, body_of,
};

/// gossip.md §8.5: a sender seals with version 1 unless its memberlist protocol is 1; ours is 2
/// (§9.1).
const SEAL_VERSION: u8 = 1;
/// gossip.md §8.4: `Algo` 0 is LZW.
const LZW: u8 = 0;
/// Per-message cost when packing: the 2-byte compound part length (gossip.md §11.2).
pub(crate) const OVERHEAD: usize = 2;
/// The compound header: type and count (gossip.md §11.2).
pub(crate) const COMPOUND_HEADER: usize = 2;

/// A packet and stream label of 1 to 255 bytes (gossip.md §8.3 step 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Label(Vec<u8>);

impl Label {
    /// # Errors
    /// [`LabelError`] for an empty label or one over 255 bytes (gossip.md §8.3 step 4).
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, LabelError> {
        let bytes = bytes.into();
        if bytes.is_empty() || u8::try_from(bytes.len()).is_err() {
            return Err(LabelError(bytes.len()));
        }
        Ok(Self(bytes))
    }

    /// The label bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// A label that is not 1 to 255 bytes long.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a label is 1 to 255 bytes, not {0}")]
pub struct LabelError(pub usize);

/// The framing settings of one pool. Build it with [`Framing::new`] and the `with_` setters.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Framing {
    /// The label; `None` accepts only unlabelled packets and streams (gossip.md §8.2 step 1).
    pub label: Option<Label>,
    /// The keyring; encryption is on while it holds a key (gossip.md §8.2 step 2).
    pub keyring: Option<KeyringHandle>,
    /// Drop what does not decrypt (gossip.md §8.2 step 2, §8.5).
    pub verify_incoming: bool,
    /// Encrypt what is sent; off sends plaintext (gossip.md §8.5).
    pub verify_outgoing: bool,
    /// Compress what is sent (gossip.md §8.3 step 1, §8.4).
    pub compression: bool,
    /// Bounds on what is read.
    pub limits: Limits,
}

/// Why a datagram was dropped.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PacketDrop {
    /// A label header of length 0, a truncated one, or a label that is not ours (§8.2 step 1).
    #[error("unacceptable packet label")]
    BadLabel,
    /// Encryption is verified and the packet is not an encrypted message at all (§8.2 step 2).
    #[error("plaintext packet while incoming encryption is verified")]
    Plaintext,
    /// Encryption is verified and no key opened the packet (§8.2 step 2).
    #[error("no installed keys could decrypt the packet")]
    Decrypt,
    /// The outermost CRC does not match (§8.2 step 3).
    #[error("bad packet checksum")]
    BadCrc,
    /// compress and compound nested deeper than `Limits::max_nesting` (ruling M4b-Q5).
    #[error("compress and compound nested too deep")]
    TooDeep,
    /// A compress message that does not decompress (§8.4).
    #[error("decompress: {0}")]
    Decompress(DecompressError),
    /// A compress message with an `Algo` other than 0 (§8.2 step 4).
    #[error("unknown compression algorithm {0}")]
    BadAlgo(u8),
    /// An empty message, or a compound without its count or length table.
    #[error("truncated packet")]
    Truncated,
}

/// Why a stream message could not be read. Every case closes the stream; after a label match,
/// a decrypt, decompress or decode failure is answered with an `err` reply carrying the
/// [`Display`](std::fmt::Display) text (gossip.md §8.6).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StreamError {
    /// The stream ended: before any byte, nothing to do; later, no reply (§8.6).
    #[error("stream ended")]
    Closed,
    /// A label header of length 0, a truncated one, or a label that is not ours: closed with
    /// no reply (§8.6).
    #[error("unacceptable stream label")]
    BadLabel,
    /// Reading failed.
    #[error("stream: {0}")]
    Io(io::Error),
    /// A length over the limits, checked before the body is read (§8.5, §8.7).
    #[error("stream message over the size limit")]
    TooLarge,
    /// Keys are set, incoming encryption is verified and the stream is plaintext (§7, §8.5).
    #[error("encryption is configured but remote state is not encrypted")]
    NotEncrypted,
    /// The stream is encrypted and no key is set (§8.5).
    #[error("remote state is encrypted and encryption is not configured")]
    Encrypted,
    /// No key opened the message (§8.5).
    #[error("no installed keys could decrypt the message")]
    Decrypt,
    /// A compress message that does not decompress (§8.4).
    #[error("decompress: {0}")]
    Decompress(DecompressError),
    /// A compress message with an `Algo` other than 0.
    #[error("unknown compression algorithm {0}")]
    BadAlgo(u8),
    /// The message is not well-formed msgpack, or a header does not decode.
    #[error("malformed stream message")]
    Malformed,
    /// A request type other than pushPull, ping or user: logged and closed with no reply
    /// (§8.6).
    #[error("unexpected stream message type {0}")]
    UnknownType(u8),
}

impl StreamError {
    /// Whether the listener answers with an `err` reply carrying the text (gossip.md §8.6): yes
    /// for a request that could not be read (decrypt, decompress, decode, size), no when the
    /// stream ended or broke, for a label mismatch and for an unexpected type.
    // ruling: M4b-Q51 — a size refusal (`TooLarge`) gets an `err` reply; I/O errors and
    // unknown types get none; §8.6 names only decrypt, decompress and decode failures.
    #[must_use]
    pub fn answered(&self) -> bool {
        !matches!(
            self,
            Self::Closed | Self::BadLabel | Self::Io(_) | Self::UnknownType(_)
        )
    }
}

fn io_error(e: io::Error) -> StreamError {
    if e.kind() == io::ErrorKind::UnexpectedEof {
        StreamError::Closed
    } else {
        StreamError::Io(e)
    }
}

impl Default for Framing {
    fn default() -> Self {
        Self::new()
    }
}

impl Framing {
    /// No label and no keyring, both verification flags on and compression on (gossip.md
    /// §9.1), and the default [`Limits`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            label: None,
            keyring: None,
            verify_incoming: true, // gossip.md §9.1 Verify incoming
            verify_outgoing: true, // gossip.md §9.1 Verify outgoing
            compression: true,     // gossip.md §9.1 Compression
            limits: Limits::default(),
        }
    }

    /// With `label`.
    #[must_use]
    pub fn with_label(mut self, label: Label) -> Self {
        self.label = Some(label);
        self
    }

    /// With `keyring`.
    #[must_use]
    pub fn with_keyring(mut self, keyring: KeyringHandle) -> Self {
        self.keyring = Some(keyring);
        self
    }

    /// With the incoming and outgoing verification flags.
    #[must_use]
    pub fn with_verify(mut self, incoming: bool, outgoing: bool) -> Self {
        self.verify_incoming = incoming;
        self.verify_outgoing = outgoing;
        self
    }

    /// With compression on or off.
    #[must_use]
    pub fn with_compression(mut self, compression: bool) -> Self {
        self.compression = compression;
        self
    }

    /// With `limits`.
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    fn label_bytes(&self) -> &[u8] {
        self.label.as_ref().map_or(&[], Label::as_bytes)
    }

    /// `[244][len][label]`, or nothing without a label (gossip.md §8.3 step 4).
    fn label_header(&self) -> Vec<u8> {
        match &self.label {
            #[allow(clippy::cast_possible_truncation)] // Label::new keeps it at 1..=255
            Some(l) => [&[HAS_LABEL, l.0.len() as u8][..], &l.0].concat(),
            None => Vec::new(),
        }
    }

    /// The keyring while it holds a key (gossip.md §8.2 step 2).
    fn ring(&self) -> Option<RwLockReadGuard<'_, Keyring>> {
        let ring = self.keyring.as_ref()?.read();
        (!ring.keys().is_empty()).then_some(ring)
    }

    /// The keyring to seal with: keys set and outgoing encryption on (gossip.md §8.3 step 3).
    fn sealing_ring(&self) -> Option<RwLockReadGuard<'_, Keyring>> {
        self.ring().filter(|_| self.verify_outgoing)
    }

    /// The per-datagram cost the packing budget counts (gossip.md §11.2): the label header
    /// (`2 + label length`) and, whenever keys are set, the version-1 encryption overhead
    /// (§8.5), even if outgoing encryption is off.
    #[doc(hidden)]
    #[must_use]
    pub fn packet_overhead(&self) -> usize {
        let keys = self.ring().map_or(0, |_| overhead(SEAL_VERSION));
        self.label_header().len() + keys
    }

    /// [`Framing::packet_overhead`] once a key is installed: the label header and the
    /// version-1 encryption overhead, keys or not (ruling M4b-Q62).
    #[doc(hidden)]
    #[must_use]
    pub fn max_packet_overhead(&self) -> usize {
        self.label_header().len() + overhead(SEAL_VERSION)
    }

    /// Opens a datagram in the order of gossip.md §8.2: label, decryption, the outermost CRC,
    /// then compound and compress, unwrapped up to `limits.max_nesting` levels.
    ///
    /// Returns the leaf messages, each starting with its type byte. Unknown types are leaves
    /// too, for the dispatcher to ignore (§8.2 step 4), and so is a CRC prefix inside compress
    /// or compound (§8.2 step 3).
    ///
    /// # Errors
    /// [`PacketDrop`] for a packet that is dropped whole.
    #[doc(hidden)]
    pub fn open_packet(&self, buf: &[u8]) -> Result<Vec<Vec<u8>>, PacketDrop> {
        let (label, rest) = split_label(buf).ok_or(PacketDrop::BadLabel)?;
        if label != self.label_bytes() {
            return Err(PacketDrop::BadLabel);
        }
        let opened: Vec<u8>;
        let mut msg = rest;
        if let Some(ring) = self.ring() {
            match ring.open(rest, label) {
                Ok(plain) => {
                    opened = plain;
                    msg = &opened;
                }
                Err(_) if !self.verify_incoming => {}
                // ruling: M4b-Q68 — bytes too short to be sealed or with a version byte other
                // than 0 or 1 are `Plaintext`, a failed open is `Decrypt`; §8.2 step 2 drops
                // both alike.
                Err(OpenError::TooShort | OpenError::UnknownVersion(_)) => {
                    return Err(PacketDrop::Plaintext);
                }
                Err(_) => return Err(PacketDrop::Decrypt),
            }
        }
        // gossip.md §8.2 step 3: `[12][crc32 BE]` when at least 5 bytes follow the 12.
        if let [HAS_CRC, a, b, c, d, body @ ..] = msg
            && !body.is_empty()
        {
            if crc32(body) != u32::from_be_bytes([*a, *b, *c, *d]) {
                return Err(PacketDrop::BadCrc);
            }
            msg = body;
        }
        let mut leaves = Vec::new();
        // ruling: M4b-Q23 — the datagram decompression bound (M4b-Q5) applies to the sum of
        // every compress message in one datagram, so nesting cannot multiply it.
        let mut budget = self.limits.datagram_decompressed;
        self.unpack(msg, 0, &mut budget, &mut leaves)?;
        Ok(leaves)
    }

    // ruling: M4b-Q24 — an empty, malformed or too deep part drops the whole datagram; §8.2
    // step 4 dispatches each compound part on its own, so the reference may still handle the
    // sibling parts — interop risk: only for malformed input, which no observed sender
    // produced.
    fn unpack(
        &self,
        msg: &[u8],
        depth: usize,
        budget: &mut usize,
        leaves: &mut Vec<Vec<u8>>,
    ) -> Result<(), PacketDrop> {
        let &kind = msg.first().ok_or(PacketDrop::Truncated)?;
        if kind != COMPOUND && kind != COMPRESS {
            leaves.push(msg.to_vec());
            return Ok(());
        }
        // ruling: M4b-Q5 — at most `max_nesting` levels of compress and compound.
        if depth >= self.limits.max_nesting {
            return Err(PacketDrop::TooDeep);
        }
        if kind == COMPOUND {
            for part in split_compound(msg)? {
                self.unpack(part, depth + 1, budget, leaves)?;
            }
        } else {
            let inner = decompress(msg, *budget, PacketDrop::BadAlgo, PacketDrop::Decompress)?;
            *budget = budget.saturating_sub(inner.len());
            self.unpack(&inner, depth + 1, budget, leaves)?;
        }
        Ok(())
    }

    /// Seals a message or compound for sending, in the order of gossip.md §8.3: compress when
    /// that makes it shorter, no CRC (ruling M4b-Q7), encrypt with version 1 and the label as
    /// additional data (§8.5) when a key is set and outgoing encryption is on, then the label
    /// header.
    ///
    /// # Errors
    /// [`SealError`] when encryption fails.
    #[doc(hidden)]
    pub fn seal_packet(&self, msg: &[u8]) -> Result<Vec<u8>, SealError> {
        let compressed;
        let mut packet = msg;
        if self.compression {
            compressed = compress(msg);
            if compressed.len() < msg.len() {
                packet = &compressed;
            }
        }
        let mut out = self.label_header();
        match self.sealing_ring() {
            Some(ring) => out.extend(ring.seal(SEAL_VERSION, packet, self.label_bytes())?),
            None => out.extend_from_slice(packet),
        }
        Ok(out)
    }

    /// Seals a stream request: the label header, then the message, wrapped in compress whenever
    /// compression is on (§8.4), and in `[10][len u32 BE][sealed]` when a key is set and
    /// outgoing encryption is on, with those five bytes and the label as additional data (§8.5).
    ///
    /// # Errors
    /// [`SealError`] when encryption fails, or [`SealError::TooLarge`] for a sealed message over
    /// `limits.push_pull_state`, which no receiver accepts (§8.5).
    #[doc(hidden)]
    pub fn seal_stream(&self, msg: &[u8]) -> Result<Vec<u8>, SealError> {
        let mut out = self.label_header();
        out.extend(self.seal_stream_body(msg)?);
        Ok(out)
    }

    /// Seals a stream reply: as [`Framing::seal_stream`] without the label header, which a reply
    /// does not carry; the label is still in the additional data (§8.6).
    ///
    /// # Errors
    /// As [`Framing::seal_stream`].
    #[doc(hidden)]
    pub fn seal_stream_reply(&self, msg: &[u8]) -> Result<Vec<u8>, SealError> {
        self.seal_stream_body(msg)
    }

    fn seal_stream_body(&self, msg: &[u8]) -> Result<Vec<u8>, SealError> {
        let compressed;
        let msg = if self.compression {
            compressed = compress(msg);
            &compressed[..]
        } else {
            msg
        };
        let Some(ring) = self.sealing_ring() else {
            return Ok(msg.to_vec());
        };
        let len = msg
            .len()
            .checked_add(overhead(SEAL_VERSION))
            .filter(|&n| n <= self.limits.push_pull_state)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or(SealError::TooLarge)?;
        let mut out = vec![ENCRYPT];
        out.extend(len.to_be_bytes());
        let aad = [&out[..], self.label_bytes()].concat();
        out.extend(ring.seal(SEAL_VERSION, msg, &aad)?);
        Ok(out)
    }

    /// Reads a stream request: the label header (gossip.md §8.6), then the message. Returns
    /// `[type][msgpack...]`.
    ///
    /// An encrypted message's length is checked against `limits.push_pull_state` before its body
    /// is read (§8.5). With a key set and incoming encryption verified a plaintext message is
    /// refused (§8.5); a compress message is decompressed up to `limits.stream_decompressed`
    /// (§8.4). Reads byte by byte where msgpack has no outer length, so `r` should be buffered.
    ///
    /// # Errors
    /// [`StreamError`]; each closes the stream.
    #[doc(hidden)]
    pub async fn read_stream<R: AsyncRead + Unpin>(
        &self,
        r: &mut R,
    ) -> Result<Vec<u8>, StreamError> {
        let kind = self.read_stream_label(r).await?;
        self.read_stream_body(r, kind).await
    }

    /// The first half of [`Framing::read_stream`]: reads and checks the label header (gossip.md
    /// §8.6) and returns the message's type byte. The shell takes its decode permit between the
    /// halves (ruling M4b-Q59).
    ///
    /// # Errors
    /// [`StreamError::Closed`], [`StreamError::BadLabel`] or [`StreamError::Io`].
    #[doc(hidden)]
    pub async fn read_stream_label<R: AsyncRead + Unpin>(
        &self,
        r: &mut R,
    ) -> Result<u8, StreamError> {
        let mut kind = r.read_u8().await.map_err(io_error)?;
        // gossip.md §8.6: the label is checked before everything else; an empty stream (end of
        // stream before any byte) is no label and nothing to do.
        let mut label = Vec::new();
        if kind == HAS_LABEL {
            let len = r.read_u8().await.map_err(|_| StreamError::BadLabel)?;
            if len == 0 {
                return Err(StreamError::BadLabel);
            }
            label.resize(usize::from(len), 0);
            r.read_exact(&mut label)
                .await
                .map_err(|_| StreamError::BadLabel)?;
        }
        if label != self.label_bytes() {
            return Err(StreamError::BadLabel);
        }
        if kind == HAS_LABEL {
            kind = r.read_u8().await.map_err(io_error)?;
        }
        Ok(kind)
    }

    /// The second half of [`Framing::read_stream`]: the message whose type byte `kind`
    /// [`Framing::read_stream_label`] returned, decrypted and decompressed.
    ///
    /// # Errors
    /// As [`Framing::read_stream`].
    #[doc(hidden)]
    pub async fn read_stream_body<R: AsyncRead + Unpin>(
        &self,
        r: &mut R,
        kind: u8,
    ) -> Result<Vec<u8>, StreamError> {
        self.read_message(r, kind).await
    }

    /// Reads a stream reply: as [`Framing::read_stream`] without a label header, which a reply
    /// does not carry; the label is still in the additional data (§8.6).
    ///
    /// # Errors
    /// As [`Framing::read_stream`].
    #[doc(hidden)]
    pub async fn read_stream_reply<R: AsyncRead + Unpin>(
        &self,
        r: &mut R,
    ) -> Result<Vec<u8>, StreamError> {
        let kind = r.read_u8().await.map_err(io_error)?;
        self.read_message(r, kind).await
    }

    async fn read_message<R: AsyncRead + Unpin>(
        &self,
        r: &mut R,
        kind: u8,
    ) -> Result<Vec<u8>, StreamError> {
        let keyed = self.ring().is_some();
        let msg = if kind == ENCRYPT {
            if !keyed {
                return Err(StreamError::Encrypted);
            }
            let mut len = [0u8; 4];
            r.read_exact(&mut len).await.map_err(io_error)?;
            let n = usize::try_from(u32::from_be_bytes(len)).unwrap_or(usize::MAX);
            // gossip.md §8.5: a length above 20 MiB is refused.
            if n > self.limits.push_pull_state {
                return Err(StreamError::TooLarge);
            }
            let mut sealed = Vec::new();
            read_raw(r, &mut sealed, n, n).await?;
            let aad = [&[ENCRYPT][..], &len, self.label_bytes()].concat();
            self.open_stream(&sealed, &aad)?
        } else {
            if keyed && self.verify_incoming {
                return Err(StreamError::NotEncrypted);
            }
            read_plain(r, kind, &self.limits).await?
        };
        if msg.first() == Some(&COMPRESS) {
            return decompress(
                &msg,
                self.limits.stream_decompressed,
                StreamError::BadAlgo,
                StreamError::Decompress,
            );
        }
        Ok(msg)
    }

    fn open_stream(&self, sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, StreamError> {
        let ring = self.ring().ok_or(StreamError::Encrypted)?;
        ring.open(sealed, aad).map_err(|_| StreamError::Decrypt)
    }
}

/// Splits `[244][len][label]` off; no header is the empty label. `None` for a length of 0 or a
/// truncated header (gossip.md §8.2 step 1).
fn split_label(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    match buf {
        [HAS_LABEL, len, rest @ ..] if *len > 0 => rest.split_at_checked(usize::from(*len)),
        [HAS_LABEL, ..] => None,
        _ => Some((&[], buf)),
    }
}

/// The parts of `[7][n u8][n × length u16 BE][bodies...]` (gossip.md §8.2 step 4). A short tail
/// keeps the complete leading parts.
fn split_compound(msg: &[u8]) -> Result<Vec<&[u8]>, PacketDrop> {
    let [_, n, rest @ ..] = msg else {
        return Err(PacketDrop::Truncated);
    };
    let (lens, mut bodies) = rest
        .split_at_checked(2 * usize::from(*n))
        .ok_or(PacketDrop::Truncated)?;
    let mut parts = Vec::with_capacity(usize::from(*n));
    for len in lens.as_chunks::<2>().0 {
        let len = usize::from(u16::from_be_bytes(*len));
        let Some((part, tail)) = bodies.split_at_checked(len) else {
            break;
        };
        parts.push(part);
        bodies = tail;
    }
    Ok(parts)
}

/// Frames `parts` as compound messages of at most 255 parts each (gossip.md §8.2, §8.7: the
/// count is a u8). A part over 65 535 bytes, which a u16 length cannot frame, is left out;
/// callers pack parts to the UDP budget (§11.2).
#[must_use]
pub fn compound(parts: &[Vec<u8>]) -> Vec<Vec<u8>> {
    // ruling: M4b-Q69 — a part over 65 535 bytes is left out, as the u16 length of §8.2
    // cannot frame it.
    // shortcut: it is dropped without an error, since the signature has none; return a Result
    // if a caller ever builds parts that are not bounded by the UDP budget.
    let framed: Vec<(u16, &[u8])> = parts
        .iter()
        .filter_map(|p| Some((u16::try_from(p.len()).ok()?, p.as_slice())))
        .collect();
    framed
        .chunks(usize::from(u8::MAX))
        .map(|chunk| {
            #[allow(clippy::cast_possible_truncation)] // chunks of at most 255
            let mut out = vec![COMPOUND, chunk.len() as u8];
            for (len, _) in chunk {
                out.extend(len.to_be_bytes());
            }
            for (_, part) in chunk {
                out.extend_from_slice(part);
            }
            out
        })
        .collect()
}

/// `[9]{Algo 0, Buf}` around `msg` (gossip.md §8.4).
fn compress(msg: &[u8]) -> Vec<u8> {
    let body = Compress {
        algo: LZW,
        buf: lzw_compress(msg),
    };
    let mut out = vec![COMPRESS];
    // shortcut: the codec fails only on a byte slice over 4 GiB, which then sends a bare
    // compress type byte that every receiver rejects; streams stay under 20 MiB.
    out.extend(kiyome_codec::to_vec(&body).unwrap_or_default());
    out
}

/// Decodes `[9]{Algo, Buf}` and decompresses `Buf` up to `max` bytes (gossip.md §8.4).
fn decompress<E>(
    msg: &[u8],
    max: usize,
    bad_algo: fn(u8) -> E,
    bad: fn(DecompressError) -> E,
) -> Result<Vec<u8>, E> {
    let body: Compress =
        body_of(msg.get(1..).unwrap_or_default()).map_err(|_| bad(DecompressError::Invalid))?;
    if body.algo != LZW {
        return Err(bad_algo(body.algo));
    }
    lzw_decompress(&body.buf, max).map_err(bad)
}

/// The IEEE CRC32 of gossip.md §8.3 step 2.
fn crc32(buf: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(buf);
    crc.sum()
}

/// Reads the rest of a plaintext stream message after its type byte. msgpack has no outer
/// length, so the body is read value by value: one value, except for push/pull (a header, its
/// nodes, then the raw user state, §10.10) and user (a header, then the raw bytes, §8.6).
// ruling: M4b-Q25 — a plaintext stream message is capped at `limits.stream_decompressed`
// (40 MiB), the largest message a compressed stream can carry (§8.4); no protocol fact bounds
// it otherwise.
async fn read_plain<R: AsyncRead + Unpin>(
    r: &mut R,
    kind: u8,
    limits: &Limits,
) -> Result<Vec<u8>, StreamError> {
    let cap = limits.stream_decompressed;
    let mut msg = vec![kind];
    read_value(r, &mut msg, cap).await?;
    let header = msg.get(1..).unwrap_or_default();
    match kind {
        PUSH_PULL => {
            let h: PushPullHeader = body_of(header).map_err(|_| StreamError::Malformed)?;
            let nodes = usize::try_from(h.nodes).map_err(|_| StreamError::Malformed)?;
            let user = usize::try_from(h.user_state_len).map_err(|_| StreamError::Malformed)?;
            // gossip.md §8.7: both checked before any node is read.
            if nodes > limits.push_pull_nodes || user > limits.push_pull_state {
                return Err(StreamError::TooLarge);
            }
            for _ in 0..nodes {
                read_value(r, &mut msg, cap).await?;
            }
            read_raw(r, &mut msg, user, cap).await?;
        }
        USER => {
            let h: UserMsgHeader = body_of(header).map_err(|_| StreamError::Malformed)?;
            let len = usize::try_from(h.user_msg_len).map_err(|_| StreamError::Malformed)?;
            // gossip.md §8.6, §8.7: at most 20 MiB.
            if len > limits.stream_user_msg {
                return Err(StreamError::TooLarge);
            }
            read_raw(r, &mut msg, len, cap).await?;
        }
        _ => {}
    }
    Ok(msg)
}

/// Appends `n` bytes from `r` to `out`, refusing to grow `out` past `cap`. The buffer grows as
/// bytes arrive, not from the claimed length.
async fn read_raw<R: AsyncRead + Unpin>(
    r: &mut R,
    out: &mut Vec<u8>,
    n: usize,
    cap: usize,
) -> Result<(), StreamError> {
    if out.len().saturating_add(n) > cap {
        return Err(StreamError::TooLarge);
    }
    let want = u64::try_from(n).unwrap_or(u64::MAX);
    let got = (&mut *r)
        .take(want)
        .read_to_end(out)
        .await
        .map_err(io_error)?;
    if got < n {
        return Err(StreamError::Closed);
    }
    Ok(())
}

/// Appends one msgpack value from `r` to `out`, refusing to grow `out` past `cap`. Containers
/// are counted, not recursed into, and every value takes at least one byte, so the work is
/// bounded by `cap`.
async fn read_value<R: AsyncRead + Unpin>(
    r: &mut R,
    out: &mut Vec<u8>,
    cap: usize,
) -> Result<(), StreamError> {
    let mut pending: u64 = 1;
    while pending > 0 {
        pending -= 1;
        read_raw(r, out, 1, cap).await?;
        let b = out.last().copied().unwrap_or_default();
        // (length bytes, payload bytes besides the length's, values per length unit)
        let (len_bytes, extra, per): (usize, usize, u64) = match b {
            0x00..=0x7f | 0xc0 | 0xc2 | 0xc3 | 0xe0..=0xff => continue,
            0x80..=0x8f => {
                pending = pending.saturating_add(2 * u64::from(b & 0x0f));
                continue;
            }
            0x90..=0x9f => {
                pending = pending.saturating_add(u64::from(b & 0x0f));
                continue;
            }
            0xa0..=0xbf => {
                read_raw(r, out, usize::from(b & 0x1f), cap).await?;
                continue;
            }
            0xcc | 0xd0 => (0, 1, 0),
            0xcd | 0xd1 | 0xd4 => (0, 2, 0),
            0xca | 0xce | 0xd2 => (0, 4, 0),
            0xcb | 0xcf | 0xd3 => (0, 8, 0),
            0xd5 => (0, 3, 0),
            0xd6 => (0, 5, 0),
            0xd7 => (0, 9, 0),
            0xd8 => (0, 17, 0),
            0xc4 | 0xd9 => (1, 0, 0),
            0xc5 | 0xda => (2, 0, 0),
            0xc6 | 0xdb => (4, 0, 0),
            0xc7 => (1, 1, 0),
            0xc8 => (2, 1, 0),
            0xc9 => (4, 1, 0),
            0xdc => (2, 0, 1),
            0xdd => (4, 0, 1),
            0xde => (2, 0, 2),
            0xdf => (4, 0, 2),
            0xc1 => return Err(StreamError::Malformed),
        };
        let at = out.len();
        read_raw(r, out, len_bytes, cap).await?;
        let len = out
            .get(at..)
            .unwrap_or_default()
            .iter()
            .fold(0usize, |a, &b| a << 8 | usize::from(b));
        if per > 0 {
            let len = u64::try_from(len).unwrap_or(u64::MAX);
            pending = pending.saturating_add(per.saturating_mul(len));
        } else {
            read_raw(r, out, len.saturating_add(extra), cap).await?;
        }
    }
    Ok(())
}
