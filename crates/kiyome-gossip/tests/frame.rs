//! Packet and stream framing: label, encryption, CRC, compound and LZW (unsu
//! `docs/protocol/gossip.md` §8.2–§8.6), against the Consul 2.1.1 captures
//! (`tests/data/consul-2.1.1/README.md`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only crate

use kiyome_gossip::internals::frame::{Framing, Label, PacketDrop, StreamError, compound};
use kiyome_gossip::internals::lzw::{DecompressError, lzw_compress, lzw_decompress};
use kiyome_gossip::internals::wire::{self, Compress, Msg, Ping, decode, encode};
use kiyome_gossip::{Keyring, KeyringHandle, SecretKey};
use proptest::prelude::*;

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/data/consul-2.1.1/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    unhex(&std::fs::read_to_string(path).unwrap())
}

/// The request hex of the `udp-frames.txt` line `<case> req <hex>`.
fn udp_request(case: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/data/consul-2.1.1/udp-frames.txt",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(path).unwrap();
    let prefix = format!("{case} req ");
    let line = text.lines().find(|l| l.starts_with(&prefix)).unwrap();
    unhex(&line[prefix.len()..])
}

/// The `SeqNo`s of the `<case> resp` lines of `udp-frames.txt`: each summary ends with the ack's
/// `SeqNo` key and its value.
fn ack_seq_nos(case: &str) -> Vec<u32> {
    let path = format!(
        "{}/tests/data/consul-2.1.1/udp-frames.txt",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(path).unwrap();
    let prefix = format!("{case} resp ");
    let key = "a55365714e6f"; // fixstr 5, "SeqNo"
    text.lines()
        .filter_map(|l| l.strip_prefix(&prefix))
        .map(|l| {
            let tail = l.split_whitespace().last().unwrap();
            let value = unhex(&tail[tail.rfind(key).unwrap() + key.len()..]);
            // msgpack positive fixint, uint8 or uint16.
            match value[..] {
                [v] if v < 0x80 => u32::from(v),
                [0xcc, v] => u32::from(v),
                [0xcd, a, b] => u32::from(u16::from_be_bytes([a, b])),
                _ => panic!("SeqNo {value:?}"),
            }
        })
        .collect()
}

fn key(len: usize) -> SecretKey {
    let mut bytes = vec![0u8; len];
    getrandom::fill(&mut bytes).unwrap();
    SecretKey::try_from(bytes).unwrap()
}

fn framing(
    label: Option<&[u8]>,
    key: Option<&SecretKey>,
    verify: bool,
    compression: bool,
) -> Framing {
    let f = Framing::new()
        .with_verify(verify, verify)
        .with_compression(compression);
    let f = match label {
        Some(l) => f.with_label(Label::new(l.to_vec()).unwrap()),
        None => f,
    };
    match key {
        Some(k) => f.with_keyring(KeyringHandle::new(Keyring::new(vec![], k.clone()))),
        None => f,
    }
}

fn plain() -> Framing {
    framing(None, None, false, false)
}

fn ping(seq_no: u32, node: &str) -> Vec<u8> {
    encode(&Msg::Ping(Ping {
        seq_no,
        node: node.into(),
        ..Ping::default()
    }))
}

fn seq_no(leaf: &[u8]) -> u32 {
    match decode(leaf).unwrap() {
        Msg::Ping(p) => p.seq_no,
        other => panic!("not a ping: {other:?}"),
    }
}

/// `[9]{Algo, Buf}` around `msg` (gossip.md §8.4).
fn compress_msg(msg: &[u8]) -> Vec<u8> {
    let body = Compress {
        algo: 0,
        buf: lzw_compress(msg),
    };
    [&[wire::COMPRESS][..], &kiyome_codec::to_vec(&body).unwrap()].concat()
}

/// `[12][crc32 BE]` + `msg` (gossip.md §8.3 step 2).
fn crc_msg(msg: &[u8]) -> Vec<u8> {
    let mut crc = flate2::Crc::new();
    crc.update(msg);
    [&[wire::HAS_CRC][..], &crc.sum().to_be_bytes(), msg].concat()
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

fn read(f: &Framing, bytes: &[u8]) -> Result<Vec<u8>, StreamError> {
    block_on(f.read_stream(&mut &bytes[..]))
}

fn read_reply(f: &Framing, bytes: &[u8]) -> Result<Vec<u8>, StreamError> {
    block_on(f.read_stream_reply(&mut &bytes[..]))
}

// req: WIRE-002
#[test]
fn opens_each_captured_framing_case() {
    // gossip.md §8.2 (obs): the udp-frames.txt requests and the SeqNos their acks carried.
    for (case, replies) in [
        ("bare", 1),
        ("crc_ok", 1),
        ("compound2", 2),
        ("compressed", 1),
        ("compound_in_crc_compressed", 2),
    ] {
        let leaves = plain().open_packet(&udp_request(case)).unwrap();
        let got: Vec<u32> = leaves.iter().map(|l| seq_no(l)).collect();
        let acked = ack_seq_nos(case);
        assert_eq!(acked.len(), replies, "{case}");
        assert_eq!(got, acked, "{case}");
    }
    assert_eq!(
        plain().open_packet(&udp_request("crc_bad")),
        Err(PacketDrop::BadCrc)
    );
}

// req: WIRE-002
#[test]
fn consul_lzw_stream_decompresses() {
    // gossip.md §8.4 (obs): a compress message of 730 bytes holding 1343.
    let reply = fixture("pushpull-response.hex");
    let plain_reply = fixture("pushpull-response.plain.hex");
    assert_eq!((reply.len(), plain_reply.len()), (730, 1343));
    let body: Compress = kiyome_codec::from_slice(&reply[1..]).unwrap();
    assert_eq!(body.algo, 0);
    assert_eq!(lzw_decompress(&body.buf, 40 << 20).unwrap(), plain_reply);
    // The same reply read off a plaintext stream (gossip.md §8.6).
    let mut with_tail = reply.clone();
    with_tail.extend_from_slice(b"next");
    assert_eq!(read_reply(&plain(), &with_tail).unwrap(), plain_reply);
}

proptest! {
    // req: WIRE-002
    #[test]
    fn lzw_round_trips(data in prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..12_000),
        proptest::collection::vec(0u8..3, 0..40_000),
    ]) {
        // Random bytes fill the 12-bit table and force clears; few symbols make long strings.
        let packed = lzw_compress(&data);
        prop_assert_eq!(lzw_decompress(&packed, data.len()).unwrap(), data);
    }
}

/// Packs codes LSB-first (gossip.md §8.4).
#[derive(Default)]
struct Packer {
    out: Vec<u8>,
    acc: u32,
    n: u32,
}

impl Packer {
    fn put(&mut self, code: u16, width: u32) {
        self.acc |= u32::from(code) << self.n;
        self.n += width;
        while self.n >= 8 {
            self.out.push(u8::try_from(self.acc & 0xff).unwrap());
            self.acc >>= 8;
            self.n -= 8;
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.n > 0 {
            self.out.push(u8::try_from(self.acc).unwrap());
        }
        self.out
    }
}

/// A zero bomb: per cycle a clear, the literal 0, then every code from 258 to 4095, each the
/// code being defined, so each repeats the last string and one more zero. One cycle expands
/// to about 7.4 MB.
fn zero_bomb(cycles: usize) -> Vec<u8> {
    let mut p = Packer::default();
    for c in 0..cycles {
        // gossip.md §8.4: 9-bit codes after a clear, 12 bits once the table is full.
        p.put(256, if c == 0 { 9 } else { 12 });
        p.put(0, 9);
        for code in 258..4096u16 {
            p.put(code, code.bit_width().max(9));
        }
    }
    p.put(257, 12);
    p.finish()
}

/// A virtual memory figure of this process from `/proc/self/status` (Linux), in kB.
fn vm_kb(field: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with(field)).unwrap();
    line[field.len()..]
        .trim()
        .trim_end_matches("kB")
        .trim()
        .parse()
        .unwrap()
}

// req: WIRE-002
#[test]
fn literal_only_stream_decodes() {
    // gossip.md §8.4 (obs): clear, each byte as a 9-bit code, end; Consul took it as a ping.
    let msg = ping(9, "gobs2");
    let mut p = Packer::default();
    p.put(256, 9);
    for &b in &msg {
        p.put(u16::from(b), 9);
    }
    p.put(257, 9);
    let stream = p.finish();
    assert_eq!(lzw_decompress(&stream, 1 << 16).unwrap(), msg);

    let body = kiyome_codec::to_vec(&Compress {
        algo: 0,
        buf: stream,
    })
    .unwrap();
    let packet = [&[wire::COMPRESS][..], &body].concat();
    assert_eq!(plain().open_packet(&packet).unwrap(), vec![msg]);
}

// req: ARC-6
#[test]
fn lzw_bomb_stops_at_the_limit() {
    // Two cycles decode in full (about 14.7 MB).
    let two = lzw_decompress(&zero_bomb(2), 16 << 20).unwrap();
    assert_eq!(two.len(), 2 * (3839 * 3840 / 2));
    assert!(two.iter().all(|&b| b == 0));

    // 150 cycles, about 1.1 GB, in under a megabyte. The decoder stops at the limit and its
    // buffer never grows past it (the exact capacity bound is a unit test in `lzw.rs`).
    let bomb = zero_bomb(150);
    assert!(bomb.len() < 1 << 20, "{}", bomb.len());
    let before = vm_kb("VmPeak:");
    assert_eq!(
        lzw_decompress(&bomb, 65_536),
        Err(DecompressError::TooLarge)
    );
    assert_eq!(
        lzw_decompress(&bomb, 40 << 20),
        Err(DecompressError::TooLarge)
    );
    // Far below the 1.1 GB the bomb holds; the margin covers the 40 MiB run and allocator noise.
    assert!(vm_kb("VmPeak:") < before + 256 * 1024);

    // The same through a datagram: the M4b-Q5 bound of 65 536 bytes.
    let packet = compress_msg(&[&[wire::USER][..], &vec![0u8; 1 << 20]].concat());
    assert_eq!(
        plain().open_packet(&packet),
        Err(PacketDrop::Decompress(DecompressError::TooLarge))
    );
    // Garbage is a typed error, not a panic.
    assert_eq!(
        lzw_decompress(&[0xff; 64], 65_536),
        Err(DecompressError::Invalid)
    );
}

// req: ARC-6
#[test]
fn truncated_compound_keeps_complete_parts() {
    let parts = vec![ping(1, "a"), ping(2, "b"), ping(3, "c")];
    let whole = compound(&parts).remove(0);
    // gossip.md §8.2 step 4: the complete leading parts are still handled.
    let cut = &whole[..whole.len() - 2];
    let leaves = plain().open_packet(cut).unwrap();
    assert_eq!(leaves, parts[..2]);
    // No room for the length table, or not even the count: nothing to keep.
    assert_eq!(plain().open_packet(&whole[..5]), Err(PacketDrop::Truncated));
    assert_eq!(
        plain().open_packet(&[wire::COMPOUND]),
        Err(PacketDrop::Truncated)
    );
    assert_eq!(plain().open_packet(&[]), Err(PacketDrop::Truncated));
}

// req: WIRE-002
#[test]
fn compound_chunks_at_255_parts() {
    // gossip.md §8.2, §8.7: the part count is a u8.
    let parts: Vec<Vec<u8>> = (0..600).map(|i| ping(i, "n")).collect();
    let chunks = compound(&parts);
    let counts: Vec<u8> = chunks.iter().map(|c| c[1]).collect();
    assert_eq!(counts, [255, 255, 90]);
    let mut leaves = Vec::new();
    for (i, c) in chunks.iter().enumerate() {
        assert_eq!(c[0], wire::COMPOUND);
        let first = &parts[255 * i];
        assert_eq!(usize::from(u16::from_be_bytes([c[2], c[3]])), first.len());
        leaves.extend(plain().open_packet(c).unwrap());
    }
    assert_eq!(leaves, parts);
}

// req: ARC-6
#[test]
fn deeply_nested_packet_is_dropped() {
    // ruling M4b-Q5: compress and compound nest at most 4 levels.
    let msg = ping(1, "a");
    let mut packet = msg.clone();
    for level in 1..=5 {
        packet = if level % 2 == 0 {
            compress_msg(&packet)
        } else {
            compound(&[packet]).remove(0)
        };
        let opened = plain().open_packet(&packet);
        if level <= 4 {
            assert_eq!(opened, Ok(vec![msg.clone()]), "level {level}");
        } else {
            assert_eq!(opened, Err(PacketDrop::TooDeep), "level {level}");
        }
    }
}

// req: WIRE-002
#[test]
fn crc_inside_compress_is_unsupported() {
    // gossip.md §8.2 step 3: only the outermost CRC is checked; inside it is an unknown type.
    let inner = crc_msg(&ping(1, "a"));
    for packet in [
        compress_msg(&inner),
        compound(std::slice::from_ref(&inner)).remove(0),
    ] {
        let leaves = plain().open_packet(&packet).unwrap();
        assert_eq!(leaves, vec![inner.clone()]);
        assert!(matches!(
            decode(&leaves[0]),
            Err(wire::WireError::UnknownType(wire::HAS_CRC))
        ));
    }
    // An unknown algorithm drops the compress message (gossip.md §8.2 step 4).
    let body = kiyome_codec::to_vec(&Compress {
        algo: 1,
        buf: vec![],
    })
    .unwrap();
    assert_eq!(
        plain().open_packet(&[&[wire::COMPRESS][..], &body].concat()),
        Err(PacketDrop::BadAlgo(1))
    );
}

// req: WIRE-002
#[test]
fn label_rules_drop_mismatches() {
    let msg = ping(1, "a");
    let with = |header: &[u8]| [header, &msg].concat();
    let unlabelled = plain();
    let labelled = framing(Some(b"x"), None, false, false);

    // gossip.md §8.2 step 1, §8.6: the same rules for datagrams and stream requests.
    for (f, bytes) in [
        (&unlabelled, with(&[244, 0])),       // length 0
        (&unlabelled, vec![244, 5, b'x']),    // truncated header
        (&unlabelled, vec![244]),             // truncated header
        (&labelled, with(&[244, 1, b'y'])),   // another label
        (&unlabelled, with(&[244, 1, b'x'])), // a label to an unlabelled node
        (&labelled, msg.clone()),             // no label to a labelled node
    ] {
        assert_eq!(
            f.open_packet(&bytes),
            Err(PacketDrop::BadLabel),
            "{bytes:?}"
        );
        assert!(
            matches!(read(f, &bytes), Err(StreamError::BadLabel)),
            "{bytes:?}"
        );
    }
    assert_eq!(
        labelled.open_packet(&with(&[244, 1, b'x'])),
        Ok(vec![msg.clone()])
    );
    assert_eq!(read(&labelled, &with(&[244, 1, b'x'])).unwrap(), msg);
    assert_eq!(unlabelled.open_packet(&msg), Ok(vec![msg.clone()]));
    // gossip.md §8.6: an empty stream is no label and nothing to do.
    assert!(matches!(read(&labelled, &[]), Err(StreamError::Closed)));

    // gossip.md §8.3 step 4: a label is 1 to 255 bytes.
    assert!(Label::new(vec![]).is_err());
    assert!(Label::new(vec![b'a'; 256]).is_err());
    assert!(Label::new(vec![b'a'; 255]).is_ok());

    // gossip.md §8.6: a reply carries no label header; the label is only in the AAD.
    let k = key(32);
    let f = framing(Some(b"x"), Some(&k), true, false);
    let reply = f.seal_stream_reply(&msg).unwrap();
    assert_eq!(reply[0], wire::ENCRYPT);
    assert_eq!(read_reply(&f, &reply).unwrap(), msg);
    let other = framing(Some(b"z"), Some(&k), true, false);
    assert!(matches!(
        read_reply(&other, &reply),
        Err(StreamError::Decrypt)
    ));
}

// req: WIRE-006
#[test]
fn verify_incoming_drops_plaintext() {
    let k = key(32);
    let f = framing(None, Some(&k), true, false);
    // gossip.md §8.2 step 2: with verification on, a packet that does not decrypt is dropped.
    // A ping starts with 0, which reads as encryption version 0 that no key opens.
    assert_eq!(
        f.open_packet(&ping(1, "a-node-of-twenty-bytes")),
        Err(PacketDrop::Decrypt)
    );
    // Shorter than version, nonce and tag (29 bytes, §8.5): not an encrypted message.
    assert_eq!(f.open_packet(&ping(1, "a")), Err(PacketDrop::Plaintext));
    // A compound starts with 7, which is no encryption version at all.
    let packet = compound(&[ping(1, "a")]).remove(0);
    assert_eq!(f.open_packet(&packet), Err(PacketDrop::Plaintext));
    let stranger = framing(None, Some(&key(32)), true, false);
    let sealed = stranger.seal_packet(&ping(1, "a")).unwrap();
    assert_eq!(f.open_packet(&sealed), Err(PacketDrop::Decrypt));
    assert_eq!(
        f.open_packet(&f.seal_packet(&ping(1, "a")).unwrap()),
        Ok(vec![ping(1, "a")])
    );
}

// req: WIRE-006
#[test]
fn verify_incoming_off_falls_back_to_plaintext() {
    let k = key(16);
    let mut f = framing(None, Some(&k), false, false);
    // gossip.md §8.2 step 2: decryption fails, verification is off, the bytes are used as sent.
    assert_eq!(f.open_packet(&ping(1, "a")), Ok(vec![ping(1, "a")]));
    // Verification off also sends plaintext (gossip.md §8.5).
    assert_eq!(f.seal_packet(&ping(1, "a")).unwrap(), ping(1, "a"));
    // A sealed packet still opens.
    f.verify_outgoing = true;
    let sealed = f.seal_packet(&ping(2, "a")).unwrap();
    assert_eq!(sealed[0], 1);
    f.verify_outgoing = false;
    assert_eq!(f.open_packet(&sealed), Ok(vec![ping(2, "a")]));
}

// req: WIRE-006
#[test]
fn sealed_datagram_is_version_1_with_the_label_as_aad() {
    let k = key(24);
    let f = framing(Some(b"lbl"), Some(&k), true, false);
    let sealed = f.seal_packet(&ping(1, "a")).unwrap();
    // gossip.md §8.3: the label header is outermost; §8.5: version 1, the label is the AAD.
    assert_eq!(&sealed[..5], &[244, 3, b'l', b'b', b'l', 1][..5]);
    assert_eq!(sealed[5], 1);
    let ring = Keyring::new(vec![], k);
    assert_eq!(ring.open(&sealed[5..], b"lbl").unwrap(), ping(1, "a"));
    assert!(ring.open(&sealed[5..], b"").is_err());
}

proptest! {
    // req: WIRE-006
    #[test]
    fn seal_then_open_round_trips(
        label in proptest::option::of(proptest::collection::vec(any::<u8>(), 1..=255)),
        key_len in proptest::option::of(prop_oneof![Just(16usize), Just(24), Just(32)]),
        verify in any::<bool>(),
        compression in any::<bool>(),
        node in "[a-z]{0,40}",
        repeat in 1usize..30,
    ) {
        let k = key_len.map(key);
        let f = framing(label.as_deref(), k.as_ref(), verify, compression);
        let msg = ping(7, &node.repeat(repeat));
        prop_assert_eq!(f.open_packet(&f.seal_packet(&msg).unwrap()).unwrap(), vec![msg.clone()]);
        let parts = vec![msg.clone(), ping(8, &node)];
        let packet = f.seal_packet(&compound(&parts).remove(0)).unwrap();
        prop_assert_eq!(f.open_packet(&packet).unwrap(), parts);
        prop_assert_eq!(read(&f, &f.seal_stream(&msg).unwrap()).unwrap(), msg.clone());
        prop_assert_eq!(read_reply(&f, &f.seal_stream_reply(&msg).unwrap()).unwrap(), msg);
    }
}

// req: WIRE-002
#[test]
fn compression_is_skipped_when_it_does_not_shrink_a_datagram() {
    let f = framing(None, None, false, true);
    // gossip.md §8.3 step 1: a short ping does not shrink, so it goes as it is.
    let short = ping(1, "q7Zk");
    assert_eq!(f.seal_packet(&short).unwrap(), short);
    // A repetitive message shrinks and goes compressed.
    let long = ping(2, &"abc".repeat(200));
    let sealed = f.seal_packet(&long).unwrap();
    assert_eq!(sealed[0], wire::COMPRESS);
    assert!(sealed.len() < long.len());
    assert_eq!(f.open_packet(&sealed).unwrap(), vec![long]);
    // gossip.md §8.4: a stream message is wrapped whenever compression is on.
    let stream = f.seal_stream(&short).unwrap();
    assert_eq!(stream[0], wire::COMPRESS);
    assert!(stream.len() > short.len());
    assert_eq!(read(&f, &stream).unwrap(), short);
}

// req: ARC-6
#[test]
fn stream_envelope_length_is_checked_before_reading() {
    let f = framing(None, Some(&key(32)), true, false);
    // gossip.md §8.5: a length above 20 MiB is refused.
    let mut bytes = vec![wire::ENCRYPT];
    bytes.extend_from_slice(&u32::try_from((20 << 20) + 1).unwrap().to_be_bytes());
    bytes.extend_from_slice(&[0; 64]);
    let mut r = &bytes[..];
    assert!(matches!(
        block_on(f.read_stream(&mut r)),
        Err(StreamError::TooLarge)
    ));
    assert_eq!(r.len(), 64, "only the five header bytes were read");
}

// req: WIRE-006
#[test]
fn plaintext_stream_is_refused_with_the_documented_text() {
    let k = key(32);
    let keyed = framing(None, Some(&k), true, false);
    // gossip.md §7, §8.5 (obs).
    let err = read(&keyed, &ping(1, "a")).unwrap_err();
    assert_eq!(
        err.to_string(),
        "encryption is configured but remote state is not encrypted"
    );
    let sealed = keyed.seal_stream(&ping(1, "a")).unwrap();
    let err = read(&plain(), &sealed).unwrap_err();
    assert_eq!(
        err.to_string(),
        "remote state is encrypted and encryption is not configured"
    );
    let stranger = framing(None, Some(&key(32)), true, false);
    let err = read(&stranger, &sealed).unwrap_err();
    assert_eq!(
        err.to_string(),
        "no installed keys could decrypt the message"
    );
    // With verification off a plaintext stream is read.
    let lax = framing(None, Some(&k), false, false);
    assert_eq!(read(&lax, &ping(1, "a")).unwrap(), ping(1, "a"));
}

// req: ARC-6
#[test]
fn plaintext_stream_messages_are_read_to_their_end() {
    // gossip.md §8.6, §10.10: an uncompressed push/pull and user message carry no outer length.
    let header = kiyome_codec::to_vec(&wire::PushPullHeader {
        join: true,
        nodes: 2,
        user_state_len: 3,
    })
    .unwrap();
    let node = kiyome_codec::to_vec(&wire::PushNodeState::default()).unwrap();
    let push_pull = [&[wire::PUSH_PULL][..], &header, &node, &node, b"xyz"].concat();
    let user_header = kiyome_codec::to_vec(&wire::UserMsgHeader { user_msg_len: 4 }).unwrap();
    let user = [&[wire::USER][..], &user_header, b"abcd"].concat();
    for msg in [push_pull, user, ping(3, "a")] {
        let bytes = [&msg[..], b"tail"].concat();
        let mut r = &bytes[..];
        assert_eq!(block_on(plain().read_stream(&mut r)).unwrap(), msg);
        assert_eq!(r, b"tail");
    }
    // gossip.md §8.7: header counts over the limits are refused before any node is read.
    let over = kiyome_codec::to_vec(&wire::PushPullHeader {
        join: false,
        nodes: 1_048_577,
        user_state_len: 0,
    })
    .unwrap();
    let bytes = [&[wire::PUSH_PULL][..], &over].concat();
    assert!(matches!(read(&plain(), &bytes), Err(StreamError::TooLarge)));
    // The shell spawns stream tasks, so the futures must be Send (no lock held across a read).
    let assert_send = |_: &(dyn std::future::Future<Output = _> + Send)| {};
    let (f, mut r) = (plain(), &b""[..]);
    assert_send(&f.read_stream(&mut r));
    // A stream that ends inside a message just closes.
    assert!(matches!(
        read(&plain(), &ping(1, "abc")[..5]),
        Err(StreamError::Closed)
    ));
}

proptest! {
    // req: ARC-6
    #[test]
    fn arbitrary_input_never_panics(
        bytes in proptest::collection::vec(any::<u8>(), 0..2048),
        label in any::<bool>(),
        keyed in any::<bool>(),
        verify in any::<bool>(),
    ) {
        // Every call returns, with a value or a typed error, for any bytes.
        let k = key(32);
        let f = framing(label.then_some(&b"lbl"[..]), keyed.then_some(&k), verify, true);
        let _ = lzw_decompress(&bytes, 65_536);
        let _ = f.open_packet(&bytes);
        let _ = read(&f, &bytes);
        let _ = read_reply(&f, &bytes);
        // The same bytes behind a matching label header, so they reach the later steps.
        let labelled = [&[244, 3][..], b"lbl", &bytes].concat();
        let _ = f.open_packet(&labelled);
        let _ = read(&f, &labelled);
    }
}

// req: WIRE-002
#[test]
fn packet_overhead_counts_encryption_whenever_keys_are_set() {
    // gossip.md §11.2: the label header (2 + length) and, when keys are set, 29 bytes (§8.5).
    let key = key(16);
    assert_eq!(plain().packet_overhead(), 0);
    assert_eq!(
        framing(Some(b"lbl"), None, false, false).packet_overhead(),
        5
    );
    assert_eq!(
        framing(Some(b"lbl"), Some(&key), true, false).packet_overhead(),
        5 + 29
    );
    let mut not_sealing = framing(None, Some(&key), true, false);
    not_sealing.verify_outgoing = false;
    assert_eq!(
        not_sealing.packet_overhead(),
        29,
        "counted even when sending plaintext"
    );
}
