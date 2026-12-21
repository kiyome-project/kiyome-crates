//! Replay of the Consul 2.1.1 captures (unsu `docs/protocol/gossip.md` §8.1–§8.6, §10.3,
//! §10.10; `tests/data/consul-2.1.1/README.md`), and fuzzing of the datagram and stream readers
//! seeded with them (ARC-6). Expected field values are those of the capture's
//! `gossip-summary.txt` and `*-cases.txt`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only crate

mod support;

use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};

use kiyome_gossip::Limits;
use kiyome_gossip::internals::frame::{Framing, Label, PacketDrop, StreamError};
use kiyome_gossip::internals::members::MemberState;
use kiyome_gossip::internals::wire::{
    self, Ack, Alive, Dead, IndirectPing, Msg, Nack, Ping, PushNodeState, Suspect, Vsn, decode,
    encode,
};
use kiyome_gossip::internals::{
    Core, PushPull, StreamRequest, Transmit, decode_push_pull_reply, decode_stream_request,
    encode_push_pull,
};
use kiyome_gossip::{Keyring, KeyringHandle, SecretKey};
use kiyome_testkit::SeededRng;
use proptest::prelude::*;
use proptest::sample::Index;
use support::{Recorder, S, config, plain};

/// The `config.md` §9.6 test key: base64 of this fixed text. Not a secret.
const TEST_KEY: &[u8; 32] = b"unsu-test-key-not-a-secret-00001";
/// `Vsn` of every Consul 2.1.1 member (gossip.md §8.1 obs).
const VSN: Vsn = Vsn([1, 5, 2, 2, 5, 4]);
/// The capture's gossip port (gossip-summary.txt).
const PORT: u16 = 8301;

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn data(name: &str) -> String {
    let path = format!(
        "{}/tests/data/consul-2.1.1/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(path).unwrap()
}

fn fixture(name: &str) -> Vec<u8> {
    unhex(&data(name))
}

/// `(dir, raw)` of every datagram and stream row of gossip-datagrams.jsonl, by line.
static ROWS: LazyLock<Vec<(String, Vec<u8>)>> = LazyLock::new(|| {
    data("gossip-datagrams.jsonl")
        .lines()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            let dir = v["dir"].as_str().unwrap_or_default().to_owned();
            (dir, unhex(v["raw"].as_str().unwrap_or_default()))
        })
        .collect()
});

/// The datagram the probe received on line `i` of gossip-datagrams.jsonl.
fn rx(i: usize) -> &'static [u8] {
    assert_eq!(ROWS[i].0, "rx", "line {i}");
    &ROWS[i].1
}

/// The `request` and `reply` hex of the case titled `title` in a `*-cases.txt` file; `None`
/// for the reply `none`.
fn case(file: &str, title: &str) -> (Vec<u8>, Option<Vec<u8>>) {
    let text = data(file);
    let mut lines = text.lines().skip_while(|l| *l != title).skip(1);
    let field = |l: Option<&str>, name: &str| {
        let l = l.unwrap().trim_start();
        l.strip_prefix(name).unwrap().trim().to_owned()
    };
    let request = unhex(&field(lines.next(), "request"));
    let reply = field(lines.next(), "reply");
    (request, (reply != "none").then(|| unhex(&reply)))
}

fn ip(a: [u8; 4]) -> Vec<u8> {
    a.to_vec()
}

fn at(a: [u8; 4]) -> SocketAddr {
    SocketAddr::from((a, PORT))
}

fn keyed(verify_incoming: bool) -> Framing {
    let key = SecretKey::try_from(TEST_KEY.to_vec()).unwrap();
    plain()
        .with_keyring(KeyringHandle::new(Keyring::new(Vec::new(), key)))
        .with_verify(verify_incoming, true)
}

/// The leaf messages of a datagram, each of which must decode.
fn msgs(f: &Framing, bytes: &[u8]) -> Vec<Msg> {
    f.open_packet(bytes)
        .unwrap()
        .iter()
        .map(|l| decode(l).unwrap())
        .collect()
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

fn ping(seq_no: u32, node: &str, from: [u8; 4], source_node: &str) -> Msg {
    Msg::Ping(Ping {
        seq_no,
        node: node.into(),
        source_addr: Some(ip(from)),
        source_port: Some(PORT),
        source_node: Some(source_node.into()),
    })
}

fn suspect(node: &str, from: &str) -> Msg {
    Msg::Suspect(Suspect {
        incarnation: 1,
        node: node.into(),
        from: from.into(),
    })
}

fn dead(node: &str, from: &str) -> Msg {
    Msg::Dead(Dead {
        incarnation: 1,
        node: node.into(),
        from: from.into(),
    })
}

/// The core of the pool member "probe" at 10.89.246.20 (PROVENANCE, M4b task 1).
fn probe_core(name: &str, framing: Framing) -> Core {
    let cfg = config(name, at([10, 89, 246, 20]), framing);
    Core::new(cfg, Arc::new(SeededRng::new(12)), S).unwrap()
}

fn packets(c: &mut Core) -> Vec<(SocketAddr, Vec<u8>)> {
    std::iter::from_fn(|| c.poll_transmit())
        .filter_map(|t| match t {
            Transmit::Packet { to, bytes } => Some((to, bytes)),
            _ => None,
        })
        .collect()
}

// req: WIRE-002, WIRE-008
#[test]
fn decodes_every_captured_gossip_datagram() {
    let f = plain();
    // alive about the probe, under a CRC (gossip.md §8.1, §8.2 step 3; gossip-summary 0.120).
    let probe_meta = unhex(
        "ff88a56275696c64ae322e312e313a3239346361313639a26463a3646331a26964da00243030303030303030\
         2d303030302d343030302d383030302d303030303030303030303230a4726f6c65a46e6f6465a77365676d65\
         6e74a0a376736ea132a776736e5f6d6178a133a776736e5f6d696ea132",
    );
    assert_eq!(rx(2)[0], wire::HAS_CRC);
    assert_eq!(
        msgs(&f, rx(2)),
        [Msg::Alive(Alive {
            incarnation: 1,
            node: "probe".into(),
            addr: ip([10, 89, 246, 20]),
            port: PORT,
            meta: probe_meta,
            vsn: VSN,
        })]
    );
    // compress over compound(3): ping, alive and a Serf user message (§8.4; 6.469).
    let client3_meta = unhex(
        "ff88a56275696c64ae322e312e313a3239346361313639a4726f6c65a46e6f6465a26463a3646331a7736567\
         6d656e74a0a26964da002465633438396237342d633239342d326362612d306539342d393766323437376563\
         386662a376736ea132a776736e5f6d696ea132a776736e5f6d6178a133",
    );
    assert_eq!(rx(14)[0], wire::COMPRESS);
    assert_eq!(
        msgs(&f, rx(14)),
        [
            ping(21, "probe", [10, 89, 246, 11], "client1"),
            Msg::Alive(Alive {
                incarnation: 1,
                node: "client3".into(),
                addr: ip([10, 89, 246, 13]),
                port: PORT,
                meta: client3_meta,
                vsn: VSN,
            }),
            Msg::User(unhex("0182a54c54696d6504a44e6f6465a7636c69656e7433")),
        ]
    );
    // indirectPing with Nack true (§8.1, §10.3; 15.467).
    assert_eq!(
        msgs(&f, rx(34)),
        [Msg::IndirectPing(IndirectPing {
            seq_no: 29,
            target: ip([10, 89, 246, 12]),
            port: PORT,
            node: "client2".into(),
            nack: true,
            source_addr: Some(ip([10, 89, 246, 14])),
            source_port: Some(PORT),
            source_node: Some("client4".into()),
        })]
    );
    // suspect (16.064).
    assert_eq!(msgs(&f, rx(39)), [suspect("client2", "client4")]);
    // the ping+suspect compound (§8.2 step 4, §11.2; 16.469).
    assert_eq!(rx(41)[0], wire::COMPOUND);
    assert_eq!(
        msgs(&f, rx(41)),
        [
            ping(31, "probe", [10, 89, 246, 11], "client1"),
            suspect("client2", "client1"),
        ]
    );
    // dead (20.064).
    assert_eq!(msgs(&f, rx(61)), [dead("client2", "server1")]);
    // dead with From = Node: client4 left (§8.1; 36.861, after `consul leave` at 36.349).
    assert_eq!(msgs(&f, rx(101)), [dead("client4", "client4")]);
    // nackResp to the probe's indirectPing for an unreachable target (§10.3; 46.791).
    assert_eq!(msgs(&f, rx(131)), [Msg::Nack(Nack { seq_no: 105 })]);
    // ackResp to the probe's indirectPing for a reachable target (48.291).
    assert_eq!(
        msgs(&f, rx(137)),
        [Msg::Ack(Ack {
            seq_no: 106,
            payload: Vec::new()
        })]
    );

    // Consul's stream pings to the muted probe (§8.6, §10.3 step 6; rx-stream 56.260): a
    // compress message holding a ping for the probe.
    let stream = &ROWS[155];
    assert_eq!(stream.0, "rx-stream");
    let req = decode_stream_request(&read(&f, &stream.1).unwrap(), &Limits::default()).unwrap();
    assert!(matches!(req, StreamRequest::Ping(p) if p.node == "probe"));
}

/// Every leaf of every datagram Consul wrote: those the probe received (gossip-datagrams.jsonl),
/// the ping ack and the opened encrypted ack. The probe's own datagrams are hand-built.
fn consul_leaves() -> Vec<Vec<u8>> {
    let f = plain();
    ROWS.iter()
        .filter(|(dir, _)| dir == "rx")
        .map(|(_, raw)| raw.clone())
        .chain([
            fixture("ping-ack.hex"),
            fixture("encrypted-ping-ack.plain.hex"),
        ])
        .flat_map(|d| f.open_packet(&d).unwrap())
        .collect()
}

// req: WIRE-002
#[test]
fn re_encodes_captured_memberlist_bodies_byte_exact() {
    // gossip.md §8.1: every body is a msgpack map with its keys in alphabetical order, omitempty
    // fields absent, Go ints in their smallest signed form; so decode then encode is identity.
    let leaves = consul_leaves();
    // The 121 messages of gossip-summary.txt's received counts, the ack, and the opened
    // encrypted ack's two parts.
    assert_eq!(leaves.len(), 121 + 1 + 2);
    for leaf in leaves {
        let msg = decode(&leaf).unwrap();
        assert_eq!(encode(&msg), leaf, "{msg:?}");
    }
    // ruling M4b-Q61: Consul's relay ack writes its empty `Payload` as nil `c0` (gossip.md §10.3
    // obs; line 137), the only empty byte field in these bodies; so do we.
    assert_eq!(
        encode(&Msg::Ack(Ack {
            seq_no: 106,
            payload: Vec::new()
        })),
        rx(137)
    );
}

// req: WIRE-006
#[test]
fn opens_captured_encrypted_datagram_and_stream() {
    let f = keyed(true);
    // gossip.md §8.5 datagrams (enc-target-cases "enc-ping"): version 1, AAD the empty label;
    // Consul's ack opens to a compress message whose first leaf acks the request's SeqNo.
    let request = fixture("encrypted-ping-request.hex");
    let [Msg::Ping(ping)] = &msgs(&f, &request)[..] else {
        panic!("not one ping")
    };
    let ack = fixture("encrypted-ping-ack.hex");
    assert_eq!(ack[0], 1, "§8.5: Consul seals with version 1");
    let opened = msgs(&f, &ack);
    assert_eq!(
        opened,
        msgs(&plain(), &fixture("encrypted-ping-ack.plain.hex"))
    );
    assert!(matches!(&opened[0], Msg::Ack(a) if a.seq_no == ping.seq_no));
    // A version-0 request opens too, and Consul answered it (§8.5).
    let (v0, reply) = case(
        "enc-target-cases.txt",
        "enc-ping: version 0 (PKCS#7 padded) request",
    );
    assert!(reply.is_some());
    assert!(matches!(&msgs(&f, &v0)[..], [Msg::Ping(_)]));
    // What Consul dropped without a reply, we drop (§8.2 step 2, §8.5).
    for title in [
        "enc-ping: sealed with AAD \"x\" (wrong AAD)",
        "enc-ping: sealed with another key",
        "enc-ping: plaintext ping to an encrypted agent",
    ] {
        let (req, reply) = case("enc-target-cases.txt", title);
        assert_eq!(reply, None, "{title}");
        // A plaintext ping starts with 0, read as a version-0 seal that does not open.
        assert_eq!(
            f.open_packet(&req).unwrap_err(),
            PacketDrop::Decrypt,
            "{title}"
        );
    }

    // gossip.md §8.5 streams: `[10][len u32 BE][sealed]`, AAD the five header bytes and the
    // empty label. Consul's reply (Join false, 1 node, 640 bytes of user state, 954 bytes
    // opened and decompressed) pins the reply AAD.
    let reply = read_reply(&f, &fixture("encrypted-pushpull-response.hex")).unwrap();
    assert_eq!(reply.len(), 954);
    let pp = decode_push_pull_reply(&reply, &Limits::default()).unwrap();
    assert_eq!(
        (pp.join, pp.nodes.len(), pp.user_state.len()),
        (false, 1, 640)
    );
    // The request: push/pull with Join false, uncompressed, sealed by the probe.
    let req = read(&f, &fixture("encrypted-pushpull-request.hex")).unwrap();
    assert!(matches!(
        decode_stream_request(&req, &Limits::default()).unwrap(),
        StreamRequest::PushPull(PushPull { join: false, .. })
    ));
    // A sealed compress request reads as a push/pull too.
    let (req, reply) = case(
        "enc-target-cases.txt",
        "enc-stream: sealed compress(push/pull)",
    );
    assert!(reply.is_some());
    assert!(matches!(
        decode_stream_request(&read(&f, &req).unwrap(), &Limits::default()).unwrap(),
        StreamRequest::PushPull(_)
    ));
    // Refusals carry Consul's own `err` text (§7, §8.5, §8.6).
    for title in [
        "enc-stream: sealed with the wrong AAD",
        "enc-stream: sealed with another key",
        "plain stream to an encrypted agent",
    ] {
        refused_like_consul("enc-target-cases.txt", title, &f, &f);
    }
    refused_like_consul(
        "plain-target-cases.txt",
        "enc-stream to an agent without keys",
        &plain(),
        &plain(),
    );
}

/// Reads the request of `title` with `f`, which must fail with an `err` reply whose text is
/// the one in Consul's reply, read with `reader`.
fn refused_like_consul(file: &str, title: &str, f: &Framing, reader: &Framing) {
    let (req, reply) = case(file, title);
    let err = read(f, &req).unwrap_err();
    assert!(err.answered(), "{title}");
    let consul = read_reply(reader, &reply.unwrap()).unwrap();
    let Ok(Msg::Err(e)) = decode(&consul) else {
        panic!("{title}: Consul's reply is not err")
    };
    assert_eq!(err.to_string(), e.error, "{title}");
}

// req: WIRE-006
#[test]
fn answers_a_captured_encrypted_ping_with_a_sealed_ack_of_the_same_seq() {
    let f = keyed(true);
    let request = fixture("encrypted-ping-request.hex");
    let [Msg::Ping(ping)] = &msgs(&f, &request)[..] else {
        panic!("not one ping")
    };
    // The ping was for the encrypted agent "esrv"; we stand in for it.
    let mut c = probe_core(&ping.node, f.clone());
    let d = Recorder::default();
    let reply_to = SocketAddr::from((
        <[u8; 4]>::try_from(ping.source_addr.clone().unwrap()).unwrap(),
        ping.source_port.unwrap(),
    ));
    c.handle_packet(&d, reply_to, &request, 2 * S);
    let sent = packets(&mut c);
    let [(to, bytes)] = &sent[..] else {
        panic!("{sent:?}")
    };
    // gossip.md §8.3: the reply goes to SourceAddr:SourcePort; §8.5: sealed with version 1
    // under the test key (no label, so no additional data), 29 bytes over the plaintext.
    assert_eq!(*to, reply_to);
    assert_eq!(bytes[0], 1);
    let key = SecretKey::try_from(TEST_KEY.to_vec()).unwrap();
    let opened = Keyring::new(Vec::new(), key).open(bytes, &[]).unwrap();
    assert_eq!(bytes.len(), opened.len() + 29);
    // The ack leads; our own alive may ride along (§11.2).
    assert!(matches!(&msgs(&f, bytes)[0], Msg::Ack(a) if a.seq_no == ping.seq_no));
}

// req: WIRE-001, WIRE-002
#[test]
fn merges_the_captured_join_push_pull() {
    let limits = Limits::default();
    // The probe's request (gossip.md §10.10 Join echo): Join true, one entry for itself.
    let req = decode_stream_request(&fixture("pushpull-join-request.hex"), &limits).unwrap();
    let StreamRequest::PushPull(req) = req else {
        panic!("not a push/pull")
    };
    assert!(req.join);
    assert_eq!(
        req.nodes,
        [PushNodeState {
            addr: ip([10, 89, 246, 20]),
            incarnation: 1,
            meta: req.nodes[0].meta.clone(),
            name: "probe".into(),
            port: PORT,
            state: 0,
            vsn: VSN,
        }]
    );
    // Consul's reply: a compress message (§8.4) holding Join true (echoed), the four pool
    // members and 673 bytes of user state (§10.10 obs).
    let reply = read_reply(&plain(), &fixture("pushpull-join-response.hex")).unwrap();
    assert_eq!(reply, fixture("pushpull-join-response.plain.hex"));
    let pp = decode_push_pull_reply(&reply, &limits).unwrap();
    assert!(pp.join);
    assert_eq!((pp.nodes.len(), pp.user_state.len()), (4, 673));

    let mut c = probe_core("probe", plain());
    let d = Recorder::default();
    // ruling: M4b-Q54 — the initiator merges with its own Join flag.
    c.merge_push_pull(&d, pp, true, 2 * S).unwrap();
    let mut seen: Vec<_> = c
        .members()
        .filter(|m| m.name != "probe")
        .map(|m| (m.name.clone(), m.addr, m.state, m.incarnation, m.vsn))
        .collect();
    seen.sort_by(|a, b| a.0.cmp(&b.0));
    let expected: Vec<_> = [
        ("client1", 11),
        ("client2", 12),
        ("client4", 14),
        ("server1", 10),
    ]
    .into_iter()
    .map(|(n, last)| {
        (
            n.to_owned(),
            at([10, 89, 246, last]),
            MemberState::Alive,
            1,
            VSN,
        )
    })
    .collect();
    assert_eq!(seen, expected);
    assert_eq!(d.merge_checks.lock().unwrap()[0].len(), 4);
    let merges = d.merges.lock().unwrap();
    assert_eq!((merges[0].0.len(), merges[0].1), (673, true));
}

// req: WIRE-002
#[test]
fn label_cases_match_the_unlabelled_consul_agent() {
    // gossip.md §8.2 step 1, §8.6 (plain- and enc-target-cases.txt): Consul has no label
    // setting, and its unlabelled agent dropped every labelled or malformed-label datagram and
    // closed every such stream without a reply; we do the same.
    let file = "plain-target-cases.txt";
    for title in [
        "labelled ping \"x\" to an agent without a label",
        "label header of length 0 (datagram)",
        "truncated label header (datagram)",
    ] {
        let (req, reply) = case(file, title);
        assert_eq!(reply, None, "{title}");
        assert_eq!(
            plain().open_packet(&req).unwrap_err(),
            PacketDrop::BadLabel,
            "{title}"
        );
    }
    for title in [
        "labelled stream \"x\" to an agent without a label",
        "label header of length 0 (stream)",
    ] {
        let (req, reply) = case(file, title);
        assert_eq!(reply, None, "{title}");
        let err = read(&plain(), &req).unwrap_err();
        assert!(matches!(err, StreamError::BadLabel), "{title}");
        assert!(!err.answered(), "{title}");
    }
    let (sealed, _) = case(
        "enc-target-cases.txt",
        "enc-ping: label \"x\" on a sealed ping (AAD \"x\"), agent has no label",
    );
    assert_eq!(
        keyed(true).open_packet(&sealed).unwrap_err(),
        PacketDrop::BadLabel
    );
    let (stream, _) = case(
        "enc-target-cases.txt",
        "enc-stream: label header \"x\" then sealed with AAD header+\"x\", agent has no label",
    );
    assert!(matches!(
        read(&keyed(true), &stream),
        Err(StreamError::BadLabel)
    ));
    // A node labelled "x" accepts what Consul refused: the label is the only difference (§8.5:
    // the label is the AAD of a sealed message).
    let x = |f: Framing| f.with_label(Label::new("x").unwrap());
    assert!(matches!(
        &msgs(&x(keyed(true)), &sealed)[..],
        [Msg::Ping(_)]
    ));
    let pp = read(&x(keyed(true)), &stream).unwrap();
    assert!(matches!(
        decode_stream_request(&pp, &Limits::default()).unwrap(),
        StreamRequest::PushPull(_)
    ));
    let (req, _) = case(file, "labelled ping \"x\" to an agent without a label");
    assert!(matches!(&msgs(&x(plain()), &req)[..], [Msg::Ping(_)]));

    // The controls without a label were answered.
    let (req, reply) = case(file, "control: unlabelled ping");
    assert!(reply.is_some());
    assert!(matches!(&msgs(&plain(), &req)[..], [Msg::Ping(p)] if p.node == "server1"));
    let (req, reply) = case(file, "control: unlabelled stream");
    let pp = decode_push_pull_reply(
        &read_reply(&plain(), &reply.unwrap()).unwrap(),
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(
        (pp.join, pp.nodes.len(), pp.user_state.len()),
        (false, 4, 673)
    );
    assert!(matches!(
        decode_stream_request(&read(&plain(), &req).unwrap(), &Limits::default()).unwrap(),
        StreamRequest::PushPull(_)
    ));
}

// ---- Fuzzing (ARC-6) ----

/// Every framing configuration: label or not, key or not, each verification flag, compression
/// or not.
static FRAMINGS: LazyLock<Vec<Framing>> = LazyLock::new(|| {
    let mut out = Vec::new();
    for label in [None, Some(Label::new("x").unwrap())] {
        for key in [false, true] {
            for verify_incoming in [false, true] {
                for verify_outgoing in [false, true] {
                    for compression in [false, true] {
                        let base = if key { keyed(verify_incoming) } else { plain() };
                        let f = base
                            .with_verify(verify_incoming, verify_outgoing)
                            .with_compression(compression);
                        out.push(match &label {
                            Some(l) => f.with_label(l.clone()),
                            None => f,
                        });
                    }
                }
            }
        }
    }
    out
});

/// An alive and an indirectPing whose `Node` is longer than one datagram (ruling M4b-Q62): a
/// compressed datagram carries them, and the relay ping and the probe of that member would not
/// fit the budget.
static LONG_NODE: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| {
    let node = "x".repeat(2000);
    let alive = Msg::Alive(Alive {
        incarnation: 1,
        node: node.clone(),
        addr: ip([10, 89, 246, 30]),
        port: PORT,
        meta: Vec::new(),
        vsn: VSN,
    });
    let relay = Msg::IndirectPing(IndirectPing {
        seq_no: 1,
        target: ip([10, 89, 246, 30]),
        port: PORT,
        node,
        nack: true,
        source_addr: Some(ip([10, 89, 246, 10])),
        source_port: Some(PORT),
        source_node: Some("req".into()),
    });
    vec![encode(&alive), encode(&relay)]
});

fn distinct(seeds: impl Iterator<Item = Vec<u8>>) -> Vec<Vec<u8>> {
    let mut v: Vec<_> = seeds.collect();
    v.sort();
    v.dedup();
    v
}

/// Every case request and reply of the `*-cases.txt` files.
fn case_bytes() -> Vec<Vec<u8>> {
    ["plain-target-cases.txt", "enc-target-cases.txt"]
        .into_iter()
        .flat_map(|file| {
            data(file)
                .lines()
                .filter_map(|l| {
                    let l = l.trim_start();
                    let hex = l
                        .strip_prefix("request")
                        .or_else(|| l.strip_prefix("reply"))?;
                    let hex = hex.trim();
                    hex.bytes()
                        .all(|b| b.is_ascii_hexdigit())
                        .then(|| unhex(hex))
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Every captured datagram, distinct.
static DATAGRAMS: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| {
    let udp = data("udp-frames.txt");
    let requests: Vec<_> = udp
        .lines()
        .filter_map(|l| l.split_once(" req ").map(|(_, hex)| unhex(hex)))
        .collect();
    distinct(
        ROWS.iter()
            .filter(|(dir, _)| dir == "rx" || dir == "tx")
            .map(|(_, raw)| raw.clone())
            .chain(requests)
            .chain(case_bytes())
            .chain(
                [
                    "ping-ack.hex",
                    "encrypted-ping-request.hex",
                    "encrypted-ping-ack.hex",
                    "encrypted-ping-ack.plain.hex",
                ]
                .map(fixture),
            )
            .chain(LONG_NODE.iter().cloned()),
    )
});

/// Every captured stream request and reply, distinct.
static STREAMS: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| {
    distinct(
        ROWS.iter()
            .filter(|(dir, _)| dir == "rx-stream")
            .map(|(_, raw)| raw.clone())
            .chain(case_bytes())
            .chain(
                [
                    "pushpull-request.hex",
                    "pushpull-response.hex",
                    "pushpull-response.plain.hex",
                    "pushpull-join-request.hex",
                    "pushpull-join-response.hex",
                    "pushpull-join-response.plain.hex",
                    "encrypted-pushpull-request.hex",
                    "encrypted-pushpull-response.hex",
                    "encrypted-pushpull-response.plain.hex",
                ]
                .map(fixture),
            ),
    )
});

/// One edit: at a position, set, insert, remove, or cut there.
type Edit = (Index, u8, u8);

fn mutate(seed: &[u8], edits: &[Edit]) -> Vec<u8> {
    let mut b = seed.to_vec();
    for (at, byte, op) in edits {
        let i = at.index(b.len() + 1);
        match op % 4 {
            0 if i < b.len() => b[i] = *byte,
            1 => b.insert(i, *byte),
            2 if i < b.len() => {
                b.remove(i);
            }
            3 => b.truncate(i),
            _ => {}
        }
    }
    b
}

fn edits() -> impl Strategy<Value = Vec<Edit>> {
    prop::collection::vec((any::<Index>(), any::<u8>(), any::<u8>()), 1..6)
}

/// Random bytes, or the same edits applied to every seed.
fn inputs(seeds: &'static [Vec<u8>]) -> impl Strategy<Value = Vec<Vec<u8>>> {
    prop_oneof![
        prop::collection::vec(any::<u8>(), 0..2048).prop_map(|b| vec![b]),
        edits().prop_map(move |e| seeds.iter().map(|s| mutate(s, &e)).collect()),
    ]
}

/// Feeds `bytes` to a core of "probe" framed by `f`, then runs its timers, and checks that
/// every datagram it sends fits the UDP budget (gossip.md §8.7, §11.2).
fn feed(f: &Framing, bytes: &[u8]) {
    let mut c = probe_core("probe", f.clone());
    let d = Recorder::default();
    c.handle_packet(&d, at([10, 89, 246, 10]), bytes, S);
    for now in [S, 2 * S, 5 * S] {
        c.handle_timeout(&d, now);
        for (_, sent) in packets(&mut c) {
            assert!(sent.len() <= f.limits.udp_budget, "{} bytes", sent.len());
        }
    }
}

/// Reads `bytes` as a stream request and as a reply framed by `f`, and decodes what reads.
async fn read_all(f: &Framing, bytes: &[u8]) {
    if let Ok(msg) = f.read_stream(&mut &bytes[..]).await {
        let _ = decode_stream_request(&msg, &f.limits);
    }
    if let Ok(msg) = f.read_stream_reply(&mut &bytes[..]).await {
        let _ = decode_push_pull_reply(&msg, &f.limits);
    }
}

/// The captured push/pull replies, unframed.
static PUSH_PULLS: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| {
    [
        "pushpull-response.plain.hex",
        "pushpull-join-response.plain.hex",
    ]
    .map(fixture)
    .to_vec()
});

/// Push/pulls whose entries name the local "probe" or a captured member, in any `State`, with
/// valid or random `Addr` and `Vsn`.
fn push_pulls() -> impl Strategy<Value = Vec<Vec<u8>>> {
    let entry = (
        prop::sample::select(vec!["probe", "client1", "server1", "x"]),
        prop_oneof![
            4 => Just(ip([10, 89, 246, 10])),
            1 => prop::collection::vec(any::<u8>(), 0..17)
        ],
        // Below `u32::MAX`, whose refute wraps to 0 (accepted risk, ruling M4b-Q33).
        0..u32::MAX,
        -1..5i64,
        prop_oneof![4 => Just(VSN), 1 => any::<[u8; 6]>().prop_map(Vsn)],
        any::<u16>(),
    )
        .prop_map(
            |(name, addr, incarnation, state, vsn, port)| PushNodeState {
                addr,
                incarnation,
                meta: Vec::new(),
                name: name.into(),
                port,
                state,
                vsn,
            },
        );
    (any::<bool>(), prop::collection::vec(entry, 0..8)).prop_map(|(join, nodes)| {
        vec![encode_push_pull(&PushPull {
            join,
            nodes,
            user_state: b"serf".to_vec(),
        })]
    })
}

/// Decodes `bytes` as a stream request and merges a push/pull into a fresh "probe": the local
/// member stays alive at no lower incarnation, and at most one member per entry is added.
fn merge_any(bytes: &[u8]) -> Result<(), TestCaseError> {
    let Ok(StreamRequest::PushPull(pp)) = decode_stream_request(bytes, &Limits::default()) else {
        return Ok(());
    };
    let mut c = probe_core("probe", plain());
    let before = c.local().incarnation;
    let (join, n) = (pp.join, pp.nodes.len());
    let _ = c.merge_push_pull(&Recorder::default(), pp, join, S);
    prop_assert_eq!(c.local().state, MemberState::Alive);
    prop_assert!(c.local().incarnation >= before);
    prop_assert!(c.members().count() <= 1 + n);
    Ok(())
}

// req: ARC-6
#[test]
fn a_long_node_sends_nothing_over_the_budget() {
    // ruling M4b-Q62, under every framing: compression lets the seed arrive in one datagram
    // and, without the checks, would hide an oversized reply from the budget.
    for f in FRAMINGS.iter() {
        for bytes in LONG_NODE.iter() {
            feed(f, bytes);
            feed(f, &f.seal_packet(bytes).unwrap());
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    // req: ARC-6
    #[test]
    fn arbitrary_packets_never_panic(inputs in inputs(&DATAGRAMS)) {
        prop_assert!(DATAGRAMS.len() >= 180);
        for f in FRAMINGS.iter() {
            for bytes in &inputs {
                feed(f, bytes);
                // Sealed for this framing, so the inner layers are reached too.
                feed(f, &f.seal_packet(bytes).unwrap());
            }
        }
    }

    // req: ARC-6
    #[test]
    fn arbitrary_push_pulls_merge_without_panic(
        inputs in prop_oneof![inputs(&PUSH_PULLS), push_pulls()]
    ) {
        for bytes in &inputs {
            merge_any(bytes)?;
        }
    }

    // req: ARC-6
    #[test]
    fn arbitrary_stream_requests_never_panic(inputs in inputs(&STREAMS)) {
        prop_assert!(STREAMS.len() >= 40);
        block_on(async {
            for f in FRAMINGS.iter() {
                for bytes in &inputs {
                    read_all(f, bytes).await;
                    read_all(f, &f.seal_stream(bytes).unwrap()).await;
                }
            }
        });
    }
}

// req: ARC-6
#[test]
fn readme_lists_the_sha256_of_every_copied_file() {
    // The README names the unsu source of each file by path and sha256, so it cannot drift
    // from the files here.
    let dir = format!("{}/tests/data/consul-2.1.1", env!("CARGO_MANIFEST_DIR"));
    let listed: Vec<(String, String)> = data("README.md")
        .lines()
        .filter_map(|l| {
            let (hash, file) = l.split_once("  ")?;
            (hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
                .then(|| (hash.to_owned(), file.to_owned()))
        })
        .collect();
    let mut files: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|f| f != "README.md")
        .collect();
    files.sort();
    let mut names: Vec<String> = listed.iter().map(|(_, f)| f.clone()).collect();
    names.sort();
    assert_eq!(names, files);
    for (hash, file) in listed {
        let bytes = std::fs::read(format!("{dir}/{file}")).unwrap();
        let sum = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes);
        let hex = sum.as_ref().iter().fold(String::new(), |mut h, b| {
            use std::fmt::Write;
            write!(h, "{b:02x}").unwrap();
            h
        });
        assert_eq!(hex, hash, "{file}");
    }
}
