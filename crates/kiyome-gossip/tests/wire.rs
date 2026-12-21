//! The memberlist wire messages against the Consul 2.1.1 captures (unsu `docs/protocol/gossip.md`
//! §8.1, §10.10, §15.3; `tests/data/consul-2.1.1/README.md`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only crate

use kiyome_codec::Options;
use kiyome_gossip::internals::wire::{
    self, Ack, Msg, Ping, PushNodeState, PushPullHeader, Vsn, WireError, decode, encode,
};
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

fn budget(input: &[u8]) -> Options {
    let mut opts = Options::default();
    opts.max_elements = Some(input.len() as u64);
    opts
}

// req: WIRE-002
#[test]
fn decodes_the_captured_ping() {
    let bytes = udp_request("bare");
    let Msg::Ping(ping) = decode(&bytes).unwrap() else {
        panic!("not a ping")
    };
    assert_eq!(
        ping,
        Ping {
            seq_no: 1,
            node: "gobs2".into(),
            source_addr: Some(vec![10, 89, 242, 20]),
            source_port: Some(7777),
            source_node: Some("probe".into()),
        }
    );
    // This request was built by the Python probe (probe-udp-frames.py), so its key order is
    // not evidence of the wire order: it put `SeqNo` first. Go writes the keys in alphabetical
    // order (gossip.md §8.1, and the Consul-written ack and push/pull below), so the
    // re-encoding is the same pairs in that order.
    let alphabetical = unhex(concat!(
        "0085",
        "a44e6f6465a5676f627332",             // Node "gobs2"
        "a55365714e6f01",                     // SeqNo 1
        "aa536f7572636541646472a40a59f214",   // SourceAddr 10.89.242.20
        "aa536f757263654e6f6465a570726f6265", // SourceNode "probe"
        "aa536f75726365506f7274cd1e61",       // SourcePort 7777
    ));
    assert_eq!(bytes.len(), alphabetical.len());
    assert_eq!(encode(&Msg::Ping(ping)), alphabetical);
}

// req: WIRE-002
#[test]
fn decodes_the_captured_ack() {
    let bytes = fixture("ping-ack.hex");
    let msg = decode(&bytes).unwrap();
    let Msg::Ack(Ack { seq_no, payload }) = &msg else {
        panic!("not an ack")
    };
    assert_eq!(*seq_no, 42);
    // gossip.md §15.3: version byte 1, then the coordinate map, 130 bytes in all.
    assert_eq!(payload.len(), 130);
    assert_eq!(payload[0], 0x01);
    assert_eq!(encode(&msg), bytes);
}

// req: WIRE-002
#[test]
fn decodes_the_captured_push_pull_header_and_nodes() {
    let bytes = fixture("pushpull-response.plain.hex");
    assert_eq!(bytes[0], wire::PUSH_PULL);
    let mut rest = &bytes[1..];
    let (header, used) =
        kiyome_codec::from_slice_partial_with::<PushPullHeader>(rest, budget(rest)).unwrap();
    assert_eq!(kiyome_codec::to_vec(&header).unwrap(), rest[..used]);
    rest = &rest[used..];
    // gossip.md §10.10 (obs): three nodes and 656 bytes of user state.
    assert_eq!(
        header,
        PushPullHeader {
            join: false,
            nodes: 3,
            user_state_len: 656
        }
    );
    for _ in 0..header.nodes {
        let (node, used) =
            kiyome_codec::from_slice_partial_with::<PushNodeState>(rest, budget(rest)).unwrap();
        assert_eq!(node.state, 0);
        assert_eq!(node.incarnation, 1);
        // gossip.md §8.1: every Consul 2.1.1 member.
        assert_eq!(node.vsn, Vsn([1, 5, 2, 2, 5, 4]));
        assert_eq!(kiyome_codec::to_vec(&node).unwrap(), rest[..used]);
        rest = &rest[used..];
    }
    assert_eq!(rest.len(), 656);
}

// req: WIRE-002
#[test]
fn go_int_fields_use_signed_forms() {
    // gossip.md §8.1: Go `int` 656 is `d1 02 90`, the u16 port 8301 is `cd 20 6d`.
    let header = PushPullHeader {
        join: false,
        nodes: 3,
        user_state_len: 656,
    };
    let bytes = kiyome_codec::to_vec(&header).unwrap();
    assert!(bytes.ends_with(&[0xd1, 0x02, 0x90]));
    let node = PushNodeState {
        addr: vec![10, 89, 242, 13],
        incarnation: 1,
        meta: vec![],
        name: "n".into(),
        port: 8301,
        state: 0,
        vsn: Vsn([1, 5, 2, 2, 5, 4]),
    };
    let bytes = kiyome_codec::to_vec(&node).unwrap();
    assert!(bytes.windows(3).any(|w| w == [0xcd, 0x20, 0x6d]));
}

// req: WIRE-002
#[test]
fn omitempty_fields_are_absent() {
    let ping = Msg::Ping(Ping {
        seq_no: 1,
        node: "a".into(),
        source_addr: None,
        source_port: None,
        source_node: None,
    });
    let bytes = encode(&ping);
    assert_eq!(bytes[..2], [wire::PING, 0x82]);
    assert_eq!(decode(&bytes).unwrap(), ping);
}

// req: WIRE-002
#[test]
fn invalid_vsn_is_detected() {
    // gossip.md §10.6 alive: a protocol min or max of 0, or min above max.
    assert!(Vsn([1, 5, 2, 2, 5, 4]).valid());
    assert!(!Vsn([0, 5, 2, 2, 5, 4]).valid());
    assert!(!Vsn([1, 0, 2, 2, 5, 4]).valid());
    assert!(!Vsn([3, 2, 2, 2, 5, 4]).valid());
}

// req: WIRE-002
#[test]
fn every_message_round_trips() {
    let msgs = [
        Msg::IndirectPing(wire::IndirectPing {
            seq_no: u32::MAX,
            target: vec![10, 0, 0, 1],
            port: 8000,
            node: "t".into(),
            nack: true,
            source_addr: Some(vec![10, 0, 0, 2]),
            source_port: Some(9000),
            source_node: Some("s".into()),
        }),
        Msg::Nack(wire::Nack { seq_no: 7 }),
        Msg::Suspect(wire::Suspect {
            incarnation: 3,
            node: "a".into(),
            from: "b".into(),
        }),
        Msg::Alive(wire::Alive {
            incarnation: 1,
            node: "a".into(),
            addr: vec![0; 16],
            port: 0,
            meta: vec![0xff, 1, 2],
            vsn: Vsn([1, 5, 2, 2, 5, 4]),
        }),
        Msg::Dead(wire::Dead {
            incarnation: 2,
            node: "a".into(),
            from: "a".into(),
        }),
        Msg::User(vec![1, 2, 3]),
        Msg::User(vec![]),
        Msg::Err(wire::ErrResp {
            error: "boom".into(),
        }),
    ];
    for msg in msgs {
        assert_eq!(decode(&encode(&msg)).unwrap(), msg, "{msg:?}");
    }
    // Bodies that are not a `Msg` but share the encoding (gossip.md §8.1, §8.4, §8.6).
    let compress = wire::Compress {
        algo: 0,
        buf: vec![1, 2],
    };
    let bytes = kiyome_codec::to_vec(&compress).unwrap();
    assert_eq!(
        kiyome_codec::from_slice::<wire::Compress>(&bytes).unwrap(),
        compress
    );
    let header = wire::UserMsgHeader { user_msg_len: 656 };
    let bytes = kiyome_codec::to_vec(&header).unwrap();
    assert_eq!(bytes, unhex("81aa557365724d73674c656ed10290"));
}

// req: WIRE-002
#[test]
fn bad_type_and_body_are_errors() {
    assert!(matches!(decode(&[]), Err(WireError::Empty)));
    // gossip.md §8.1: compound (7) is framing, 200 is no type.
    assert!(matches!(
        decode(&[wire::COMPOUND, 0]),
        Err(WireError::UnknownType(7))
    ));
    assert!(matches!(decode(&[200]), Err(WireError::UnknownType(200))));
    assert!(matches!(decode(&[wire::PING]), Err(WireError::Decode(_))));
}

/// Builds `[type]` and a msgpack map from already-encoded `(key, value)` pairs.
fn msg(kind: u8, pairs: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = vec![kind, 0x80 | u8::try_from(pairs.len()).unwrap()];
    for (key, value) in pairs {
        out.push(0xa0 | u8::try_from(key.len()).unwrap());
        out.extend_from_slice(key.as_bytes());
        out.extend_from_slice(value);
    }
    out
}

// req: WIRE-002
#[test]
fn decode_is_lenient_where_it_costs_no_safety() {
    // ruling M4b-Q18: bytes after a complete body are ignored.
    let mut bytes = encode(&Msg::Nack(wire::Nack { seq_no: 7 }));
    bytes.extend_from_slice(&[0xc0, 0xff, 0x01]);
    assert_eq!(decode(&bytes).unwrap(), Msg::Nack(wire::Nack { seq_no: 7 }));

    // ruling M4b-Q19: a missing field is zero.
    let Msg::Dead(dead) = decode(&msg(wire::DEAD, &[("Node", b"\xa1a")])).unwrap() else {
        panic!("not dead")
    };
    assert_eq!((dead.node.as_str(), dead.incarnation), ("a", 0));
    assert_eq!(dead.from, "");

    // ruling M4b-Q21: nil byte fields are empty (here `Meta`, which §8.8 saw accepted).
    let nil: &[u8] = &[0xc0];
    let raw = |b: &[u8]| [&[0xa0 | u8::try_from(b.len()).unwrap()][..], b].concat();
    let (addr, vsn) = (raw(&[10, 0, 0, 1]), raw(&[1, 5, 2, 2, 5, 4]));
    let Msg::Alive(alive) = decode(&msg(
        wire::ALIVE,
        &[("Addr", &addr), ("Meta", nil), ("Vsn", &vsn)],
    ))
    .unwrap() else {
        panic!("not alive")
    };
    assert_eq!(alive.meta, b"");
    assert_eq!(
        decode(&msg(
            wire::ACK_RESP,
            &[("Payload", nil), ("SeqNo", &[0x01])]
        ))
        .unwrap(),
        Msg::Ack(Ack {
            seq_no: 1,
            payload: vec![]
        })
    );
}

// req: WIRE-002
#[test]
fn alive_with_a_short_vsn_or_a_bad_addr_is_a_typed_error() {
    let raw = |b: &[u8]| [&[0xa0 | u8::try_from(b.len()).unwrap()][..], b].concat();
    let nil: &[u8] = &[0xc0];
    let ip4 = raw(&[10, 0, 0, 1]);
    let alive =
        |addr: &[u8], vsn: &[u8]| decode(&msg(wire::ALIVE, &[("Addr", addr), ("Vsn", vsn)]));

    // gossip.md §8.8, ruling M4b-Q20 (revised): a Vsn under six bytes drops the alive.
    for short in [&[1u8, 5, 2, 2, 5][..], &[1, 5, 2], &[]] {
        assert_eq!(
            alive(&ip4, &raw(short)),
            Err(WireError::ShortVsn(short.len()))
        );
    }
    assert_eq!(alive(&ip4, nil), Err(WireError::ShortVsn(0)));
    // A missing Vsn is empty (M4b-Q19), so it is short too.
    assert_eq!(
        decode(&msg(wire::ALIVE, &[("Addr", &ip4)])),
        Err(WireError::ShortVsn(0))
    );
    // gossip.md §8.8: seven bytes are accepted; bytes past six are ignored.
    let Msg::Alive(a) = alive(&ip4, &raw(&[1, 5, 2, 2, 5, 4, 9])).unwrap() else {
        panic!("not alive")
    };
    assert_eq!(a.vsn, Vsn([1, 5, 2, 2, 5, 4]));

    // gossip.md §8.8, ruling M4b-Q22: Addr is 4 or 16 bytes; nil (empty) and 5 drop it.
    let vsn = raw(&[1, 5, 2, 2, 5, 4]);
    assert_eq!(alive(nil, &vsn), Err(WireError::AddrLength(0)));
    assert_eq!(
        alive(&raw(&[1, 2, 3, 4, 5]), &vsn),
        Err(WireError::AddrLength(5))
    );
    assert!(alive(&raw(&[0; 16]), &vsn).is_ok());
}

/// A virtual memory figure of this process from `/proc/self/status` (Linux), in kB.
#[cfg(target_os = "linux")]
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

// req: ARC-6
#[test]
fn decode_budget_bounds_a_huge_array_header() {
    // An ackResp whose `Payload` is an array32 header of 2^31 elements, then 10 bytes.
    let mut bytes = vec![wire::ACK_RESP, 0x82, 0xa7];
    bytes.extend_from_slice(b"Payload");
    bytes.extend_from_slice(&[0xdd, 0x80, 0x00, 0x00, 0x00]);
    bytes.extend_from_slice(&[0; 10]);
    #[cfg(target_os = "linux")]
    let before = vm_kb("VmPeak:");
    assert!(matches!(decode(&bytes), Err(WireError::Decode(_))));
    // Nothing near the 2 GiB the header claims was reserved, even virtually. The 1 GiB margin
    // leaves room for harness threads and allocator arenas, so the check does not flake.
    #[cfg(target_os = "linux")]
    assert!(vm_kb("VmPeak:") < before + 1024 * 1024);

    // The budget is the input length: an ignored field of 64 empty maps costs two units a
    // byte and stops the decode.
    let mut bytes = encode(&Msg::Nack(wire::Nack { seq_no: 1 }));
    bytes[1] = 0x82;
    bytes.extend_from_slice(&[0xa1, b'X', 0xdc, 0x00, 0x40]);
    bytes.extend_from_slice(&[0x80; 64]);
    assert!(matches!(
        decode(&bytes),
        Err(WireError::Decode(kiyome_codec::Error::Budget { .. }))
    ));
}

// req: ARC-6
#[test]
fn densest_valid_alive_fits_the_len_budget() {
    // Every byte field as a msgpack array of fixints, the densest form the decoder accepts,
    // and an empty `Meta`: still at most one unit per byte, so the `len` budget passes it.
    use kiyome_codec::Value;
    let bytes_of = |b: &[u8]| Value::Array(b.iter().map(|&x| Value::Uint(x.into())).collect());
    let body = kiyome_codec::to_vec(&Value::Map(vec![
        (Value::str("Addr"), bytes_of(&[10, 0, 0, 1])),
        (Value::str("Incarnation"), Value::Uint(1)),
        (Value::str("Meta"), bytes_of(&[])),
        (Value::str("Node"), Value::str("n")),
        (Value::str("Port"), Value::Uint(7)),
        (Value::str("Vsn"), bytes_of(&[1, 5, 2, 2, 5, 4])),
    ]))
    .unwrap();
    let mut b = kiyome_codec::Budget::new(u64::MAX);
    kiyome_codec::from_slice_partial_budget::<Value>(&body, &mut b).unwrap();
    assert!(u64::MAX - b.remaining() <= body.len() as u64);
    let Msg::Alive(alive) = decode(&[&[wire::ALIVE][..], &body].concat()).unwrap() else {
        panic!("not an alive")
    };
    assert_eq!((alive.addr, alive.meta), (vec![10, 0, 0, 1], vec![]));
    assert_eq!(alive.vsn, Vsn([1, 5, 2, 2, 5, 4]));
}

proptest! {
    // req: ARC-6
    #[test]
    fn arbitrary_bytes_never_panic_in_decode(
        kind in 0u8..16,
        body in proptest::collection::vec(any::<u8>(), 0..256),
    ) {
        let _ = decode(&body);
        let mut msg = vec![kind];
        msg.extend_from_slice(&body);
        let _ = decode(&msg);
    }
}
