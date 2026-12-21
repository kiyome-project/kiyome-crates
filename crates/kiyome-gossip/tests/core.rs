//! The sans-I/O memberlist core: probe, indirect probe, gossip and piggyback (unsu
//! `docs/protocol/gossip.md` §8.2, §10.2–§10.5, §10.9, §10.10, §11.2).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only crate

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use kiyome_core::Rng;
use kiyome_gossip::Limits;
use kiyome_gossip::frame::compound;
use kiyome_gossip::frame::{Framing, Label};
use kiyome_gossip::keyring::{Keyring, SecretKey};
use kiyome_gossip::memberlist::{ConfigError, Core, MemberlistConfig, PushPull, Transmit};
use kiyome_gossip::members::MemberState;
use kiyome_gossip::wire::{
    Ack, Dead, IndirectPing, Msg, Ping, PushNodeState, Suspect, Vsn, encode,
};
use kiyome_testkit::SeededRng;
use support::{MS, Pool, S, VSN, addr, alive_msg, ip_bytes, plain, test_lan};

fn ping_to(name: &str, seq_no: u32) -> Msg {
    Msg::Ping(Ping {
        seq_no,
        node: name.into(),
        ..Ping::default()
    })
}

/// Pings sent by node `from`: `(at, to, ping)`.
fn pings(p: &Pool, from: usize) -> Vec<(Duration, SocketAddr, Ping)> {
    p.packets()
        .into_iter()
        .filter(|(_, f, ..)| *f == from)
        .flat_map(|(at, _, to, ms)| {
            ms.into_iter().filter_map(move |m| match m {
                Msg::Ping(p) => Some((at, to, p)),
                _ => None,
            })
        })
        .collect()
}

fn vsn_max(max: u8) -> Vsn {
    Vsn([1, max, 2, 2, 5, 4])
}

/// Steps the pool until `done` holds, at most until `limit`.
fn step_until(p: &mut Pool, limit: Duration, mut done: impl FnMut(&Pool) -> bool) {
    while !done(p) {
        assert!(p.step(limit), "condition not reached by {limit:?}");
    }
}

// req: WIRE-002
#[test]
fn config_checks_meta_length_and_vsn() {
    let new = |meta: usize, vsn| {
        MemberlistConfig::new("a".into(), addr(1), test_lan(), plain(), vsn, vec![0; meta])
    };
    assert!(new(512, VSN).is_ok()); // gossip.md §8.7: 512 bytes
    assert_eq!(
        new(513, VSN).unwrap_err(),
        ConfigError::MetaTooLong { len: 513, max: 512 }
    );
    // gossip.md §10.6: protocol min or max 0, or min above max
    assert_eq!(
        new(0, Vsn([3, 2, 2, 2, 5, 4])).unwrap_err(),
        ConfigError::BadVsn
    );
    assert_eq!(
        new(0, Vsn([0, 5, 2, 2, 5, 4])).unwrap_err(),
        ConfigError::BadVsn
    );
    let mut t = test_lan();
    t.probe_interval = Duration::ZERO;
    let zero = MemberlistConfig::new("a".into(), addr(1), t, plain(), VSN, Vec::new());
    assert_eq!(zero.unwrap_err(), ConfigError::ZeroInterval);
    // A zero stream limit would refuse every stream of its kind.
    for (name, set) in [
        (
            "stream_decodes",
            (|l: &mut Limits| l.stream_decodes = 0) as fn(&mut Limits),
        ),
        ("max_inbound_streams", |l: &mut Limits| {
            l.max_inbound_streams = 0;
        }),
        ("push_pulls", |l: &mut Limits| l.push_pulls = 0),
    ] {
        let mut f = plain();
        set(&mut f.limits);
        let r = MemberlistConfig::new("a".into(), addr(1), test_lan(), f, VSN, Vec::new());
        assert_eq!(r.unwrap_err(), ConfigError::ZeroLimit(name));
    }
    // ruling M4b-Q60: a zero grace fails a body before its first byte while a rate is set; with
    // the rate check off (0) no grace is needed.
    let mut f = plain();
    f.limits.stream_body_grace = Duration::ZERO;
    let r = MemberlistConfig::new("a".into(), addr(1), test_lan(), f.clone(), VSN, Vec::new());
    assert_eq!(r.unwrap_err(), ConfigError::ZeroLimit("stream_body_grace"));
    f.limits.stream_body_rate = 0;
    assert!(MemberlistConfig::new("a".into(), addr(1), test_lan(), f, VSN, Vec::new()).is_ok());
}

// req: WIRE-002, ARC-2
#[test]
fn core_starts_at_incarnation_1_and_queues_its_alive() {
    // gossip.md §9.1 first incarnation 1, §10.1 announces itself.
    let mut p = Pool::new(2, 1);
    assert_eq!(p.nodes[0].core.local().incarnation, 1);
    assert_eq!(p.nodes[0].core.local().state, MemberState::Alive);
    p.join_all();
    p.run_for(S);
    let own_alive = p.packets().into_iter().any(|(_, from, _, ms)| {
        from == 0
            && ms
                .iter()
                .any(|m| matches!(m, Msg::Alive(a) if a.node == "n0" && a.incarnation == 1))
    });
    assert!(own_alive);
}

// req: WIRE-002
#[test]
fn ping_is_answered_with_the_delegate_payload() {
    let mut p = Pool::new(1, 1);
    p.nodes[0].d.payload = b"coord".to_vec();
    p.send(0, addr(9), &ping_to("n0", 9));
    p.flush();
    let acks: Vec<_> = p
        .packets()
        .into_iter()
        .flat_map(|(_, _, to, ms)| ms.into_iter().map(move |m| (to, m)))
        .filter(|(_, m)| matches!(m, Msg::Ack(_)))
        .collect();
    assert_eq!(
        acks,
        vec![(
            addr(9),
            Msg::Ack(Ack {
                seq_no: 9,
                payload: b"coord".to_vec()
            })
        )]
    );
}

// req: WIRE-002
#[test]
fn ping_for_another_name_is_dropped() {
    // gossip.md §8.2 obs, §10.3: a non-empty Node that is not ours is dropped.
    let mut p = Pool::new(1, 1);
    p.send(0, addr(9), &ping_to("other", 1));
    p.flush();
    assert_eq!(p.packets().len(), 0);
    // An empty Node is answered (§8.8 obs: ping with no Node acked).
    p.send(0, addr(9), &ping_to("", 2));
    p.flush();
    assert_eq!(p.packets().len(), 1);
}

// req: WIRE-002
#[test]
fn ack_goes_to_source_addr_when_present() {
    // gossip.md §8.3: SourceAddr:SourcePort when both are present, else the datagram source.
    let mut p = Pool::new(1, 1);
    let with_source = Msg::Ping(Ping {
        seq_no: 1,
        node: "n0".into(),
        source_addr: Some(ip_bytes(addr(50))),
        source_port: Some(PORT_B),
        source_node: Some("x".into()),
    });
    p.send(0, addr(9), &with_source);
    let only_port = Msg::Ping(Ping {
        seq_no: 2,
        node: "n0".into(),
        source_port: Some(PORT_B),
        ..Ping::default()
    });
    p.send(0, addr(9), &only_port);
    p.flush();
    let to: Vec<SocketAddr> = p.packets().into_iter().map(|(_, _, to, _)| to).collect();
    assert_eq!(to, vec![SocketAddr::new(addr(50).ip(), PORT_B), addr(9)]);
}

const PORT_B: u16 = 7050;

// req: WIRE-002, ARC-7
#[test]
fn seq_nos_are_random_and_reproducible() {
    // gossip.md §10.3 step 2; ruling M4b-Q35 (revised): every SeqNo is drawn from the injected
    // Rng, so one ping does not reveal the next.
    let seqs = |seed| {
        let mut p = Pool::new(1, seed);
        p.introduce(0, "b", addr(2), VSN, true);
        p.introduce(0, "c", addr(3), VSN, true);
        p.run_for(5 * S);
        pings(&p, 0)
            .into_iter()
            .map(|(.., p)| p.seq_no)
            .collect::<Vec<u32>>()
    };
    let a = seqs(3);
    assert!(a.len() >= 4, "{a:?}");
    assert!(a.windows(2).any(|w| w[1] != w[0].wrapping_add(1)), "{a:?}");
    assert_eq!(a.iter().collect::<BTreeSet<_>>().len(), a.len(), "{a:?}");
    assert_eq!(seqs(3), a, "same seed, same numbers");
    assert_ne!(seqs(4), a, "another seed, other numbers");
}

/// Returns the same value on every call.
#[derive(Debug)]
struct ConstRng;

impl kiyome_core::Rng for ConstRng {
    fn next_u64(&self) -> u64 {
        0x1234_5678_9abc_def0
    }
}

// req: WIRE-002, ARC-7
#[test]
fn seq_no_skips_outstanding_values() {
    // ruling M4b-Q35: a draw that equals an outstanding SeqNo is skipped.
    let d = support::Recorder::default();
    let mut core = Core::new(
        support::config("n0", addr(1), plain()),
        Arc::new(ConstRng),
        S,
    )
    .unwrap();
    for seq in [1, 2] {
        let bytes = support::packet(&plain(), &indirect(seq, addr(6), addr(9)));
        core.handle_packet(&d, addr(9), &bytes, S);
    }
    let relay_seqs: Vec<u32> = std::iter::from_fn(|| core.poll_transmit())
        .filter_map(|t| match t {
            Transmit::Packet { to, bytes } if to == addr(6) => Some(bytes),
            _ => None,
        })
        .flat_map(|b| support::leaves(&plain(), &b))
        .filter_map(|m| match m {
            Msg::Ping(p) => Some(p.seq_no),
            _ => None,
        })
        .collect();
    assert_eq!(relay_seqs.len(), 2);
    assert_ne!(
        relay_seqs[0], relay_seqs[1],
        "the second draw skipped the first"
    );
}

// req: WIRE-002
#[test]
fn probe_round_robin_skips_self_dead_and_left() {
    // gossip.md §10.2: one member per tick, a pass skips self, dead and left.
    let mut p = Pool::new(1, 4);
    for (name, i) in [("b", 2), ("c", 3), ("d", 4), ("e", 5)] {
        p.introduce(0, name, addr(i), VSN, true);
    }
    let dead = |node: &str, from: &str| {
        Msg::Dead(Dead {
            incarnation: 1,
            node: node.into(),
            from: from.into(),
        })
    };
    p.send(0, addr(9), &dead("c", "x"));
    p.send(0, addr(4), &dead("d", "d")); // left
    p.run_for(4 * S + 999 * MS);
    let targets: Vec<String> = pings(&p, 0).into_iter().map(|(.., p)| p.node).collect();
    assert!(targets.len() >= 4, "{targets:?}");
    let pass = |s: &[String]| s.iter().cloned().collect::<BTreeSet<_>>();
    let be = BTreeSet::from(["b".to_owned(), "e".to_owned()]);
    assert_eq!(pass(&targets[0..2]), be);
    assert_eq!(pass(&targets[2..4]), be);
}

// req: WIRE-002
#[test]
fn missing_ack_triggers_indirect_probe_through_3_peers() {
    // gossip.md §10.3 step 5, §9.1 indirect probe peers 3.
    let mut p = Pool::new(1, 5);
    p.introduce(0, "p1", addr(2), vsn_max(5), true);
    p.introduce(0, "p2", addr(3), vsn_max(4), true);
    p.introduce(0, "p3", addr(4), vsn_max(3), true);
    p.introduce(0, "t", addr(5), VSN, false);
    p.run_for(10 * S);
    let (sent, _, ping) = pings(&p, 0)
        .into_iter()
        .find(|(_, to, _)| *to == addr(5))
        .unwrap();
    let indirect: BTreeMap<SocketAddr, (Duration, IndirectPing)> = p
        .packets()
        .into_iter()
        .flat_map(|(at, _, to, ms)| {
            ms.into_iter().filter_map(move |m| match m {
                Msg::IndirectPing(ip) => Some((to, (at, ip))),
                _ => None,
            })
        })
        .filter(|(_, (_, ip))| ip.seq_no == ping.seq_no)
        .collect();
    assert_eq!(indirect.len(), 3);
    for (to, nack) in [(addr(2), true), (addr(3), true), (addr(4), false)] {
        let (at, ip) = &indirect[&to];
        assert_eq!(*at, sent + 500 * MS); // §9.1 probe timeout, LAN
        assert_eq!(ip.target, ip_bytes(addr(5)));
        assert_eq!((ip.port, ip.node.as_str()), (addr(5).port(), "t"));
        assert_eq!(ip.nack, nack, "Nack = peer protocol max >= 4");
        assert_eq!(ip.source_addr, Some(ip_bytes(addr(1))));
        assert_eq!(ip.source_port, Some(addr(1).port()));
        assert_eq!(ip.source_node.as_deref(), Some("n0"));
    }
}

// req: WIRE-002
#[test]
fn relay_acks_with_requester_seq_and_nacks_after_its_probe_timeout() {
    // gossip.md §10.3 relay side.
    let mut p = Pool::new(1, 6);
    p.fakes.insert(addr(5));
    let req = |seq_no, target: SocketAddr| {
        Msg::IndirectPing(IndirectPing {
            seq_no,
            target: ip_bytes(target),
            port: target.port(),
            node: "t".into(),
            nack: true,
            source_addr: Some(ip_bytes(addr(9))),
            source_port: Some(addr(9).port()),
            source_node: Some("req".into()),
        })
    };
    p.send(0, addr(8), &req(77, addr(5)));
    p.flush();
    let start = p.now();
    p.send(0, addr(8), &req(78, addr(6))); // silent target
    p.run_for(2 * S);
    let sent = p.packets();
    let relay_ping = sent
        .iter()
        .find_map(|(_, _, to, ms)| match ms.first() {
            Some(Msg::Ping(p)) if *to == addr(5) => Some(p.clone()),
            _ => None,
        })
        .unwrap();
    assert_ne!(relay_ping.seq_no, 77, "a fresh SeqNo");
    assert_eq!(relay_ping.node, "t");
    assert_eq!(relay_ping.source_node.as_deref(), Some("n0"));
    let to_req: Vec<(Duration, Msg)> = sent
        .into_iter()
        .filter(|(_, _, to, _)| *to == addr(9))
        .flat_map(|(at, _, _, ms)| ms.into_iter().map(move |m| (at, m)))
        .filter(|(_, m)| matches!(m, Msg::Ack(_) | Msg::Nack(_)))
        .collect();
    assert_eq!(
        to_req,
        vec![
            (
                start,
                Msg::Ack(Ack {
                    seq_no: 77,
                    payload: Vec::new()
                })
            ),
            (
                start + 500 * MS, // §9.1 probe timeout, LAN
                Msg::Nack(kiyome_gossip::wire::Nack { seq_no: 78 })
            ),
        ]
    );
}

fn stream_pings(p: &Pool) -> Vec<(Duration, Transmit)> {
    p.log
        .iter()
        .filter(|s| matches!(s.t, Transmit::StreamPing { .. }))
        .map(|s| (s.at, s.t.clone()))
        .collect()
}

// req: WIRE-002
#[test]
fn tcp_fallback_is_requested_for_protocol_3_and_up() {
    // gossip.md §10.3 step 5: TCP pings on and the target's protocol max >= 3.
    for (max, fallback, expected) in [(3, true, true), (2, true, false), (5, false, false)] {
        let mut p = Pool::with(1, 7, &plain(), |c| c.timings.tcp_fallback_ping = fallback);
        p.introduce(0, "t", addr(5), vsn_max(max), false);
        p.run_for(2 * S);
        let (sent, _, ping) = pings(&p, 0)[0].clone();
        let sp = stream_pings(&p);
        if expected {
            assert_eq!(
                sp[0],
                (
                    sent + 500 * MS,
                    Transmit::StreamPing {
                        to: addr(5),
                        probe: ping.seq_no,
                        deadline: sent + S, // probe interval x (score 0 + 1)
                    }
                )
            );
        } else {
            assert!(sp.is_empty(), "max {max} fallback {fallback}");
        }
    }
}

// req: WIRE-002
#[test]
fn stream_ping_success_saves_the_probe() {
    // gossip.md §10.3 step 6.
    for ok in [true, false] {
        let mut p = Pool::new(1, 8);
        p.introduce(0, "t", addr(5), vsn_max(3), false);
        step_until(&mut p, 5 * S, |p| !stream_pings(p).is_empty());
        let Transmit::StreamPing {
            probe, deadline, ..
        } = stream_pings(&p)[0].1
        else {
            unreachable!()
        };
        let now = p.now();
        p.nodes[0].core.stream_ping_done(probe, ok, now);
        p.run_until(deadline);
        let want = if ok {
            MemberState::Alive
        } else {
            MemberState::Suspect
        };
        assert_eq!(p.state(0, "t"), Some(want));
        assert_eq!(p.nodes[0].core.awareness_score(), u32::from(!ok));
    }
}

// req: WIRE-002
#[test]
fn failed_probe_raises_awareness_by_missing_nacks() {
    // gossip.md §10.4: +1 per missing nack, or +1 if no nack was expected.
    for (max, want) in [(5, 3), (3, 1)] {
        let mut p = Pool::new(1, 9);
        for i in 2..=4 {
            p.introduce(0, &format!("p{i}"), addr(i), vsn_max(max), true);
        }
        p.introduce(0, "t", addr(5), VSN, false);
        step_until(&mut p, 20 * S, |p| {
            p.state(0, "t") == Some(MemberState::Suspect)
        });
        assert_eq!(p.nodes[0].core.awareness_score(), want, "peer max {max}");
    }
}

// req: WIRE-002
#[test]
fn awareness_scales_the_probe_deadline() {
    // gossip.md §10.3 step 1, §10.4: deadline = probe interval x (score + 1). The silent target
    // fails each probe with no nack expected, so the score is 0, 1, 2 at the first three.
    let mut p = Pool::new(1, 9);
    p.introduce(0, "t", addr(5), vsn_max(3), false);
    p.run_for(10 * S);
    let waits: Vec<Duration> = stream_pings(&p)
        .into_iter()
        .map(|(at, t)| match t {
            // The stream ping goes out at the end of the 500 ms direct stage (§9.1).
            Transmit::StreamPing { deadline, .. } => {
                deadline.saturating_sub(at.saturating_sub(500 * MS))
            }
            _ => unreachable!(),
        })
        .collect();
    assert_eq!(waits[..3], [S, 2 * S, 3 * S]);
}

// req: WIRE-002
#[test]
fn probe_tick_during_a_probe_starts_no_second_probe() {
    // ruling M4b-Q39: the second probe (score 1) runs 2 s, so the tick 1 s into it is skipped.
    let mut p = Pool::new(1, 9);
    p.introduce(0, "t", addr(5), VSN, false);
    p.run_for(10 * S);
    let at: Vec<Duration> = pings(&p, 0).into_iter().map(|(at, ..)| at).collect();
    assert_eq!(
        [at[1].saturating_sub(at[0]), at[2].saturating_sub(at[1])],
        [S, 2 * S]
    );
}

// req: WIRE-002
#[test]
fn missed_ticks_are_skipped() {
    // ruling M4b-Q40: a late call runs each tick once and schedules the next after `now`, so a
    // shell that calls again while the deadline is due sends one round, not a burst.
    let mut p = Pool::new(2, 25);
    p.join_all();
    p.flush();
    p.clock.advance(10 * S);
    let now = p.now();
    let n = &mut p.nodes[0];
    let mut calls = 0;
    while n.core.poll_deadline().is_some_and(|d| d <= now) && calls < 100 {
        n.core.handle_timeout(&n.d, now);
        calls += 1;
    }
    assert!(n.core.poll_deadline().unwrap() > now);
    p.flush();
    let sent: Vec<Vec<Msg>> = p
        .packets()
        .into_iter()
        .filter(|(at, from, ..)| *at == now && *from == 0)
        .map(|(.., ms)| ms)
        .collect();
    let probes = sent
        .iter()
        .flatten()
        .filter(|m| matches!(m, Msg::Ping(_)))
        .count();
    let gossip = sent.iter().filter(|ms| is_gossip(ms)).count();
    assert_eq!(
        (probes, gossip),
        (1, 1),
        "one probe and one gossip round (1 peer)"
    );
}

// req: WIRE-002
#[test]
fn suspect_target_gets_ping_plus_suspect_compound() {
    // gossip.md §10.3 step 2, §11.2: the compound goes without extras.
    let mut p = Pool::new(1, 10);
    p.introduce(0, "t", addr(5), VSN, false);
    p.send(
        0,
        addr(9),
        &Msg::Suspect(Suspect {
            incarnation: 1,
            node: "t".into(),
            from: "x".into(),
        }),
    );
    p.run_for(2 * S);
    let (.., ms) = p
        .packets()
        .into_iter()
        .find(|(_, _, to, ms)| *to == addr(5) && matches!(ms.first(), Some(Msg::Ping(_))))
        .unwrap();
    assert_eq!(ms.len(), 2, "{ms:?}");
    assert_eq!(
        ms[1],
        Msg::Suspect(Suspect {
            incarnation: 1,
            node: "t".into(),
            from: "n0".into()
        })
    );
}

// req: WIRE-002, ARC-2
#[test]
fn three_core_pool_marks_a_silent_member_dead_after_four_seconds() {
    // gossip.md §10.5 obs: n = 3, k = 0, timeout 4 x 1 x 1 s = 4 s from the first suspicion.
    let mut p = Pool::new(3, 11);
    p.join_all();
    p.run_for(5 * S);
    assert_eq!(p.state(0, "n2"), Some(MemberState::Alive));
    p.down.insert(2);
    let (mut suspected, mut dead) = (None, None);
    while dead.is_none() {
        assert!(p.step(60 * S));
        for i in 0..2 {
            match p.state(i, "n2") {
                Some(MemberState::Suspect) => suspected = suspected.or(Some(p.now())),
                Some(MemberState::Dead) => dead = dead.or(Some(p.now())),
                _ => {}
            }
        }
    }
    assert_eq!(dead.unwrap().saturating_sub(suspected.unwrap()), 4 * S);
    p.run_for(S);
    assert_eq!(p.state(0, "n2"), Some(MemberState::Dead));
    assert_eq!(p.state(1, "n2"), Some(MemberState::Dead));
}

// req: WIRE-002
#[test]
fn direct_ack_payload_reaches_the_delegate() {
    // gossip.md §10.3 step 3.
    let mut p = Pool::new(2, 12);
    p.nodes[1].d.payload = b"coord".to_vec();
    p.join_all();
    p.run_for(3 * S);
    let pings = p.nodes[0].d.pings.lock().unwrap().clone();
    assert_ne!(pings.len(), 0);
    assert!(
        pings
            .iter()
            .all(|(n, rtt, pl)| n == "n1" && *rtt == Duration::ZERO && pl == b"coord")
    );
}

fn is_gossip(ms: &[Msg]) -> bool {
    ms.iter().all(|m| {
        matches!(
            m,
            Msg::Alive(_) | Msg::Suspect(_) | Msg::Dead(_) | Msg::User(_)
        )
    })
}

// req: WIRE-002
#[test]
fn gossip_tick_sends_to_at_most_gossip_nodes_and_stops_when_queue_empty() {
    // gossip.md §10.9, §9.1 gossip nodes 3.
    let mut p = Pool::new(6, 13);
    p.join_all();
    p.run_for(40 * S);
    let mut per_tick: BTreeMap<(Duration, usize), BTreeSet<SocketAddr>> = BTreeMap::new();
    for (at, from, to, ms) in p.packets() {
        if is_gossip(&ms) {
            per_tick.entry((at, from)).or_default().insert(to);
        }
    }
    assert!(per_tick.values().all(|t| t.len() <= 3));
    assert!(per_tick.values().any(|t| t.len() == 3));
    let last = per_tick.keys().map(|(at, _)| *at).max().unwrap();
    assert!(last < 20 * S, "gossip stopped once the queues drained");
}

// req: WIRE-002
#[test]
fn dead_member_gets_gossip_only_within_the_window() {
    // gossip.md §10.9, §9.1 gossip-to-the-dead window 30 s.
    let mut p = Pool::new(1, 14);
    p.nodes[0].d.broadcasts = vec![b"\x01serf".to_vec()];
    p.introduce(0, "b", addr(2), VSN, true);
    p.send(
        0,
        addr(9),
        &Msg::Dead(Dead {
            incarnation: 1,
            node: "b".into(),
            from: "x".into(),
        }),
    );
    p.flush();
    let died = p.now();
    p.run_for(40 * S);
    let to_b: Vec<Duration> = p
        .packets()
        .into_iter()
        .filter(|(at, _, to, ms)| *to == addr(2) && *at > died && is_gossip(ms))
        .map(|(at, ..)| at)
        .collect();
    let last = *to_b.last().unwrap();
    assert!(last < died + 30 * S && last >= died + 29 * S, "{last:?}");
}

fn secure() -> kiyome_gossip::frame::Framing {
    let key = SecretKey::try_from(vec![7u8; 16]).unwrap();
    let mut f = plain();
    f.label = Some(Label::new(b"lbl".to_vec()).unwrap());
    f.keyring = Some(Arc::new(RwLock::new(Keyring::new(vec![], key))));
    f.compression = false;
    f
}

// req: WIRE-002
#[test]
fn piggyback_respects_the_budget_with_label_and_encryption() {
    // gossip.md §11.2: 1400 bytes with the label header and the 29-byte encryption overhead;
    // the CRC is neither counted nor sent (ruling M4b-Q7).
    let f = secure();
    let mut p = Pool::with(4, 15, &f, |c| c.meta = vec![b'm'; 400]);
    for n in &mut p.nodes {
        // Large and small sizes, so packing fills the budget to the last byte.
        n.d.broadcasts = (0..10)
            .map(|_| vec![1u8; 100])
            .chain((0..=40).rev().map(|l| vec![1u8; l]))
            .collect();
    }
    p.join_all();
    p.down.insert(3);
    p.run_for(20 * S);
    let sizes: Vec<usize> = p
        .log
        .iter()
        .filter_map(|s| match &s.t {
            Transmit::Packet { bytes, .. } => Some(bytes.len()),
            _ => None,
        })
        .collect();
    let max = *sizes.iter().max().unwrap();
    assert!(max <= 1400, "{max}");
    assert_eq!(max, 1400, "the budget is filled");
    let piggybacked = p.packets().into_iter().any(|(.., ms)| {
        matches!(ms.first(), Some(Msg::Ping(_) | Msg::Ack(_)))
            && ms.iter().any(|m| matches!(m, Msg::User(_)))
    });
    assert!(piggybacked);
}

// req: WIRE-002
#[test]
fn serf_broadcasts_fill_after_memberlist_messages() {
    // gossip.md §11.2 order of extras: memberlist's queue, then the delegate with overhead + 1.
    let mut p = Pool::new(2, 16);
    p.nodes[0].d.broadcasts = vec![b"\x01serf-a".to_vec(), b"\x01serf-b".to_vec()];
    p.join_all();
    p.run_for(S);
    let (.., ms) = p
        .packets()
        .into_iter()
        .find(|(_, from, _, ms)| *from == 0 && is_gossip(ms))
        .unwrap();
    let first_user = ms.iter().position(|m| matches!(m, Msg::User(_))).unwrap();
    assert!(first_user > 0, "memberlist messages first: {ms:?}");
    assert!(ms[first_user..].iter().all(|m| matches!(m, Msg::User(_))));
    assert_eq!(
        ms[first_user..].to_vec(),
        vec![
            Msg::User(b"\x01serf-a".to_vec()),
            Msg::User(b"\x01serf-b".to_vec())
        ]
    );
    let calls = p.nodes[0].d.broadcast_calls.lock().unwrap().clone();
    assert!(
        calls
            .iter()
            .all(|(overhead, limit)| *overhead == 3 && *limit > 3)
    );
}

fn push_pull_gaps(fakes: u8) -> BTreeSet<Duration> {
    let mut p = Pool::new(1, 17);
    for i in 0..fakes {
        p.introduce(0, &format!("f{i}"), addr(10 + i), VSN, true);
    }
    p.run_for(400 * S);
    let at: Vec<Duration> = p
        .log
        .iter()
        .filter(|s| matches!(s.t, Transmit::PushPull { .. }))
        .map(|s| s.at)
        .collect();
    at.windows(2).map(|w| w[1].saturating_sub(w[0])).collect()
}

// req: WIRE-002
#[test]
fn push_pull_interval_scales_above_32_members() {
    // gossip.md §10.10: interval x (ceil(log2 n - log2 32) + 1) above 32 members.
    assert_eq!(push_pull_gaps(31), BTreeSet::from([30 * S])); // n = 32
    assert_eq!(push_pull_gaps(40), BTreeSet::from([60 * S])); // n = 41: ceil(0.36) + 1 = 2
    assert_eq!(push_pull_gaps(70), BTreeSet::from([90 * S])); // n = 71: ceil(1.15) + 1 = 3
}

// req: WIRE-002
#[test]
fn full_handler_queue_drops_new_arrivals() {
    // gossip.md §8.2 step 4, §9.1 hand-off queue depth 1024.
    let mut p = Pool::new(1, 18);
    for i in 0..1025u32 {
        let a = SocketAddr::from((
            [
                10,
                1,
                u8::try_from(i / 250).unwrap(),
                u8::try_from(i % 250).unwrap(),
            ],
            7000,
        ));
        p.send(0, a, &alive_msg(&format!("m{i}"), a, VSN, b""));
    }
    p.flush();
    p.step(p.now());
    assert_eq!(p.nodes[0].core.members().count(), 1 + 1024);
    assert_eq!(p.state(0, "m0"), Some(MemberState::Alive));
    assert_eq!(p.state(0, "m1024"), None, "the 1025th arrival was dropped");
}

// req: WIRE-002
#[test]
fn handler_takes_high_queue_first_newest_first() {
    // gossip.md §8.2 step 4.
    let mut p = Pool::new(1, 19);
    p.send(
        0,
        addr(9),
        &Msg::Suspect(Suspect {
            incarnation: 1,
            node: "x".into(),
            from: "y".into(),
        }),
    );
    p.send(0, addr(5), &alive_msg("x", addr(5), VSN, b"a"));
    p.send(0, addr(5), &alive_msg("x", addr(5), VSN, b"b"));
    p.step(p.now());
    let x = p.nodes[0]
        .core
        .members()
        .find(|m| m.name == "x")
        .unwrap()
        .clone();
    assert_eq!(x.meta, b"b", "the newest alive was applied first");
    assert_eq!(x.state, MemberState::Suspect, "alive before suspect");
}

// req: WIRE-002, ARC-7
#[test]
fn probe_timer_starts_after_a_random_offset() {
    // gossip.md §10.2: first tick after a random delay between 0 and one interval.
    let first = |seed| {
        let mut p = Pool::new(1, seed);
        p.introduce(0, "b", addr(2), VSN, true);
        p.run_for(2 * S);
        pings(&p, 0)[0].0
    };
    let (a, b) = (first(20), first(21));
    assert_ne!(a, b);
    for t in [a, b] {
        assert!(t > Duration::ZERO && t < S, "{t:?}");
    }
    assert_eq!(first(20), a, "same seed, same offset");
}

// req: WIRE-002
#[test]
fn user_messages_reach_the_delegate() {
    // gossip.md §8.1 type 8: the delegate's message follows the type byte.
    let mut p = Pool::new(1, 22);
    p.send(0, addr(9), &Msg::User(b"\x01hi".to_vec()));
    p.step(p.now());
    assert_eq!(*p.nodes[0].d.msgs.lock().unwrap(), vec![b"\x01hi".to_vec()]);
}

fn indirect(seq_no: u32, target: SocketAddr, source: SocketAddr) -> Msg {
    Msg::IndirectPing(IndirectPing {
        seq_no,
        target: ip_bytes(target),
        port: target.port(),
        node: "t".into(),
        nack: true,
        source_addr: Some(ip_bytes(source)),
        source_port: Some(source.port()),
        source_node: Some("req".into()),
    })
}

// req: WIRE-002
#[test]
fn relay_cap_drops_new_indirect_pings() {
    // ruling M4b-Q34: at most `Limits::max_relays` relays are outstanding; expired ones are
    // pruned by time, so a new one is taken after the probe timeout.
    let mut f = plain();
    f.limits.max_relays = 2;
    let mut p = Pool::with(1, 23, &f, |_| {});
    for seq in 1..=3 {
        p.send(0, addr(9), &indirect(seq, addr(6), addr(9)));
    }
    p.flush();
    let relayed = |p: &Pool| {
        pings(p, 0)
            .into_iter()
            .filter(|(_, to, _)| *to == addr(6))
            .count()
    };
    assert_eq!(relayed(&p), 2, "the third indirect ping was dropped");
    p.run_for(500 * MS); // §9.1 probe timeout, LAN
    let nacks: Vec<u32> = p
        .packets()
        .into_iter()
        .flat_map(|(.., ms)| ms)
        .filter_map(|m| match m {
            Msg::Nack(n) => Some(n.seq_no),
            _ => None,
        })
        .collect();
    assert_eq!(nacks, vec![1, 2]);
    p.send(0, addr(9), &indirect(4, addr(6), addr(9)));
    p.flush();
    assert_eq!(relayed(&p), 3, "room again once the relays expired");
}

// req: WIRE-002
#[test]
fn ack_to_a_third_address_goes_bare() {
    // ruling M4b-Q36: an ack to a SourceAddr:SourcePort other than the datagram source, and the
    // relay's ping to an indirectPing Target, carry no broadcasts; an ack to the source itself
    // still piggybacks (gossip.md §11.2).
    let mut p = Pool::new(1, 24);
    p.fakes.insert(addr(5));
    let ping = |seq_no, source: SocketAddr| {
        Msg::Ping(Ping {
            seq_no,
            node: "n0".into(),
            source_addr: Some(ip_bytes(source)),
            source_port: Some(source.port()),
            source_node: Some("x".into()),
        })
    };
    // Four relays use up no retransmit of the own alive (limit 4 at n = 1, §11.1).
    for seq in 3..=6 {
        p.send(0, addr(8), &indirect(seq, addr(5), addr(51)));
        p.flush();
    }
    p.send(0, addr(9), &ping(1, addr(50)));
    p.send(0, addr(9), &ping(2, addr(9)));
    p.flush();
    let sent = p.packets();
    let relay_pings: Vec<usize> = sent
        .iter()
        .filter(|(_, from, to, _)| *from == 0 && *to == addr(5))
        .map(|(.., ms)| ms.len())
        .collect();
    assert_eq!(relay_pings, vec![1; 4], "relay pings are bare");
    let acks: BTreeMap<u32, usize> = sent
        .into_iter()
        .filter_map(|(.., ms)| match ms.first() {
            Some(Msg::Ack(a)) => Some((a.seq_no, ms.len())),
            _ => None,
        })
        .collect();
    assert_eq!(acks[&1], 1, "bare to a third address");
    for seq in 3..=6 {
        assert_eq!(acks[&seq], 1, "relayed ack to a third address is bare");
    }
    assert!(
        acks[&2] > 1,
        "piggybacked to the source, queue untouched: {acks:?}"
    );
}

// req: WIRE-002
#[test]
fn replies_per_datagram_are_capped() {
    // ruling M4b-Q46: at most 8 pings plus indirect pings per datagram; other leaves apply.
    let mut f = plain();
    f.compression = true;
    let pings: Vec<Vec<u8>> = (1..=6).map(|s| encode(&ping_to("n0", s))).collect();
    let inner = compound(&pings).remove(0);
    let mut outer = vec![inner.clone(), inner];
    outer.push(encode(&Msg::User(b"\x01u".to_vec())));
    let bytes = f.seal_packet(&compound(&outer).remove(0)).unwrap();
    assert_eq!(f.open_packet(&bytes).unwrap().len(), 13);
    assert_eq!(
        bytes[0],
        kiyome_gossip::wire::COMPRESS,
        "a compress over compounds"
    );
    let mut p = Pool::with(1, 26, &f, |_| {});
    p.deliver(0, addr(9), &bytes);
    p.step(p.now());
    p.flush();
    let acks = p
        .packets()
        .into_iter()
        .flat_map(|(.., ms)| ms)
        .filter(|m| matches!(m, Msg::Ack(_)))
        .count();
    assert_eq!(acks, Limits::default().max_replies_per_packet);
    assert_eq!(acks, 8);
    assert_eq!(
        p.nodes[0].d.msgs.lock().unwrap().len(),
        1,
        "the user leaf still applies"
    );
}

// req: WIRE-002
#[test]
fn reply_and_relay_addresses_must_be_usable() {
    // ruling M4b-Q47: unspecified, multicast and broadcast SourceAddr fall back to the datagram
    // source and such a relay Target is dropped; loopback only for a loopback node. IPv4-mapped
    // IPv6 addresses are checked as the IPv4 address they map.
    let src = |ip: &str| SocketAddr::new(ip.parse::<IpAddr>().unwrap(), 7000);
    let ping = |source: SocketAddr| {
        Msg::Ping(Ping {
            seq_no: 1,
            node: String::new(),
            source_addr: Some(ip_bytes(source)),
            source_port: Some(source.port()),
            source_node: None,
        })
    };
    for ip in [
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "127.0.0.1",
        "::",
        "ff02::1",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:0.0.0.0",
        "::ffff:224.0.0.1",
        "::ffff:255.255.255.255",
    ] {
        let mut p = Pool::new(1, 27);
        p.send(0, addr(9), &ping(src(ip)));
        p.send(0, addr(9), &indirect(2, src(ip), addr(9)));
        p.flush();
        let to: Vec<SocketAddr> = p.packets().into_iter().map(|(_, _, to, _)| to).collect();
        assert_eq!(to, vec![addr(9)], "{ip}: only the ack, to the source");
    }
    let mut p = Pool::new(1, 27);
    p.send(0, addr(9), &ping(src("::ffff:10.0.0.5")));
    p.flush();
    assert_eq!(
        p.packets()[0].2,
        addr(5),
        "a mapped address is sent to as IPv4"
    );
    let lo = SocketAddr::from(([127, 0, 0, 1], 7000));
    let mut p = Pool::with(1, 27, &plain(), |c| c.advertise = lo);
    p.send(0, addr(9), &ping(src("127.0.0.2")));
    p.flush();
    assert_eq!(
        p.packets()[0].2,
        src("127.0.0.2"),
        "loopback node answers loopback"
    );
}

// req: WIRE-002
#[test]
fn oversized_ack_payload_is_dropped() {
    // ruling M4b-Q48: a payload that would push the ack over the 1400-byte budget is dropped.
    for (len, kept) in [(1300, true), (1400, false)] {
        let mut p = Pool::new(1, 28);
        p.nodes[0].d.payload = vec![7; len];
        p.send(0, addr(9), &ping_to("n0", 5));
        p.flush();
        let ack = p
            .packets()
            .into_iter()
            .flat_map(|(.., ms)| ms)
            .find_map(|m| match m {
                Msg::Ack(a) => Some(a),
                _ => None,
            })
            .unwrap();
        assert_eq!(
            (ack.seq_no, ack.payload.len()),
            (5, if kept { len } else { 0 })
        );
    }
}

// req: WIRE-002
#[test]
fn relay_target_rules() {
    // ruling M4b-Q42: a Target that is not 4 or 16 bytes is dropped. ruling M4b-Q43: Port 0,
    // or a local protocol below 2, maps to the advertised port.
    let relay_to = |p: &mut Pool, ip: &IndirectPing| {
        p.send(0, addr(9), &Msg::IndirectPing(ip.clone()));
        p.flush();
        p.packets()
            .into_iter()
            .map(|(_, _, to, _)| to)
            .collect::<Vec<_>>()
    };
    let Msg::IndirectPing(base) = indirect(1, addr(5), addr(9)) else {
        unreachable!()
    };
    let mut p = Pool::new(1, 29);
    assert_eq!(
        relay_to(
            &mut p,
            &IndirectPing {
                target: vec![10, 0, 0],
                ..base.clone()
            }
        ),
        vec![]
    );
    let mut p = Pool::new(1, 29);
    let port0 = IndirectPing {
        port: 0,
        ..base.clone()
    };
    assert_eq!(relay_to(&mut p, &port0), vec![addr(5)]);
    let mut p = Pool::with(1, 29, &plain(), |c| c.vsn = Vsn([1, 5, 1, 2, 5, 4]));
    let other_port = IndirectPing { port: 7123, ..base };
    assert_eq!(relay_to(&mut p, &other_port), vec![addr(5)]);
}

// req: WIRE-002
#[test]
fn bad_leaf_does_not_drop_its_siblings() {
    // ruling M4b-Q44: a part that frames but does not decode is ignored alone.
    let bad = vec![kiyome_gossip::wire::PING, 0xc1]; // 0xc1 is never valid msgpack
    let c = compound(&[bad, encode(&ping_to("n0", 4))]).remove(0);
    let mut p = Pool::new(1, 30);
    p.deliver(0, addr(9), &plain().seal_packet(&c).unwrap());
    p.flush();
    let acked = p
        .packets()
        .into_iter()
        .flat_map(|(.., ms)| ms)
        .any(|m| matches!(m, Msg::Ack(Ack { seq_no: 4, .. })));
    assert!(acked);
}

// req: WIRE-002
#[test]
fn core_new_validates_a_mutated_config() {
    // M4b-Q45 and §8.7: Core::new re-checks the config, so a field changed after `new` is caught.
    let mut cfg = support::config("n0", addr(1), plain());
    cfg.meta = vec![0; 513];
    let err = Core::new(cfg, Arc::new(ConstRng), Duration::ZERO).unwrap_err();
    assert_eq!(err, ConfigError::MetaTooLong { len: 513, max: 512 });
}

/// Every datagram the pool sent, by size.
fn packet_sizes(p: &Pool) -> Vec<usize> {
    p.log
        .iter()
        .filter_map(|s| match &s.t {
            Transmit::Packet { bytes, .. } => Some(bytes.len()),
            _ => None,
        })
        .collect()
}

// req: WIRE-002, ARC-6
#[test]
fn a_datagram_over_the_budget_is_not_sent() {
    // ruling M4b-Q62: a sealed datagram over the 1400-byte budget (§8.7, §11.2) is dropped. A
    // target whose alive just fits, pinged by a node with a long name, gets pings (Node plus
    // SourceNode) too large; without compression nothing shrinks them.
    let f = kiyome_gossip::frame::Framing {
        compression: false,
        ..plain()
    };
    let target = (1..1400)
        .map(|n| "t".repeat(n))
        .take_while(|n| encode(&alive_msg(n, addr(5), VSN, b"")).len() <= 1396)
        .last()
        .unwrap();
    let mut p = Pool::with(1, 31, &f, |c| c.name = "n".repeat(200));
    p.introduce(0, &target, addr(5), VSN, true);
    assert!(p.step(p.now()), "the hand-off queue is due");
    assert_eq!(p.state(0, &target), Some(MemberState::Alive));
    p.run_for(3 * S);
    let sizes = packet_sizes(&p);
    assert!(sizes.iter().all(|n| *n <= 1400), "{sizes:?}");
    assert!(pings(&p, 0).is_empty(), "the oversized pings are dropped");
}

// req: WIRE-002, ARC-6
#[test]
fn a_relay_that_cannot_fit_one_datagram_is_dropped() {
    // ruling: M4b-Q62 — an indirectPing whose relay ping would not fit is dropped. Compression
    // lets it arrive in one datagram, so without this check a long Node turns a small datagram
    // into a large ping.
    let mut p = Pool::new(1, 33);
    p.send(
        0,
        addr(8),
        &Msg::IndirectPing(IndirectPing {
            seq_no: 1,
            target: ip_bytes(addr(5)),
            port: addr(5).port(),
            node: "t".repeat(1400),
            nack: true,
            source_addr: Some(ip_bytes(addr(9))),
            source_port: Some(addr(9).port()),
            source_node: Some("req".into()),
        }),
    );
    p.run_for(2 * S);
    let to: Vec<SocketAddr> = p.packets().into_iter().map(|(_, _, to, _)| to).collect();
    assert!(!to.contains(&addr(5)), "no relay ping");
    assert!(!to.contains(&addr(9)), "no relay, so no nack");
}

// req: WIRE-002
#[test]
fn only_a_direct_ack_within_the_probe_timeout_reports_an_rtt() {
    // ruling M4b-Q70: an ack after the probe timeout (here, while the indirect stage runs) is
    // no direct RTT sample, so `notify_ping_complete` is not called (§15.3).
    let mut p = Pool::new(1, 34);
    p.introduce(0, "t", addr(5), VSN, false);
    step_until(&mut p, 5 * S, |p| !pings(p, 0).is_empty());
    let (sent, _, ping) = pings(&p, 0)[0].clone();
    p.run_until(sent + 600 * MS); // past the 500 ms probe timeout, before the 1 s deadline
    let late = Msg::Ack(Ack {
        seq_no: ping.seq_no,
        payload: b"coord".to_vec(),
    });
    p.send(0, addr(5), &late);
    assert!(p.nodes[0].d.pings.lock().unwrap().is_empty());
}

// req: WIRE-002
#[test]
fn an_ipv4_mapped_source_is_the_ipv4_address() {
    // A dual-stack socket reports an IPv4 peer as IPv4-mapped IPv6; the core canonicalises the
    // source as it does every stored address (ruling M4b-Q47), so the reply goes to the IPv4
    // address and, as SourceAddr names the source itself, with its piggyback (ruling M4b-Q36).
    let v4 = addr(9);
    let IpAddr::V4(ip) = v4.ip() else {
        unreachable!()
    };
    let mapped = SocketAddr::new(IpAddr::V6(ip.to_ipv6_mapped()), v4.port());
    for source in [None, Some(ip_bytes(v4))] {
        let mut p = Pool::new(1, 35);
        let ping = Msg::Ping(Ping {
            seq_no: 3,
            node: "n0".into(),
            source_port: source.as_ref().map(|_| v4.port()),
            source_addr: source,
            source_node: Some("x".into()),
        });
        p.send(0, mapped, &ping);
        p.flush();
        let sent = p.packets();
        let (_, _, to, ms) = &sent[0];
        assert_eq!(*to, v4);
        assert!(
            ms.iter().any(|m| matches!(m, Msg::Alive(_))),
            "piggybacked: {ms:?}"
        );
    }
}

// req: WIRE-002
#[test]
fn config_refuses_limits_that_stop_the_node() {
    // A zero reply cap, hand-off queue, nesting or TCP timeout would refuse every ping, every
    // gossip message, every datagram or every stream; a receive buffer below the send budget
    // would drop the node's own largest datagrams.
    let check = |f: Framing, t: kiyome_gossip::memberlist::Timings| {
        MemberlistConfig::new("a".into(), addr(1), t, f, VSN, Vec::new()).map(|_| ())
    };
    let limit = |set: fn(&mut Limits)| {
        let mut f = plain();
        set(&mut f.limits);
        check(f, test_lan())
    };
    assert_eq!(
        limit(|l| l.max_replies_per_packet = 0),
        Err(ConfigError::ZeroLimit("max_replies_per_packet"))
    );
    assert_eq!(
        limit(|l| l.max_nesting = 0),
        Err(ConfigError::ZeroLimit("max_nesting"))
    );
    assert_eq!(
        limit(|l| l.udp_receive_buffer = 1399),
        Err(ConfigError::ReceiveBufferBelowBudget {
            buffer: 1399,
            budget: 1400
        })
    );
    assert_eq!(limit(|l| l.udp_receive_buffer = 1400), Ok(()));
    let mut t = test_lan();
    t.handoff_queue_depth = 0;
    assert_eq!(
        check(plain(), t),
        Err(ConfigError::ZeroLimit("handoff_queue_depth"))
    );
    let mut t = test_lan();
    t.tcp_timeout = Duration::ZERO;
    assert_eq!(
        check(plain(), t),
        Err(ConfigError::ZeroLimit("tcp_timeout"))
    );
}

/// The datagrams node 0 has queued: `(to, sealed bytes)`.
fn queued(p: &mut Pool) -> Vec<(SocketAddr, Vec<u8>)> {
    std::iter::from_fn(|| p.nodes[0].core.poll_transmit())
        .filter_map(|t| match t {
            Transmit::Packet { to, bytes } => Some((to, bytes)),
            _ => None,
        })
        .collect()
}

// req: WIRE-002
#[test]
fn send_user_goes_bare_and_alone() {
    // gossip.md §12.1, §12.5 obs: a best-effort user datagram is `[8]` + the message, alone,
    // with no compound and no piggybacked broadcast.
    let mut p = Pool::new(2, 1);
    p.join_all();
    p.flush();
    p.log.clear();
    // Node 0's own `alive` is queued (§10.1) and not yet gossiped.
    p.nodes[0].core.send_user(addr(2), &[5, 1, 2]);
    let sent = queued(&mut p);
    assert_eq!(sent.len(), 1);
    let (to, bytes) = &sent[0];
    assert_eq!(*to, addr(2));
    assert_eq!(
        p.framing.open_packet(bytes).unwrap(),
        vec![vec![8, 5, 1, 2]]
    );
    // The `alive` stays queued: the next gossip tick carries it.
    p.run_for(S);
    let gossiped = p.packets().into_iter().any(|(_, from, _, ms)| {
        from == 0
            && ms
                .iter()
                .any(|m| matches!(m, Msg::Alive(a) if a.node == "n0"))
    });
    assert!(gossiped);
}

// req: WIRE-002
#[test]
fn send_user_over_the_budget_is_dropped() {
    // ruling: M4b-Q62 — no datagram over the 1400-byte budget (gossip.md §11.2). Random bytes
    // do not compress, so `[8]` + 1400 bytes stays at 1401.
    let rng = SeededRng::new(7);
    let random: Vec<u8> = (0..1400).map(|_| rng.next_u64().to_le_bytes()[0]).collect();
    let mut p = Pool::new(1, 1);
    p.nodes[0].core.send_user(addr(2), &random);
    assert_eq!(queued(&mut p).len(), 0);
    // One byte less fits exactly.
    p.nodes[0].core.send_user(addr(2), &random[1..]);
    let sent = queued(&mut p);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].1.len(), 1400);
}

// req: WIRE-002
#[test]
fn send_user_to_a_filtered_address_is_dropped() {
    // ruling: M4b-Q47 — unspecified, broadcast and multicast targets, an IPv4-mapped one
    // included, get nothing, and loopback does while the advertise address (10.0.0.1) is not
    // loopback; ruling: M4b-Q41 — neither does port 0.
    let mut p = Pool::new(1, 1);
    for (ip, port) in [
        ("0.0.0.0", support::PORT),
        ("255.255.255.255", support::PORT),
        ("224.0.0.1", support::PORT),
        ("::ffff:255.255.255.255", support::PORT),
        ("127.0.0.1", support::PORT),
        ("10.0.0.2", 0),
    ] {
        let to = SocketAddr::new(ip.parse().unwrap(), port);
        p.nodes[0].core.send_user(to, &[5]);
        assert_eq!(queued(&mut p).len(), 0, "{ip}:{port}");
    }
    // A usable address on a real port is sent to.
    p.nodes[0].core.send_user(addr(2), &[5]);
    assert_eq!(queued(&mut p).len(), 1);
}

/// Queues `(to, [5])` on every `user` message, as Serf answers a query.
#[derive(Debug, Default)]
struct Answering {
    to: Option<SocketAddr>,
    sends: std::sync::Mutex<Vec<(SocketAddr, Vec<u8>)>>,
}

impl kiyome_gossip::memberlist::Delegate for Answering {
    fn notify_msg(&self, _msg: &[u8]) {
        if let Some(to) = self.to {
            self.sends.lock().unwrap().push((to, vec![5]));
        }
    }
    fn take_sends(&self) -> Vec<(SocketAddr, Vec<u8>)> {
        std::mem::take(&mut self.sends.lock().unwrap())
    }
}

fn users_to(p: &mut Pool, to: SocketAddr) -> Vec<Vec<Msg>> {
    let f = p.framing.clone();
    queued(p)
        .into_iter()
        .filter(|(t, _)| *t == to)
        .map(|(_, b)| support::leaves(&f, &b))
        .filter(|ms| ms.iter().all(|m| matches!(m, Msg::User(_))))
        .collect()
}

// req: WIRE-002
#[test]
fn delegate_sends_are_flushed_after_each_callback() {
    // ruling: M4b-Q73 — sends a delegate queued go out before the core call returns.
    let peer = addr(9);
    let mut p = Pool::new(2, 1);
    let d = Answering {
        to: Some(peer),
        ..Answering::default()
    };
    let now = p.now();
    // gossip.md §8.2 step 4: a `user` waits in the low queue for the handler (handle_timeout).
    let user = support::packet(&p.framing, &Msg::User(vec![5]));
    p.nodes[0].core.handle_packet(&d, addr(2), &user, now);
    assert_eq!(users_to(&mut p, peer).len(), 0);
    p.nodes[0].core.handle_timeout(&d, now);
    assert_eq!(users_to(&mut p, peer), vec![vec![Msg::User(vec![5])]]);
    // handle_packet and merge_step flush too.
    d.sends.lock().unwrap().push((peer, vec![5]));
    p.nodes[0].core.handle_packet(&d, addr(2), &[], now);
    assert_eq!(users_to(&mut p, peer).len(), 1);
    d.sends.lock().unwrap().push((peer, vec![5]));
    let remote = p.nodes[1].core.local_push_pull(&p.nodes[1].d, false);
    p.nodes[0]
        .core
        .merge_push_pull(&d, remote, false, now)
        .unwrap();
    assert_eq!(users_to(&mut p, peer).len(), 1);
}

// req: ARC-6
#[test]
fn oversized_ping_suspect_compound_falls_back_to_the_ping_alone() {
    // ruling: M4b-Q89, M4b-Q62 — the ping plus suspect compound (gossip.md §10.3 step 2) is
    // judged uncompressed (§11.2 packs before compressing); over the 1400-byte budget, the
    // probe sends the ping alone, even though this compound would fit once compressed.
    let rng = SeededRng::new(14);
    let name: String = (0..700)
        .map(|_| char::from(b'a' + u8::try_from(rng.next_u64() % 26).unwrap()))
        .collect();
    let mut p = Pool::new(1, 10);
    p.introduce(0, &name, addr(5), VSN, false);
    p.send(
        0,
        addr(9),
        &Msg::Suspect(Suspect {
            incarnation: 1,
            node: name.clone(),
            from: "x".into(),
        }),
    );
    p.run_for(2 * S);
    let to_target: Vec<_> = p
        .packets()
        .into_iter()
        .filter(|(_, _, to, _)| *to == addr(5))
        .collect();
    let (at, .., ms) = to_target
        .iter()
        .find(|(.., ms)| ms.iter().any(|m| matches!(m, Msg::Ping(_))))
        .expect("a probe");
    let [Msg::Ping(ping)] = ms.as_slice() else {
        panic!("{ms:?}");
    };
    assert_eq!(ping.node, name);
    let probe: Vec<_> = to_target.iter().filter(|(t, ..)| t == at).collect();
    assert_eq!(probe.len(), 1, "one datagram");
    // The compound it replaced: over the budget packed, within it sealed (compressed).
    let suspect = Msg::Suspect(Suspect {
        incarnation: 1,
        node: name.clone(),
        from: "n0".into(),
    });
    let parts = [encode(&Msg::Ping(ping.clone())), encode(&suspect)];
    let c = compound(&parts).remove(0);
    assert!(c.len() > 1400, "{}", c.len());
    assert!(p.framing.seal_packet(&c).unwrap().len() <= 1400);
    // The suspect still reaches the target, by gossip.
    assert!(to_target.iter().any(|(t, .., ms)| {
        t > at
            && ms
                .iter()
                .any(|m| matches!(m, Msg::Suspect(s) if s.node == name))
    }));
}

// req: ARC-6
#[test]
fn alive_fits_charges_the_compound_header() {
    // ruling: M4b-Q62 — an alive is gossiped inside a compound, so it must fit with the 2-byte
    // compound header and its 2-byte part length (gossip.md §11.2 gossip tick): with no label
    // and no key, 1396 encoded bytes at most.
    let alive = |n: usize, a| alive_msg(&"a".repeat(n), a, VSN, b"");
    let len = |l: usize| {
        (1..1400)
            .find(|n| encode(&alive(*n, addr(5))).len() == l)
            .unwrap()
    };
    let (over, fits) = (len(1397), len(1396));
    let mut p = Pool::new(1, 32);
    p.send(0, addr(5), &alive(over, addr(5)));
    p.send(0, addr(6), &alive(fits, addr(6)));
    p.run_for(S);
    assert_eq!(p.state(0, &"a".repeat(over)), None);
    assert_eq!(p.state(0, &"a".repeat(fits)), Some(MemberState::Alive));
}

// req: ARC-6
#[test]
fn local_name_too_long_for_a_ping_is_refused() {
    // ruling: M4b-Q62 — a name whose ping (Node and SourceNode, gossip.md §10.3 step 2) or
    // alive cannot fit one 1400-byte datagram (§11.2) would never be sent.
    let new = |n: usize| {
        MemberlistConfig::new("a".repeat(n), addr(1), test_lan(), plain(), VSN, Vec::new())
    };
    assert_eq!(new(700).unwrap_err(), ConfigError::NameTooLong(700));
    assert!(new(64).is_ok());
}

/// The longest local name `new` accepts with `plain` framing.
fn longest_name() -> usize {
    (1..700)
        .take_while(|n| {
            MemberlistConfig::new(
                "a".repeat(*n),
                addr(1),
                test_lan(),
                plain(),
                VSN,
                Vec::new(),
            )
            .is_ok()
        })
        .last()
        .unwrap()
}

// req: ARC-6
#[test]
fn local_name_is_checked_at_the_worst_case() {
    // ruling: M4b-Q62 — the name is checked with meta at its limit (512, gossip.md §8.7) and
    // the version-1 encryption overhead (29, §8.5, §11.2) even without keys, so a name whose
    // ping fits only a keyless pool is refused.
    let ping = |n: usize| {
        encode(&Msg::Ping(Ping {
            seq_no: u32::MAX,
            node: "a".repeat(n),
            source_addr: Some(vec![0; 16]),
            source_port: Some(addr(1).port()),
            source_node: Some("a".repeat(n)),
        }))
        .len()
    };
    let keyless = (1..700).take_while(|n| ping(*n) <= 1400).last().unwrap();
    let r = MemberlistConfig::new(
        "a".repeat(keyless),
        addr(1),
        test_lan(),
        plain(),
        VSN,
        vec![],
    );
    assert_eq!(r.unwrap_err(), ConfigError::NameTooLong(keyless));
    assert!(longest_name() < keyless);
}

// req: ARC-6
#[test]
fn pings_still_fit_after_a_key_install() {
    // ruling: M4b-Q62 — a pool started keyless with the longest name, meta at its limit and a
    // peer of the same name length still sends its pings once a key is installed (§8.5).
    let ring = Arc::new(RwLock::new(Keyring::default()));
    let f = Framing {
        keyring: Some(ring.clone()),
        compression: false,
        ..plain()
    };
    let n = longest_name();
    let mut p = Pool::with(1, 34, &f, |c| {
        c.name = "a".repeat(n);
        c.meta = vec![0; 512];
    });
    let target = "t".repeat(n);
    p.introduce(0, &target, addr(5), VSN, true);
    assert!(p.step(p.now()), "the hand-off queue is due");
    assert_eq!(p.state(0, &target), Some(MemberState::Alive));
    ring.write()
        .unwrap()
        .add(SecretKey::try_from(vec![7u8; 16]).unwrap());
    p.run_for(3 * S);
    let sizes = packet_sizes(&p);
    assert!(sizes.iter().all(|s| *s <= 1400), "{sizes:?}");
    assert!(pings(&p, 0).iter().any(|(.., ping)| ping.node == target));
}

/// The core's work to merge `n` new alive entries (gossip.md §10.10).
fn merge_work(n: u32) -> u64 {
    let cfg = support::config("n0", addr(1), plain());
    let mut c = Core::new(cfg, Arc::new(SeededRng::new(1)), Duration::ZERO).unwrap();
    let nodes = (0..n)
        .map(|i| {
            let [_, ip @ ..] = i.to_be_bytes();
            PushNodeState {
                addr: [&[11][..], &ip].concat(),
                incarnation: 1,
                meta: Vec::new(),
                name: format!("m{i}"),
                port: support::PORT,
                state: MemberState::Alive as i64,
                vsn: VSN,
            }
        })
        .collect();
    let pp = PushPull {
        join: false,
        nodes,
        user_state: Vec::new(),
    };
    c.merge_push_pull(&support::Recorder::default(), pp, false, S)
        .unwrap();
    c.work()
}

// req: ARC-6
#[test]
fn merge_work_is_linear() {
    // Doubling the entries may cost at most 2.5 times the work, so a scan per entry fails here.
    let (one, two) = (merge_work(50_000), merge_work(100_000));
    assert!(two * 2 <= one * 5, "work = {one}, then {two}");
}
