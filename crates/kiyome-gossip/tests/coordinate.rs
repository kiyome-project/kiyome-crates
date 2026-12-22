//! Vivaldi network coordinates (unsu `docs/protocol/gossip.md` §15; rulings M4b-Q48, M4b-Q70,
//! M4b-Q82).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only crate

mod support;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use kiyome_core::Clock;
use kiyome_gossip::internals::coordinate::{
    ACK_PAYLOAD_MAX, Coordinate, CoordinateClient, CoordinateConfig, CoordinateError,
    decode_ack_payload, distance, encode_ack_payload,
};
use kiyome_gossip::internals::members::{Member, MemberState};
use kiyome_gossip::internals::serf::{Serf, SerfConfig, SerfDelegate};
use kiyome_gossip::internals::wire::{Ack, Msg, decode};
use kiyome_gossip::{Delegate, MemberEvent};
use kiyome_testkit::{FakeClock, SeededRng};
use proptest::prelude::*;
use support::{MS, S, VSN, addr, test_lan, test_serf};

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The coordinate payload of the captured ack (gossip.md §15.3 obs).
fn captured_payload() -> Vec<u8> {
    let path = format!(
        "{}/tests/data/consul-2.1.1/ping-ack.hex",
        env!("CARGO_MANIFEST_DIR")
    );
    let Msg::Ack(Ack { payload, .. }) =
        decode(&unhex(&std::fs::read_to_string(path).unwrap())).unwrap()
    else {
        panic!("not an ack")
    };
    payload
}

fn client(seed: u64) -> CoordinateClient {
    CoordinateClient::new(CoordinateConfig::default(), Arc::new(SeededRng::new(seed)))
}

fn origin() -> Coordinate {
    Coordinate::origin(&CoordinateConfig::default())
}

fn at(v: &[f64]) -> Coordinate {
    let mut c = origin();
    c.vec[..v.len()].copy_from_slice(v);
    c
}

fn secs(d: Option<Duration>) -> f64 {
    d.unwrap().as_secs_f64()
}

fn is_sane(c: &Coordinate) -> bool {
    c.vec.len() == 8
        && c.vec.iter().all(|v| v.is_finite())
        && c.adjustment.is_finite()
        && (0.0..=1.5).contains(&c.error)
        && c.height.is_finite()
        && c.height >= 1.0e-5
}

// req: CAT-003
#[test]
fn initial_coordinate_matches_section_6() {
    // gossip.md §15.1: 8 zeros, error 1.5, adjustment 0, height 1.0e-5.
    let cfg = CoordinateConfig::default();
    assert_eq!(cfg.dimensionality, 8);
    assert_eq!(
        (
            cfg.error_max,
            cfg.ce,
            cfg.cc,
            cfg.height_min,
            cfg.gravity_rho
        ),
        (1.5, 0.25, 0.25, 1.0e-5, 150.0)
    );
    assert_eq!((cfg.adjustment_window, cfg.latency_filter), (20, 3));
    let c = client(1);
    assert_eq!(c.get(), &origin());
    assert_eq!(
        (
            c.get().vec.clone(),
            c.get().error,
            c.get().adjustment,
            c.get().height
        ),
        (vec![0.0; 8], 1.5, 0.0, 1.0e-5)
    );
    assert_eq!(c.resets(), 0);
}

// req: CAT-003
#[test]
fn distance_adds_heights_and_positive_adjustments() {
    // gossip.md §15.2: |[3, 4]| = 5, plus both heights of 1.0e-5.
    let a = at(&[3.0, 4.0]);
    assert!((secs(distance(&a, &origin())) - 5.00002).abs() < 1e-9);
    // A sum of adjustments at or below 0 leaves the raw distance.
    let mut b = a.clone();
    let mut o = origin();
    b.adjustment = -10.0;
    o.adjustment = -10.0;
    assert!((secs(distance(&b, &o)) - 5.00002).abs() < 1e-9);
    // A positive sum is added.
    b.adjustment = 0.5;
    o.adjustment = 0.25;
    assert!((secs(distance(&b, &o)) - 5.75002).abs() < 1e-9);
    // Different dimensionality is incompatible.
    let mut short = origin();
    short.vec.pop();
    assert_eq!(distance(&short, &origin()), None);
}

// req: CAT-003
#[test]
fn latency_filter_takes_index_len_over_2() {
    // gossip.md §15.4 step 1: the filter is per node and uses index `len / 2` of the sorted
    // samples. Each run is compared with one whose filtered values are fed directly as the
    // only sample of fresh node names; equal seeds draw equal random directions.
    let run = |samples: &[(&str, u64)]| {
        let mut c = client(1);
        for (node, ms) in samples {
            c.update(node, &at(&[0.001]), Duration::from_millis(*ms))
                .unwrap();
        }
        c.get().clone()
    };
    // 30 then 10 ms: the second update uses 30 ms (the larger of two).
    assert_eq!(
        run(&[("n1", 30), ("n1", 10)]),
        run(&[("n1", 30), ("a", 30)])
    );
    assert_ne!(
        run(&[("n1", 30), ("n1", 10)]),
        run(&[("n1", 30), ("a", 10)])
    );
    // 30, 10 then 20 ms: the third update uses 20 ms (the middle of three).
    assert_eq!(
        run(&[("n1", 30), ("n1", 10), ("n1", 20)]),
        run(&[("n1", 30), ("a", 30), ("b", 20)])
    );
    // Only the last 3 are kept: 30, 10, 20, 40 uses [10, 20, 40], so 20 ms.
    assert_eq!(
        run(&[("n1", 30), ("n1", 10), ("n1", 20), ("n1", 40)]),
        run(&[("n1", 30), ("a", 30), ("b", 20), ("c", 20)])
    );
    // `forget` drops the samples: the next one is used alone.
    let mut c = client(1);
    c.update("n1", &at(&[0.001]), 30 * MS).unwrap();
    c.forget("n1");
    c.update("n1", &at(&[0.001]), 10 * MS).unwrap();
    assert_eq!(c.get(), &run(&[("n1", 30), ("a", 10)]));
}

// req: CAT-003
#[test]
fn update_rejects_bad_rtt_and_foreign_dimensions() {
    // gossip.md §15.4: above 10 s, another dimensionality or a non-finite number is rejected
    // with no change. `Duration` rules out a negative RTT; 0 is accepted.
    let mut c = client(1);
    let before = c.get().clone();
    assert!(matches!(
        c.update("n1", &origin(), Duration::from_millis(10_001)),
        Err(CoordinateError::Rtt(_))
    ));
    let mut seven = origin();
    seven.vec.pop();
    assert!(matches!(
        c.update("n1", &seven, 10 * MS),
        Err(CoordinateError::Dimension {
            expected: 8,
            got: 7
        })
    ));
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let mut v = at(&[bad]);
        assert!(c.update("n1", &v, 10 * MS).is_err());
        v = origin();
        v.error = bad;
        assert!(c.update("n1", &v, 10 * MS).is_err());
        v = origin();
        v.height = bad;
        assert!(c.update("n1", &v, 10 * MS).is_err());
        v = origin();
        v.adjustment = bad;
        assert!(c.update("n1", &v, 10 * MS).is_err());
    }
    // ruling: a negative Error or Height is never produced by §15.4 and is rejected.
    let mut neg = origin();
    neg.error = -1.4;
    assert!(matches!(
        c.update("n1", &neg, 10 * MS),
        Err(CoordinateError::Invalid)
    ));
    neg = origin();
    neg.height = -1.0;
    assert!(c.update("n1", &neg, 10 * MS).is_err());
    assert_eq!(c.get(), &before);
    // ruling: M4b-Q121 — every rejection counts: 1 RTT, 1 dimension, 12 non-finite, 2
    // negative.
    assert_eq!(c.rejected(), 16);
    assert_eq!(c.resets(), 0);
    // A rejected sample does not enter the latency filter: the next one is used alone.
    let mut fresh = client(1);
    c.update("n1", &origin(), 10 * S).unwrap();
    fresh.update("n1", &origin(), 10 * S).unwrap();
    assert_eq!(c.get(), fresh.get());
    c.update("n2", &origin(), Duration::ZERO).unwrap();
    assert!(is_sane(c.get()));
}

// req: CAT-003
#[test]
fn one_update_matches_the_section_15_4_formulas() {
    // gossip.md §15.4: the origin samples n1 at [0.01, 0, ...] (E 1.5, A 0, H 1e-5) at 30 ms;
    // golden values from an independent transcription of §15.
    let mut c = client(1);
    let other = at(&[0.01]);
    let got = c.update("n1", &other, 30 * MS).unwrap().clone();
    let close = |a: f64, b: f64| (a - b).abs() <= 1e-14;
    assert!(close(got.vec[0], -0.002_497_499_610_744_823_5), "{got:?}");
    assert!(got.vec[1..].iter().all(|v| *v == 0.0), "{got:?}");
    assert!(close(got.error, 1.395_75), "{got:?}");
    assert!(
        close(got.adjustment, 0.000_436_937_624_999_999_9),
        "{got:?}"
    );
    assert!(close(got.height, 1.499_499_610_433_108_1e-5), "{got:?}");
    assert_eq!((c.resets(), c.rejected()), (0, 0));
}

// req: CAT-003
#[test]
fn non_finite_result_resets_to_the_origin() {
    // gossip.md §15.4 step 5.
    let mut c = client(1);
    c.update("n1", &at(&[1.0]), 50 * MS).unwrap();
    assert_ne!(c.get(), &origin());
    let far = at(&[1e300, -1e300, 1e300]);
    assert_eq!(c.update("n2", &far, 50 * MS).unwrap(), &origin());
    assert_eq!(c.resets(), 1);
    // The adjustment ring was reset too, so the next honest sample stays finite.
    c.update("n1", &at(&[0.01]), 10 * MS).unwrap();
    assert!(is_sane(c.get()));
    assert_eq!(c.resets(), 1);
}

// req: CAT-003
#[test]
fn decodes_the_captured_ack_coordinate() {
    // gossip.md §15.3 obs: `[0x01]` + the map, 130 bytes.
    let payload = captured_payload();
    let c = decode_ack_payload(&payload).unwrap();
    assert_eq!(c.vec.len(), 8);
    assert!(c.vec.iter().all(|v| v.is_finite()));
    assert!(c.error.is_finite() && c.adjustment.is_finite() && c.height.is_finite());
    assert_eq!(encode_ack_payload(&c), payload);
    // The captured coordinate is a valid remote: an update accepts it.
    client(1).update("n1", &c, 5 * MS).unwrap();
}

// req: CAT-003
#[test]
fn ack_payload_round_trips_with_float64_fields() {
    // gossip.md §15.3: version 1, `{Adjustment, Error, Height, Vec}` with `cb` floats and
    // `Vec` as an array of 8.
    let mut c = at(&[0.5, -0.25, 1.0, 0.0, 0.0, 0.0, 0.0, 2.0]);
    c.adjustment = -0.001;
    c.error = 0.75;
    c.height = 0.002;
    let p = encode_ack_payload(&c);
    assert_eq!(p.len(), 130);
    assert_eq!(&p[..3], [0x01, 0x84, 0xaa]);
    assert_eq!(&p[3..13], b"Adjustment");
    assert_eq!(p[13], 0xcb);
    assert_eq!(&p[22..28], b"\xa5Error");
    assert_eq!(p[28], 0xcb);
    assert_eq!(&p[37..44], b"\xa6Height");
    assert_eq!(p[44], 0xcb);
    assert_eq!(&p[53..58], b"\xa3Vec\x98");
    assert!((0..8).all(|i| p[58 + 9 * i] == 0xcb));
    assert_eq!(decode_ack_payload(&p).unwrap(), c);
}

// req: CAT-003
#[test]
fn hostile_ack_payloads_are_ignored() {
    // gossip.md §15.3: empty, another version or a map that does not decode is ignored.
    let good = encode_ack_payload(&origin());
    assert_eq!(decode_ack_payload(&[]), None);
    let mut v2 = good.clone();
    v2[0] = 2;
    assert_eq!(decode_ack_payload(&v2), None);
    assert_eq!(decode_ack_payload(&good[..good.len() - 1]), None);
    assert_eq!(decode_ack_payload(&[0x01, 0xc1]), None);
    // A `Vec` array header claiming 2^32 - 1 floats fails on the decode budget, not on
    // allocation.
    let mut huge = vec![
        0x01, 0x81, 0xa3, b'V', b'e', b'c', 0xdd, 0xff, 0xff, 0xff, 0xff,
    ];
    huge.extend([0xcb; 64]);
    assert_eq!(decode_ack_payload(&huge), None);
    // ruling: M4b-Q48 — a payload over the UDP budget is ignored unread.
    let mut big = at(&[]);
    big.vec = vec![0.0; 200];
    let p = encode_ack_payload(&big);
    assert!(p.len() > ACK_PAYLOAD_MAX);
    assert_eq!(decode_ack_payload(&p), None);
    big.vec = vec![0.0; 100];
    let p = encode_ack_payload(&big);
    assert!(p.len() <= ACK_PAYLOAD_MAX);
    // It decodes, and the update then rejects the foreign dimensionality.
    let c = decode_ack_payload(&p).unwrap();
    assert!(client(1).update("n1", &c, 5 * MS).is_err());
}

// req: CAT-003
#[test]
fn vivaldi_converges_on_a_static_rtt_matrix() {
    // 8 nodes on a 4 x 2 grid of 10 ms; RTT = Euclidean distance in ms. After 1000 rounds of
    // every node sampling every other, each prediction is within 20 % (ruling M4b-Q82).
    let pos: Vec<(f64, f64)> = (0..8u32)
        .map(|i| (f64::from(i % 4) * 10.0, f64::from(i / 4) * 10.0))
        .collect();
    let rtt = |i: usize, j: usize| {
        let (dx, dy) = (pos[i].0 - pos[j].0, pos[i].1 - pos[j].1);
        Duration::from_secs_f64(dx.hypot(dy) / 1000.0)
    };
    let mut nodes: Vec<CoordinateClient> = (0..8).map(client).collect();
    for _ in 0..1000 {
        for i in 0..8 {
            for j in (0..8).filter(|j| *j != i) {
                let other = nodes[j].get().clone();
                nodes[i]
                    .update(&format!("n{j}"), &other, rtt(i, j))
                    .unwrap();
            }
        }
    }
    for i in 0..8 {
        assert_eq!(nodes[i].resets(), 0);
        for j in (0..8).filter(|j| *j != i) {
            let want = rtt(i, j).as_secs_f64();
            let got = secs(distance(nodes[i].get(), nodes[j].get()));
            assert!(
                (got - want).abs() / want <= 0.2,
                "n{i} to n{j}: predicted {got}, actual {want}"
            );
        }
    }
}

fn coord(range: f64) -> impl Strategy<Value = Coordinate> {
    (
        prop::collection::vec(-range..range, 8),
        0.0..1.5f64,
        -range..range,
        1.0e-5..range,
    )
        .prop_map(|(vec, error, adjustment, height)| {
            let mut c = origin();
            (c.vec, c.error, c.adjustment, c.height) = (vec, error, adjustment, height);
            c
        })
}

fn any_float() -> impl Strategy<Value = f64> {
    prop_oneof![
        Just(f64::NAN),
        Just(f64::INFINITY),
        Just(f64::MAX),
        Just(-f64::MAX),
        -1e300..1e300f64,
        -10.0..10.0f64,
    ]
}

fn hostile() -> impl Strategy<Value = Coordinate> {
    (
        prop::collection::vec(any_float(), 7..=9),
        any_float(),
        any_float(),
        any_float(),
    )
        .prop_map(|(vec, error, adjustment, height)| {
            let mut c = origin();
            (c.vec, c.error, c.adjustment, c.height) = (vec, error, adjustment, height);
            c
        })
}

proptest! {
    // req: CAT-003
    #[test]
    fn distance_is_symmetric_and_non_negative(a in coord(1e3), b in coord(1e3)) {
        let ab = distance(&a, &b);
        prop_assert!(ab.is_some());
        prop_assert_eq!(ab, distance(&b, &a));
    }

    // req: CAT-003
    #[test]
    fn update_keeps_coordinates_finite(
        steps in prop::collection::vec(
            (prop_oneof![coord(10.0), coord(1e200), hostile()], 0u64..12_000, 0usize..3),
            1..40,
        ),
        seed in any::<u64>(),
    ) {
        let mut c = client(seed);
        for (other, ms, node) in steps {
            let before = c.get().clone();
            if c.update(&format!("n{node}"), &other, Duration::from_millis(ms)).is_err() {
                prop_assert_eq!(c.get(), &before);
            }
            prop_assert!(is_sane(c.get()), "{:?}", c.get());
        }
    }
}

fn member(name: &str, last: u8, state: MemberState) -> Member {
    Member::new(
        name.into(),
        addr(last),
        Vec::new(),
        VSN,
        1,
        state,
        Duration::ZERO,
    )
}

// req: CAT-003
#[test]
fn serf_attaches_and_caches_coordinates() {
    // gossip.md §15.3, §15.6; rulings M4b-Q70, M4b-Q82.
    let clock = Arc::new(FakeClock::default());
    let serf = Serf::new(
        "n0".into(),
        SerfConfig::new(BTreeMap::new(), test_serf()).unwrap(),
        &test_lan(),
        Arc::new(SeededRng::new(7)),
        clock.monotonic(),
    );
    let d = SerfDelegate::new(serf, clock.clone(), 4);
    for (name, last) in [("n0", 1), ("n1", 2)] {
        d.notify_event(&MemberEvent::Join(member(name, last, MemberState::Alive)));
    }
    // The ack carries the local coordinate.
    let local = d.with(|s| s.coordinate());
    assert_eq!(decode_ack_payload(&d.ack_payload()), Some(local.clone()));
    assert_eq!(d.with(|s| s.coordinate_of("n0")), Some(local));
    // A ping completed by n1 updates the client and caches n1's coordinate.
    let theirs = decode_ack_payload(&captured_payload()).unwrap();
    let n1 = member("n1", 2, MemberState::Alive);
    d.notify_ping_complete(&n1, 5 * MS, &captured_payload());
    assert_eq!(d.with(|s| s.coordinate_of("n1")), Some(theirs));
    assert_ne!(d.with(|s| s.coordinate()), origin());
    assert_eq!(
        decode_ack_payload(&d.ack_payload()),
        Some(d.with(|s| s.coordinate()))
    );
    assert_eq!(
        d.with(|s| s.coordinate_of("n0")),
        Some(d.with(|s| s.coordinate()))
    );
    // Bound: only members of the Serf table are sampled and cached.
    let before = d.with(|s| s.coordinate());
    d.notify_ping_complete(
        &member("stranger", 9, MemberState::Alive),
        5 * MS,
        &captured_payload(),
    );
    assert_eq!(d.with(|s| s.coordinate_of("stranger")), None);
    assert_eq!(d.with(|s| s.coordinate()), before);
    // A hostile payload changes nothing.
    let mut nan = origin();
    nan.vec[0] = f64::NAN;
    d.notify_ping_complete(&n1, 5 * MS, &encode_ack_payload(&nan));
    d.notify_ping_complete(&n1, 5 * MS, &[0x02]);
    assert_eq!(d.with(|s| s.coordinate()), before);
    assert_eq!(
        d.with(|s| s.coordinate_of("n1")),
        decode_ack_payload(&captured_payload())
    );
    // A reap forgets n1 (ruling M4b-Q82): failed, then past the 72 h reconnect timeout.
    d.notify_event(&MemberEvent::Leave(member("n1", 2, MemberState::Dead)));
    let until = Duration::from_hours(73);
    d.with(|s| {
        while let Some(at) = s.poll_deadline().filter(|at| *at <= until) {
            s.handle_timeout(at);
        }
        assert!(s.member("n1").is_none());
        assert_eq!(s.coordinate_of("n1"), None);
    });
}
