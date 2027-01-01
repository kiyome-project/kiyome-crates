//! The transmit-limited broadcast queue (unsu `docs/protocol/gossip.md` §11.1).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only crate

use std::cmp::Reverse;
use std::collections::HashSet;

use kiyome_gossip::internals::queue::{BroadcastQueue, retransmit_limit};
use proptest::prelude::*;

// req: WIRE-002
#[test]
fn retransmit_limit_matches_the_documented_examples() {
    // gossip.md §11.1: with mult 4, n 1-9 gives 4, 10-99 gives 8, 100-999 gives 12.
    for n in 1..=9 {
        assert_eq!(retransmit_limit(4, n), 4, "n={n}");
    }
    for n in 10..=99 {
        assert_eq!(retransmit_limit(4, n), 8, "n={n}");
    }
    for n in 100..=999 {
        assert_eq!(retransmit_limit(4, n), 12, "n={n}");
    }
    // No overflow at the extremes.
    let _ = retransmit_limit(u32::MAX, usize::MAX);
}

// req: SEC-004
#[test]
fn debug_shows_no_message() {
    let mut q = BroadcastQueue::new(4);
    q.push(Some("n1".into()), vec![222, 173]);
    let text = format!("{q:?}");
    assert!(text.contains("\"n1\""), "{text}");
    assert!(!text.contains("222"), "{text}");
}

/// Messages `[idx; len]` with distinct first bytes, so a returned message identifies itself.
fn msgs() -> impl Strategy<Value = Vec<usize>> {
    proptest::collection::vec(1usize..40, 1..30)
}

fn filled(lens: &[usize], mult: u32) -> BroadcastQueue {
    let mut q = BroadcastQueue::new(mult);
    for (i, l) in lens.iter().enumerate() {
        q.push(None, vec![u8::try_from(i).unwrap(); *l]);
    }
    q
}

proptest! {
    // req: WIRE-002
    #[test]
    fn pick_never_exceeds_the_budget(
        lens in msgs(), overhead in 0usize..8, limit in 0usize..400, members in 0usize..2000,
    ) {
        let mut q = filled(&lens, 4);
        for _ in 0..5 {
            let got = q.pick(overhead, limit, members);
            let used: usize = got.iter().map(|m| m.len() + overhead).sum();
            prop_assert!(used <= limit);
        }
    }

    // req: WIRE-002
    #[test]
    fn each_message_is_taken_at_most_once_per_pick(
        lens in msgs(), limit in 0usize..2000, members in 1usize..2000,
    ) {
        let mut q = filled(&lens, 4);
        for _ in 0..6 {
            let got = q.pick(2, limit, members);
            let firsts: HashSet<u8> = got.iter().map(|m| m[0]).collect();
            prop_assert_eq!(firsts.len(), got.len());
        }
    }

    // req: WIRE-002
    #[test]
    fn message_leaves_after_exactly_the_limit(
        lens in msgs(), mult in 1u32..5, members in 1usize..1500,
    ) {
        let mut q = BroadcastQueue::new(mult);
        let ids: Vec<_> = lens
            .iter()
            .enumerate()
            .map(|(i, l)| q.push(None, vec![u8::try_from(i).unwrap(); *l]))
            .collect();
        let want = retransmit_limit(mult, members) as usize;
        let mut taken = vec![0usize; lens.len()];
        for _ in 0..want {
            for m in q.pick(0, usize::MAX, members) {
                taken[m[0] as usize] += 1;
            }
        }
        prop_assert!(taken.iter().all(|&t| t == want));
        prop_assert!(ids.iter().all(|&id| q.is_done(id)));
        prop_assert!(q.pick(0, usize::MAX, members).is_empty());
    }

    // req: WIRE-002
    #[test]
    fn budgeted_pick_matches_the_repeat_until_none_fits_model(
        lens in msgs(), overhead in 0usize..8, limit in 0usize..300,
        warm in proptest::collection::vec(0usize..300, 0..3),
    ) {
        let mut q = filled(&lens, 4);
        let mut count = vec![0u32; lens.len()];
        for l in warm {
            for m in q.pick(2, l, 1000) {
                count[m[0] as usize] += 1;
            }
        }
        // Model of gossip.md §11.1: per count level ascending, repeatedly take the first
        // (longest, newest) message that fits; stop when free space is 0.
        let mut used = 0usize;
        let mut want: Vec<usize> = Vec::new();
        let mut levels: Vec<u32> = count.clone();
        levels.sort_unstable();
        levels.dedup();
        'outer: for lvl in levels {
            let mut at: Vec<usize> = (0..lens.len()).filter(|&i| count[i] == lvl).collect();
            at.sort_by_key(|&i| (Reverse(lens[i]), Reverse(i)));
            loop {
                let free = limit.saturating_sub(used).saturating_sub(overhead);
                if free == 0 {
                    break 'outer;
                }
                let Some(pos) = at.iter().position(|&i| lens[i] <= free) else { break };
                let i = at.remove(pos);
                used += lens[i] + overhead;
                want.push(i);
            }
        }
        let got: Vec<usize> = q.pick(overhead, limit, 1000).iter().map(|m| m[0] as usize).collect();
        prop_assert_eq!(got, want);
    }
}

// req: WIRE-002
#[test]
fn limit_zero_sends_once_then_is_done() {
    let mut q = BroadcastQueue::new(4);
    let id = q.push(None, b"m".to_vec());
    assert_eq!(q.pick(0, usize::MAX, 0), vec![b"m".to_vec()]);
    assert!(q.is_done(id));
}

proptest! {
    // req: WIRE-002
    #[test]
    fn pick_order_is_lowest_count_then_longest_then_newest(
        lens in msgs(), warm in proptest::collection::vec(0usize..300, 0..3),
    ) {
        let mut q = filled(&lens, 4);
        let mut count = vec![0u32; lens.len()];
        for limit in warm {
            for m in q.pick(2, limit, 1000) {
                count[m[0] as usize] += 1;
            }
        }
        let mut want: Vec<usize> = (0..lens.len()).collect();
        want.sort_by_key(|&i| (count[i], Reverse(lens[i]), Reverse(i)));
        let got: Vec<usize> = q.pick(0, usize::MAX, 1000).iter().map(|m| m[0] as usize).collect();
        prop_assert_eq!(got, want);
    }
}

// req: WIRE-002
#[test]
fn named_push_replaces_and_completes_the_old_one() {
    let mut q = BroadcastQueue::new(4);
    let a = q.push(Some("n1".into()), b"old".to_vec());
    let u = q.push(None, b"unnamed".to_vec());
    let u2 = q.push(None, b"unnamed2".to_vec());
    assert!(!q.is_done(a));
    let b = q.push(Some("n1".into()), b"new".to_vec());
    assert!(q.is_done(a));
    assert!(!q.is_done(b) && !q.is_done(u) && !q.is_done(u2));
    assert_eq!(q.len(), 3);
    let got = q.pick(0, usize::MAX, 5);
    assert!(got.contains(&b"new".to_vec()) && !got.contains(&b"old".to_vec()));
}

// req: WIRE-002
#[test]
fn prune_keeps_the_least_transmitted() {
    let mut q = BroadcastQueue::new(4);
    let old = q.push(None, b"aaaa".to_vec());
    // Transmit it once; the later pushes stay at count 0.
    assert_eq!(q.pick(0, usize::MAX, 1000).len(), 1);
    let short = q.push(None, b"b".to_vec());
    let long = q.push(None, b"cccc".to_vec());
    q.prune(2);
    assert_eq!(q.len(), 2);
    assert!(q.is_done(old));
    assert!(!q.is_done(short) && !q.is_done(long));
    // Equal counts: the shortest goes first.
    q.prune(1);
    assert!(q.is_done(short) && !q.is_done(long));
    q.prune(0);
    assert_eq!(q.len(), 0);
}

// req: ARC-6
#[test]
fn pick_does_not_scan_what_cannot_fit() {
    // After a large push/pull the queue holds many messages (gossip.md §8.7, §10.10). A pick
    // seeks to the first message that fits per transmit count instead of walking the queue,
    // so 10 000 picks that each take one 1000-byte message and then find nothing else that
    // fits stay fast; a walk would visit 10^9 entries. No wall-clock bound is asserted, so
    // coverage runs cannot flake; a walking pick shows as a test that runs for minutes.
    let mut q = BroadcastQueue::new(4);
    for i in 0..100_000u32 {
        let mut m = vec![0u8; 1000];
        m[..4].copy_from_slice(&i.to_be_bytes());
        q.push(None, m);
    }
    for _ in 0..10_000 {
        assert_eq!(q.pick(2, 1500, 1_000_000).len(), 1);
    }
    assert_eq!(q.len(), 100_000);
}

// req: ARC-6
#[test]
fn is_done_tracks_replacement_and_limits() {
    let mut q = BroadcastQueue::new(1);
    let a = q.push(Some("x".into()), vec![1; 10]);
    let b = q.push(Some("y".into()), vec![2; 10]);
    assert!(!q.is_done(a) && !q.is_done(b));
    let c = q.push(Some("x".into()), vec![3; 10]);
    assert!(q.is_done(a) && !q.is_done(c), "replaced");
    // mult 1 and one member: the limit is 1 (§11.1), so one pick completes both.
    assert_eq!(q.pick(2, 1400, 1).len(), 2);
    assert!(q.is_done(b) && q.is_done(c));
    assert!(q.is_empty());
}

/// The queue's work for `n` named and `n` unnamed pushes, then picks of 1400 bytes for 10
/// members (gossip.md §11.1, §11.2) until it is empty.
fn queue_work(n: usize) -> u64 {
    let mut q = BroadcastQueue::new(4);
    for i in 0..n {
        q.push(Some(format!("m{i}")), vec![1; 1 + i % 32]);
        q.push(None, vec![2; 1 + i % 32]);
    }
    while !q.is_empty() {
        q.pick(2, 1400, 10);
    }
    q.work()
}

// req: ARC-6
#[test]
fn queue_work_is_linear() {
    // Doubling the input may cost at most 2.5 times the work, so a queue scan per push or per
    // pick fails here instead of only running slowly.
    let (one, two) = (queue_work(2_000), queue_work(4_000));
    assert!(two * 2 <= one * 5, "work = {one}, then {two}");
}
