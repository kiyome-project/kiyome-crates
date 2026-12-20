//! Injected, non-cryptographic randomness (ARC-7).
//!
//! Used for scheduling decisions such as node shuffling and jitter. Never use it
//! for secrets; key material comes from the crypto provider.

use std::fmt::Debug;
use std::sync::{Mutex, PoisonError};

/// A source of uniformly distributed 64-bit values.
pub trait Rng: Send + Sync + Debug {
    /// Returns the next random value.
    fn next_u64(&self) -> u64;
}

/// Returns a uniformly distributed value in `0..bound`, or `None` if `bound` is 0.
///
/// Uses rejection sampling, so the result has no modulo bias.
pub fn below(rng: &dyn Rng, bound: u64) -> Option<u64> {
    if bound == 0 {
        return None;
    }
    // Largest multiple of `bound` that fits in u64; values at or above it are rejected.
    let zone = u64::MAX - (u64::MAX % bound);
    loop {
        let value = rng.next_u64();
        if value < zone {
            return Some(value % bound);
        }
    }
}

/// Shuffles `items` in place (Fisher–Yates).
pub fn shuffle<T>(rng: &dyn Rng, items: &mut [T]) {
    for i in (1..items.len()).rev() {
        let bound = u64::try_from(i + 1).unwrap_or(u64::MAX);
        if let Some(j) = below(rng, bound).and_then(|j| usize::try_from(j).ok()) {
            items.swap(i, j);
        }
    }
}

/// The xoshiro256++ generator (public domain algorithm by Blackman and Vigna).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Xoshiro256PlusPlus {
    state: [u64; 4],
}

impl Xoshiro256PlusPlus {
    /// Creates a generator from a 64-bit seed, expanded with `SplitMix64`.
    #[must_use]
    pub fn from_seed(seed: u64) -> Self {
        let mut sm = seed;
        let mut next = || {
            sm = sm.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = sm;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        Self {
            state: [next(), next(), next(), next()],
        }
    }

    /// Advances the generator and returns the next value.
    pub fn next_value(&mut self) -> u64 {
        let [s0, s1, s2, s3] = self.state;
        let result = s0.wrapping_add(s3).rotate_left(23).wrapping_add(s0);
        let t = s1 << 17;
        let mut s = [s0, s1, s2 ^ s0, s3 ^ s1];
        s[1] ^= s[2];
        s[0] ^= s[3];
        s[2] ^= t;
        s[3] = s[3].rotate_left(45);
        self.state = s;
        result
    }
}

/// Thread-safe generator seeded from OS entropy.
#[derive(Debug)]
pub struct SystemRng {
    inner: Mutex<Xoshiro256PlusPlus>,
}

impl SystemRng {
    /// Creates a generator with a deterministic seed.
    #[must_use]
    pub fn with_seed(seed: u64) -> Self {
        Self {
            inner: Mutex::new(Xoshiro256PlusPlus::from_seed(seed)),
        }
    }

    /// Creates a generator seeded from the operating system.
    ///
    /// # Errors
    /// Fails if the OS entropy source is unavailable.
    pub fn from_entropy() -> Result<Self, getrandom::Error> {
        let mut seed = [0_u8; 8];
        getrandom::fill(&mut seed)?;
        Ok(Self::with_seed(u64::from_le_bytes(seed)))
    }
}

impl Rng for SystemRng {
    fn next_u64(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .next_value()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

    #[derive(Debug)]
    struct Sequence(Mutex<Vec<u64>>);

    impl Rng for Sequence {
        fn next_u64(&self) -> u64 {
            self.0.lock().unwrap().remove(0)
        }
    }

    // Reference vectors computed with an independent implementation of the
    // published algorithms (SplitMix64 and xoshiro256++ by Blackman and Vigna).

    #[test]
    fn xoshiro_matches_reference_vector() {
        let mut rng = Xoshiro256PlusPlus {
            state: [1, 2, 3, 4],
        };
        let outputs: Vec<u64> = (0..8).map(|_| rng.next_value()).collect();
        assert_eq!(
            outputs,
            [
                41_943_041,
                58_720_359,
                3_588_806_011_781_223,
                3_591_011_842_654_386,
                9_228_616_714_210_784_205,
                9_973_669_472_204_895_162,
                14_011_001_112_246_962_877,
                12_406_186_145_184_390_807,
            ]
        );
    }

    #[test]
    fn splitmix_seeding_matches_reference_vector() {
        // SplitMix64 from seed 0 is the widely published sequence starting e220a8397b1dcdaf.
        assert_eq!(
            Xoshiro256PlusPlus::from_seed(0).state,
            [
                0xe220_a839_7b1d_cdaf,
                0x6e78_9e6a_a1b9_65f4,
                0x06c4_5d18_8009_454f,
                0xf88b_b8a8_724c_81ec,
            ]
        );
        let rng = SystemRng::with_seed(42);
        let outputs: Vec<u64> = (0..4).map(|_| rng.next_u64()).collect();
        assert_eq!(
            outputs,
            [
                15_021_278_609_987_233_951,
                5_881_210_131_331_364_753,
                18_149_643_915_985_481_100,
                12_933_668_939_759_105_464,
            ]
        );
    }

    #[test]
    fn below_rejects_exactly_the_biased_tail() {
        // bound 10: u64::MAX % 10 == 5, so values >= u64::MAX - 5 are rejected.
        let zone = u64::MAX - 5;
        let rng = Sequence(Mutex::new(vec![zone, zone - 1]));
        assert_eq!(below(&rng, 10), Some((zone - 1) % 10));
        assert_eq!(rng.0.lock().unwrap().len(), 0);
    }

    #[test]
    fn shuffle_reaches_every_permutation() {
        // Fisher–Yates must produce all 3! orderings (a Sattolo-style bug produces only cycles).
        let mut seen = std::collections::BTreeSet::new();
        for seed in 0..300 {
            let mut items = [0_u8, 1, 2];
            shuffle(&SystemRng::with_seed(seed), &mut items);
            seen.insert(items);
        }
        assert_eq!(seen.len(), 6);
    }

    #[test]
    fn same_seed_same_sequence() {
        let a = SystemRng::with_seed(42);
        let b = SystemRng::with_seed(42);
        for _ in 0..16 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
        assert_ne!(
            Xoshiro256PlusPlus::from_seed(1),
            Xoshiro256PlusPlus::from_seed(2)
        );
    }

    #[test]
    fn entropy_seeded_generators_differ() {
        let a = SystemRng::from_entropy().unwrap();
        let b = SystemRng::from_entropy().unwrap();
        let xs: Vec<u64> = (0..4).map(|_| a.next_u64()).collect();
        let ys: Vec<u64> = (0..4).map(|_| b.next_u64()).collect();
        assert_ne!(xs, ys);
    }

    #[test]
    fn below_zero_is_none() {
        assert_eq!(below(&SystemRng::with_seed(1), 0), None);
    }

    #[test]
    fn below_rejects_biased_zone() {
        // With bound 3, zone = u64::MAX - (u64::MAX % 3) = u64::MAX; u64::MAX itself is rejected.
        let rng = Sequence(Mutex::new(vec![u64::MAX, 5]));
        assert_eq!(below(&rng, 3), Some(2));
    }

    #[test]
    fn mutex_poisoning_is_tolerated() {
        let rng = std::sync::Arc::new(SystemRng::with_seed(3));
        let poisoner = std::sync::Arc::clone(&rng);
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.inner.lock().unwrap();
            panic!("poison");
        })
        .join();
        let _ = rng.next_u64();
    }

    proptest! {
        #[test]
        fn below_is_in_range(seed: u64, bound in 1_u64..) {
            let rng = SystemRng::with_seed(seed);
            let v = below(&rng, bound).unwrap();
            prop_assert!(v < bound);
        }

        #[test]
        fn shuffle_is_a_permutation(seed: u64, mut items in proptest::collection::vec(any::<u32>(), 0..64)) {
            let mut sorted = items.clone();
            sorted.sort_unstable();
            shuffle(&SystemRng::with_seed(seed), &mut items);
            items.sort_unstable();
            prop_assert_eq!(items, sorted);
        }
    }

    #[test]
    fn shuffle_is_deterministic_for_seed() {
        let mut a: Vec<u32> = (0..32).collect();
        let mut b = a.clone();
        shuffle(&SystemRng::with_seed(9), &mut a);
        shuffle(&SystemRng::with_seed(9), &mut b);
        assert_eq!(a, b);
        assert_ne!(a, (0..32).collect::<Vec<_>>());
    }
}
