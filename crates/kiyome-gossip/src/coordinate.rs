//! Vivaldi network coordinates (gossip.md §15). Sans-I/O: the random direction of §15.5
//! comes from the injected [`Rng`] (ruling M4b-Q82).
//!
//! Coordinates arrive from peers in ack payloads and are untrusted: a payload over the UDP
//! budget is not read (ruling M4b-Q48), the decode budget is the payload length, and a remote
//! coordinate with another dimensionality, a non-finite number or a negative `Error` or
//! `Height` is rejected before it touches the local one. A result that is not finite resets
//! the local coordinate (§15.4 step 5).

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use kiyome_codec::Options;
use kiyome_core::Rng;
use serde::{Deserialize, Serialize};

/// Vector length, error sum and RTT floor below which a value counts as zero (gossip.md
/// §15.1).
pub const ZERO_THRESHOLD: f64 = 1.0e-6;
/// The largest accepted RTT (gossip.md §15.1).
pub const MAX_RTT: Duration = Duration::from_secs(10);
/// The ack payload version byte (gossip.md §15.3).
pub const ACK_PAYLOAD_VERSION: u8 = 1;
/// The largest ack payload read: the UDP budget (gossip.md §8.7; ruling M4b-Q48, a sender
/// never attaches more).
pub const ACK_PAYLOAD_MAX: usize = 1400;

/// A network coordinate (gossip.md §15.1). Distances are in seconds. On the wire it is the
/// map `{Adjustment, Error, Height, Vec}` with float64 values (§15.3); the fields are
/// declared in that order.
///
/// Deliberately exhaustive: the wire struct of §15.1 (ruling M4b-Q95).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Coordinate {
    /// Added to distances when the sum of both is above 0 (§15.2).
    pub adjustment: f64,
    /// The confidence in this coordinate; lower is better.
    pub error: f64,
    /// The distance from the node to the network core.
    pub height: f64,
    /// The Euclidean position.
    pub vec: Vec<f64>,
}

impl Coordinate {
    /// The initial coordinate (gossip.md §15.1).
    #[doc(hidden)] // ruling: M4b-Q95 — names the internal `CoordinateConfig`.
    #[must_use]
    pub fn origin(cfg: &CoordinateConfig) -> Self {
        Self {
            adjustment: 0.0,
            error: cfg.error_max,
            height: cfg.height_min,
            vec: vec![0.0; cfg.dimensionality],
        }
    }

    fn is_finite(&self) -> bool {
        [self.adjustment, self.error, self.height]
            .iter()
            .chain(&self.vec)
            .all(|v| v.is_finite())
    }
}

/// The Vivaldi parameters (gossip.md §15.1). [`Default`] is the reference's, which Consul
/// does not change (§15).
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct CoordinateConfig {
    /// Dimensions of `Vec`.
    pub dimensionality: usize,
    /// Error cap, also the initial error.
    pub error_max: f64,
    /// CE, the error weight.
    pub ce: f64,
    /// CC, the movement weight.
    pub cc: f64,
    /// Adjustment window size.
    pub adjustment_window: usize,
    /// Height minimum, also the initial height.
    pub height_min: f64,
    /// Latency filter size, per node.
    pub latency_filter: usize,
    /// Gravity rho.
    pub gravity_rho: f64,
}

impl Default for CoordinateConfig {
    fn default() -> Self {
        Self {
            dimensionality: 8,     // gossip.md §15.1
            error_max: 1.5,        // gossip.md §15.1
            ce: 0.25,              // gossip.md §15.1
            cc: 0.25,              // gossip.md §15.1
            adjustment_window: 20, // gossip.md §15.1
            height_min: 1.0e-5,    // gossip.md §15.1
            latency_filter: 3,     // gossip.md §15.1
            gravity_rho: 150.0,    // gossip.md §15.1
        }
    }
}

/// Why [`CoordinateClient::update`] rejected a sample (gossip.md §15.4).
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum CoordinateError {
    /// The remote coordinate has another dimensionality.
    #[error("coordinate has {got} dimensions, expected {expected}")]
    Dimension {
        /// The local dimensionality.
        expected: usize,
        /// The remote one.
        got: usize,
    },
    /// The remote coordinate holds a non-finite value, or a negative `Error` or `Height`.
    #[error("coordinate holds a non-finite or negative value")]
    Invalid,
    /// The RTT is above [`MAX_RTT`].
    #[error("RTT {0:?} is above the limit")]
    Rtt(Duration),
}

/// `|a.vec - b.vec|`; the vectors must have the same length.
fn norm_diff(a: &[f64], b: &[f64]) -> f64 {
    a.iter()
        .zip(b)
        .map(|(x, y)| (x - y) * (x - y))
        .sum::<f64>()
        .sqrt()
}

/// `raw(a, b)` of gossip.md §15.2, in seconds.
fn raw(a: &Coordinate, b: &Coordinate) -> f64 {
    // Heights summed first, so the result is symmetric bit for bit.
    norm_diff(&a.vec, &b.vec) + (a.height + b.height)
}

/// `distance(a, b)` of gossip.md §15.2, in seconds.
fn dist(a: &Coordinate, b: &Coordinate) -> f64 {
    let raw = raw(a, b);
    let adjusted = raw + (a.adjustment + b.adjustment);
    if adjusted > 0.0 { adjusted } else { raw }
}

/// The estimated RTT between `a` and `b` (gossip.md §15.2); `None` when their
/// dimensionality differs or the result is not a finite, non-negative time.
#[must_use]
pub fn distance(a: &Coordinate, b: &Coordinate) -> Option<Duration> {
    if a.vec.len() != b.vec.len() {
        return None;
    }
    Duration::try_from_secs_f64(dist(a, b)).ok()
}

/// `[0x01]` + the msgpack coordinate (gossip.md §15.3).
#[must_use]
pub fn encode_ack_payload(c: &Coordinate) -> Vec<u8> {
    let mut out = vec![ACK_PAYLOAD_VERSION];
    // A struct of floats and a float list always encodes.
    out.extend(kiyome_codec::to_vec(c).unwrap_or_default());
    out
}

/// The coordinate in an ack payload, or `None` for an empty payload, another version, a map
/// that does not decode (gossip.md §15.3) or a payload over [`ACK_PAYLOAD_MAX`] (ruling
/// M4b-Q48). Values are not checked here; [`CoordinateClient::update`] checks them.
#[must_use]
pub fn decode_ack_payload(p: &[u8]) -> Option<Coordinate> {
    if p.len() > ACK_PAYLOAD_MAX {
        return None;
    }
    let (&version, body) = p.split_first()?;
    if version != ACK_PAYLOAD_VERSION {
        return None;
    }
    // ruling: M4b-Q93 — a flat map with one float list costs at most one unit per byte.
    let mut opts = Options::default();
    opts.max_elements = Some(u64::try_from(body.len()).unwrap_or(u64::MAX));
    kiyome_codec::from_slice_partial_with(body, opts)
        .ok()
        .map(|(c, _)| c)
}

/// The local coordinate and the Vivaldi state that moves it (gossip.md §15.4, §15.5).
///
/// Bound: the latency filter holds `latency_filter` samples per node name passed to
/// [`update`](Self::update) until [`forget`](Self::forget); the caller bounds the names (Serf
/// passes only members of its table and forgets them on erase).
#[derive(Debug)]
pub struct CoordinateClient {
    cfg: CoordinateConfig,
    rng: Arc<dyn Rng>,
    coord: Coordinate,
    origin: Coordinate,
    /// The adjustment ring and its next index (§15.4 step 3).
    ring: Vec<f64>,
    ring_at: usize,
    /// The last RTT samples per node, in seconds (§15.4 step 1).
    filters: BTreeMap<String, VecDeque<f64>>,
    resets: u64,
    rejected: u64,
}

impl CoordinateClient {
    /// A client at the origin. The random direction of §15.5 is drawn from `rng` (ruling
    /// M4b-Q82).
    #[must_use]
    pub fn new(mut cfg: CoordinateConfig, rng: Arc<dyn Rng>) -> Self {
        // ruling: M4b-Q120 — a window or filter of 0 is taken as 1, so neither can divide by
        // zero or index an empty ring.
        cfg.adjustment_window = cfg.adjustment_window.max(1);
        cfg.latency_filter = cfg.latency_filter.max(1);
        let origin = Coordinate::origin(&cfg);
        Self {
            coord: origin.clone(),
            origin,
            ring: vec![0.0; cfg.adjustment_window],
            ring_at: 0,
            filters: BTreeMap::new(),
            resets: 0,
            rejected: 0,
            rng,
            cfg,
        }
    }

    /// The local coordinate.
    #[must_use]
    pub fn get(&self) -> &Coordinate {
        &self.coord
    }

    /// How often a non-finite result reset the coordinate (gossip.md §15.4 step 5).
    #[must_use]
    pub fn resets(&self) -> u64 {
        self.resets
    }

    /// How many samples [`update`](Self::update) rejected (gossip.md §15.4; ruling
    /// M4b-Q121).
    #[must_use]
    pub fn rejected(&self) -> u64 {
        self.rejected
    }

    /// Drops `node`'s latency filter (ruling M4b-Q82).
    pub fn forget(&mut self, node: &str) {
        self.filters.remove(node);
    }

    /// Applies an RTT sample from `node`, whose coordinate is `other` (gossip.md §15.4).
    ///
    /// # Errors
    /// A coordinate with another dimensionality, a non-finite value or a negative `Error` or
    /// `Height`, or an RTT above [`MAX_RTT`]; nothing changes but [`rejected`](Self::rejected),
    /// which rises (ruling M4b-Q121).
    pub fn update(
        &mut self,
        node: &str,
        other: &Coordinate,
        rtt: Duration,
    ) -> Result<&Coordinate, CoordinateError> {
        if let Err(e) = self.check(other, rtt) {
            self.rejected = self.rejected.saturating_add(1);
            return Err(e);
        }
        let r = self.filter(node, rtt.as_secs_f64());
        self.vivaldi(other, r);
        self.adjust(other, r);
        self.gravity();
        if !self.coord.is_finite() {
            // §15.4 step 5. ruling: M4b-Q119 — the ring is reset too, or a non-finite sample
            // in it would keep every later adjustment non-finite.
            self.coord = self.origin.clone();
            self.ring.fill(0.0);
            self.ring_at = 0;
            self.resets = self.resets.saturating_add(1);
        }
        Ok(&self.coord)
    }

    /// The rejections of gossip.md §15.4.
    fn check(&self, other: &Coordinate, rtt: Duration) -> Result<(), CoordinateError> {
        if other.vec.len() != self.cfg.dimensionality {
            return Err(CoordinateError::Dimension {
                expected: self.cfg.dimensionality,
                got: other.vec.len(),
            });
        }
        // ruling: M4b-Q118 — a negative Error or Height is rejected like a non-finite value:
        // §15.4 never produces one, and a negative Error would push the local error below 0
        // with every value finite.
        if !other.is_finite() || other.error < 0.0 || other.height < 0.0 {
            return Err(CoordinateError::Invalid);
        }
        if rtt > MAX_RTT {
            return Err(CoordinateError::Rtt(rtt));
        }
        Ok(())
    }

    /// §15.4 step 1: keeps the last samples of `node` and returns the element at `len / 2` of
    /// them sorted.
    fn filter(&mut self, node: &str, rtt: f64) -> f64 {
        let kept = self.filters.entry(node.to_owned()).or_default();
        if kept.len() >= self.cfg.latency_filter {
            kept.pop_front();
        }
        kept.push_back(rtt);
        let mut sorted: Vec<f64> = kept.iter().copied().collect();
        sorted.sort_by(f64::total_cmp);
        sorted.get(sorted.len() / 2).copied().unwrap_or(rtt)
    }

    /// §15.4 step 2.
    fn vivaldi(&mut self, other: &Coordinate, r: f64) {
        let r = r.max(ZERO_THRESHOLD);
        let d = dist(&self.coord, other);
        let wrong = (d - r).abs() / r;
        let total = (self.coord.error + other.error).max(ZERO_THRESHOLD);
        let w = self.coord.error / total;
        let (ce, cc) = (self.cfg.ce, self.cfg.cc);
        self.coord.error =
            (ce * w * wrong + self.coord.error * (1.0 - ce * w)).min(self.cfg.error_max);
        self.apply_force(cc * w * (r - d), other);
    }

    /// §15.4 step 3, with `r` before the floor of step 2.
    fn adjust(&mut self, other: &Coordinate, r: f64) {
        if let Some(slot) = self.ring.get_mut(self.ring_at) {
            *slot = r - raw(&self.coord, other);
        }
        self.ring_at = (self.ring_at + 1) % self.ring.len().max(1);
        let n = f64::from(u32::try_from(self.ring.len()).unwrap_or(u32::MAX));
        self.coord.adjustment = self.ring.iter().sum::<f64>() / (2.0 * n);
    }

    /// §15.4 step 4.
    fn gravity(&mut self) {
        let origin = self.origin.clone();
        let d0 = dist(&origin, &self.coord);
        self.apply_force(-(d0 / self.cfg.gravity_rho).powi(2), &origin);
    }

    /// §15.5: moves the local coordinate by `force` along the direction from `p`.
    fn apply_force(&mut self, force: f64, p: &Coordinate) {
        let coord = &mut self.coord;
        let diff: Vec<f64> = coord.vec.iter().zip(&p.vec).map(|(x, y)| x - y).collect();
        let mag = norm(&diff);
        let dir =
            normalised(diff, mag).unwrap_or_else(|| random_unit(self.rng.as_ref(), p.vec.len()));
        for (x, d) in coord.vec.iter_mut().zip(&dir) {
            *x += d * force;
        }
        if mag > ZERO_THRESHOLD {
            coord.height =
                (coord.height + (coord.height + p.height) * force / mag).max(self.cfg.height_min);
        }
    }
}

fn norm(v: &[f64]) -> f64 {
    v.iter().map(|x| x * x).sum::<f64>().sqrt()
}

/// `v` divided by its length `mag`, or `None` when `mag` is at most the zero threshold.
fn normalised(mut v: Vec<f64>, mag: f64) -> Option<Vec<f64>> {
    if mag <= ZERO_THRESHOLD {
        return None;
    }
    for x in &mut v {
        *x /= mag;
    }
    Some(v)
}

/// A random unit vector of `n` components, each drawn from -0.5 to 0.5 and normalised; the
/// first axis when that vector is tiny (gossip.md §15.5).
fn random_unit(rng: &dyn Rng, n: usize) -> Vec<f64> {
    // The top 32 bits as a fraction in [0, 1).
    let draw = || f64::from(u32::try_from(rng.next_u64() >> 32).unwrap_or(0)) / 4_294_967_296.0;
    let v: Vec<f64> = (0..n).map(|_| draw() - 0.5).collect();
    let mag = norm(&v);
    normalised(v, mag).unwrap_or_else(|| {
        let mut first = vec![0.0; n];
        if let Some(x) = first.first_mut() {
            *x = 1.0;
        }
        first
    })
}
