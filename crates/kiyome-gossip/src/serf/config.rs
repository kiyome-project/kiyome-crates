//! Serf timings, bounds and configuration (gossip.md §9.2).

use std::collections::BTreeMap;
use std::time::Duration;

use super::tags::{TagsError, encode_tags};

/// The meta limit that the encoded tags must fit (gossip.md §8.7).
pub(crate) const META_LIMIT: usize = 512; // gossip.md §8.7

/// Serf timings (gossip.md §9.2). No `Default`: the product passes every value (ruling
/// M4b-Q4), and the struct is exhaustive so a new timing breaks product builds (M4b-Q85).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SerfTimings {
    /// Wait for a leave, force-leave or tag update broadcast.
    pub broadcast_timeout: Duration,
    /// Pause after memberlist's leave before the node is left.
    pub leave_propagate_delay: Duration,
    /// Reap tick.
    pub reap_interval: Duration,
    /// Reconnect tick.
    pub reconnect_interval: Duration,
    /// How long failed members are kept.
    pub reconnect_timeout: Duration,
    /// How long left members are kept.
    pub tombstone_timeout: Duration,
    /// How long an intent for an unknown node is held.
    pub recent_intent_timeout: Duration,
    /// Queue check tick (gossip.md §11.1 Pruning).
    pub queue_check_interval: Duration,
    /// Query timeout multiplier.
    pub query_timeout_mult: u32,
}

/// Every Serf bound. `Default` holds the library values of gossip.md §9.2 and the rulings
/// of the M4b plan; each is checked by [`SerfConfig::validate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SerfLimits {
    /// User event name plus payload, and the encoded message, bytes.
    pub user_event_size: usize,
    /// Encoded query, bytes.
    pub query_size: usize,
    /// Encoded query response or relay, bytes.
    pub query_response_size: usize,
    /// Event buffer slots.
    pub event_buffer: usize,
    /// Query buffer slots.
    pub query_buffer: usize,
    /// Least depth a Serf queue is pruned to (gossip.md §11.1).
    pub queue_min_depth: usize,
    /// Snapshot size, bytes, below which it is not compacted.
    pub snapshot_min_compact: usize,
    /// `StatusLTimes` plus `LeftMembers` of one push/pull state, and the replayed snapshot
    /// alive set.
    pub max_state_entries: usize,
    /// Events or query ids per buffer slot.
    pub slot_entries: usize,
    /// Intents held for unknown nodes.
    pub recent_intents: usize,
    /// A received join or leave intent, bytes.
    pub intent_size: usize,
    /// Highest `RelayFactor` honoured.
    pub max_relay_factor: u8,
    /// Acks and responses one query collects.
    pub query_responses: usize,
    /// New user events accepted by gossip, per second.
    pub event_rate: u32,
    /// New queries accepted by gossip, per second.
    pub query_rate: u32,
    /// Relays forwarded, per second.
    pub relay_rate: u32,
    /// Snapshot line, bytes, without its newline.
    pub snapshot_line: usize,
    /// Snapshot file, bytes, above which it is refused at start; at least
    /// [`SerfLimits::MIN_SNAPSHOT_SIZE`].
    pub snapshot_size: usize,
    /// Events the pool's event stream holds.
    pub event_stream: usize,
    /// Compiled tag filter expression, bytes.
    pub regex_size: usize,
    /// Filters a received query may carry and still apply here.
    pub query_filters: usize,
    /// Counted `_serf_conflict` responses below which the local node stays.
    pub conflict_min_responses: usize,
}

impl Default for SerfLimits {
    fn default() -> Self {
        Self {
            user_event_size: 512,          // gossip.md §9.2, §13.4
            query_size: 1024,              // gossip.md §9.2
            query_response_size: 1024,     // gossip.md §9.2
            event_buffer: 512,             // gossip.md §9.2
            query_buffer: 512,             // gossip.md §9.2
            queue_min_depth: 4096,         // gossip.md §9.2
            snapshot_min_compact: 131_072, // gossip.md §14 (128 KiB, §9.2)
            max_state_entries: 1_048_576,  // gossip.md §8.7 node entries
            slot_entries: 64,              // ruling: M4b-Q75
            recent_intents: 4096,          // ruling: M4b-Q75
            intent_size: 1024,             // ruling: M4b-Q101
            max_relay_factor: 5,           // gossip.md §5 CLI maximum, ruling: M4b-Q76
            query_responses: 16_384,       // ruling: M4b-Q78
            event_rate: 512,               // ruling: M4b-Q77
            query_rate: 64,                // ruling: M4b-Q77
            relay_rate: 256,               // ruling: M4b-Q77
            snapshot_line: 4096,           // ruling: M4b-Q79
            snapshot_size: 1 << 30,        // ruling: M4b-Q114
            event_stream: 4096,            // ruling: M4b-Q80
            regex_size: 1 << 20,           // ruling: M4b-Q86
            query_filters: 16,             // ruling: M4b-Q110
            conflict_min_responses: 1,     // ruling: M4b-Q111
        }
    }
}

impl SerfLimits {
    /// The least `snapshot_size`: room for the three clock lines, `leave` and some names
    /// (ruling M4b-Q114).
    pub const MIN_SNAPSHOT_SIZE: usize = 512;

    /// The first field that is zero, by name.
    fn zero(&self) -> Option<&'static str> {
        [
            ("user_event_size", self.user_event_size == 0),
            ("query_size", self.query_size == 0),
            ("query_response_size", self.query_response_size == 0),
            ("event_buffer", self.event_buffer == 0),
            ("query_buffer", self.query_buffer == 0),
            ("queue_min_depth", self.queue_min_depth == 0),
            ("snapshot_min_compact", self.snapshot_min_compact == 0),
            ("max_state_entries", self.max_state_entries == 0),
            ("slot_entries", self.slot_entries == 0),
            ("recent_intents", self.recent_intents == 0),
            ("intent_size", self.intent_size == 0),
            ("max_relay_factor", self.max_relay_factor == 0),
            ("query_responses", self.query_responses == 0),
            ("event_rate", self.event_rate == 0),
            ("query_rate", self.query_rate == 0),
            ("relay_rate", self.relay_rate == 0),
            ("snapshot_line", self.snapshot_line == 0),
            ("snapshot_size", self.snapshot_size == 0),
            ("event_stream", self.event_stream == 0),
            ("regex_size", self.regex_size == 0),
            ("query_filters", self.query_filters == 0),
            ("conflict_min_responses", self.conflict_min_responses == 0),
        ]
        .into_iter()
        .find_map(|(name, zero)| zero.then_some(name))
    }
}

/// A Serf configuration that [`SerfConfig::validate`] refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SerfConfigError {
    /// The tags do not fit the meta (gossip.md §8.7).
    #[error("tags: {0}")]
    Tags(#[from] TagsError),
    /// A timing is zero.
    #[error("a Serf timing is zero")]
    ZeroInterval,
    /// A limit, or the query timeout multiplier, is zero.
    #[error("Serf limit {0} is zero")]
    ZeroLimit(&'static str),
    /// A limit is below its least value, the second field.
    #[error("Serf limit {0} is below {1}")]
    LimitTooSmall(&'static str, usize),
}

/// The configuration of one Serf pool.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SerfConfig {
    /// The local node's tags (gossip.md §4).
    pub tags: BTreeMap<String, String>,
    /// Timings (gossip.md §9.2).
    pub timings: SerfTimings,
    /// Bounds.
    pub limits: SerfLimits,
    /// Resolve name conflicts (gossip.md §3, §13.7).
    pub name_conflict_resolution: bool,
    /// Ignore old events in a join the product starts (ruling M4b-Q15, §13.6).
    pub ignore_old_events_on_join: bool,
    /// Ignore old events in a reconnect (ruling M4b-Q15, §13.6).
    pub ignore_old_events_on_reconnect: bool,
    /// The tag that overrides the reconnect and tombstone timeouts (gossip.md §9.2, §13.6).
    pub reconnect_timeout_tag: Option<String>,
}

impl SerfConfig {
    /// `tags` and `timings`, with [`SerfLimits::default`], name conflict resolution on
    /// (gossip.md §3: Serf's default) and the other options off.
    ///
    /// # Errors
    /// As [`SerfConfig::validate`].
    pub fn new(
        tags: BTreeMap<String, String>,
        timings: SerfTimings,
    ) -> Result<Self, SerfConfigError> {
        let cfg = Self {
            tags,
            timings,
            limits: SerfLimits::default(),
            name_conflict_resolution: true, // gossip.md §3
            ignore_old_events_on_join: false,
            ignore_old_events_on_reconnect: false,
            reconnect_timeout_tag: None,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Checks the config; the fields are public, so a product checks again after changing
    /// them.
    ///
    /// # Errors
    /// [`SerfConfigError::Tags`] for tags over 512 bytes encoded (§8.7),
    /// [`SerfConfigError::LimitTooSmall`] for a `snapshot_size` below 512,
    /// [`SerfConfigError::ZeroInterval`] for a zero timing and [`SerfConfigError::ZeroLimit`]
    /// for a zero limit or query timeout multiplier.
    pub fn validate(&self) -> Result<(), SerfConfigError> {
        encode_tags(&self.tags, META_LIMIT)?;
        let t = &self.timings;
        let intervals = [
            t.broadcast_timeout,
            t.leave_propagate_delay,
            t.reap_interval,
            t.reconnect_interval,
            t.reconnect_timeout,
            t.tombstone_timeout,
            t.recent_intent_timeout,
            t.queue_check_interval,
        ];
        if intervals.contains(&Duration::ZERO) {
            return Err(SerfConfigError::ZeroInterval);
        }
        if t.query_timeout_mult == 0 {
            return Err(SerfConfigError::ZeroLimit("query_timeout_mult"));
        }
        if let Some(n) = self.limits.zero() {
            return Err(SerfConfigError::ZeroLimit(n));
        }
        let min = SerfLimits::MIN_SNAPSHOT_SIZE;
        if self.limits.snapshot_size < min {
            return Err(SerfConfigError::LimitTooSmall("snapshot_size", min));
        }
        Ok(())
    }
}
