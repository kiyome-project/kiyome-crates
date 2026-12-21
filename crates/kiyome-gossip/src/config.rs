//! The settings of one memberlist pool (unsu `docs/protocol/gossip.md` §9.1). Every value is
//! the product's; there are no defaults (ruling M4b-Q4).

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use crate::frame::{COMPOUND_HEADER, Framing, OVERHEAD};
use crate::wire::{Alive, Msg, Ping, Vsn, encode};

/// The memberlist timings of one pool; the gossip.md §9.1 rows give their meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timings {
    /// Gossip interval (§10.9).
    pub gossip_interval: Duration,
    /// Gossip nodes per tick (§10.9).
    pub gossip_nodes: usize,
    /// Probe interval (§10.2).
    pub probe_interval: Duration,
    /// Probe timeout, the first-stage wait of a probe (§10.3).
    pub probe_timeout: Duration,
    /// Indirect probe peers (§10.3 step 5).
    pub indirect_checks: usize,
    /// Retransmit multiplier (§11.1).
    pub retransmit_mult: u32,
    /// Suspicion multiplier (§10.5).
    pub suspicion_mult: u32,
    /// Suspicion maximum multiplier (§10.5).
    pub suspicion_max_mult: u32,
    /// Awareness maximum multiplier (§10.4).
    pub awareness_max_mult: u32,
    /// TCP stream timeout: dial, request and reply (§8.6).
    pub tcp_timeout: Duration,
    /// Push/pull interval (§10.10).
    pub push_pull_interval: Duration,
    /// Gossip-to-the-dead window (§10.2, §10.9).
    pub gossip_to_the_dead: Duration,
    /// Dead node reclaim time (§10.6, §10.11).
    pub dead_node_reclaim: Duration,
    /// Run a stream ping beside the indirect probe (§10.3 step 5).
    pub tcp_fallback_ping: bool,
    /// Hand-off queue depth, per queue (§8.2 step 4).
    pub handoff_queue_depth: usize,
}

/// The local node and its pool. Build it with [`MemberlistConfig::new`], which checks it.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct MemberlistConfig {
    /// Node name.
    pub name: String,
    /// The address peers reach this node at; the crate binds on its port (ruling M4b-Q27).
    pub advertise: SocketAddr,
    /// Timings.
    pub timings: Timings,
    /// Label, keys, compression and limits.
    pub framing: Framing,
    /// The six version bytes this node announces (§8.1).
    pub vsn: Vsn,
    /// Node meta (the delegate's tags).
    pub meta: Vec<u8>,
}

/// A configuration [`MemberlistConfig::new`] refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// `meta` is over the limit (gossip.md §8.7).
    #[error("meta has {len} bytes, at most {max} are allowed")]
    MetaTooLong {
        /// Its length.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// The memberlist protocol min or max is 0, or min is above max (gossip.md §10.6).
    #[error("invalid version bytes")]
    BadVsn,
    /// A gossip, probe or push/pull interval of zero, which would tick without end.
    #[error("timer intervals must be above zero")]
    ZeroInterval,
    /// A limit of zero that would stop the node: a stream limit (every stream of its kind
    /// refused), `max_replies_per_packet` (every ping), `max_nesting` (every datagram),
    /// `handoff_queue_depth` (every gossip message) or `tcp_timeout` (every stream); or a zero
    /// `stream_body_grace` with a `stream_body_rate` above 0, which would fail every body.
    #[error("limit {0} must be at least 1")]
    ZeroLimit(&'static str),
    /// `udp_receive_buffer` below `udp_budget`, which would drop the largest datagrams a peer
    /// with the same settings sends (gossip.md §8.7).
    #[error("UDP receive buffer of {buffer} bytes is below the {budget}-byte send budget")]
    ReceiveBufferBelowBudget {
        /// `udp_receive_buffer`.
        buffer: usize,
        /// `udp_budget`.
        budget: usize,
    },
    /// A node name of this many bytes whose `alive` (at the meta limit) or ping cannot fit one
    /// datagram once a key is installed (gossip.md §11.2, ruling M4b-Q62).
    #[error("node name of {0} bytes does not fit one datagram")]
    NameTooLong(usize),
}

impl MemberlistConfig {
    /// # Errors
    /// As [`MemberlistConfig::validate`].
    pub fn new(
        name: String,
        advertise: SocketAddr,
        timings: Timings,
        framing: Framing,
        vsn: Vsn,
        meta: Vec<u8>,
    ) -> Result<Self, ConfigError> {
        let cfg = Self {
            name,
            advertise,
            timings,
            framing,
            vsn,
            meta,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Checks the config; the fields are public, so [`crate::memberlist::Core::new`] checks
    /// again.
    ///
    /// # Errors
    /// [`ConfigError::MetaTooLong`] for `meta` over `framing.limits.meta` (512, §8.7),
    /// [`ConfigError::BadVsn`] for `vsn` that peers would drop (§10.6), and
    /// [`ConfigError::ZeroInterval`] for a zero gossip, probe or push/pull interval,
    /// [`ConfigError::ZeroLimit`] for a zero `stream_decodes`, `max_inbound_streams`,
    /// `push_pulls`, `max_replies_per_packet`, `max_nesting`, `handoff_queue_depth` or
    /// `tcp_timeout`, or a zero `stream_body_grace` while `stream_body_rate` is above 0, and
    /// [`ConfigError::ReceiveBufferBelowBudget`] for `udp_receive_buffer` below `udp_budget`,
    /// and [`ConfigError::NameTooLong`] for a name whose `alive` (at the meta limit) or ping
    /// cannot fit one datagram once a key is installed.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let max = self.framing.limits.meta;
        if self.meta.len() > max {
            return Err(ConfigError::MetaTooLong {
                len: self.meta.len(),
                max,
            });
        }
        if !self.vsn.valid() {
            return Err(ConfigError::BadVsn);
        }
        let t = &self.timings;
        // ruling: M4b-Q45 — a zero interval would make the deadline never advance.
        if [t.gossip_interval, t.probe_interval, t.push_pull_interval].contains(&Duration::ZERO) {
            return Err(ConfigError::ZeroInterval);
        }
        let l = &self.framing.limits;
        for (name, v) in [
            ("stream_decodes", l.stream_decodes),
            ("max_inbound_streams", l.max_inbound_streams),
            ("push_pulls", l.push_pulls),
            ("max_replies_per_packet", l.max_replies_per_packet),
            ("max_nesting", l.max_nesting),
            ("handoff_queue_depth", t.handoff_queue_depth),
            ("tcp_timeout", usize::from(!t.tcp_timeout.is_zero())),
        ] {
            if v == 0 {
                return Err(ConfigError::ZeroLimit(name));
            }
        }
        if l.udp_receive_buffer < l.udp_budget {
            return Err(ConfigError::ReceiveBufferBelowBudget {
                buffer: l.udp_receive_buffer,
                budget: l.udp_budget,
            });
        }
        // ruling: M4b-Q60 — with a rate above 0, a zero grace fails a body before its first
        // byte can arrive.
        if l.stream_body_rate > 0 && l.stream_body_grace.is_zero() {
            return Err(ConfigError::ZeroLimit("stream_body_grace"));
        }
        // ruling: M4b-Q62 — checked at the worst case, so no later `set_meta` or key install
        // makes the local alive or ping unsendable.
        if !self.name_fits() {
            return Err(ConfigError::NameTooLong(self.name.len()));
        }
        Ok(())
    }

    /// ruling: M4b-Q62 — whether the local `alive` at the highest incarnation and the meta limit
    /// fits one datagram as a compound part (gossip.md §11.2 gossip tick: header and part
    /// length), and a ping naming a peer of the same name length, with a 16-byte `SourceAddr`
    /// and the highest `SeqNo`, fits alone; both with the label and the version-1 encryption
    /// overhead, keys or not.
    fn name_fits(&self) -> bool {
        let addr = match self.advertise.ip() {
            IpAddr::V4(v4) => v4.octets().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        let alive = encode(&Msg::Alive(Alive {
            incarnation: u32::MAX,
            node: self.name.clone(),
            addr,
            port: self.advertise.port(),
            meta: vec![0; self.framing.limits.meta],
            vsn: self.vsn,
        }));
        let ping = encode(&Msg::Ping(Ping {
            seq_no: u32::MAX,
            node: self.name.clone(),
            source_addr: Some(vec![0; 16]),
            source_port: Some(self.advertise.port()),
            source_node: Some(self.name.clone()),
        }));
        let room = self
            .framing
            .limits
            .udp_budget
            .saturating_sub(self.framing.max_packet_overhead());
        alive.len().saturating_add(COMPOUND_HEADER + OVERHEAD) <= room && ping.len() <= room
    }
}
