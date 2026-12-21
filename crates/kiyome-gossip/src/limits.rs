//! Bounds on untrusted input and on what this node sends.

use std::time::Duration;

const MIB: usize = 1024 * 1024;

/// Size and count limits. `Default` holds the memberlist library limits of `gossip.md` §8.7
/// and the rulings of the M4b plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// Node meta (`Meta`, the Serf tags), bytes.
    pub meta: usize,
    /// Label, bytes.
    pub label: usize,
    /// Parts of one compound message.
    pub compound_parts: usize,
    /// Push/pull state and encrypted stream body, bytes.
    pub push_pull_state: usize,
    /// Node entries of one push/pull.
    pub push_pull_nodes: usize,
    /// Stream user message, bytes.
    pub stream_user_msg: usize,
    /// Decompressed stream message, bytes.
    pub stream_decompressed: usize,
    /// UDP receive buffer, bytes. A datagram that does not fit is dropped.
    pub udp_receive_buffer: usize,
    /// UDP send budget, bytes.
    pub udp_budget: usize,
    /// Decompressed datagram, bytes.
    pub datagram_decompressed: usize,
    /// Nesting levels of compress and compound in one datagram.
    pub max_nesting: usize,
    /// Inbound streams open at once, of any type.
    pub max_inbound_streams: usize,
    /// Indirect pings relayed at once; a new one past this is dropped.
    pub max_relays: usize,
    /// Pings plus indirect pings handled per received datagram; the rest are ignored.
    pub max_replies_per_packet: usize,
    /// Inbound streams reading, decompressing and decoding their body at once; the next waits.
    pub stream_decodes: usize,
    /// Push/pulls handled at once, from the decoded request through the merge; the next is
    /// dropped.
    pub push_pulls: usize,
    /// Least average rate, bytes per second, at which a stream body must arrive while it holds
    /// a decode permit; 0 turns the check off.
    pub stream_body_rate: usize,
    /// Time a stream body may take before [`Limits::stream_body_rate`] applies; above zero
    /// while the rate is.
    pub stream_body_grace: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            meta: 512,                     // gossip.md §8.7
            label: 255,                    // gossip.md §8.7
            compound_parts: 255,           // gossip.md §8.7
            push_pull_state: 20 * MIB,     // gossip.md §8.7
            push_pull_nodes: 1_048_576,    // gossip.md §8.7
            stream_user_msg: 20 * MIB,     // gossip.md §8.7
            stream_decompressed: 40 * MIB, // gossip.md §8.7, §8.4
            udp_receive_buffer: 65_536,    // gossip.md §8.7
            udp_budget: 1400,              // gossip.md §8.7, §11.2
            // ruling: M4b-Q5; a sender compresses only what it would send as one datagram
            // (gossip.md §8.3 step 1, §11.2), so the receive buffer bounds it.
            datagram_decompressed: 65_536,
            // ruling: M4b-Q5; §8.2 sets no depth, the deepest capture has 2.
            max_nesting: 4,
            // ruling: M4b-Q11; no protocol fact involved.
            max_inbound_streams: 256,
            // ruling: M4b-Q34; the depth of one hand-off queue (gossip.md §9.1), so relay
            // state from untrusted indirect pings stays as bounded as the queued messages.
            max_relays: 1024,
            // ruling: M4b-Q46; a legitimate datagram carries one (§8.2 obs: a compound of two
            // pings got two acks), so 8 bounds the replies one datagram can trigger.
            max_replies_per_packet: 8,
            // ruling: M4b-Q59; at most 4 x the 40 MiB decompressed limit (gossip.md §8.7) for
            // bodies being read, plus up to `push_pulls` decoded push/pulls (about 0.1 GB
            // each at the defaults, see the crate's accepted risks) held through a reply the
            // peer may read slowly (until the TCP timeout) and through the merge.
            stream_decodes: 4,
            push_pulls: 128, // gossip.md §8.6
            // ruling: M4b-Q60; a body that trickles in loses its decode permit.
            stream_body_rate: MIB,
            stream_body_grace: Duration::from_secs(1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // req: ARC-6
    #[test]
    fn defaults_are_the_library_limits_and_rulings() {
        let l = Limits::default();
        // gossip.md §8.7
        assert_eq!((l.meta, l.label, l.compound_parts), (512, 255, 255));
        assert_eq!((l.push_pull_state, l.push_pull_nodes), (20 << 20, 1 << 20));
        assert_eq!(
            (l.stream_user_msg, l.stream_decompressed),
            (20 << 20, 40 << 20)
        );
        assert_eq!((l.udp_receive_buffer, l.udp_budget), (65_536, 1400));
        // rulings M4b-Q5 and M4b-Q11
        assert_eq!(
            (
                l.datagram_decompressed,
                l.max_nesting,
                l.max_inbound_streams
            ),
            (65_536, 4, 256)
        );
        assert_eq!(l.max_relays, 1024); // ruling M4b-Q34
        assert_eq!(l.max_replies_per_packet, 8); // ruling M4b-Q46
        assert_eq!(l.stream_decodes, 4); // ruling M4b-Q59
        assert_eq!(l.push_pulls, 128); // gossip.md §8.6
        // ruling M4b-Q60
        assert_eq!(
            (l.stream_body_rate, l.stream_body_grace),
            (1 << 20, Duration::from_secs(1))
        );
    }
}
