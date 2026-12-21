//! The transmit-limited broadcast queue (unsu `docs/protocol/gossip.md` §11.1).

use std::cmp::Reverse;

/// Identifies one queued message; [`BroadcastQueue::is_done`] reports its completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BroadcastId(u64);

#[derive(Debug)]
struct Entry {
    id: u64,
    name: Option<String>,
    msg: Vec<u8>,
    transmits: u32,
}

impl Entry {
    /// gossip.md §11.1 order: lowest count, then longer, then newer.
    fn key(&self) -> (u32, Reverse<usize>, Reverse<u64>) {
        (self.transmits, Reverse(self.msg.len()), Reverse(self.id))
    }
}

/// `mult x ceil(log10(n + 1))` (gossip.md §11.1), saturating.
#[must_use]
pub fn retransmit_limit(mult: u32, n: usize) -> u32 {
    let target = u128::try_from(n).unwrap_or(u128::MAX).saturating_add(1);
    let mut digits = 0u32;
    let mut pow = 1u128;
    while pow < target {
        // pow < target <= 2^64, so this cannot overflow u128.
        pow = pow.saturating_mul(10);
        digits += 1;
    }
    mult.saturating_mul(digits)
}

/// Messages awaiting gossip, each with a transmit count.
#[derive(Debug)]
pub struct BroadcastQueue {
    mult: u32,
    next_id: u64,
    entries: Vec<Entry>,
}

impl BroadcastQueue {
    /// `retransmit_mult` is the product's retransmit multiplier (gossip.md §11.1).
    #[must_use]
    pub fn new(retransmit_mult: u32) -> Self {
        Self {
            mult: retransmit_mult,
            next_id: 0,
            entries: Vec::new(),
        }
    }

    /// Queues `msg`. A named push removes any queued message with the same name, completing it
    /// (gossip.md §11.1 Replacement).
    pub fn push(&mut self, name: Option<String>, msg: Vec<u8>) -> BroadcastId {
        if name.is_some() {
            self.entries.retain(|e| e.name != name);
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.entries.push(Entry {
            id,
            name,
            msg,
            transmits: 0,
        });
        BroadcastId(id)
    }

    /// Picks messages for one packet (gossip.md §11.1 "Picking for one packet"). `members`
    /// feeds the retransmit limit.
    pub fn pick(&mut self, overhead: usize, limit: usize, members: usize) -> Vec<Vec<u8>> {
        let max = retransmit_limit(self.mult, members);
        self.entries.sort_by_key(Entry::key);
        let mut used = 0usize;
        let mut out = Vec::new();
        let mut taken = Vec::new();
        for (i, e) in self.entries.iter().enumerate() {
            let free = limit.saturating_sub(used).saturating_sub(overhead);
            if free == 0 {
                break;
            }
            // Free space only shrinks, so one pass in order equals the repeated
            // "first that fits" scan per count.
            if e.msg.len() <= free {
                used = used.saturating_add(e.msg.len()).saturating_add(overhead);
                out.push(e.msg.clone());
                taken.push(i);
            }
        }
        for &i in &taken {
            if let Some(e) = self.entries.get_mut(i) {
                e.transmits = e.transmits.saturating_add(1);
            }
        }
        // ruling: a limit of 0 (no members) still sends once; the doc's "taken limit times"
        // does not cover it and dropping unsent messages would lose them.
        // ruling: the leave check also drops untaken entries whose count reaches a lower limit after members shrink; they were already sent that many times.
        self.entries.retain(|e| e.transmits < max.max(1));
        out
    }

    /// True once the message was replaced, pruned or reached the retransmit limit.
    #[must_use]
    pub fn is_done(&self, id: BroadcastId) -> bool {
        !self.entries.iter().any(|e| e.id == id.0)
    }

    /// Messages still queued.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when nothing is queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Drops from the most transmitted, shortest, oldest end until at most `max` remain
    /// (gossip.md §11.1 Pruning).
    pub fn prune(&mut self, max: usize) {
        self.entries.sort_by_key(Entry::key);
        self.entries.truncate(max);
    }
}
