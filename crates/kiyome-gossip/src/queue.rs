//! The transmit-limited broadcast queue (unsu `docs/protocol/gossip.md` §11.1).

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Bound;

/// Identifies one queued message; [`BroadcastQueue::is_done`] reports its completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BroadcastId(u64);

struct Entry {
    id: u64,
    name: Option<String>,
    msg: Vec<u8>,
    transmits: u32,
}

/// Without the message, which can hold a gossip key.
impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Entry")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("len", &self.msg.len())
            .field("transmits", &self.transmits)
            .finish()
    }
}

impl Entry {
    fn key(&self) -> Key {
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

/// The gossip.md §11.1 order: lowest count, then longer, then newer.
type Key = (u32, Reverse<usize>, Reverse<u64>);

/// Messages awaiting gossip, each with a transmit count.
///
/// Kept in §11.1 order with indexes by name and id, so a push costs `O(log n)` and a pick
/// seeks instead of walking the queue: a push/pull may queue up to 1 048 576 `alive` messages
/// at once (§8.7, §10.10).
#[derive(Debug)]
pub struct BroadcastQueue {
    mult: u32,
    next_id: u64,
    entries: BTreeMap<Key, Entry>,
    names: HashMap<String, Key>,
    ids: HashSet<u64>,
    /// Entries examined or moved, for [`BroadcastQueue::work`].
    work: u64,
}

impl BroadcastQueue {
    /// `retransmit_mult` is the product's retransmit multiplier (gossip.md §11.1).
    #[must_use]
    pub fn new(retransmit_mult: u32) -> Self {
        Self {
            mult: retransmit_mult,
            next_id: 0,
            entries: BTreeMap::new(),
            names: HashMap::new(),
            ids: HashSet::new(),
            work: 0,
        }
    }

    /// Queues `msg`. A named push removes any queued message with the same name, completing it
    /// (gossip.md §11.1 Replacement).
    pub fn push(&mut self, name: Option<String>, msg: Vec<u8>) -> BroadcastId {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let entry = Entry {
            id,
            name,
            msg,
            transmits: 0,
        };
        self.insert(entry);
        BroadcastId(id)
    }

    fn insert(&mut self, entry: Entry) {
        let key = entry.key();
        if let Some(name) = &entry.name
            && let Some(old) = self.names.insert(name.clone(), key)
            && old != key
            && let Some(replaced) = self.entries.remove(&old)
        {
            self.ids.remove(&replaced.id);
            self.work = self.work.saturating_add(1);
        }
        self.work = self.work.saturating_add(1);
        self.ids.insert(entry.id);
        self.entries.insert(key, entry);
    }

    /// Drops every entry from `key` on in queue order, with its name.
    fn drop_from(&mut self, key: Key) {
        for e in self.entries.split_off(&key).into_values() {
            self.work = self.work.saturating_add(1);
            self.ids.remove(&e.id);
            if let Some(name) = e.name {
                self.names.remove(&name);
            }
        }
    }

    /// Picks messages for one packet (gossip.md §11.1 "Picking for one packet"). `members`
    /// feeds the retransmit limit.
    pub fn pick(&mut self, overhead: usize, limit: usize, members: usize) -> Vec<Vec<u8>> {
        let max = retransmit_limit(self.mult, members);
        let mut used = 0usize;
        let mut out = Vec::new();
        let mut taken: Vec<Key> = Vec::new();
        // Within a count, messages run longest first, so the first one that fits is the first
        // at or after `(count, Reverse(free), newest)`. Free space only shrinks, so the next
        // seek starts at the later of that bound and the message just taken; when a count has
        // nothing left that fits, the seek lands on the next count present. The work is one
        // seek per taken message and per count, not a walk of the queue.
        let mut count = 0u32;
        loop {
            let free = limit.saturating_sub(used).saturating_sub(overhead);
            if free == 0 {
                break;
            }
            let bound = (count, Reverse(free), Reverse(u64::MAX));
            let from = match taken.last() {
                Some(last) if last.0 == count && *last >= bound => Bound::Excluded(*last),
                _ => Bound::Included(bound),
            };
            let Some((key, e)) = self.entries.range((from, Bound::Unbounded)).next() else {
                break;
            };
            self.work = self.work.saturating_add(1);
            if key.0 != count {
                count = key.0;
                continue;
            }
            used = used.saturating_add(e.msg.len()).saturating_add(overhead);
            out.push(e.msg.clone());
            taken.push(*key);
        }
        for key in taken {
            if let Some(mut e) = self.entries.remove(&key) {
                e.transmits = e.transmits.saturating_add(1);
                self.insert(e);
            }
        }
        // ruling: M4b-Q64 — a limit of 0 (no members) still sends once; the doc's "taken limit
        // times" does not cover it and dropping unsent messages would lose them.
        // ruling: M4b-Q65 — the leave check also drops untaken entries whose count reaches a
        // lower limit after members shrink; they were already sent that many times.
        self.drop_from((max.max(1), Reverse(usize::MAX), Reverse(u64::MAX)));
        out
    }

    /// True once the message was replaced, pruned or reached the retransmit limit.
    #[must_use]
    pub fn is_done(&self, id: BroadcastId) -> bool {
        !self.ids.contains(&id.0)
    }

    /// The entries `pick` examined and push, replacement and `pick` moved, for linearity
    /// tests. Contract: any loop over the queue in these paths charges it, so a scan per entry
    /// shows as quadratic work.
    #[doc(hidden)]
    #[must_use]
    pub fn work(&self) -> u64 {
        self.work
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
        if let Some(&key) = self.entries.keys().nth(max) {
            self.drop_from(key);
        }
    }
}
