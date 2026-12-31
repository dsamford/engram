//! THE NODES A HOP MAY END AT, learnt before the hop is walked and used only to
//! skip relationships whose rows would be dropped after it. The hop and every
//! condition stay in the plan and decide each row as they did: a set can cost time
//! and cannot add, lose or change a row.

mod stage;

pub use stage::{Begins, By, Learnt, Made, Step, cannot_raise, from_behind, learn, sides};

use crate::planner_cost::Probed;

/// Ids, each once: ascending, and beside that one bit an id where they lie
/// close enough together that the bits take no more room than the ids.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeSet {
    ids: Vec<u64>,
    /// One bit an id from `ids[0]` on; empty where they lie too far apart.
    bits: Vec<u64>,
}

impl NodeSet {
    /// A set of `ids`, in any order and with repeats.
    #[must_use]
    pub fn of(mut ids: Vec<u64>) -> NodeSet {
        ids.sort_unstable();
        NodeSet::of_sorted(ids)
    }

    /// A set of `ids` in ascending order; a repeat is held once.
    #[must_use]
    pub fn of_sorted(mut ids: Vec<u64>) -> NodeSet {
        debug_assert!(ids.is_sorted(), "a set's ids are ascending");
        ids.dedup();
        let mut bits = Vec::new();
        if let (Some(&first), Some(&last)) = (ids.first(), ids.last()) {
            let words = (last - first) / 64 + 1;
            if words <= ids.len() as u64 {
                bits = vec![0u64; words as usize];
                for id in &ids {
                    let at = id - first;
                    bits[(at / 64) as usize] |= 1 << (at % 64);
                }
            }
        }
        NodeSet { ids, bits }
    }

    /// Whether it holds `id`.
    #[inline]
    #[must_use]
    pub fn contains(&self, id: u64) -> bool {
        if self.bits.is_empty() {
            return self.ids.binary_search(&id).is_ok();
        }
        let Some(at) = id.checked_sub(self.ids[0]) else {
            return false;
        };
        usize::try_from(at / 64).is_ok_and(|word| self.bits.get(word).is_some_and(|w| (w >> (at % 64)) & 1 == 1))
    }

    /// Its ids, ascending.
    #[must_use]
    pub fn ids(&self) -> &[u64] {
        &self.ids
    }

    /// How many it holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// Whether it holds none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// Those both hold.
    #[must_use]
    pub fn and(&self, other: &NodeSet) -> NodeSet {
        let (few, many) = if self.len() <= other.len() { (self, other) } else { (other, self) };
        NodeSet::of_sorted(few.ids.iter().copied().filter(|id| many.contains(*id)).collect())
    }

    /// How it is asked, for what asking costs.
    #[must_use]
    pub fn probed(&self) -> Probed {
        if self.bits.is_empty() { Probed::Sorted(self.len()) } else { Probed::Bits }
    }

    /// The bytes it holds, for its statement's meter.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        ((self.ids.capacity() + self.bits.capacity()) * 8) as u64
    }
}
