//! Which property columns a graph's cache may hold, told with no lock
//! (ledger L-2672).
//!
//! A hop's end asks the cache for the first property its statement demands,
//! and where the label is past the whole-read ceiling that column is never
//! held: a statement over nine million such ends asked nine million times,
//! each ask took the cache's one lock twice to be told no, and forty workers
//! waited on one another. The lock is now taken only for a column whose slot
//! here says it may be held.

use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, OnceLock};

/// How many slots a graph's columns are counted in: 2 KiB a graph, made as
/// its first column is kept, so a graph that keeps none has none.
const SLOTS: usize = 512;

/// The slots, on cache lines of their own: every ask reads one, and nothing
/// but a column kept or let go of writes one.
#[repr(align(64))]
struct Slots([AtomicU32; SLOTS]);

/// How many columns the cache holds, by a hash of their key.
///
/// WRONG EITHER WAY, IT COSTS TIME AND NO ANSWER, so its reads are relaxed. A
/// slot read at zero beside a column being kept says "not held": the reader
/// reads records, as it would have a moment earlier. A slot over zero for a
/// column not held, another's that shares it or one being let go of, sends
/// the reader to the lock, as before there were slots. The struct is on a
/// cache line of its own, so the lock's word, written at each taking, does
/// not share the line each ask reads.
#[derive(Default)]
#[repr(align(64))]
pub(crate) struct HeldColumns(OnceLock<Arc<Slots>>);

/// One kept column's count in its slot. It is made BEFORE the column's entry
/// is in the cache and dropped with the entry, once it is out of it,
/// whichever road lets go of it, so no road can forget the slot.
pub(crate) struct Seat {
    slots: Arc<Slots>,
    at: usize,
}

/// The slot of a column's key: `(label, property, presence)`.
fn slot(key: (u32, u32, bool)) -> usize {
    let mixed = key.0.wrapping_mul(0x9E37_79B1) ^ key.1.wrapping_mul(0x85EB_CA6B).rotate_left(13) ^ u32::from(key.2);
    (mixed.wrapping_mul(0xC2B2_AE35) >> 23) as usize % SLOTS
}

impl HeldColumns {
    /// Count the column `key` in, for as long as the seat lives.
    pub(crate) fn seat(&self, key: (u32, u32, bool)) -> Seat {
        let slots = self.0.get_or_init(|| Arc::new(Slots(std::array::from_fn(|_| AtomicU32::new(0)))));
        let at = slot(key);
        slots.0[at].fetch_add(1, Relaxed);
        Seat { slots: Arc::clone(slots), at }
    }

    /// Whether the cache may hold the column `key`: `false` only where it
    /// holds none in its slot.
    pub(crate) fn may_hold(&self, key: (u32, u32, bool)) -> bool {
        self.0.get().is_some_and(|slots| slots.0[slot(key)].load(Relaxed) > 0)
    }

    /// Every slot's count, summed: the columns the cache holds.
    #[cfg(test)]
    pub(crate) fn seated(&self) -> usize {
        self.0.get().map_or(0, |slots| slots.0.iter().map(|n| n.load(Relaxed) as usize).sum())
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        let before = self.slots.0[self.at].fetch_sub(1, Relaxed);
        debug_assert!(before > 0, "a column's slot was counted down more often than up");
    }
}
