//! INDEXES OVER RELATIONSHIPS AND OF POINTS, MADE OFF THE STATEMENTS THAT SEEK BY THEM.
//!
//! Such an index is made by the first seek after a start, and one over millions takes seconds from
//! memory and longer from a disk. With a thread to build it ([`Graph::set_index_build_on_thread`]) no
//! statement waits for it: the statement asks for it and is answered by the walk, as without an index,
//! and so is every other until it is made. An undeclared index of a label is waited for instead
//! (`index_asks`): there the walk is of every record, here most often of a column.
//!
//! A SMALL ONE STAYS WITH ITS STATEMENT, by the bound the other builds stay by: made in about a second
//! or less, it is worth more to the statement than a walk. So does any on a graph with no such thread,
//! a library's or a server's without `--index-build-thread`: there it costs about what one walk costs,
//! and only once.
//!
//! WHAT IS WRITTEN INTO ONE stands beside its base until there is much of it, and is then folded into it,
//! which copies all the index ([`Graph::folded`]). One at a time does that: the thread for a large one,
//! where there is a thread, and otherwise a statement that found it due. Whoever seeks meanwhile reads
//! base and what stands beside it, and publishes nothing, or the fold would be of an index gone by.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::sync::Mutex;

use std::sync::Arc;

use engram_observe::counted;
use engram_store::{FoldJob, RangeIndex};

use crate::Graph;
use crate::rel_index::BuildHold;

/// How many entries of an index are folded between two looks at the stop and the room.
const FOLDED_AT_ONCE: usize = 65_536;

/// An index asked of the build thread.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Wanted {
    /// Over a property of the relationships of a type.
    OfRelationships { ty: String, prop: String },
    /// Of the points under a property.
    OfPoints { prop: String },
}

/// The indexes asked for, each until its build has ended.
pub(crate) type WantedIndexes = Mutex<BTreeSet<Wanted>>;

std::thread_local! {
    static IS_MAKING: Cell<bool> = const { Cell::new(false) };
}

/// This thread makes one until this drops, a build that unwinds too.
struct Making;

impl Making {
    fn begun() -> Making {
        IS_MAKING.with(|m| m.set(true));
        Making
    }
}

impl Drop for Making {
    fn drop(&mut self) {
        IS_MAKING.with(|m| m.set(false));
    }
}

/// Whether so much is written beside `index`'s base that it is to be folded into it.
pub(crate) fn is_due(index: &RangeIndex) -> bool {
    index.overlay_len() > RangeIndex::FOLD_AT
}

/// Whether this thread makes and folds what was asked for, and `index` is due.
pub(crate) fn is_folded_by_this_thread(index: &RangeIndex) -> bool {
    IS_MAKING.with(Cell::get) && is_due(index)
}

impl Graph {
    /// `index` with what is written beside its base folded into it: the same entries. As it is where
    /// there is no room for the second copy, and where the statement or the builds are stopped: whoever
    /// asked goes on with it, and hears a stop of its own at its next look.
    pub(crate) fn folded(&self, index: RangeIndex) -> RangeIndex {
        let copy = index.approx_bytes() as u64;
        let Some(mut hold) = BuildHold::begun() else {
            return index;
        };
        let index = Arc::new(index);
        let mut job = FoldJob::new(Arc::clone(&index));
        loop {
            if !hold.goes_on(0, copy) {
                counted!("graph.an index was not folded: its stop came, or there was no room for its copy");
                drop(job);
                return Arc::try_unwrap(index).unwrap_or_else(|held| (*held).clone());
            }
            if job.step(FOLDED_AT_ONCE) {
                return job.finish();
            }
        }
    }

    /// Whether the index `wanted`, whose build reads about as much as `records` records, is left to the
    /// build thread, which is asked for it then: the statement goes without.
    pub(crate) fn leaves_to_the_thread(&self, records: u64, wanted: impl FnOnce() -> Wanted) -> bool {
        // A statement that can't be stopped is a caller's own, which waits for what it asks.
        let mine = !self.index_build_on_thread.get() || IS_MAKING.with(Cell::get) || crate::cancel::current().is_none();
        if mine || records <= self.index_asks.stays_up_to() {
            return false;
        }
        if self.wanted_indexes.lock().unwrap_or_else(|e| e.into_inner()).insert(wanted()) {
            counted!("graph.an index over relationships or of points was asked of the build thread");
        }
        true
    }

    /// Make every index over relationships or of points that was asked for, one at a time, until none is
    /// left or `stop` says so; how many are had. A part of the build thread's turn
    /// ([`Graph::build_asked_range_indexes`]), under its view and its stop.
    pub(crate) fn make_wanted_indexes(&self, stop: &dyn Fn() -> bool) -> usize {
        let wanted = || self.wanted_indexes.lock().unwrap_or_else(|e| e.into_inner());
        let mut had = 0;
        while !stop() {
            let Some(next) = wanted().first().cloned() else { break };
            let made = {
                let _making = Making::begun();
                match &next {
                    Wanted::OfRelationships { ty, prop } => {
                        let is_there = self.hint_catalogue().is_ok_and(|c| c.is_over_relationships(ty, prop));
                        if is_there { self.is_sought_by_an_index(std::slice::from_ref(ty), prop, true) } else { Ok(false) }
                    }
                    Wanted::OfPoints { prop } => {
                        let is_there = self.hint_catalogue().is_ok_and(|c| c.points().any(|(_, at)| at == prop));
                        if is_there { self.has_a_point_index(prop) } else { Ok(false) }
                    }
                }
            };
            had += usize::from(matches!(made, Ok(true)));
            // Let go of once its build has ended: a statement that asks meanwhile asks for the same.
            wanted().remove(&next);
        }
        had
    }
}
