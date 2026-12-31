//! The nodes a hop's far end can be, where the pattern fixes it by a property's value
//! ([`Graph::constant_end_ids`]), kept by the graph for the rows and statements that ask for
//! the same: held to a bound in bytes and to [`ENDS_MAX`], in the memory report, and let go
//! of with the adjacency rung of the memory reclaim (`reclaim.rs`).

use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::Value;
use engram_observe::counted;

use crate::stmt_memory::{in_statement, value_bytes};
use crate::{Graph, let_go_held, reclaim};

/// The sets kept at most, whatever they hold.
const ENDS_MAX: usize = 64;

/// What they may hold together, as a part of what the property columns may: 32 MiB at the
/// columns' default. And at the least: a hop asks for its set at every row, so a graph that
/// is given no room for its columns still keeps the one or two its statement asks for.
const PART_OF_THE_COLUMNS: u64 = 32;
const LEAST: u64 = 1024 * 1024;

/// The nodes under one label with one value of a property.
struct Ends {
    label: String,
    key: String,
    value: Value,
    /// The property's epoch they were found at.
    epoch: u64,
    /// Ascending.
    ids: Arc<Vec<u64>>,
    bytes: u64,
}

/// The sets a graph keeps.
#[derive(Default)]
pub(crate) struct ConstantEnds {
    kept: Vec<Ends>,
    /// The sum of what they hold.
    bytes: u64,
    /// When a statement last read or kept one, as the reclaim stamps what it reads.
    hot: AtomicU64,
}

impl ConstantEnds {
    /// How many there are, and their bytes.
    pub(crate) fn held(&self) -> (usize, u64) {
        (self.kept.len(), self.bytes)
    }

    /// The bytes of those no statement holds, and when a statement last read one.
    pub(crate) fn alone(&self) -> (u64, u64) {
        let alone = self.kept.iter().filter(|e| Arc::strong_count(&e.ids) == 1).map(|e| e.bytes).sum();
        (alone, self.hot.load(Relaxed))
    }

    pub(crate) fn clear(&mut self) {
        drop(self.empty());
    }

    fn empty(&mut self) -> Vec<Ends> {
        self.bytes = 0;
        std::mem::take(&mut self.kept)
    }

    fn note_use(&self) {
        if in_statement() {
            reclaim::stamp(&self.hot);
        }
    }

    /// Keeps `ends` beside the others where there is room, else alone; those of its label
    /// and property that no longer stand go either way. What went.
    fn keep(&mut self, ends: Ends, bound: u64) -> Vec<Ends> {
        let (stay, mut gone): (Vec<Ends>, Vec<Ends>) = self
            .empty()
            .into_iter()
            .partition(|e| e.epoch == ends.epoch || e.label != ends.label || e.key != ends.key);
        let held: u64 = stay.iter().map(|e| e.bytes).sum();
        if stay.len() < ENDS_MAX && held.saturating_add(ends.bytes) <= bound {
            self.kept = stay;
            self.bytes = held;
        } else {
            gone.extend(stay);
        }
        self.bytes = self.bytes.saturating_add(ends.bytes);
        self.kept.push(ends);
        gone
    }
}

/// What the sets may hold beside a budget of `columns` bytes for the property columns.
fn bound_beside(columns: usize) -> u64 {
    (columns as u64 / PART_OF_THE_COLUMNS).max(LEAST)
}

/// Lets go of what the graph kept, outside its lock: the memory line goes on naming a set a
/// statement still holds.
fn free(gone: Vec<Ends>) {
    for e in &gone {
        let_go_held::file(&e.ids, e.bytes);
    }
}

impl Graph {
    /// The kept nodes of `label` whose `key` is `value`, where they stand at `epoch`.
    pub(crate) fn kept_constant_ends(
        &self,
        label: &str,
        key: &str,
        value: &Value,
        epoch: u64,
    ) -> Option<Arc<Vec<u64>>> {
        let ends = self.end_set_memo.borrow();
        let found = ends
            .kept
            .iter()
            .find(|e| e.epoch == epoch && e.label == label && e.key == key && e.value == *value)?;
        ends.note_use();
        Some(Arc::clone(&found.ids))
    }

    /// Keeps them for the next to ask, where they are no larger than all may be together.
    pub(crate) fn keep_constant_ends(&self, label: &str, key: &str, value: &Value, epoch: u64, ids: &Arc<Vec<u64>>) {
        let names = std::mem::size_of::<Ends>() + label.len() + key.len();
        let ends = Ends {
            label: label.to_string(),
            key: key.to_string(),
            value: value.clone(),
            epoch,
            ids: Arc::clone(ids),
            bytes: (names as u64)
                .saturating_add(value_bytes(value))
                .saturating_add((ids.capacity() * std::mem::size_of::<u64>()) as u64),
        };
        let bound = bound_beside(self.prop_column_budget());
        if ends.bytes > bound {
            counted!("graph.constant end set past the sets' bound was served and not kept");
            return;
        }
        let gone = {
            let mut kept = self.end_set_memo.borrow_mut();
            let gone = kept.keep(ends, bound);
            kept.note_use();
            gone
        };
        free(gone);
    }

    /// The property columns' budget is `columns` bytes from now: sets past their part of it
    /// go.
    pub(crate) fn hold_constant_ends_beside(&self, columns: usize) {
        if self.end_set_memo.borrow().bytes > bound_beside(columns) {
            self.let_go_of_constant_ends();
        }
    }

    /// Lets go of every kept set: the bytes of those no statement holds, which that frees.
    pub(crate) fn let_go_of_constant_ends(&self) -> u64 {
        let (alone, gone) = {
            let mut ends = self.end_set_memo.borrow_mut();
            (ends.alone().0, ends.empty())
        };
        free(gone);
        alone
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(key: &str, value: i64, epoch: u64, ids: u64) -> Ends {
        Ends {
            label: "L".into(),
            key: key.into(),
            value: Value::Int(value),
            epoch,
            ids: Arc::new((0..ids).collect()),
            bytes: ids * 8,
        }
    }

    #[test]
    fn the_kept_ends_hold_no_more_than_their_bound_and_none_that_no_longer_stands() {
        let mut kept = ConstantEnds::default();
        assert!(kept.keep(of("k", 1, 7, 100), 2_000).is_empty());
        assert!(kept.keep(of("k", 2, 7, 100), 2_000).is_empty());
        assert_eq!(kept.held(), (2, 1_600), "both fit");
        // Past the bound the last stands alone.
        assert_eq!(kept.keep(of("k", 3, 7, 100), 2_000).len(), 2, "the two before it made room");
        assert_eq!(kept.held(), (1, 800), "the kept ends hold no more than their bound");
        // Found before a write of the property: nothing can read it again.
        assert_eq!(kept.keep(of("k", 3, 8, 10), 2_000).len(), 1, "the one that no longer stands");
        assert_eq!(kept.held(), (1, 80), "what no longer stands is not kept beside what does");
        // Another property's is untouched by that.
        assert!(kept.keep(of("j", 3, 2, 10), 2_000).is_empty());
        assert_eq!(kept.held(), (2, 160));
        // One a statement holds is not counted as what letting go would free.
        let held = Arc::clone(&kept.kept[0].ids);
        assert_eq!(kept.alone().0, 80, "one of the two is a statement's");
        drop(held);
        kept.clear();
        assert_eq!(kept.held(), (0, 0));
    }
}
