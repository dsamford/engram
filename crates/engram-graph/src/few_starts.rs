//! A HOP FROM A FEW NODES READS THEIR RELATIONSHIPS and gathers nothing of the others.
//!
//! The hop's aggregate scan ([`crate::batch`]) reads every relationship of the hop's types, or, where it
//! may, the ones of the nodes a declared key selects. It may not where the statement reads anything of the
//! relationship, or the hop names no type: three nodes with a dozen relationships each then gathered every
//! relationship of the graph, their ends and a column of them, before one of the three was looked at.
//!
//! THE RULE, by what is held: the relationships of the nodes in hand are counted, and no further than a
//! [`ROWS_TO_A_RECORD`]th of all there are of the types, which is what as many records read one by one
//! cost beside a scan. Fewer, and the statement is matched from those nodes. More, and it is scanned as
//! ever, that much of its keys read for nothing.
//!
//! AND NO TABLE IS BUILT FOR IT. An adjacency table is admitted by how many nodes the whole graph was
//! asked about since its last change, so the first hop after a thousand others would build one for these
//! few: while they are read ([`reading_theirs_alone`]), what is not held is not built.

use std::cell::Cell;

use engram_observe::counted;

use crate::rel_index::ROWS_TO_A_RECORD;
use crate::{Dir, Graph};

/// The fewest relationships of a hop's types for which its nodes are counted first: below it either way
/// is some tens of milliseconds at most.
pub(crate) const ALL_AT_LEAST: u64 = 1 << 16;

/// The most nodes of a label that are in hand without a key.
pub(crate) const A_SMALL_LABEL: u64 = 1_024;

std::thread_local! {
    static THEIRS_ALONE: Cell<bool> = const { Cell::new(false) };
}

/// Whether this thread reads the relationships of a few nodes ([`reading_theirs_alone`]).
pub(crate) fn theirs_alone() -> bool {
    THEIRS_ALONE.with(Cell::get)
}

/// `f`, with no adjacency table built on this thread's account: one that is held answers as ever.
pub(crate) fn reading_theirs_alone<R>(f: impl FnOnce() -> R) -> R {
    struct Back(bool);
    impl Drop for Back {
        fn drop(&mut self) {
            THEIRS_ALONE.with(|t| t.set(self.0));
        }
    }
    let _back = Back(THEIRS_ALONE.with(|t| t.replace(true)));
    f()
}

impl Graph {
    /// Whether `nodes` have few relationships of `tokens` in `dir`, one side, beside `all` there are.
    pub(crate) fn are_few_beside(&self, nodes: &[u64], dir: Dir, tokens: &Option<Vec<u32>>, all: u64) -> bool {
        let most = all / ROWS_TO_A_RECORD;
        let tag = if matches!(dir, Dir::In) { b'I' } else { b'O' };
        let mut rows = nodes.len() as u64;
        // Those whose keys were walked for it.
        let mut walked = 0u64;
        for (i, &node) in nodes.iter().enumerate() {
            if rows > most || (crate::cancel::every(i as u32) && crate::cancel::cancel_requested()) {
                break;
            }
            // A table that is held says it without a walk, one that is behind closely enough.
            if let Some(n) = self.adjacent_slim_len_estimate(node, dir, tokens) {
                rows = rows.saturating_add(n as u64);
                continue;
            }
            let mut want = vec![tag];
            want.extend_from_slice(&node.to_be_bytes());
            let mut count = |want: &[u8]| {
                self.store.for_each_key_span(&self.index, want, u64::MAX, &mut |_| {
                    walked += 1;
                    rows += 1;
                    rows <= most
                });
            };
            match tokens {
                None => count(&want),
                Some(types) => {
                    for t in types {
                        want.truncate(1 + 8);
                        want.extend_from_slice(&t.to_be_bytes());
                        count(&want);
                    }
                }
            }
        }
        counted!("graph.relationships counted to see whether a few nodes have few", walked);
        rows <= most
    }
}
