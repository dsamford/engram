//! The tree a statement was last served for its shortest paths and its graph could not keep
//! (`bfs_trees.rs`: it is larger than the trees' bound), kept by the statement: its rows from
//! one start then walk once. It is on the statement's meter for as long as it is held, and is
//! let go of before another is built in its place and, as every memo of a run is, as the
//! statement ends (`run_memos.rs`). It never costs the statement its answer: it is not kept
//! where the statement then holds more than three quarters of its share, and goes before a
//! refusal (`memo_held.rs`).
//!
//! A thread keeps two at most, one for each of what is asked ([`Asks`]): a row of
//! `allShortestPaths` asks both, and each would put the other's out of its place.

use std::sync::Arc;

use super::run_memos::LAST_TREES;
use super::{RunOnGraph, run_on};
use crate::bfs_trees::BfsTree;
use crate::memo_held::MemoHeld;
use crate::{Dir, Graph, RunError, statement_view};

/// What a tree is asked for.
#[derive(Clone, Copy)]
pub(super) enum Asks {
    /// A path from its start.
    APath = 0,
    /// How far each node is from the far end.
    Distances = 1,
}

/// A tree this thread keeps for the statement it runs, or runs part of.
pub(super) struct Last {
    /// The statement, and the graph the tree is of.
    run: RunOnGraph,
    source: u64,
    dir: Dir,
    types: Option<Vec<u32>>,
    max: u64,
    /// The adjacency epoch of its types, read before it was walked.
    epoch: u64,
    tree: Arc<BfsTree>,
    /// Its place here. The tree's own bytes are on the meter with the tree.
    _held: MemoHeld,
}

/// Those a thread keeps, each in the place of what it is asked for.
pub(super) type LastTrees = [Option<Last>; 2];

/// [`Graph::forward_bfs_tree`], or the same tree as this statement was served last: where it
/// stands for what the relationships are now.
pub(super) fn tree_of(
    graph: &Graph,
    asks: Asks,
    source: u64,
    dir: Dir,
    types: &Option<Vec<u32>>,
    max: u64,
) -> Result<Arc<BfsTree>, RunError> {
    let place = asks as usize;
    // What a transaction has written moves no epoch: its trees are for one search each.
    let run = if graph.in_txn_with_writes() {
        None
    } else {
        run_on(graph)
    };
    let epoch = graph.adjacency_epoch(types);
    let served = LAST_TREES.with(|l| {
        let l = l.borrow();
        let last = l[place].as_ref()?;
        let same = Some(last.run) == run
            && last.source == source
            && last.dir == dir
            && last.max == max
            && last.types == *types
            && last.epoch >= epoch;
        same.then(|| Arc::clone(&last.tree))
    });
    if let Some(tree) = served {
        return Ok(tree);
    }
    // Before the next is built, so that the statement holds one of the two and not both.
    drop(LAST_TREES.with(|l| l.borrow_mut()[place].take()));
    let tree = graph.forward_bfs_tree(source, dir, types, max)?;
    #[cfg(test)]
    if let Some(meanwhile) = tests::MEANWHILE.take() {
        meanwhile(graph);
    }
    // One its graph kept is the graph's to count, also where it has let go of it by now.
    if let Some(run) = run
        && !tree.was_kept()
        && statement_view::keeps()
        && let Some(held) = MemoHeld::of(std::mem::size_of::<Last>() as u64)
    {
        let last = Last {
            run,
            source,
            dir,
            types: types.clone(),
            max,
            epoch,
            tree: Arc::clone(&tree),
            _held: held,
        };
        LAST_TREES.with(|l| l.borrow_mut()[place] = Some(last));
    }
    Ok(tree)
}

#[cfg(test)]
mod tests {
    use super::super::{CarryStatement, StatementScope, statement_run};
    use super::*;
    use engram_key::{Namespace, Realm};
    use engram_store::Store;
    use std::collections::BTreeMap;

    thread_local! {
        /// What another thread does between a tree's being served and its being kept here.
        pub(super) static MEANWHILE: std::cell::Cell<Option<fn(&Graph)>> = const { std::cell::Cell::new(None) };
    }

    /// Every part on the thread that asks, as a helper that is kept runs them.
    struct Here;

    impl crate::ScopedExec for Here {
        fn width(&self) -> usize {
            1
        }

        fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
            (0..n).for_each(f);
        }
    }

    /// Ten nodes in a ring, of which the graph keeps no tree.
    fn ring() -> (Graph, Vec<u64>) {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let all: Vec<u64> = (0..10)
            .map(|_| g.create_node(&["Dot".to_string()], &BTreeMap::new()).expect("a node"))
            .collect();
        for i in 0..10 {
            step(&g, &all, i, i + 1);
        }
        g.set_prop_column_budget(0);
        (g, all)
    }

    fn step(g: &Graph, all: &[u64], from: usize, to: usize) {
        g.create_rel(all[from], "STEP", all[to % 10], &BTreeMap::new())
            .expect("a relationship");
    }

    /// Whether a tree from `source` was built when it was asked for.
    fn built(g: &Graph, asks: Asks, source: u64) -> bool {
        let (tree, counters) = engram_observe::with_counters(|| tree_of(g, asks, source, Dir::Out, &None, 20));
        assert!(
            tree.expect("built").depth(source) == Some(0),
            "it is the tree from there"
        );
        counters.contains_key("graph.bfs forward trees built")
    }

    fn held() -> usize {
        LAST_TREES.with(|l| l.borrow().iter().flatten().count())
    }

    /// THE LAST TREE OF EACH USE serves until another is asked for or a relationship is
    /// written, and goes with its statement.
    #[test]
    fn a_statement_is_served_its_last_tree_until_it_ends() {
        let (g, all) = ring();
        {
            let _scope = StatementScope::enter();
            assert!(built(&g, Asks::APath, all[0]));
            assert!(built(&g, Asks::Distances, all[5]));
            assert!(
                !built(&g, Asks::APath, all[0]),
                "the last tree of one use stands beside the other's"
            );
            assert!(
                !built(&g, Asks::Distances, all[5]),
                "the last tree of one use stands beside the other's"
            );
            assert_eq!(held(), 2);
            assert!(built(&g, Asks::APath, all[1]));
            assert!(built(&g, Asks::APath, all[0]), "one of each use is kept, and no more");
            step(&g, &all, 0, 3);
            assert!(
                built(&g, Asks::APath, all[0]),
                "a tree from before a write is not served after it"
            );
        }
        assert_eq!(held(), 0, "a tree goes with its statement");
        assert!(built(&g, Asks::APath, all[0]));
        assert_eq!(held(), 0, "outside a statement none is kept");
        // What the graph keeps itself the statement does not hold.
        g.set_prop_column_budget(1 << 20);
        let _scope = StatementScope::enter();
        assert!(built(&g, Asks::APath, all[2]));
        assert_eq!(held(), 0, "a tree its graph keeps is its graph's alone");
    }

    /// A TREE ITS GRAPH KEPT IS NEVER THE STATEMENT'S, not even where another thread puts it
    /// out just as it is served and nothing but the statement holds it: it is on no meter.
    #[test]
    fn a_tree_put_out_as_it_is_served_is_not_taken_for_the_statements() {
        let (g, all) = ring();
        g.set_prop_column_budget(1 << 20);
        let _scope = StatementScope::enter();
        let put_out: fn(&Graph) = |g| assert_eq!(g.let_go_of_bfs_trees(), 0, "the statement holds it");
        MEANWHILE.set(Some(put_out));
        assert!(built(&g, Asks::APath, all[0]));
        assert!(MEANWHILE.take().is_none(), "the premise: it was put out meanwhile");
        assert_eq!(
            held(),
            0,
            "a tree its graph kept and let go of is not kept by the statement"
        );
        assert!(built(&g, Asks::APath, all[0]), "the premise: the graph has it no more");
    }

    /// A HELPER KEEPS IT from one part of a statement to the next, and not into another's.
    #[test]
    fn a_helper_keeps_the_last_tree_for_one_statement_alone() {
        let (g, all) = ring();
        let run = || {
            let _scope = StatementScope::enter();
            statement_run()
        };
        let (one, other) = (run(), run());
        std::thread::scope(|s| {
            s.spawn(|| {
                let part = |run, f: &(dyn Fn(usize) + Sync)| {
                    let carried = CarryStatement {
                        inner: Arc::new(Here),
                        projections: None,
                        run,
                    };
                    crate::ScopedExec::for_each(&carried, 1, f);
                };
                part(one, &|_| assert!(built(&g, Asks::APath, all[0])));
                part(one, &|_| {
                    assert!(
                        !built(&g, Asks::APath, all[0]),
                        "a helper's next part walks no second time"
                    )
                });
                part(other, &|_| {
                    assert_eq!(held(), 0, "a helper holds no tree of another statement")
                });
            });
        });
    }
}
