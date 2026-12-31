//! The trees a shortest path with an upper bound is answered from: every node within so many
//! steps of one, how far it is and by what it was first reached. `shortestPath` reads a
//! length and a path from one; `allShortestPaths` reads how far each node is from the far end.
//!
//! Built under its statement's meter ([`Growing`]), a tree is the statement's until it is
//! let go of or kept. The ones a graph keeps ([`BfsTrees`]) serve the rows and the
//! statements after it from the same start, for as long as no relationship of its types is
//! written. They are held to a bound in bytes and to [`TREES_MAX`], are in the memory
//! report, and go with the adjacency rung of the memory reclaim (`reclaim.rs`).

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use engram_observe::counted;

use crate::interp::held_check;
use crate::spent::spending;
use crate::stmt_memory::{Charge, in_statement};
use crate::{AdjRow, Dir, Graph, RunError, SlimAdj, SpentOn, let_go_held, reclaim, statement_view};

/// The relationships and nodes a build goes over between two looks at its statement's stop
/// and at what it holds, inside one node's relationships too.
const LOOK: usize = 1_024;

/// The trees a graph keeps at most, whatever they hold.
const TREES_MAX: usize = 4_096;

/// What the trees a graph keeps may hold together, as a part of what its property columns
/// may: a quarter, 256 MiB at the columns' default. A deployment that gives a graph less
/// room for its columns gives it less for these, and one that gives none keeps none.
const PART_OF_THE_COLUMNS: usize = 4;

/// What a node of a tree holds: its entry of 32 bytes, in leaves that are from half full to
/// full.
const NODE_BYTES: u64 = 2 * std::mem::size_of::<(u64, Reached)>() as u64;

/// What a node holds besides while its tree grows: its place in the list of those to go on
/// from, which has room for up to twice what is in it.
const FRONTIER_BYTES: u64 = 2 * std::mem::size_of::<u64>() as u64;

/// How a node was first reached.
struct Reached {
    /// The steps to it.
    depth: u64,
    /// The node before it.
    from: u64,
    /// The relationship between the two.
    by: u64,
}

/// The nodes within so many steps of one.
pub(crate) struct BfsTree {
    reached: BTreeMap<u64, Reached>,
    /// Whether it was built to be kept by its graph, which counts it.
    kept: bool,
    /// Its bytes on the meter of the statement that built it, where the graph did not keep
    /// it; nothing where it did.
    _held: Charge,
}

impl BfsTree {
    /// The steps to `node`: `None` where it is further than the tree goes.
    pub(crate) fn depth(&self, node: u64) -> Option<u64> {
        self.reached.get(&node).map(|r| r.depth)
    }

    /// The node before `node` on the way to it, and the relationship between them. The node
    /// the tree begins at names itself.
    pub(crate) fn came_by(&self, node: u64) -> Option<(u64, u64)> {
        self.reached.get(&node).map(|r| (r.from, r.by))
    }

    /// Whether its graph kept it, and may have let go of it since. One it did not keep is on
    /// the meter of the statement that built it for as long as anything holds it.
    pub(crate) fn was_kept(&self) -> bool {
        self.kept
    }

    fn bytes(&self) -> u64 {
        bytes_of(self.reached.len())
    }
}

fn bytes_of(nodes: usize) -> u64 {
    (nodes as u64).saturating_mul(NODE_BYTES)
}

/// What the trees may hold beside a budget of `columns` bytes for the property columns.
fn bound_beside(columns: usize) -> u64 {
    (columns / PART_OF_THE_COLUMNS) as u64
}

/// What a tree was built for: where it begins, the direction, the types' tokens and the
/// steps.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct TreeKey {
    source: u64,
    dir: u8,
    types: Option<Vec<u32>>,
    max: u64,
}

/// The trees a graph keeps, and what they hold together.
#[derive(Default)]
pub(crate) struct BfsTrees {
    /// Each with the adjacency epoch of its types it was built at.
    kept: BTreeMap<TreeKey, (u64, Arc<BfsTree>)>,
    /// The sum of what they hold.
    bytes: u64,
    /// When a statement last read or kept one, as the reclaim stamps what it reads.
    hot: AtomicU64,
}

impl BfsTrees {
    /// How many there are, and their bytes.
    pub(crate) fn held(&self) -> (usize, u64) {
        (self.kept.len(), self.bytes)
    }

    /// The bytes of those no statement holds: what letting go of them all would free.
    pub(crate) fn alone(&self) -> u64 {
        self.kept
            .values()
            .filter(|(_, t)| Arc::strong_count(t) == 1)
            .map(|(_, t)| t.bytes())
            .sum()
    }

    pub(crate) fn hot_stamp(&self) -> u64 {
        self.hot.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn has_room(&self, bytes: u64, bound: u64) -> bool {
        self.kept.len() < TREES_MAX && self.bytes.saturating_add(bytes) <= bound
    }

    fn keep(&mut self, key: TreeKey, epoch: u64, tree: Arc<BfsTree>) {
        self.bytes = self.bytes.saturating_add(tree.bytes());
        self.kept.insert(key, (epoch, tree));
    }

    fn remove(&mut self, key: &TreeKey) -> Option<Arc<BfsTree>> {
        let (_, tree) = self.kept.remove(key)?;
        self.bytes = self.bytes.saturating_sub(tree.bytes());
        Some(tree)
    }

    fn empty(&mut self) -> Vec<Arc<BfsTree>> {
        self.bytes = 0;
        std::mem::take(&mut self.kept).into_values().map(|(_, t)| t).collect()
    }
}

/// Lets go of what the graph kept, outside its lock: the memory line goes on naming a tree a
/// statement still holds.
fn free(gone: Vec<Arc<BfsTree>>) {
    for tree in &gone {
        let_go_held::file(tree, tree.bytes());
    }
}

impl Graph {
    /// The nodes within `max` steps of `source` over `dir` and `type_tokens`: a kept tree
    /// where one stands for what the relationships are now, and built where none does. Among
    /// the ways to a node of the same length it holds the one met first, a node's
    /// relationships taken in the order [`Graph::adjacent_slim`] gives them.
    ///
    /// An error is the statement's: its stop, or its refusal past its share. Nothing is kept
    /// of what was built until then.
    pub(crate) fn forward_bfs_tree(
        &self,
        source: u64,
        dir: Dir,
        type_tokens: &Option<Vec<u32>>,
        max: u64,
    ) -> Result<Arc<BfsTree>, RunError> {
        let key = TreeKey {
            source,
            dir: match dir {
                Dir::Out => 0,
                Dir::In => 1,
                Dir::Both => 2,
            },
            types: type_tokens.clone(),
            max,
        };
        // Read BEFORE the walk: a write during it leaves the tree behind its epoch.
        let epoch = self.adjacency_epoch(type_tokens);
        // A kept tree is what is committed: a transaction with writes of its own neither
        // reads one nor leaves one.
        let private = self.in_txn_with_writes();
        if !private {
            if let Some(tree) = self.kept_bfs_tree(&key, epoch) {
                return Ok(tree);
            }
        }
        counted!("graph.bfs forward trees built");
        let mut growing = Growing::from(self, source);
        let mut frontier = vec![source];
        let mut depth = 0u64;
        while depth < max && !frontier.is_empty() {
            depth += 1;
            for &node in &frontier {
                growing.go_on_from(node, dir, type_tokens, depth)?;
            }
            frontier = std::mem::take(&mut growing.next);
        }
        drop(frontier);
        growing.tell()?;
        let Growing { reached, mut held, .. } = growing;
        let bytes = bytes_of(reached.len());
        // A tree walked across a refused read lacks what it was not shown.
        let bound = if private || !statement_view::keeps() {
            0
        } else {
            bound_beside(self.prop_column_budget())
        };
        if bytes > bound {
            if bound > 0 {
                counted!("graph.bfs forward tree past the trees' bound was served and not kept");
            }
            held.set(bytes)?;
            return Ok(Arc::new(BfsTree {
                reached,
                kept: false,
                _held: held,
            }));
        }
        let tree = Arc::new(BfsTree {
            reached,
            kept: true,
            _held: Charge::none(),
        });
        self.keep_bfs_tree(key, epoch, Arc::clone(&tree), bound);
        // The statement's until here, and the graph's from here.
        drop(held);
        Ok(tree)
    }

    /// The tree kept for `key`, if it stands at `epoch` or after. One that does not is let
    /// go of: nothing can read it again.
    fn kept_bfs_tree(&self, key: &TreeKey, epoch: u64) -> Option<Arc<BfsTree>> {
        {
            let trees = self.bfs_memo.borrow();
            let (at, tree) = trees.kept.get(key)?;
            if *at >= epoch {
                note_use(&trees);
                return Some(Arc::clone(tree));
            }
        }
        let gone = {
            let mut trees = self.bfs_memo.borrow_mut();
            // Another may have put a newer one there meanwhile.
            let behind = trees.kept.get(key).is_some_and(|(at, _)| *at < epoch);
            if behind { trees.remove(key) } else { None }
        };
        free(gone.into_iter().collect());
        None
    }

    /// Keeps `tree`, which holds no more than `bound`: beside the others where there is
    /// room, else beside those that still stand, else alone.
    fn keep_bfs_tree(&self, key: TreeKey, epoch: u64, tree: Arc<BfsTree>, bound: u64) {
        let mut gone: Vec<Arc<BfsTree>> = Vec::new();
        {
            let mut trees = self.bfs_memo.borrow_mut();
            gone.extend(trees.remove(&key));
            if !trees.has_room(tree.bytes(), bound) {
                let behind: Vec<TreeKey> = trees
                    .kept
                    .iter()
                    .filter(|(k, (at, _))| *at < self.adjacency_epoch(&k.types))
                    .map(|(k, _)| k.clone())
                    .collect();
                for k in &behind {
                    gone.extend(trees.remove(k));
                }
            }
            if !trees.has_room(tree.bytes(), bound) {
                counted!("graph.bfs forward trees let go of for the room of another");
                gone.extend(trees.empty());
            }
            trees.keep(key, epoch, tree);
            note_use(&trees);
        }
        free(gone);
    }

    /// The property columns' budget is `columns` bytes from now: what the kept trees hold
    /// past their part of it goes.
    pub(crate) fn hold_bfs_trees_beside(&self, columns: usize) {
        if self.bfs_memo.borrow().bytes > bound_beside(columns) {
            self.let_go_of_bfs_trees();
        }
    }

    /// Lets go of every kept tree: the bytes of those no statement holds, which that frees.
    pub(crate) fn let_go_of_bfs_trees(&self) -> u64 {
        let (alone, gone) = {
            let mut trees = self.bfs_memo.borrow_mut();
            (trees.alone(), trees.empty())
        };
        free(gone);
        alone
    }
}

/// A running statement read or kept a tree: what the memory reclaim judges them hot by.
fn note_use(trees: &BfsTrees) {
    if in_statement() {
        reclaim::stamp(&trees.hot);
    }
}

/// A tree being built, on its statement's meter as it grows. Not told yet are the nodes of
/// the last [`LOOK`] relationships, and what [`Charge::rows`] leaves for its next step.
struct Growing<'g> {
    graph: &'g Graph,
    reached: BTreeMap<u64, Reached>,
    /// The nodes this step reached, in the order it did.
    next: Vec<u64>,
    held: Charge,
    /// The relationships and nodes gone over.
    looked: usize,
    /// A node's relationships while they are gone over: room for the next node's.
    near: Vec<SlimAdj>,
}

impl<'g> Growing<'g> {
    fn from(graph: &'g Graph, source: u64) -> Growing<'g> {
        let mut reached = BTreeMap::new();
        reached.insert(
            source,
            Reached {
                depth: 0,
                from: source,
                by: 0,
            },
        );
        Growing {
            graph,
            reached,
            next: Vec::new(),
            held: Charge::new(),
            looked: 0,
            near: Vec::new(),
        }
    }

    /// The statement's stop is asked, and its meter told what is held.
    fn tell(&mut self) -> Result<(), RunError> {
        held_check(self.graph, &mut self.held, self.reached.len(), || {
            NODE_BYTES + FRONTIER_BYTES
        })
    }

    fn look(&mut self) -> Result<(), RunError> {
        self.looked += 1;
        if self.looked.is_multiple_of(LOOK) {
            self.tell()?;
        }
        Ok(())
    }

    /// The relationship `by` leads from `from` to `peer`, `depth` steps from the start.
    fn meet(&mut self, peer: u64, from: u64, by: u64, depth: u64) {
        if let Entry::Vacant(place) = self.reached.entry(peer) {
            place.insert(Reached { depth, from, by });
            self.next.push(peer);
        }
    }

    fn meet_all(&mut self, row: &[SlimAdj], from: u64, depth: u64) -> Result<(), RunError> {
        for e in row {
            self.look()?;
            self.meet(e.peer, from, e.rel, depth);
        }
        Ok(())
    }

    /// Goes over the relationships of `node`, a side after the other. A side of up to
    /// [`LOOK`] in a table is handed over whole; a longer one is read where it stands, and
    /// one no table holds is read from the store a key at a time. A node's relationship to
    /// itself, which both sides have, leads to a node that has been reached.
    fn go_on_from(&mut self, node: u64, dir: Dir, tokens: &Option<Vec<u32>>, depth: u64) -> Result<(), RunError> {
        self.look()?;
        let mut near = std::mem::take(&mut self.near);
        near.clear();
        let (mut rows, mut unread): (Vec<(u8, AdjRow)>, Vec<u8>) = (Vec::new(), Vec::new());
        self.graph
            .adjacent_slim_for_each_or_unread(node, dir, tokens, LOOK, &mut rows, &mut unread, |e| near.push(*e));
        let sides: &[u8] = match dir {
            Dir::Out => b"O",
            Dir::In => b"I",
            Dir::Both => b"OI",
        };
        // Both sides' where neither was left, in their order; else the one's that was not.
        let mut handed_over = Some(&near);
        for side in sides {
            if unread.contains(side) {
                self.read(*side, node, tokens, depth)?;
            } else if let Some((_, row)) = rows.iter().find(|(tag, _)| tag == side) {
                self.meet_all(row.entries(), node, depth)?;
            } else if let Some(near) = handed_over.take() {
                self.meet_all(near, node, depth)?;
            }
        }
        self.near = near;
        Ok(())
    }

    /// The relationships of `node` on `side`, from the store.
    fn read(&mut self, side: u8, node: u64, tokens: &Option<Vec<u32>>, depth: u64) -> Result<(), RunError> {
        let mut row = Vec::with_capacity(1 + 8 + 4);
        row.push(side);
        row.extend_from_slice(&node.to_be_bytes());
        let of_node = row.len();
        let Some(tokens) = tokens else {
            return self.read_keys(&row, node, depth);
        };
        let mut last = None;
        for t in tokens {
            if last.replace(*t) == Some(*t) {
                continue;
            }
            row.truncate(of_node);
            row.extend_from_slice(&t.to_be_bytes());
            self.read_keys(&row, node, depth)?;
        }
        Ok(())
    }

    /// The keys that begin with `row`, in their order, what the transaction has written laid
    /// over what is stored.
    fn read_keys(&mut self, row: &[u8], node: u64, depth: u64) -> Result<(), RunError> {
        /// What a key of the transaction's takes, copied out.
        const COPIED: u64 = 64;
        let graph = self.graph;
        let written = graph.txn_pending(&graph.index, row).unwrap_or_default();
        let mut copied = Charge::new();
        if written.len() > LOOK {
            copied.set((written.len() as u64).saturating_mul(COPIED))?;
        }
        let mut own = written.iter().peekable();
        let mut ended: Option<RunError> = None;
        {
            let _spent = written.is_empty().then(|| spending(SpentOn::AdjacencyWalk));
            graph
                .store
                .for_each_key_span(&graph.index, row, u64::MAX, &mut |body: &[u8]| {
                    let mut stands = true;
                    while let Some((key, is_put)) = own.next_if(|(key, _)| key.as_slice() <= body) {
                        if key.as_slice() == body {
                            stands = *is_put;
                        } else if let Err(e) = self.meet_key(key, *is_put, node, depth) {
                            ended = Some(e);
                            return false;
                        }
                    }
                    match self.meet_key(body, stands, node, depth) {
                        Ok(()) => true,
                        Err(e) => {
                            ended = Some(e);
                            false
                        }
                    }
                });
        }
        if let Some(e) = ended {
            return Err(e);
        }
        for (key, is_put) in own {
            self.meet_key(key, *is_put, node, depth)?;
        }
        Ok(())
    }

    /// The relationship a key of a node's row names, if it stands: the key is a side, the
    /// node, a type, the node at the other end and the relationship.
    fn meet_key(&mut self, key: &[u8], stands: bool, node: u64, depth: u64) -> Result<(), RunError> {
        self.look()?;
        if !stands || key.len() != 1 + 8 + 4 + 8 + 8 {
            return Ok(());
        }
        let number = |at: usize| u64::from_be_bytes(key[at..at + 8].try_into().expect("8"));
        self.meet(number(13), node, number(21), depth);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_key::{Namespace, Realm};
    use engram_store::Store;
    use std::sync::atomic::AtomicBool;

    const BUILT: &str = "graph.bfs forward trees built";

    fn empty() -> Graph {
        Graph::new(Store::new(), Realm(1), Namespace(1))
    }

    fn nodes(g: &Graph, n: usize) -> Vec<u64> {
        (0..n)
            .map(|_| g.create_node(&["Dot".to_string()], &BTreeMap::new()).expect("a node"))
            .collect()
    }

    fn join(g: &Graph, from: u64, ty: &str, to: u64) {
        g.create_rel(from, ty, to, &BTreeMap::new()).expect("a relationship");
    }

    fn of(g: &Graph, types: &[&str]) -> Option<Vec<u32>> {
        g.type_tokens_peek(&types.iter().map(|t| t.to_string()).collect::<Vec<_>>())
    }

    /// Thirty nodes in a ring, and the first with `out` relationships more to them and `back`
    /// from them, of two types, several to the same node and some to itself.
    fn hub(out: usize, back: usize) -> (Graph, Vec<u64>) {
        let g = empty();
        let all = nodes(&g, 30);
        for i in 0..all.len() {
            join(&g, all[i], "NEAR", all[(i + 1) % all.len()]);
        }
        for i in 0..out.max(back) {
            let ty = if i % 5 == 0 { "FAR" } else { "NEAR" };
            if i < back {
                join(&g, all[(i * 7) % 19], ty, all[0]);
            }
            if i < out {
                join(&g, all[0], ty, all[(i * 11) % 23]);
            }
        }
        (g, all)
    }

    /// The nodes within `max` steps, each with its steps, the node before it and the
    /// relationship: a node's relationships taken as the graph lists them, the first to
    /// reach a node kept.
    fn by_the_book(
        g: &Graph,
        source: u64,
        dir: Dir,
        tokens: &Option<Vec<u32>>,
        max: u64,
    ) -> BTreeMap<u64, (u64, u64, u64)> {
        let mut met = BTreeMap::from([(source, (0, source, 0))]);
        let mut at = vec![source];
        for depth in 1..=max {
            let mut next = Vec::new();
            for node in at {
                for e in g.adjacent_slim(node, dir, tokens) {
                    if let Entry::Vacant(place) = met.entry(e.peer) {
                        place.insert((depth, node, e.rel));
                        next.push(e.peer);
                    }
                }
            }
            at = next;
        }
        met
    }

    fn is_by_the_book(g: &Graph, source: u64, what: &str) {
        for tokens in [None, of(g, &["NEAR"]), of(g, &["FAR", "NEAR"]), of(g, &["NEVER"])] {
            for dir in [Dir::Out, Dir::In, Dir::Both] {
                for max in [0, 1, 3, 40] {
                    let tree = g.forward_bfs_tree(source, dir, &tokens, max).expect("built");
                    let got: BTreeMap<u64, (u64, u64, u64)> = tree
                        .reached
                        .iter()
                        .map(|(n, r)| (*n, (r.depth, r.from, r.by)))
                        .collect();
                    assert_eq!(
                        got,
                        by_the_book(g, source, dir, &tokens, max),
                        "{what}: {dir:?} {tokens:?} within {max} is what is met first"
                    );
                }
            }
        }
    }

    /// WHICH OF SEVERAL SHORTEST PATHS a tree holds is decided by the order a node's
    /// relationships are listed in, whether a side is short, long, in a table or in the store.
    #[test]
    fn a_tree_holds_what_is_met_first_in_the_order_of_the_relationships() {
        for (out, back) in [(20, 20), (2 * LOOK, 20), (20, 2 * LOOK), (2 * LOOK, 2 * LOOK)] {
            let (g, all) = hub(out, back);
            is_by_the_book(&g, all[0], &format!("{out} out and {back} back, from the store"));
            // Another graph, whose trees are not kept yet.
            let (g, all) = hub(out, back);
            g.set_degree_table_after(0);
            is_by_the_book(&g, all[0], &format!("{out} out and {back} back, from a table"));
        }
    }

    /// WHAT THE TRANSACTION WROTE is laid over what is stored, and no tree of it is kept.
    #[test]
    fn a_transactions_own_writes_are_in_its_trees_and_in_no_others() {
        let (g, all) = hub(LOOK + 200, 40);
        let before = g.forward_bfs_tree(all[0], Dir::Both, &None, 9).expect("built");
        let kept = g.bfs_memo.borrow().held();
        assert_eq!(kept, (1, before.bytes()), "the premise: what is committed is kept");
        let (txn, ()) = g.with_txn(g.open_txn(), || {
            for e in g.adjacent_slim(all[0], Dir::Both, &None).iter().step_by(3) {
                g.delete_rel(e.rel).expect("taken");
            }
            let more = nodes(&g, 1)[0];
            for i in 0..LOOK + 50 {
                join(
                    &g,
                    all[0],
                    if i % 2 == 0 { "FAR" } else { "NEAR" },
                    if i % 3 == 0 { more } else { all[i % 30] },
                );
            }
            is_by_the_book(&g, all[0], "beside its own writes");
        });
        g.rollback_owned(txn);
        assert_eq!(g.bfs_memo.borrow().held(), kept, "a transaction with writes keeps none");
        is_by_the_book(&g, all[0], "after they were undone");
    }

    /// A STOP IS HEARD inside one node's relationships, from the store and from a table, and
    /// what was built until then is not kept.
    #[test]
    fn a_stop_is_heard_inside_a_nodes_relationships_and_nothing_is_kept() {
        let (g, all) = hub(3 * LOOK, 0);
        for whence in ["the store", "a table"] {
            let walked = Growing::from(&g, all[0]).go_on_from(all[0], Dir::Out, &None, 1);
            assert!(walked.is_ok(), "the premise: it is walked whole from {whence}");
            let stop = || Some(Arc::new(AtomicBool::new(true)));
            let mut growing = Growing::from(&g, all[0]);
            let said = crate::with_cancel(stop(), || growing.go_on_from(all[0], Dir::Out, &None, 1));
            assert!(
                matches!(said, Err(RunError::Cancelled)),
                "from {whence}: a stop is heard"
            );
            assert_eq!(growing.looked, LOOK, "from {whence}: it is heard at the first look");
            let said = crate::with_cancel(stop(), || g.forward_bfs_tree(all[1], Dir::Out, &None, 9).map(drop));
            assert!(
                matches!(said, Err(RunError::Cancelled)),
                "from {whence}: a stopped build is its statement's stop"
            );
            assert_eq!(
                g.bfs_memo.borrow().held(),
                (0, 0),
                "from {whence}: what was stopped is not kept"
            );
            g.set_degree_table_after(0);
        }
    }

    /// Five starts of each of two types, each to a ring of its type: a tree is of 41 nodes.
    fn starts() -> (Graph, Vec<u64>) {
        let g = empty();
        let all = nodes(&g, 90);
        for (k, ty) in ["A", "B"].into_iter().enumerate() {
            let ring = &all[10 + 40 * k..50 + 40 * k];
            for i in 0..ring.len() {
                join(&g, ring[i], ty, ring[(i + 1) % ring.len()]);
            }
            for s in &all[5 * k..5 * k + 5] {
                join(&g, *s, ty, ring[0]);
            }
        }
        (g, all)
    }

    /// How many trees were built to answer for `starts` of type `ty`.
    fn asked(g: &Graph, starts: &[u64], ty: &str) -> u64 {
        let tokens = of(g, &[ty]);
        let ((), counters) = engram_observe::with_counters(|| {
            for s in starts {
                let tree = g.forward_bfs_tree(*s, Dir::Out, &tokens, 99).expect("built");
                assert_eq!(tree.bytes(), 41 * NODE_BYTES, "the premise: a tree of 41 nodes");
            }
        });
        counters.get(BUILT).copied().unwrap_or(0)
    }

    /// THE KEPT TREES ARE BOUNDED BY THEIR BYTES: those that no longer stand go first, then
    /// all; one larger than the bound is served and not kept; and what goes gives its bytes
    /// back.
    #[test]
    fn the_kept_trees_hold_no_more_than_their_bound() {
        let one = 41 * NODE_BYTES;
        let (g, all) = starts();
        let room_for =
            |n: u64| g.set_prop_column_budget(usize::try_from(n * one).expect("small") * PART_OF_THE_COLUMNS);
        let held = || g.bfs_memo.borrow().held();
        room_for(4);
        assert_eq!(asked(&g, &all[..2], "A"), 2);
        assert_eq!(asked(&g, &all[5..7], "B"), 2);
        assert_eq!(held(), (4, 4 * one));
        assert_eq!(
            asked(&g, &all[..2], "A") + asked(&g, &all[5..7], "B"),
            0,
            "a kept tree serves the next that asks"
        );
        // A write of the one type, which its trees no longer stand for.
        join(&g, all[10], "A", all[12]);
        assert_eq!(asked(&g, &all[7..8], "B"), 1);
        assert_eq!(
            held(),
            (3, 3 * one),
            "the two that no longer stand made room, and the others stay"
        );
        assert_eq!(asked(&g, &all[5..8], "B"), 0);
        assert_eq!(asked(&g, &all[..1], "A"), 1, "one that no longer stands is not served");
        assert_eq!(held(), (4, 4 * one));
        assert_eq!(asked(&g, &all[1..2], "A"), 1);
        assert_eq!(held(), (1, one), "all four stood, and went for the fifth");
        // One written over.
        join(&g, all[10], "A", all[13]);
        assert_eq!(asked(&g, &all[1..2], "A"), 1);
        assert_eq!(
            held(),
            (1, one),
            "a tree in another's place gives the other's bytes back"
        );
        // A lower bound takes back what no longer fits it.
        room_for(2);
        assert_eq!(held(), (1, one));
        g.set_prop_column_budget(PART_OF_THE_COLUMNS);
        assert_eq!(held(), (0, 0), "a lowered bound is kept to at once");
        assert_eq!(asked(&g, &all[..2], "A"), 2, "a tree larger than the bound is served");
        assert_eq!(held(), (0, 0), "a tree larger than the bound is not kept");
    }

    /// WHAT IS LET GO OF is every tree, and what it frees is what no statement holds.
    #[test]
    fn letting_go_frees_the_trees_no_statement_holds() {
        let one = 41 * NODE_BYTES;
        let (g, all) = starts();
        assert_eq!(asked(&g, &all[..3], "A"), 3);
        let mine = g.forward_bfs_tree(all[0], Dir::Out, &of(&g, &["A"]), 99).expect("kept");
        assert_eq!(g.bfs_memo.borrow().alone(), 2 * one);
        assert_eq!(g.let_go_of_bfs_trees(), 2 * one, "one of the three is a statement's");
        assert_eq!(g.bfs_memo.borrow().held(), (0, 0));
        assert_eq!(mine.depth(all[10]), Some(1), "which goes on reading it");
    }
}
