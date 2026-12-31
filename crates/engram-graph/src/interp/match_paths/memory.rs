//! What a walk of repeated paths holds, on its statement's meter: the nodes and
//! relationships its links keep, the relationships of the node it stands at, and the tables
//! of a search by length. The links themselves are charged as rows are, where they are made.
//!
//! What is not told yet is bounded: [`STEP`] for each [`Meter`], and [`PART`] relationships
//! of one node.

use super::*;
use crate::SlimAdj;
use crate::stmt_memory::{CHARGE_STEP_BYTES, Charge, owned_heap_bytes, reserve_growing};

/// How far what is held may move, up or down, before the statement's meter is told.
const STEP: u64 = CHARGE_STEP_BYTES / 4;

/// The relationships of a node gathered between two looks at the statement's stop, and the
/// most that are gathered without being told.
const PART: usize = 4_096;

/// A sum that goes up and down, told to the statement's meter in steps and given back when
/// dropped.
pub(super) struct Meter {
    charge: Charge,
    bytes: u64,
    told: u64,
}

impl Meter {
    pub(super) fn new() -> Meter {
        Meter {
            charge: Charge::new(),
            bytes: 0,
            told: 0,
        }
    }

    /// `bytes` in all.
    pub(super) fn to(&mut self, bytes: u64) -> Result<(), RunError> {
        self.bytes = bytes;
        if bytes >= self.told.saturating_add(STEP) {
            self.told = bytes;
            return self.charge.set(bytes);
        }
        self.lower();
        Ok(())
    }

    fn less(&mut self, by: u64) {
        self.bytes = self.bytes.saturating_sub(by);
        self.lower();
    }

    fn lower(&mut self) {
        if self.bytes.saturating_add(STEP) <= self.told {
            self.charge.lower_by(self.told - self.bytes);
            self.told = self.bytes;
        }
    }
}

/// What a list has room for.
pub(super) fn in_list<T>(list: &Vec<T>) -> u64 {
    (list.capacity() as u64).saturating_mul(std::mem::size_of::<T>() as u64)
}

/// What `entries` of type `E` take in an ordered map or set, whose leaves are from half full
/// to full.
pub(super) fn in_tree<E>(entries: usize) -> u64 {
    (entries as u64).saturating_mul(2 * std::mem::size_of::<E>() as u64)
}

impl Walk<'_> {
    /// Counts `value`, read for link `at` and about to be kept in it, for as long as the
    /// link stands.
    pub(super) fn count_read(&mut self, at: usize, value: &Value) -> Result<(), RunError> {
        if !self.reads.charge.counting() {
            return Ok(());
        }
        let bytes = owned_heap_bytes(value);
        self.links[at].read_bytes = self.links[at].read_bytes.saturating_add(bytes);
        self.reads.to(self.reads.bytes.saturating_add(bytes))
    }

    /// Lets go of the links past the first `keep`, and of what was read for them.
    pub(super) fn keep_links(&mut self, keep: usize) {
        let gone = self.links.get(keep..).unwrap_or_default();
        let bytes = gone.iter().map(|l| l.read_bytes).fold(0u64, u64::saturating_add);
        self.links.truncate(keep);
        self.reads.less(bytes);
    }
}

/// The relationships of one node a step may go over, in the order of their ids, on the
/// meter for as long as they are held.
pub(super) struct Offered {
    pub(super) all: Vec<SlimAdj>,
    held: Charge,
}

impl Offered {
    /// Those of `node` in `dir` of the types `tokens`: what [`Graph::adjacent_slim`] gives.
    /// Room for them is charged before it is made, and the statement's stop is asked every
    /// [`PART`] of them, whether they come from a table or from the store.
    pub(super) fn of(graph: &Graph, node: u64, dir: Dir, tokens: &Option<Vec<u32>>) -> Result<Offered, RunError> {
        let mut offered = Offered {
            all: Vec::new(),
            held: Charge::new(),
        };
        let (mut rows, mut unread) = (Vec::new(), Vec::new());
        graph.adjacent_slim_for_each_or_unread(node, dir, tokens, PART, &mut rows, &mut unread, |e| {
            offered.all.push(*e);
        });
        if offered.all.len() > PART {
            offered.held.set(in_list(&offered.all))?;
        }
        // The self-loops of a node stand on both its sides, and are offered from the first.
        let met = |tag: u8, e: &SlimAdj| tag == b'I' && dir == Dir::Both && e.peer == node;
        for (tag, row) in &rows {
            offered.room(row.entries().len())?;
            for part in row.entries().chunks(PART) {
                crate::cancel::check()?;
                offered.all.extend(part.iter().filter(|e| !met(*tag, e)).copied());
            }
        }
        for tag in unread {
            let mut row = Vec::with_capacity(1 + 8 + 4);
            row.push(tag);
            row.extend_from_slice(&node.to_be_bytes());
            let of_node = row.len();
            let Some(tokens) = tokens else {
                offered.read(graph, &row, &|e| !met(tag, e))?;
                continue;
            };
            let mut last = None;
            for t in tokens {
                if last.replace(*t) == Some(*t) {
                    continue;
                }
                row.truncate(of_node);
                row.extend_from_slice(&t.to_be_bytes());
                offered.read(graph, &row, &|e| !met(tag, e))?;
            }
        }
        crate::cancel::check()?;
        offered.all.sort_unstable_by_key(|e| e.rel);
        Ok(offered)
    }

    /// Room for `more`, charged first where it is for more than [`PART`] in all. It grows as
    /// a vector does.
    fn room(&mut self, more: usize) -> Result<(), RunError> {
        let (need, has) = (self.all.len().saturating_add(more), self.all.capacity());
        if need <= has {
            return Ok(());
        }
        let next = need.max(has.saturating_mul(2));
        if next > PART {
            self.held
                .set((next as u64).saturating_mul(std::mem::size_of::<SlimAdj>() as u64))?;
        }
        reserve_growing(&mut self.all, more)
    }

    fn take(&mut self, e: SlimAdj) -> Result<(), RunError> {
        self.room(1)?;
        self.all.push(e);
        Ok(())
    }

    /// Those whose keys begin with `row` and that `wanted` takes, read from the store a key
    /// at a time, what the transaction has written laid over them.
    fn read(&mut self, graph: &Graph, row: &[u8], wanted: &dyn Fn(&SlimAdj) -> bool) -> Result<(), RunError> {
        /// What a key of the transaction's takes, copied out.
        const COPIED: u64 = 64;
        let written = graph.txn_pending(&graph.index, row).unwrap_or_default();
        let mut copied = Charge::new();
        if written.len() > PART {
            copied.set((written.len() as u64).saturating_mul(COPIED))?;
        }
        let mut ended: Option<RunError> = None;
        let mut walked = 0usize;
        {
            let _spent = written
                .is_empty()
                .then(|| crate::spent::spending(crate::SpentOn::AdjacencyWalk));
            graph
                .store
                .for_each_key_span(&graph.index, row, u64::MAX, &mut |body: &[u8]| {
                    walked += 1;
                    if walked.is_multiple_of(PART) {
                        if let Err(e) = crate::cancel::check() {
                            ended = Some(e);
                            return false;
                        }
                    }
                    // One the transaction wrote is as it left it: below.
                    if written.binary_search_by(|(b, _)| b.as_slice().cmp(body)).is_ok() {
                        return true;
                    }
                    if let Some(e) = entry(body).filter(wanted) {
                        if let Err(e) = self.take(e) {
                            ended = Some(e);
                            return false;
                        }
                    }
                    true
                });
        }
        if let Some(e) = ended {
            return Err(e);
        }
        for part in written.chunks(PART) {
            crate::cancel::check()?;
            for (body, stands) in part {
                if let Some(e) = entry(body).filter(|e| *stands && wanted(e)) {
                    self.take(e)?;
                }
            }
        }
        Ok(())
    }
}

/// The relationship a key of a node's row names: a side, the node, a type, the node at the
/// other end and the relationship.
fn entry(body: &[u8]) -> Option<SlimAdj> {
    if body.len() != 1 + 8 + 4 + 8 + 8 {
        return None;
    }
    Some(SlimAdj {
        type_token: u32::from_be_bytes(body[9..13].try_into().ok()?),
        peer: u64::from_be_bytes(body[13..21].try_into().ok()?),
        rel: u64::from_be_bytes(body[21..29].try_into().ok()?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_key::{Namespace, Realm};
    use engram_store::Store;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    /// A node with `n` relationships of two types either way, some to itself.
    fn hub(n: usize) -> (Graph, u64) {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let none = BTreeMap::new();
        let ends: Vec<u64> = (0..4)
            .map(|_| g.create_node(&["End".to_string()], &none).expect("a node"))
            .collect();
        for i in 0..n {
            more(&g, &ends, i);
        }
        (g, ends[0])
    }

    fn more(g: &Graph, ends: &[u64], i: usize) {
        let (hub, end) = (ends[0], ends[i % ends.len()]);
        let (from, to) = if i.is_multiple_of(3) { (hub, end) } else { (end, hub) };
        let ty = if i.is_multiple_of(5) { "FAR" } else { "NEAR" };
        g.create_rel(from, ty, to, &BTreeMap::new()).expect("a relationship");
    }

    fn types(g: &Graph) -> Vec<Option<Vec<u32>>> {
        let of = |t: &[&str]| g.type_tokens_peek(&t.iter().map(|t| t.to_string()).collect::<Vec<_>>());
        vec![None, of(&["NEAR"]), of(&["FAR", "NEAR"]), of(&["NEVER"])]
    }

    fn is_the_nodes_row(g: &Graph, node: u64, what: &str) {
        for tokens in types(g) {
            for dir in [Dir::Out, Dir::In, Dir::Both] {
                let mut want = g.adjacent_slim(node, dir, &tokens);
                want.sort_unstable_by_key(|e| e.rel);
                let got = Offered::of(g, node, dir, &tokens).expect("gathered");
                assert_eq!(got.all, want, "{what}: {dir:?} {tokens:?} is what the node has");
            }
        }
    }

    /// EVERY RELATIONSHIP ONCE, in the order of their ids: from the store and from a table,
    /// of a node with a few and of one with more than are gathered at once.
    #[test]
    fn what_a_step_is_offered_is_what_the_node_has() {
        for n in [0, 30, 3 * PART] {
            let (g, node) = hub(n);
            is_the_nodes_row(&g, node, &format!("{n} from the store"));
            g.set_degree_table_after(0);
            is_the_nodes_row(&g, node, &format!("{n} from a table"));
        }
    }

    /// WHAT THE TRANSACTION WROTE is laid over what is stored: one it made is offered, one it
    /// took is not.
    #[test]
    fn what_a_step_is_offered_has_the_transactions_own_writes() {
        let (g, node) = hub(40);
        let (txn, ()) = g.with_txn(g.open_txn(), || {
            let all = g.adjacent_slim(node, Dir::Both, &None);
            for e in all.iter().step_by(3) {
                g.delete_rel(e.rel).expect("taken");
            }
            for i in 0..25 {
                more(&g, &[node, all[1].peer], i);
            }
            assert_ne!(
                g.adjacent_slim(node, Dir::Both, &None).len(),
                all.len(),
                "the transaction changed it"
            );
            is_the_nodes_row(&g, node, "beside its own writes");
        });
        g.rollback_owned(txn);
        is_the_nodes_row(&g, node, "after they were undone");
    }

    /// A STOP IS HEARD while a node's relationships are gathered, from the store and from a
    /// table.
    #[test]
    fn a_stop_is_heard_while_a_nodes_relationships_are_gathered() {
        let (g, node) = hub(3 * PART);
        let told = |what: &str| {
            let stop = Some(Arc::new(AtomicBool::new(true)));
            let got = crate::with_cancel(stop, || Offered::of(&g, node, Dir::Both, &None).map(|o| o.all.len()));
            assert!(
                matches!(got, Err(RunError::Cancelled)),
                "{what}: a stop is heard: {got:?}"
            );
        };
        told("from the store");
        g.set_degree_table_after(0);
        assert_eq!(
            Offered::of(&g, node, Dir::Both, &None).expect("gathered").all.len(),
            3 * PART
        );
        told("from a table");
    }
}
