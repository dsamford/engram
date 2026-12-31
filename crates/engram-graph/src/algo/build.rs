//! How a projection is built, of the graph's own relationships or of a statement's rows,
//! and what of the memory it stands for while it is.
//!
//! ONE FIGURE. [`forward_bytes`] says what a projection's arrays hold, 4 bytes an edge and 12 a
//! weighted one, and [`run_bytes`] the most a run over it holds: them, them turned around, 8 and
//! 24, and the algorithm's own state for each node. The byte ceiling is asked that before
//! anything is read, and the statement's meter is told its parts as they come to stand: the
//! arrays while they grow, the reverse before a kernel makes it
//! (`AlgoProjection::hold_the_reverse`), the state before the kernel runs.
//!
//! NOTHING IS BUILT TWICE OVER. A node's relationships are read once, sorted, and appended to
//! the arrays they stay in; a list a node, copied together at the end, held each of them twice
//! and more. A weighted projection holds each relationship's id where its weight will stand,
//! and reads the weights in the ids' order, a part at a time. So beside the arrays there stands
//! that order, 4 bytes an edge, and before it, where no count says how many edges there will be,
//! the copy an array makes as it grows: 22 bytes a weighted edge at the most, under the 24 its
//! run was asked for, and 8.5 a plain one. Beside both, the values read at once.
//!
//! CHARGED BEFORE IT IS ALLOCATED ([`Standing`]), by what the lists have room for: a statement
//! past its share is refused by name, and what was built goes with the refusal, as it does with
//! a stop, which is heard at every growth and every [`LOOK`] relationships.

use std::collections::BTreeSet;

use engram_observe::{counted, sometimes};

use super::graph::ProjectionKey;
use super::proc::CallError;
use crate::stmt_memory::{Charge, graph_err};
use crate::{ColumnFamily, Dir, Graph, GraphError, RunError, Value, cancel};

/// The relationships gone over between two looks at the statement's stop.
const LOOK: usize = 1 << 16;

/// The relationships whose weights are read at once: what the reading holds is this many
/// decoded values.
const WEIGHTS_AT_ONCE: usize = 1 << 14;

/// The most a node's own list keeps for the next node, in bytes: a node of very many
/// relationships lets go of its own.
const NEAR_KEPT: u64 = 1 << 20;

/// What the arrays of a projection hold: an id and a row's start for each of `nodes`, a target
/// for each of `edges`, and its weight.
pub(super) fn forward_bytes(nodes: u64, edges: u64, weighted: bool) -> u64 {
    let edge = if weighted { 4 + 8 } else { 4 };
    nodes.saturating_mul(8 + 8).saturating_add(edges.saturating_mul(edge))
}

/// The most a run over such a projection holds: its arrays, their reverse, and `state` bytes a
/// node of its own.
pub(super) fn run_bytes(nodes: u64, edges: u64, weighted: bool, state: u64) -> u64 {
    forward_bytes(nodes, edges, weighted).saturating_mul(2).saturating_add(nodes.saturating_mul(state))
}

/// A graph that could not be read, as the call's refusal: one past the statement's share as that.
pub(super) fn unread(e: GraphError) -> CallError {
    super::astar::refused(RunError::Graph(e).lifted())
}

/// A projection's arrays, and what they hold, on the meter of the statement that built them.
pub(super) struct Built {
    pub(super) ids: Vec<u64>,
    pub(super) offsets: Vec<u64>,
    pub(super) targets: Vec<u32>,
    pub(super) weights: Option<Vec<f64>>,
    pub(super) outside: u64,
    pub(super) held: Charge,
}

/// The bytes `n` items of `T` take.
fn bytes_of<T>(n: usize) -> u64 {
    (n as u64).saturating_mul(std::mem::size_of::<T>() as u64)
}

/// What a build holds now, on its statement's meter.
struct Standing {
    charge: Charge,
    /// The room of the arrays that stay, in bytes.
    arrays: u64,
    /// And of what is there for one node, and is used again for the next.
    aside: u64,
}

impl Standing {
    fn new() -> Standing {
        Standing { charge: Charge::new(), arrays: 0, aside: 0 }
    }

    /// `more` bytes than now stand from here, or the statement is refused, or stopped.
    fn tell(&mut self, more: u64) -> Result<(), RunError> {
        self.charge.set(self.arrays.saturating_add(self.aside).saturating_add(more))
    }

    /// Room for `more` in `v`, told before it is taken: an eighth of what is there at least,
    /// so that little of an array stands empty. As it grows, the old one stands beside the new.
    fn room<T>(&mut self, v: &mut Vec<T>, more: usize) -> Result<(), RunError> {
        if v.capacity() - v.len() >= more {
            return Ok(());
        }
        let more = more.max(v.len() / 8).max(256);
        let new = bytes_of::<T>(v.len().saturating_add(more));
        self.tell(new)?;
        let old = bytes_of::<T>(v.capacity());
        v.try_reserve_exact(more)
            .map_err(|_| RunError::StatementMemory { held_mb: self.arrays.saturating_add(new) >> 20 })?;
        self.arrays = self.arrays.saturating_sub(old).saturating_add(bytes_of::<T>(v.capacity()));
        self.tell(0)
    }

    /// `v` grows no more: what stands empty of it goes.
    fn done<T>(&mut self, v: &mut Vec<T>) -> Result<(), RunError> {
        if v.len() == v.capacity() {
            return Ok(());
        }
        self.tell(bytes_of::<T>(v.len()))?;
        let old = bytes_of::<T>(v.capacity());
        v.shrink_to_fit();
        self.arrays = self.arrays.saturating_sub(old).saturating_add(bytes_of::<T>(v.capacity()));
        self.tell(0)
    }

    /// `v` goes.
    fn let_go<T>(&mut self, v: Vec<T>) -> Result<(), RunError> {
        self.arrays = self.arrays.saturating_sub(bytes_of::<T>(v.capacity()));
        drop(v);
        self.tell(0)
    }

    /// `item` more in what stands for one node, its room told before it is taken: twice what is
    /// there.
    fn one_more<T>(&mut self, v: &mut Vec<T>, item: T) -> Result<(), RunError> {
        if v.len() == v.capacity() {
            let more = v.len().max(64);
            let new = bytes_of::<T>(v.len() + more);
            self.tell(new)?;
            v.try_reserve_exact(more)
                .map_err(|_| RunError::StatementMemory { held_mb: self.arrays.saturating_add(new) >> 20 })?;
            self.aside = bytes_of::<T>(v.capacity());
            self.tell(0)?;
        }
        v.push(item);
        Ok(())
    }

    /// What stands for one node takes `bytes`.
    fn aside(&mut self, bytes: u64) -> Result<(), RunError> {
        if bytes > self.aside {
            self.aside = bytes;
            return self.tell(0);
        }
        Ok(())
    }

    /// The charge of what stays.
    fn handed_over(mut self) -> Result<Charge, RunError> {
        self.aside = 0;
        self.tell(0)?;
        Ok(self.charge)
    }
}

/// The refusal of a weight that is encrypted: each would count as one that is not there.
pub(super) fn weight_unopened(prop: &str) -> GraphError {
    counted!("algo.a weight encrypted as the projection was built was refused");
    GraphError::Forbidden(format!(
        "the weight `{prop}` is an encrypted property, or was while the projection was built, and is refused: a value \
         that is not opened would count as a weight of 1"
    ))
}

/// Takes the edges at `gone`, ascending, out of the arrays.
fn without(gone: &[usize], offsets: &mut [u64], targets: &mut Vec<u32>, weights: &mut Vec<f64>) {
    let mut at = 0usize;
    let mut stays = || {
        at += 1;
        gone.binary_search(&(at - 1)).is_err()
    };
    targets.retain(|_| stays());
    at = 0;
    let mut stays = || {
        at += 1;
        gone.binary_search(&(at - 1)).is_err()
    };
    weights.retain(|_| stays());
    for start in offsets {
        *start -= gone.partition_point(|g| (*g as u64) < *start) as u64;
    }
}

/// Hears a stop once every [`LOOK`] relationships.
#[derive(Default)]
struct Looks(usize);

impl Looks {
    fn over(&mut self, n: usize) -> Result<(), RunError> {
        self.0 += n;
        if self.0 >= LOOK {
            self.0 = 0;
            cancel::check()?;
        }
        Ok(())
    }
}

impl Graph {
    /// The arrays of `key`'s projection, as the graph stands.
    ///
    /// Vertices come from the labels' membership, ASCENDING and deduplicated; edges from the
    /// adjacency the store already holds. No record is read: an algorithm needs structure, not
    /// properties, unless it is weighted.
    pub(super) fn build_projection(&self, key: &ProjectionKey) -> Result<Built, GraphError> {
        let mut standing = Standing::new();
        let ids = self.vertices(&key.labels, &mut standing)?;
        self.arrays_of(key, ids, standing).map_err(graph_err)
    }

    /// The members of `labels`, of every node for none: ascending, each once.
    fn vertices(&self, labels: &[String], standing: &mut Standing) -> Result<Vec<u64>, GraphError> {
        let mut ids: Vec<u64> = Vec::new();
        let of: Vec<Option<&str>> =
            if labels.is_empty() { vec![None] } else { labels.iter().map(|l| Some(l.as_str())).collect() };
        for label in of {
            let members = self.members(label)?;
            standing.room(&mut ids, members.len()).map_err(graph_err)?;
            ids.extend(members.iter());
        }
        ids.sort_unstable();
        ids.dedup();
        standing.done(&mut ids).map_err(graph_err)?;
        // THE NUMBERING'S PRECONDITION, CHECKED. Everything after rests on the
        // dense id being a pure function of this vector, so a vector that is
        // not strictly ascending would make two builds disagree.
        debug_assert!(ids.windows(2).all(|w| w[0] < w[1]));
        Ok(ids)
    }

    fn arrays_of(&self, key: &ProjectionKey, ids: Vec<u64>, mut standing: Standing) -> Result<Built, RunError> {
        let types = self.algo_type_tokens(key);
        let weight_token = key.weight.as_ref().and_then(|p| self.token_peek("prop:", &self.props, p));
        // Before a relationship is met: whether one may have gone since.
        let from = self.cache_vintage();
        let mut offsets: Vec<u64> = Vec::new();
        standing.room(&mut offsets, ids.len() + 1)?;
        let mut targets: Vec<u32> = Vec::new();
        // Each edge's relationship, where its weight will stand.
        let mut rels: Vec<u64> = Vec::new();
        if key.labels.is_empty() {
            // Every edge the counts have of the types is in it: room for all of them, asked
            // for before one is read.
            let of_types = self.type_edge_count(&types);
            let edges = if key.dir == Dir::Both { of_types.saturating_mul(2) } else { of_types };
            let edges = usize::try_from(edges).unwrap_or(usize::MAX);
            standing.room(&mut targets, edges)?;
            if weight_token.is_some() {
                standing.room(&mut rels, edges)?;
            }
        }
        let mut near: Vec<(u32, u64)> = Vec::new();
        let mut outside = 0u64;
        let mut looks = Looks::default();
        offsets.push(0);
        for id in &ids {
            near.clear();
            let mut refused: Option<RunError> = None;
            self.adjacent_slim_for_each(*id, key.dir, &types, |adj| {
                if refused.is_some() {
                    return;
                }
                match ids.binary_search(&adj.peer) {
                    Ok(t) => {
                        let edge = (t as u32, adj.rel);
                        refused = standing.one_more(&mut near, edge).err();
                        // SEEN FROM BOTH ENDS A SELF-LOOP STANDS TWICE, as every other edge does,
                        // though both are in one row: as GDS holds it, and as one made of rows is.
                        // The walk hands it over once.
                        if refused.is_none() && key.dir == Dir::Both && adj.peer == *id {
                            refused = standing.one_more(&mut near, edge).err();
                        }
                    }
                    // An edge whose other end is not in the projection is not an error, a
                    // label-scoped projection has a boundary, but it is COUNTED: a projection
                    // quietly losing most of its edges looks like a bad algorithm rather than a
                    // bad projection.
                    Err(_) => outside += 1,
                }
            });
            if let Some(e) = refused {
                return Err(e);
            }
            looks.over(near.len() + 1)?;
            // THE ROW ORDER IS THE STORE'S, WHICH IS NOT A PROPERTY OF THE GRAPH: it depends on
            // the relationship type layout and on which cached table served. Sorted, by target
            // and then by relationship, so that parallel edges keep a fixed order too, it is.
            near.sort_unstable();
            standing.room(&mut targets, near.len())?;
            targets.extend(near.iter().map(|(t, _)| *t));
            if weight_token.is_some() {
                standing.room(&mut rels, near.len())?;
                rels.extend(near.iter().map(|(_, rel)| *rel));
            }
            offsets.push(targets.len() as u64);
            if standing.aside > NEAR_KEPT {
                near = Vec::new();
                standing.aside = 0;
            }
        }
        drop(near);
        standing.aside = 0;
        standing.done(&mut targets)?;
        standing.done(&mut offsets)?;
        if outside > 0 {
            sometimes!("algo.an edge left the projection", true);
        }
        let weights = match (&key.weight, weight_token) {
            (None, _) => None,
            // A property never written: every weight is the one a missing one has.
            (Some(_), None) => {
                let mut ones: Vec<f64> = Vec::new();
                standing.room(&mut ones, targets.len())?;
                ones.resize(targets.len(), 1.0);
                standing.done(&mut ones)?;
                Some(ones)
            }
            (Some(prop), Some(_)) => {
                standing.done(&mut rels)?;
                let (mut weights, gone) = self.weighed(rels, prop, from, &mut standing)?;
                if !gone.is_empty() {
                    without(&gone, &mut offsets, &mut targets, &mut weights);
                    standing.done(&mut targets)?;
                    standing.done(&mut weights)?;
                }
                standing.let_go(gone)?;
                Some(weights)
            }
        };
        Ok(Built { ids, offsets, targets, weights, outside, held: standing.handed_over()? })
    }

    /// Each edge's weight from its relationship's property, `rels` being the relationships of
    /// the edges in the edges' order; and the places, ascending, of those whose relationship was
    /// deleted since it was met, at vintage `from` or after: no weight is theirs, and the edge is
    /// not there.
    ///
    /// NO ENCRYPTED WEIGHT IS TAKEN AS A MISSING ONE. One that a read left unopened, and a
    /// property encrypted since the reading began, is refused by name ([`weight_unopened`]).
    ///
    /// Read in the relationships' own order, a relationship once however many edges it is, by
    /// sorted gathers of the property (`column_entries_gather`): it is read off each record's
    /// bytes through a shared block cursor, never the record decoded. Each edge takes its OWN
    /// relationship's weight, parallel edges between one pair too. Inside a transaction with
    /// buffered writes the committed values cannot see them, so each is read by a projected
    /// read at the transaction's snapshot.
    ///
    /// A weight takes the place its relationship's number had: the two are eight bytes each,
    /// and a number is of no use once its weight is known.
    fn weighed(
        &self,
        mut rels: Vec<u64>,
        prop: &str,
        from: Option<u64>,
        standing: &mut Standing,
    ) -> Result<(Vec<f64>, Vec<usize>), RunError> {
        let of_a_writer = self.in_txn_with_writes();
        let (was, unopened) = (self.is_encrypted_property(prop), crate::columns::unopened());
        let vintage = from;
        let mut gone: Vec<usize> = Vec::new();
        let want: BTreeSet<String> = BTreeSet::from([prop.to_string()]);
        let mut missing = 0u64;
        let mut looks = Looks::default();
        // A place among a part's edges fits a `u32`.
        for (k, part) in rels.chunks_mut(u32::MAX as usize).enumerate() {
            let mut order: Vec<u32> = Vec::new();
            standing.room(&mut order, part.len())?;
            order.extend(0..part.len() as u32);
            order.sort_unstable_by_key(|at| part[*at as usize]);
            let mut from = 0;
            while from < order.len() {
                let mut read: Vec<u64> = Vec::new();
                let mut to = from;
                while let Some(rel) = order.get(to).map(|at| part[*at as usize]) {
                    if read.last() != Some(&rel) {
                        if read.len() == WEIGHTS_AT_ONCE {
                            break;
                        }
                        read.push(rel);
                    }
                    to += 1;
                }
                let gathered = if of_a_writer {
                    None
                } else {
                    counted!("algo.weights read in one gather", read.len() as u64);
                    // Ascending, a relationship without the property left out.
                    Some(self.column_entries_gather(ColumnFamily::Rels, prop, &read)?)
                };
                // The numbers and the values read stand until each edge has its own.
                let values = gathered.as_ref().map_or(0, |column| bytes_of::<(u64, Value)>(column.capacity()));
                standing.aside = bytes_of::<u64>(read.capacity()).saturating_add(values);
                standing.tell(0)?;
                let mut next = 0;
                for at in &order[from..to] {
                    looks.over(1)?;
                    let rel = part[*at as usize];
                    let (value, there) = match &gathered {
                        Some(column) => {
                            while column.get(next).is_some_and(|(id, _)| *id < rel) {
                                next += 1;
                            }
                            let value = column.get(next).filter(|(id, _)| *id == rel).map(|(_, v)| v.clone());
                            // Looked for only where the graph has committed since: one with no
                            // weight costs no read of its own else.
                            let there = value.is_some()
                                || (vintage.is_some() && self.cache_vintage() == vintage)
                                || self.rel_projected(rel, &BTreeSet::new())?.is_some();
                            (value, there)
                        }
                        None => {
                            let read = self.rel_projected(rel, &want)?;
                            let there = read.is_some();
                            (read.and_then(|r| r.props.get(prop).cloned()), there)
                        }
                    };
                    if !there {
                        standing.room(&mut gone, 1)?;
                        gone.push(k * u32::MAX as usize + *at as usize);
                        continue;
                    }
                    let weight = match value {
                        Some(Value::Float(f)) => f,
                        Some(Value::Int(i)) => i as f64,
                        // A relationship with no weight, or one whose weight is not a number,
                        // contributes 1.0, and is COUNTED, so a projection whose weights are
                        // mostly absent is visible rather than looking like a badly-weighted
                        // graph.
                        _ => {
                            missing += 1;
                            1.0
                        }
                    };
                    part[*at as usize] = weight.to_bits();
                }
                standing.aside = 0;
                from = to;
            }
            standing.let_go(order)?;
        }
        if crate::columns::unopened() != unopened || (!was && self.is_encrypted_property(prop)) {
            return Err(RunError::Graph(weight_unopened(prop)));
        }
        if missing > 0 {
            sometimes!("algo.a weight property was missing", true);
            counted!("algo.weights defaulted");
        }
        if !gone.is_empty() {
            counted!("algo.edges deleted as a projection was built left out", gone.len() as u64);
            gone.sort_unstable();
        }
        // In the place they stand: the standard library maps a list of eight-byte items into
        // another within its own allocation.
        Ok((rels.into_iter().map(f64::from_bits).collect(), gone))
    }

    /// The arrays of a projection of `edges`, a statement's rows, over the members of `labels`:
    /// each `(source, target, weight)`, seen from `dir`. Priced before it is built, against the
    /// same ceilings as a stored one.
    pub(super) fn build_projection_of_rows(
        &self,
        labels: &[String],
        dir: Dir,
        edges: &[(u64, u64, f64)],
    ) -> Result<Built, CallError> {
        let mut standing = Standing::new();
        let ids = self.vertices(labels, &mut standing).map_err(unread)?;
        let seen = (edges.len() as u64).saturating_mul(if dir == Dir::Both { 2 } else { 1 });
        self.rows_priced(ids.len() as u64, seen)?;
        rows_into(ids, dir, edges, standing).map_err(super::astar::refused)
    }
}

/// `edges` as the arrays over `ids`: how many each row has first, then each in its row.
fn rows_into(ids: Vec<u64>, dir: Dir, edges: &[(u64, u64, f64)], mut standing: Standing) -> Result<Built, RunError> {
    // The rows an edge stands in, each with its target; `None` for one with an end that is no
    // vertex.
    let rows_of = |s: u64, t: u64| -> Option<[Option<(usize, u32)>; 2]> {
        let (s, t) = (ids.binary_search(&s).ok()?, ids.binary_search(&t).ok()?);
        Some(match dir {
            Dir::Out => [Some((s, t as u32)), None],
            Dir::In => [Some((t, s as u32)), None],
            Dir::Both => [Some((s, t as u32)), Some((t, s as u32))],
        })
    };
    let mut looks = Looks::default();
    let mut outside = 0u64;
    let mut offsets: Vec<u64> = Vec::new();
    standing.room(&mut offsets, ids.len() + 1)?;
    offsets.resize(ids.len() + 1, 0);
    for &(s, t, _) in edges {
        looks.over(1)?;
        match rows_of(s, t) {
            Some(rows) => rows.into_iter().flatten().for_each(|(row, _)| offsets[row + 1] += 1),
            // An endpoint outside `nodeLabels`: counted, never silently kept.
            None => outside += 1,
        }
    }
    let mut sum = 0u64;
    for start in &mut offsets {
        sum += *start;
        *start = sum;
    }
    let n = usize::try_from(sum).unwrap_or(usize::MAX);
    let (mut targets, mut weights): (Vec<u32>, Vec<f64>) = (Vec::new(), Vec::new());
    standing.room(&mut targets, n)?;
    standing.room(&mut weights, n)?;
    targets.resize(n, 0);
    weights.resize(n, 0.0);
    // Where each row's next edge goes.
    let mut next: Vec<u64> = Vec::new();
    standing.room(&mut next, ids.len())?;
    next.extend_from_slice(&offsets[..ids.len()]);
    for &(s, t, w) in edges {
        looks.over(1)?;
        for (row, target) in rows_of(s, t).into_iter().flatten().flatten() {
            let at = next[row] as usize;
            targets[at] = target;
            weights[at] = w;
            next[row] += 1;
        }
    }
    standing.let_go(next)?;
    // By target, then by the weight's bits for parallel edges: the arrays are a pure function
    // of the edge SET, whatever order the rows arrived in and whichever worker produced them.
    let mut row: Vec<(u32, f64)> = Vec::new();
    for ends in offsets.windows(2) {
        let (from, to) = (ends[0] as usize, ends[1] as usize);
        looks.over(to - from + 1)?;
        row.clear();
        if row.capacity() < to - from {
            standing.aside(bytes_of::<(u32, f64)>(to - from))?;
            row.reserve_exact(to - from);
        }
        row.extend(targets[from..to].iter().copied().zip(weights[from..to].iter().copied()));
        row.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.to_bits().cmp(&b.1.to_bits())));
        for (at, (t, w)) in (from..to).zip(&row) {
            targets[at] = *t;
            weights[at] = *w;
        }
    }
    drop(row);
    standing.aside = 0;
    standing.done(&mut offsets)?;
    standing.done(&mut targets)?;
    standing.done(&mut weights)?;
    if outside > 0 {
        sometimes!("algo.a row projection edge fell outside its nodeLabels", true);
    }
    Ok(Built { ids, offsets, targets, weights: Some(weights), outside, held: standing.handed_over()? })
}

#[cfg(test)]
mod model_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stmt_memory::{alone, test_meter, value_bytes, with_meter};
    use engram_key::{Namespace, Realm};
    use std::collections::BTreeMap;
    use std::sync::Arc;

    fn graph(nodes: usize) -> (Graph, Vec<u64>) {
        let g = Graph::new(engram_store::Store::new(), Realm(1), Namespace(1));
        let ids = (0..nodes).map(|_| g.create_node(&["P".to_string()], &BTreeMap::new()).expect("a node")).collect();
        (g, ids)
    }

    fn join(g: &Graph, from: u64, to: u64, w: Value) {
        g.create_rel(from, "T", to, &BTreeMap::from([("w".to_string(), w)])).expect("a relationship");
    }

    /// A build is told of before it is allocated, holds what its arrays do as it ends, and
    /// nothing once they are gone; and it never stood for more than its run was asked for.
    #[test]
    fn what_a_build_holds_is_on_the_meter_and_no_more_than_its_run_was_asked() {
        let _alone = alone();
        let (g, ids) = graph(200);
        for (i, from) in ids.iter().enumerate() {
            for step in 1..=40usize {
                join(&g, *from, ids[(i + step) % ids.len()], Value::Int(step as i64));
            }
        }
        for (label, weight, dir) in [
            (None, None, Dir::Out),
            (None, Some("w"), Dir::Both),
            (Some("P"), Some("w"), Dir::In),
            (Some("P"), None, Dir::Both),
            (Some("P"), Some("never"), Dir::Out),
        ] {
            let key = ProjectionKey {
                labels: label.map(str::to_string).into_iter().collect(),
                types: vec!["T".to_string()],
                dir,
                weight: weight.map(str::to_string),
            };
            let edges: u64 = if dir == Dir::Both { 16_000 } else { 8_000 };
            let meter = test_meter(39);
            with_meter(Some(Arc::clone(&meter)), || {
                let built = g.build_projection(&key).expect("built");
                assert_eq!((built.ids.len(), built.targets.len()), (200, edges as usize), "{key:?}");
                let holds = forward_bytes(200, edges, weight.is_some()) + 8;
                assert_eq!(meter.held(), holds, "a build is charged for what its arrays hold: {key:?}");
                // Beside it a node's own relationships, and the values read at once.
                let read = if weight == Some("w") { 8_192 * (8 + 8 + value_bytes(&Value::Int(1))) } else { 0 };
                let asked = run_bytes(200, edges, weight.is_some(), 0) + 16 * 1024 + read;
                assert!(meter.peak() <= asked, "a build stood for {}, its run was asked {asked}: {key:?}", meter.peak());
                drop(built);
                assert_eq!(meter.held(), 0, "what a build held is given back with it");
            });
        }
    }

    /// Each edge has its own relationship's weight, in the order of its row; and rows that say
    /// the same make the same arrays.
    #[test]
    fn each_edge_has_its_own_weight() {
        let (g, ids) = graph(5);
        let edges = [(0, 3, 2.5), (0, 1, 4.0), (0, 1, 1.5), (3, 0, 9.0), (4, 4, 0.5), (2, 1, 7.0)];
        let edges: Vec<(u64, u64, f64)> = edges.iter().map(|&(s, t, w)| (ids[s], ids[t], w)).collect();
        edges.iter().for_each(|&(s, t, w)| join(&g, s, t, Value::Float(w)));
        let key = ProjectionKey { labels: vec![], types: vec![], dir: Dir::Out, weight: Some("w".to_string()) };
        let stored = g.build_projection(&key).expect("built");
        assert_eq!(stored.offsets, [0, 3, 3, 4, 5, 6]);
        assert_eq!(stored.targets, [1, 1, 3, 1, 0, 4]);
        // Parallel edges in the order of their relationships.
        assert_eq!(stored.weights, Some(vec![4.0, 1.5, 2.5, 7.0, 9.0, 0.5]), "an edge took another's weight");
        let label = ["P".to_string()];
        let of_rows = g.build_projection_of_rows(&label, Dir::Out, &edges).expect("built");
        assert_eq!((&of_rows.ids, &of_rows.offsets, &of_rows.targets), (&stored.ids, &stored.offsets, &stored.targets));
        // And here by their weights.
        assert_eq!(of_rows.weights, Some(vec![1.5, 4.0, 2.5, 7.0, 9.0, 0.5]));
        let of_rows = g.build_projection_of_rows(&label, Dir::Both, &edges).expect("built");
        assert_eq!(of_rows.offsets, [0, 4, 7, 8, 10, 12]);
        assert_eq!(of_rows.targets, [1, 1, 3, 3, 0, 0, 2, 1, 0, 0, 4, 4]);
    }

    /// Rows are charged as the arrays made of them are, and seen from both ends each stands twice.
    #[test]
    fn what_a_build_of_rows_holds_is_on_the_meter() {
        let _alone = alone();
        let (g, ids) = graph(100);
        let edges: Vec<(u64, u64, f64)> = (0..5_000).map(|i| (ids[i % 100], ids[(i * 7 + 1) % 100], 1.0)).collect();
        for (dir, seen) in [(Dir::Out, 5_000), (Dir::Both, 10_000)] {
            let meter = test_meter(40);
            with_meter(Some(Arc::clone(&meter)), || {
                let built = g.build_projection_of_rows(&["P".to_string()], dir, &edges).expect("built");
                assert_eq!(built.targets.len() as u64, seen);
                assert_eq!(meter.held(), forward_bytes(100, seen, true) + 8, "a build of rows is on no meter");
                drop(built);
                assert_eq!(meter.held(), 0);
            });
        }
    }

    /// A stop is heard every so many relationships, and nothing a build held outlives it.
    #[test]
    fn a_build_hears_its_statements_stop() {
        use std::sync::atomic::AtomicBool;
        let _alone = alone();
        let (g, ids) = graph(3);
        join(&g, ids[0], ids[1], Value::Int(1));
        let key = ProjectionKey { labels: vec![], types: vec![], dir: Dir::Out, weight: None };
        let meter = test_meter(41);
        with_meter(Some(Arc::clone(&meter)), || {
            crate::cancel::with_cancel(Some(Arc::new(AtomicBool::new(true))), || {
                assert!(matches!(g.build_projection(&key), Err(GraphError::Cancelled)), "a stopped build went on");
                let mut looks = Looks::default();
                assert!(looks.over(LOOK - 1).is_ok(), "the premise: not at every relationship");
                assert!(looks.over(1).is_err(), "a stop is not heard within a build");
            });
        });
        assert_eq!(meter.held(), 0, "a stopped build left something on its meter");
    }
}
