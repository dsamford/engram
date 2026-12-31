//! A HOP FROM A START ITS PATTERN LEAVES ALONE, TO A FEW ENDS, BEGINS AT THE ENDS: `MATCH (e)-[r:T]->(c:C)`
//! where `C` is a small label, or `WHERE c.k = $k` says which of its nodes. Those nodes' own relationships
//! are read, by their keys in the store. No table is wanted for them, held or not, and of the other
//! relationships of the graph none is read.
//!
//! THE ROWS ARE THOSE OF THE WALK IT STANDS FOR, IN THAT WALK'S ORDER ([`Order`]). Each relationship is
//! offered to the pattern as the walk offers one ([`super::RelHop`]), and the whole WHERE runs over what
//! comes of it.
//!
//! BY COST ([`crate::planner_cost`]): what the walk reads is known before it, from the graph's counts, and a
//! quarter of that is all there is to spend here, on the ends, on their keys and on the records each
//! relationship will ask for. A store just opened may not have its counts yet, and none are made for this,
//! which would read every key of the graph: the ids given out to relationships bound the walk. The
//! keys are gathered against it, so ends that turn out to have many are given up with no more than that
//! lost, and the walk answers. Where a LIMIT may end the walk at its first row, it is held against as much
//! of the walk as finds one.
//!
//! WHAT KEEPS ITS ROAD: a start with a label or a map, a path with a name, a hop of a length, a node or a
//! relationship the row binds, a graph of few relationships, and a transaction that can write, whose walk
//! records what it read.

use std::cell::Cell;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use engram_cypher::stmt::{NodePattern, PathPattern, RelPattern};
use engram_cypher::{Expr, Value};
use engram_observe::counted;

use super::{
    HOP_WINDOW, RelDir, RelHop, Row, RowSink, RunError, Seed, SeedWon, StagePlan, Truth, best_declared_seek, marker_seek, prop_eq_candidates_reading,
    seek_candidates, seek_candidates_reading, served_by_markers, walks_alike_from_either_end,
};
use crate::few_starts::{A_SMALL_LABEL, ALL_AT_LEAST, theirs_alone};
use crate::planner_cost::{Allowance, MARGIN_GUESSED, Work, held_from};
use crate::stmt_memory::Charge;
use crate::{Dir, Graph, RelRow};

/// One relationship of a far end.
struct Found {
    rel: u64,
    type_token: u32,
    src: u64,
    dst: u64,
}

/// The order a walk comes to the relationships in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Order {
    /// As they were made: every relationship of the graph is read, by its id.
    Made,
    /// By their starts, and of each start as its row lies: the types' table is walked.
    ByStart,
    /// By their starts, and of each start its row from the end: the start's labels are walked, and a hop from
    /// a node takes the relationships it put on its stack the last one first. A row of more than
    /// [`HOP_WINDOW`] it takes a part at a time, which no order here says ([`is_walked_in_parts`]).
    ByStartFromTheEnd,
}

/// The one hop of `path`, where it is one that may begin at its far end. `is_bound`: whether a name is
/// bound before the path.
fn the_hop<'p>(graph: &Graph, path: &'p PathPattern, is_bound: &dyn Fn(&str) -> bool) -> Option<(&'p RelPattern, &'p NodePattern)> {
    let [(rel, end)] = path.hops.as_slice() else {
        return None;
    };
    let start = &path.start;
    let plain = path.var.is_none()
        && path.shortest.is_none()
        && rel.length.is_none()
        && start.labels.is_empty()
        && start.props.is_none()
        && !end.labels.is_empty();
    let free = [&start.var, &rel.var, &end.var].into_iter().flatten().all(|v| !is_bound(v));
    (plain && free && graph.few_far_ends_enabled() && graph.hop_reversal_enabled()).then_some((rel, end))
}

/// Whether the graph's counts are there to be read. On a store just opened they are not until a start's warm
/// or a statement makes them, by a walk of every key of the graph.
pub(super) fn counts_are_held(graph: &Graph) -> bool {
    if graph.stats.borrow().is_some() {
        return true;
    }
    graph.view_parent.get().and_then(std::sync::Weak::upgrade).is_some_and(|whole| whole.stats.borrow().is_some())
}

/// How many relationships the graph has; where its counts are not held, the ids given out, one read, of
/// which there are never fewer. No count is made for it.
fn all_there_are(graph: &Graph) -> u64 {
    if counts_are_held(graph) {
        graph.type_edge_estimate(&None)
    } else {
        graph.minted_end("rel").saturating_sub(1)
    }
}

/// How many nodes have `label`; where the graph's counts are not held, by the label's own keys and no
/// further than says that it is not small.
fn nodes_of(graph: &Graph, label: &str) -> u64 {
    if counts_are_held(graph) {
        return graph.count_label_nodes(label);
    }
    let mut n = 0u64;
    if let Some(token) = graph.label_token_peek(label) {
        graph.store.for_each_key_span(&graph.index, &crate::membership_prefix(token), u64::MAX, &mut |_| {
            n += 1;
            n <= A_SMALL_LABEL
        });
    }
    n
}

/// The end's label with the fewest nodes, and how many it has.
fn smallest<'p>(graph: &Graph, end: &'p NodePattern) -> Option<(&'p String, u64)> {
    end.labels.iter().map(|l| (l, nodes_of(graph, l))).min_by_key(|(_, n)| *n)
}

/// The label a path is begun at from its far end, where its cost allows: for EXPLAIN, by the shape, the
/// label's size and the catalogue. Whether it is taken is told by the keys it then reads.
pub(super) fn label_to_begin_at(graph: &Graph, path: &PathPattern, where_: Option<&Expr>, bound: &[String]) -> Option<String> {
    let (_, end) = the_hop(graph, path, &|v| bound.iter().any(|b| b == v))?;
    let (label, n) = smallest(graph, end)?;
    if all_there_are(graph) < ALL_AT_LEAST {
        return None;
    }
    let is_sought = || {
        let var = end.var.as_deref()?;
        let asked = prop_eq_candidates_reading(where_, var, bound);
        let keys: Vec<&str> = asked.iter().map(|(k, _)| k.as_str()).collect();
        let by_an_index = keys.iter().any(|k| matches!(graph.declared_scope_for(&end.labels, k), Ok(Some(_))));
        let by_markers = matches!(served_by_markers(graph, &end.labels, keys.iter().copied()), Ok(true));
        (graph.property_seek_enabled() && (by_an_index || by_markers)).then_some(())
    };
    (n <= A_SMALL_LABEL || is_sought().is_some()).then(|| label.clone())
}

/// What may be spent instead of a walk.
struct Room {
    all: u64,
    left: Allowance,
    /// The walk may end at its first row.
    limited: bool,
    /// The relationships taken so far.
    rows: Cell<u64>,
}

impl Room {
    fn beside(walk: Work, limited: bool) -> Room {
        let left = Allowance::to_learn(walk);
        Room { all: left.left().tenths(), left, limited, rows: Cell::new(0) }
    }

    /// Whether `work` is still worth it.
    fn is_there_for(&self, work: Work) -> bool {
        if !self.left.spend(work) {
            return false;
        }
        // One row in so many of the walk is the first of these.
        let spent = self.all - self.left.left().tenths();
        !self.limited || spent.saturating_mul(self.rows.get().max(1)) <= self.all
    }
}

/// What the walk of `path` as it is planned reads, at the least, `None` where it has a seek of its own;
/// and the order its rows come in.
fn the_walk(
    graph: &Graph,
    path: &PathPattern,
    seed_plan: &Seed,
    where_: Option<&Expr>,
    seed: &Row,
    params: &BTreeMap<String, Value>,
    tokens: &Option<Vec<u32>>,
) -> Result<Option<(Work, Order)>, RunError> {
    let (rel, _) = &path.hops[0];
    if !counts_are_held(graph) {
        // The walk reads every relationship, of which the ids given out are a guess: it is held to the
        // margin of one. What it reads besides of the types' is not known, and not counted on. A walk of
        // labels, or of a table that is held, is not known either, and answers.
        let by_a_table = tokens.is_some() && held_from(graph, Dir::Out, tokens);
        let is_of_all = matches!(seed_plan, Seed::Rels) && !by_a_table;
        let guessed = Work::NONE.column_rows(all_there_are(graph)).share(1, MARGIN_GUESSED);
        return Ok(is_of_all.then_some((guessed, Order::Made)));
    }
    Ok(match seed_plan {
        Seed::Rels => {
            let of_the_types = graph.type_edge_estimate(tokens);
            // Of each: its record, its start's where that has a name, and its end's.
            let each = of_the_types.saturating_mul(2 + u64::from(path.start.var.is_some()));
            let by_the_table =
                tokens.is_some() && held_from(graph, Dir::Out, tokens) && !graph.a_node_id_is_past_the_tables_bound();
            let found = if by_the_table {
                Work::NONE.walk(0, of_the_types)
            } else {
                Work::NONE.column_rows(graph.type_edge_estimate(&None))
            };
            Some((found.records(each), if by_the_table { Order::ByStart } else { Order::Made }))
        }
        Seed::AnyLabel(any_of) if rel.dir != RelDir::Undirected => {
            if !seek_candidates(graph, path, where_, seed, params)?.is_empty() {
                return Ok(None);
            }
            let nodes = any_of.iter().map(|l| graph.count_label_nodes(l)).fold(0u64, u64::saturating_add);
            let dir = if rel.dir == RelDir::In { Dir::In } else { Dir::Out };
            let read = Work::NONE.records(nodes);
            Some((if held_from(graph, dir, tokens) { read.walk_alone(nodes, 0) } else { read.walk_in_the_store(nodes, 0) }, Order::ByStartFromTheEnd))
        }
        _ => None,
    })
}

/// The nodes the path may end at: those a key names that the WHERE holds the end to, or the members of a
/// small label, and of them the ones with the values it asks. `None` where they are not a few.
fn far_nodes(
    graph: &Graph,
    end: &NodePattern,
    where_: Option<&Expr>,
    seed: &Row,
    params: &BTreeMap<String, Value>,
    room: &Room,
) -> Result<Option<Vec<u64>>, RunError> {
    let as_a_start = PathPattern { var: None, shortest: None, start: end.clone(), hops: Vec::new() };
    let bound: Vec<String> = seed.keys().cloned().collect();
    let asked = if graph.property_seek_enabled() {
        seek_candidates_reading(graph, &as_a_start, where_, seed, params, &bound)?
    } else {
        Vec::new()
    };
    if !asked.is_empty() {
        if let Some((_, ids)) = marker_seek(graph, &end.labels, &asked)? {
            if !ids.is_empty() || served_by_markers(graph, &end.labels, asked.iter().map(|(k, _)| k.as_str()))? {
                return Ok(Some(ids));
            }
        }
    }
    let Some((_, n)) = smallest(graph, end) else {
        return Ok(None);
    };
    if n > A_SMALL_LABEL {
        // An index's seek is weighed against the label's count.
        if !counts_are_held(graph) {
            return Ok(None);
        }
        let mut declared = Vec::new();
        for one in asked {
            if graph.declared_scope_for(&end.labels, &one.0)?.is_some() {
                declared.push(one);
            }
        }
        if declared.is_empty() {
            return Ok(None);
        }
        return Ok(best_declared_seek(graph, &end.labels, &declared, A_SMALL_LABEL as usize)?.map(|(_, ids)| ids));
    }
    // The count said that they are few and says no more: which they are, and how many, is these alone.
    let members = graph.members_all(&end.labels)?;
    if members.len() as u64 > A_SMALL_LABEL {
        return Ok(None);
    }
    if asked.is_empty() {
        return Ok(Some(members.iter().collect()));
    }
    if !room.is_there_for(Work::NONE.records(members.len() as u64)) {
        return Ok(None);
    }
    let keys: BTreeSet<String> = asked.iter().map(|(k, _)| k.clone()).collect();
    let mut kept = Vec::new();
    for (i, id) in members.iter().enumerate() {
        if crate::cancel::every(i as u32) {
            crate::cancel::check()?;
        }
        let Some(Value::Node { props, .. }) = graph.node_projected(id, &keys)? else {
            continue;
        };
        let is_one = |(k, values): &(String, Vec<Value>)| {
            props.get(k).is_some_and(|has| values.iter().any(|v| has.eq3(v) == Truth::True))
        };
        if asked.iter().all(is_one) {
            kept.push(id);
        }
    }
    Ok(Some(kept))
}

/// The relationships of `nodes` in a hop of `dir` that ends at them, over `tokens`, from the store's keys;
/// `None` once there is no room for them. Each costs its key and `each`.
fn gathered(
    graph: &Graph,
    nodes: &[u64],
    dir: RelDir,
    tokens: &Option<Vec<u32>>,
    each: Work,
    room: &Room,
) -> Result<Option<(Vec<Found>, Charge)>, RunError> {
    let sides: &[u8] = match dir {
        RelDir::Out => b"I",
        RelDir::In => b"O",
        RelDir::Undirected => b"OI",
    };
    let spans = (nodes.len() as u64)
        .saturating_mul(sides.len() as u64)
        .saturating_mul(tokens.as_ref().map_or(1, |t| t.len() as u64));
    if !room.is_there_for(Work::NONE.walk_in_the_store(spans, 0)) {
        return Ok(None);
    }
    let one = each.walk_in_the_store(0, 1);
    let mut found: Vec<Found> = Vec::new();
    let mut held = Charge::new();
    let mut failed: Option<RunError> = None;
    let mut is_past = false;
    let mut key = Vec::with_capacity(1 + 8 + 4);
    for &node in nodes {
        crate::cancel::check()?;
        for &side in sides {
            key.clear();
            key.push(side);
            key.extend_from_slice(&node.to_be_bytes());
            let mut take = |body: &[u8]| -> bool {
                // side | node | type | peer | relationship
                let (Some(t), Some(peer), Some(rel)) = (body.get(9..13), body.get(13..21), body.get(21..29)) else {
                    return true;
                };
                let long = |b: &[u8]| b.iter().fold(0u64, |n, x| (n << 8) | u64::from(*x));
                room.rows.set(room.rows.get() + 1);
                if !room.is_there_for(one) {
                    is_past = true;
                    return false;
                }
                if crate::cancel::every(found.len() as u32) && crate::cancel::cancel_requested() {
                    return false;
                }
                if found.len() == found.capacity() {
                    let more = found.capacity().max(64);
                    let bytes = (found.capacity() + more).saturating_mul(std::mem::size_of::<Found>()) as u64;
                    if let Err(e) = held.set(bytes) {
                        failed = Some(e);
                        return false;
                    }
                    found.reserve_exact(more);
                }
                let (peer, rel, type_token) = (long(peer), long(rel), long(t) as u32);
                let (src, dst) = if side == b'I' { (peer, node) } else { (node, peer) };
                found.push(Found { rel, type_token, src, dst });
                true
            };
            match tokens {
                None => {
                    graph.store.for_each_key_span(&graph.index, &key, u64::MAX, &mut take);
                }
                Some(tokens) => {
                    for t in tokens {
                        key.truncate(1 + 8);
                        key.extend_from_slice(&t.to_be_bytes());
                        graph.store.for_each_key_span(&graph.index, &key, u64::MAX, &mut take);
                    }
                }
            }
            if let Some(e) = failed.take() {
                return Err(e);
            }
            crate::cancel::check()?;
            if is_past {
                return Ok(None);
            }
        }
    }
    Ok(Some((found, held)))
}

/// In the order the walk would have come to them, each once: one between two of the ends in a hop without a
/// direction is met at both.
fn in_the_walks_order(found: &mut Vec<Found>, order: Order, dir: RelDir) {
    let start = |f: &Found| if dir == RelDir::In { f.dst } else { f.src };
    // As a start's row lies in the store.
    let place = |f: &Found| (f.type_token, if dir == RelDir::In { f.src } else { f.dst }, f.rel);
    match order {
        Order::Made => {
            found.sort_unstable_by_key(|f| f.rel);
        }
        // The table's rows are of the nodes the relationships go out from.
        Order::ByStart => {
            found.sort_unstable_by_key(|f| (f.src, f.type_token, f.dst, f.rel));
        }
        Order::ByStartFromTheEnd => {
            found.sort_unstable_by_key(|f| (start(f), Reverse(place(f))));
        }
    }
    found.dedup_by_key(|f| f.rel);
}

/// Whether a start of `found`, which stand by their starts, may have more relationships of `tokens` than its
/// hop takes at once, so that their order is not known; also where there is no `room` to tell. A start with
/// one of them alone has no order to keep.
fn is_walked_in_parts(graph: &Graph, found: &[Found], dir: RelDir, tokens: &Option<Vec<u32>>, room: &Room) -> bool {
    if !graph.windowed_expansion_enabled() {
        return false;
    }
    let start = |f: &Found| if dir == RelDir::In { f.dst } else { f.src };
    let (hop, side) = if dir == RelDir::In { (Dir::In, b'I') } else { (Dir::Out, b'O') };
    let spans = tokens.as_ref().map_or(1, |t| t.len() as u64);
    for of_one in found.chunk_by(|a, b| start(a) == start(b)).filter(|of_one| of_one.len() > 1) {
        let node = start(&of_one[0]);
        // A table that is held says it, one that is behind closely enough for half.
        if let Some(n) = graph.adjacent_slim_len_estimate(node, hop, tokens) {
            if n > HOP_WINDOW / 2 {
                return true;
            }
            continue;
        }
        if !room.is_there_for(Work::NONE.walk_in_the_store(spans, 0)) {
            return true;
        }
        let (mut n, mut is_past) = (0usize, false);
        let mut count = |key: &[u8]| {
            graph.store.for_each_key_span(&graph.index, key, u64::MAX, &mut |_| {
                n += 1;
                is_past = is_past || n > HOP_WINDOW || !room.is_there_for(Work::NONE.walk_in_the_store(0, 1));
                !is_past
            });
        };
        let mut key = vec![side];
        key.extend_from_slice(&node.to_be_bytes());
        match tokens {
            None => count(&key),
            Some(tokens) => {
                for t in tokens {
                    key.truncate(1 + 8);
                    key.extend_from_slice(&t.to_be_bytes());
                    count(&key);
                }
            }
        }
        if is_past {
            return true;
        }
    }
    false
}

/// `path` matched from its few far ends, every row of it handed to `sink`; `false`, and nothing handed on,
/// where it is walked as it is planned.
#[allow(clippy::too_many_arguments)]
pub(super) fn matched_from_them(
    graph: &Graph,
    path: &PathPattern,
    seed_plan: &Seed,
    plan: &StagePlan,
    where_: Option<&Expr>,
    seed: &Row,
    params: &BTreeMap<String, Value>,
    sink: RowSink,
) -> Result<bool, RunError> {
    if !matches!(seed_plan, Seed::Rels | Seed::AnyLabel(_)) {
        return Ok(false);
    }
    let Some((rel, end)) = the_hop(graph, path, &|v| seed.contains_key(v)) else {
        return Ok(false);
    };
    if graph.validates_reads()
        || graph.in_txn_with_writes()
        || !walks_alike_from_either_end(graph, path, seed)
        || all_there_are(graph) < ALL_AT_LEAST
    {
        return Ok(false);
    }
    let tokens = graph.type_tokens_peek(&rel.types);
    if matches!(&tokens, Some(t) if t.is_empty()) {
        return Ok(false);
    }
    let Some((walk, order)) = the_walk(graph, path, seed_plan, where_, seed, params, &tokens)? else {
        return Ok(false);
    };
    // A statement that is here because its ends were counted and are few (`few_starts`) is not asked again.
    let room = if theirs_alone() {
        Room::beside(Work::NONE.records(u64::MAX), false)
    } else {
        Room::beside(walk, plan.limit_bounded)
    };
    let Some(mut nodes) = far_nodes(graph, end, where_, seed, params, &room)? else {
        return Ok(false);
    };
    nodes.sort_unstable();
    nodes.dedup();
    // Of the relationship, where something is read of it; and of each end.
    let of_the_rel = plan.props_for(rel.var.as_ref(), &rel.props, None);
    let is_bare = of_the_rel.is_some_and(|set| set.is_empty());
    let each = Work::NONE.records(1 + u64::from(path.start.var.is_some()) + u64::from(!is_bare));
    let Some((mut found, _held)) = gathered(graph, &nodes, rel.dir, &tokens, each, &room)? else {
        counted!("interp.a hop's far ends had too many relationships to begin at them");
        return Ok(false);
    };
    in_the_walks_order(&mut found, order, rel.dir);
    if order == Order::ByStartFromTheEnd && is_walked_in_parts(graph, &found, rel.dir, &tokens, &room) {
        counted!("interp.a hop's few far ends were left: a start's row is walked in parts");
        return Ok(false);
    }
    SeedWon::FarEnd.count();
    counted!("interp.relationships read of a hop's few far ends", found.len() as u64);
    let hop = RelHop::new(
        graph,
        path,
        seed,
        params,
        plan.props_for(path.start.var.as_ref(), &None, None),
        plan.props_for(end.var.as_ref(), &end.props, Some(&end.labels)),
    );
    let mut names: BTreeMap<u32, String> = BTreeMap::new();
    for (i, f) in found.iter().enumerate() {
        if crate::cancel::every(i as u32) {
            crate::cancel::check()?;
        }
        let one = if is_bare {
            let rel_type = match names.get(&f.type_token) {
                Some(name) => name.clone(),
                None => names.entry(f.type_token).or_insert(graph.type_name(f.type_token)?).clone(),
            };
            RelRow { id: f.rel, src: f.src, dst: f.dst, rel_type, props: BTreeMap::new() }
        } else {
            match hop.lookup(f.rel)? {
                Some(one) => one,
                None => continue,
            }
        };
        match seed_plan {
            // The walk of the labels meets no start of another.
            Seed::AnyLabel(any_of) => hop.offer(one, &mut |r: Row| {
                let is_of_them = path.start.var.as_ref().and_then(|v| r.get(v)).is_some_and(
                    |start| matches!(start, Value::Node { labels, .. } if labels.iter().any(|l| any_of.contains(l))),
                );
                if is_of_them { sink(r) } else { Ok(()) }
            })?,
            _ => hop.offer(one, &mut *sink)?,
        }
    }
    Ok(true)
}
