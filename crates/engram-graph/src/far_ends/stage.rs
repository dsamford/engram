//! Which nodes each hop of a stage may end at ([`learn`]), and a hop begun at
//! those nodes in place of at the rows before it ([`from_behind`]).
//!
//! FORWARD. A condition on a hop's end alone names a set of nodes, the hop's ends
//! ([`Step::conditions`]). Carried back over the hop it gives the nodes the hop
//! before may end at, and so on to the first. Each set only skips: its hop drops
//! an entry whose node is not in it, as the condition, or the hop after, would
//! have dropped the row. So nothing is taken out of the plan, and a set that is
//! given up half made, or not made at all, changes no answer.
//!
//! WHAT IT MAY COST is a quarter of the work it can save, reckoned before it is
//! begun and spent as it runs ([`Allowance`]). The rows a stage begins at are in
//! hand and their first hop is counted; what lies behind is an average, for which
//! the quarter is the margin.
//!
//! NOT WHERE A ROW LEFT OUT COULD HAVE FAILED ITS STATEMENT: a set made of one
//! condition skips the row on which another would have raised an error. Every
//! condition of the stage must be of a kind that cannot ([`cannot_raise`]).
//!
//! NO TABLE IS BUILT FOR IT by the statement. Where the one it wants is not held,
//! the thread that builds tables is asked for it, if the server has one, and this
//! statement goes without.

use std::collections::{BTreeMap, BTreeSet};

use engram_cypher::ast::BinOp;
use engram_cypher::{Expr, Value};
use engram_observe::counted;

use super::NodeSet;
use crate::planner_cost::{
    Allowance, Choice, How, Pick, Probed, Side, Size, Work, cheaper, fan_of, held_from, rows_of,
};
use crate::{Dir, Graph, RunError, access, batch, cancel, stmt_memory};

/// The most ids a set holds, 8 MiB: past it there is none.
const IDS_MOST: usize = 1 << 20;

/// The entries walked between two looks at the statement's stop and its share.
const LOOKS_EVERY: usize = 4_096;

/// Where a hop begins.
#[derive(Clone, Copy, Debug)]
pub enum Begins<'a> {
    /// At the rows the stage begins at: their nodes, one a row.
    At(&'a [u64]),
    /// At the end of the hop at this place.
    EndOf(usize),
}

/// One hop of a stage, as its pattern says.
#[derive(Clone, Debug)]
pub struct Step<'a> {
    /// Where it begins.
    pub from: Begins<'a>,
    /// Its direction from there.
    pub dir: Dir,
    /// Its types; none for any.
    pub types: &'a [String],
    /// The labels of its end.
    pub labels: &'a [String],
    /// The name of its end.
    pub var: &'a str,
    /// The conditions that read its end alone.
    pub conditions: Vec<&'a Expr>,
    /// Whether it binds a new node by one relationship, of every row, once: not a
    /// close, a walk of several lengths, a counted fold or an optional leg.
    pub plain: bool,
}

/// Whether the sets are made by what they cost, or whatever they cost: the
/// second is a test's, for graphs too small for a cost to choose anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum By {
    /// By the cost.
    Cost,
    /// Always.
    Force,
}

/// What was learnt of a stage.
#[derive(Debug)]
pub struct Learnt {
    /// The nodes each hop may end at, by its place; `None` where all may.
    pub sets: Vec<Option<NodeSet>>,
    /// What was weighed, by the hop's place.
    pub weighed: Vec<(usize, Choice)>,
    /// The sets' bytes on the statement's meter.
    held: stmt_memory::Charge,
}

impl Learnt {
    /// Whether any hop has a set.
    #[must_use]
    pub fn any(&self) -> bool {
        self.sets.iter().any(Option::is_some)
    }

    /// Hold `set` for the statement; `None` where it would take too much of its
    /// share, which refuses nothing.
    fn hold(&mut self, set: NodeSet) -> Option<NodeSet> {
        if set.len() <= IDS_MOST && self.held.hold_for_a_memo(set.bytes()) {
            return Some(set);
        }
        counted!("interp.far ends given up: a set would take too much of its statement's memory");
        None
    }
}

/// The nodes the hops `steps` of one stage may end at. `others`: the stage's
/// conditions that are of no one end. `None` where nothing may be learnt: a
/// transaction's own writes, a reader who is not shown every row, a condition
/// that could raise an error, or no condition on an end.
///
/// # Errors
///
/// Only a stop of the statement. A condition that fails here is asked again where
/// it stands, and fails there or doesn't.
pub fn learn(
    g: &Graph,
    steps: &[Step<'_>],
    others: &[&Expr],
    params: &BTreeMap<String, Value>,
    by: By,
) -> Result<Option<Learnt>, RunError> {
    if !steps.iter().any(|s| s.plain && !s.conditions.is_empty())
        || !g.columnar_scans_enabled()
        || g.in_txn_with_writes()
        || access::rows_restricted_now()
    {
        return Ok(None);
    }
    let all = steps.iter().flat_map(|s| s.conditions.iter()).chain(others);
    if !all.into_iter().all(|c| cannot_raise(c, params)) {
        counted!("interp.far ends not asked: a condition could raise an error");
        return Ok(None);
    }
    let forward = forward(g, steps);
    let mut out = Learnt { sets: vec![None; steps.len()], weighed: Vec::new(), held: stmt_memory::Charge::new() };
    for at in (0..steps.len()).rev() {
        let step = &steps[at];
        if !step.plain {
            continue;
        }
        if !step.conditions.is_empty() {
            let saves = saved_up_to(&forward, None, at);
            if let Some(own) = ends_by_condition(g, step, saves, params, by, at, &mut out.weighed)? {
                let both = match out.sets[at].take() {
                    Some(carried) => carried.and(&own),
                    None => own,
                };
                out.sets[at] = out.hold(both);
            }
        }
        let Begins::EndOf(before) = step.from else { continue };
        if out.sets[at].is_none() || before >= at || !steps[before].plain {
            continue;
        }
        let saves = saved_up_to(&forward, Some(before), at);
        let Some(near) = carried_back(g, steps, at, &out.sets, saves, by, &mut out.weighed)? else { continue };
        let both = match out.sets[before].take() {
            Some(carried) => carried.and(&near),
            None => near,
        };
        out.sets[before] = out.hold(both);
    }
    if out.any() {
        counted!("interp.far ends known before their hops");
    }
    Ok(Some(out))
}

/// What a hop of the forward road does: its walk, the rows it makes, by what the
/// numbers were had.
#[derive(Clone, Copy, Debug)]
struct Hop {
    walk: Work,
    makes: Work,
    how: How,
}

/// The forward road, hop by hop, as far as its numbers are known.
fn forward(g: &Graph, steps: &[Step<'_>]) -> Vec<Option<Hop>> {
    let mut rows = Some(match steps.first().map(|s| s.from) {
        Some(Begins::At(ids)) => Size { rows: ids.len() as u64, how: How::Measured, at_least: false },
        _ => return vec![None; steps.len()],
    });
    let mut out = Vec::with_capacity(steps.len());
    for (at, step) in steps.iter().enumerate() {
        let types = g.type_tokens_peek(step.types);
        // The entries it reads: counted for the nodes in hand, else each row's share
        // of theirs, else an average.
        let entries = rows.and_then(|rows| match step.from {
            Begins::At(ids) if at == 0 => rows_of(g, ids, step.dir, &types, u64::MAX),
            Begins::At(ids) => {
                let of_all = rows_of(g, ids, step.dir, &types, u64::MAX)?;
                scaled(rows, of_all.rows as f64 / ids.len().max(1) as f64)
            }
            Begins::EndOf(i) => scaled(rows, fan_of(g, steps.get(i)?.labels, step.dir, step.types, &[])?),
        });
        let hop = rows.zip(entries).map(|(rows, entries)| Hop {
            walk: Work::NONE.walk(rows.rows, entries.rows),
            makes: Work::NONE.rows_made(entries.rows, at as u64 + 2),
            how: rows.how.and(entries.how),
        });
        out.push(hop);
        rows = if step.plain { entries } else { None };
    }
    out
}

fn scaled(rows: Size, each: f64) -> Option<Size> {
    Some(Size { rows: (rows.rows as f64 * each).ceil() as u64, how: How::Average, at_least: false })
}

/// The work a set of the ends of the hop at `at` can save: the rows that hop
/// makes; or, carried back, those the hop at `before` makes and all from there up
/// to the hop at `at`. `None` where a part of it is not known.
fn saved_up_to(forward: &[Option<Hop>], before: Option<usize>, at: usize) -> Option<Side> {
    let first = before.unwrap_or(0);
    let mut side = Side { work: Work::NONE, how: How::Measured };
    for (i, hop) in forward.iter().enumerate().take(at + 1).skip(first) {
        let hop = (*hop)?;
        let walk = if i == first { Work::NONE } else { hop.walk };
        side = Side { work: side.work.and(walk).and(hop.makes), how: side.how.and(hop.how) };
    }
    Some(side)
}

/// The nodes that meet the conditions of `step`, where reading them for it is
/// worth `saves`.
fn ends_by_condition(
    g: &Graph,
    step: &Step<'_>,
    saves: Option<Side>,
    params: &BTreeMap<String, Value>,
    by: By,
    at: usize,
    weighed: &mut Vec<(usize, Choice)>,
) -> Result<Option<NodeSet>, RunError> {
    let Some(label) = step.labels.iter().min_by_key(|l| g.committed_label_count(l)) else {
        return Ok(None);
    };
    let mut props = BTreeSet::new();
    step.conditions.iter().for_each(|c| props_of(c, &mut props));
    let props: Vec<String> = props.into_iter().collect();
    if props.is_empty() || props.iter().any(|p| g.is_encrypted_property(p)) {
        return Ok(None);
    }
    let asked = g.committed_label_count(label).saturating_mul(props.len() as u64);
    let sought = step.conditions.iter().filter_map(|c| sought_by(g, c, label, params)).min();
    let (costs, how) = match sought {
        Some(values) => (Work::NONE.records(values), How::Average),
        None if g.prop_columns_current(label, &props, &[]) => (Work::NONE.column_values(asked), How::Measured),
        None => (Work::NONE.column_rows(asked), How::Measured),
    };
    if !worth(
        by,
        saves,
        Side { work: costs, how },
        "every end, its condition asked after",
        "the ends that meet it first",
        at,
        weighed,
    ) {
        return Ok(None);
    }
    let Some(pred) = Expr::join(step.conditions.iter().map(|c| (*c).clone()), Expr::And) else {
        return Ok(None);
    };
    let (read, given_up) =
        stmt_memory::give_up_at_share(|| batch::filter_ids_strict(g, step.labels, step.var, &pred, params, None));
    let ids = match stmt_memory::finished_or_gave_up(read, given_up.is_some()) {
        Ok(ids) => ids.flatten(),
        Err(RunError::Cancelled) => return Err(RunError::Cancelled),
        Err(_) => None,
    };
    cancel::check()?;
    Ok(ids.map(|ids| {
        counted!("interp.far ends learnt from their condition", ids.len() as u64);
        NodeSet::of_sorted(ids.to_vec())
    }))
}

/// Whether what `saves` could be saved is worth `costs`: four times it, the margin
/// of a guessed number, for what is saved is one. Kept for EXPLAIN either way.
fn worth(
    by: By,
    saves: Option<Side>,
    costs: Side,
    written: &'static str,
    other: &'static str,
    at: usize,
    weighed: &mut Vec<(usize, Choice)>,
) -> bool {
    let guessed = |s: Side| Side { work: s.work, how: How::Average };
    let choice = Choice { written, other, written_side: saves.map(guessed), other_side: Some(costs) };
    let taken = by == By::Force || choice.pick() == Pick::Other;
    weighed.push((at, choice));
    if !taken {
        counted!("interp.far ends not learnt: they would cost too much beside what they save");
    }
    taken
}

/// How many values `c` seeks by an index at hand over `label`: an equality with a
/// value, or a list of them. `None` where it doesn't, or no index would serve it
/// without a build.
fn sought_by(g: &Graph, c: &Expr, label: &str, params: &BTreeMap<String, Value>) -> Option<u64> {
    let (prop, values) = match c {
        Expr::Bin(BinOp::Eq, l, r) => match (&**l, &**r) {
            (Expr::Prop(of, p), v) | (v, Expr::Prop(of, p)) if matches!(**of, Expr::Var(_)) && is_a_value(v) => (p, 1),
            _ => return None,
        },
        Expr::In(l, r) => match (&**l, &**r) {
            (Expr::Prop(of, p), Expr::List(items)) if matches!(**of, Expr::Var(_)) => (p, items.len() as u64),
            (Expr::Prop(of, p), Expr::Param(name)) if matches!(**of, Expr::Var(_)) => match params.get(name)? {
                Value::List(items) => (p, items.len() as u64),
                _ => return None,
            },
            _ => return None,
        },
        _ => return None,
    };
    g.range_index_held_without_a_build(prop, Some(label)).then_some(values)
}

/// The nodes the hop before the one at `at` may end at: those with a relationship
/// of that hop into its ends. From the ends over the hop turned round, or by asking
/// each node of the near label for one, whichever costs less.
fn carried_back(
    g: &Graph,
    steps: &[Step<'_>],
    at: usize,
    sets: &[Option<NodeSet>],
    saves: Option<Side>,
    by: By,
    weighed: &mut Vec<(usize, Choice)>,
) -> Result<Option<NodeSet>, RunError> {
    let step = &steps[at];
    let Begins::EndOf(before) = step.from else { return Ok(None) };
    let near = steps[before].labels;
    let Some(ends) = &sets[at] else { return Ok(None) };
    if ends.is_empty() {
        return Ok(Some(NodeSet::of_sorted(Vec::new())));
    }
    let types = g.type_tokens_peek(step.types);
    let back = step.dir.flipped();
    let from_the_ends = rows_of(g, ends.ids(), back, &types, u64::MAX).map(|entries| Side {
        work: Work::NONE.walk(ends.len() as u64, entries.rows).sorted(entries.rows),
        how: entries.how,
    });
    if from_the_ends.is_none() {
        ask_for_the_table(g, back, &types, ends.len());
    }
    let by_the_label = near.iter().map(|l| g.committed_label_count(l)).min().and_then(|nodes| {
        let entries = scaled(
            Size { rows: nodes, how: How::Average, at_least: false },
            fan_of(g, near, step.dir, step.types, &[])?,
        )?;
        held_from(g, step.dir, &types).then(|| Side {
            work: Work::NONE.walk(nodes, entries.rows).probes(entries.rows, ends.probed()),
            how: How::Average,
        })
    });
    let (side, asks_the_label) = match (from_the_ends, by_the_label) {
        (Some(a), b) if cheaper(Some(a), b) == Pick::Written => (a, false),
        (_, Some(b)) => (b, true),
        (Some(a), None) => (a, false),
        (None, None) => return Ok(None),
    };
    if !worth(by, saves, side, "every end of the hop before", "those that lead to one", before, weighed) {
        return Ok(None);
    }
    // Twice its reckoning, and never above the quarter it was taken for.
    let twice = Allowance::to_walk(side.work);
    let allowance = match saves {
        Some(saves) if by == By::Cost && Allowance::to_learn(saves.work).left() < twice.left() => {
            Allowance::to_learn(saves.work)
        }
        _ if by == By::Force => Allowance::of(Work::NONE.walk(0, u64::MAX)),
        _ => twice,
    };
    let labels = if near.is_empty() { None } else { Some(g.members_all(near).map_err(RunError::Graph)?) };
    let found = if asks_the_label {
        let Some(labels) = labels else { return Ok(None) };
        let nodes: Vec<u64> = labels.iter().collect();
        walked(g, &nodes, step.dir, &types, &allowance, &mut |node, row, found| {
            if row.iter().any(|e| ends.contains(e.peer)) {
                found.push(node);
            }
            true
        })?
    } else {
        walked(g, ends.ids(), back, &types, &allowance, &mut |_, row, found| {
            found.extend(
                row.iter().map(|e| e.peer).filter(|p| labels.as_ref().is_none_or(|l| g.members_contains(l, *p))),
            );
            true
        })?
    };
    Ok(found.map(|ids| {
        counted!("interp.far ends carried back over their hop", ids.len() as u64);
        NodeSet::of(ids)
    }))
}

/// What takes one node's rows, with what is found so far: whether to go on.
type Take<'a> = &'a mut dyn FnMut(u64, &[crate::SlimAdj], &mut Vec<u64>) -> bool;

/// The rows of `nodes` in `dir`, each handed to `take` with what is found so far,
/// which answers whether to go on. `None`, and all that was found let go of, where
/// it does not, a side's table is not held, the allowance is spent, or what is
/// found would take too much of the statement's share.
fn walked(
    g: &Graph,
    nodes: &[u64],
    dir: Dir,
    types: &Option<Vec<u32>>,
    allowance: &Allowance,
    take: Take<'_>,
) -> Result<Option<Vec<u64>>, RunError> {
    let mut found: Vec<u64> = Vec::new();
    let mut held = stmt_memory::Charge::new();
    let tags: &[u8] = match dir {
        Dir::Out => b"O",
        Dir::In => b"I",
        Dir::Both => b"OI",
    };
    for &tag in tags {
        let whole = g.with_hop_table(tag, types, nodes.len(), |table| -> Result<bool, RunError> {
            let Some(table) = table else { return Ok(false) };
            let (mut since, mut charged) = (0usize, found.capacity());
            for &node in nodes {
                let row = table.slice(node);
                if !allowance.spend(Work::NONE.walk(1, row.len() as u64)) {
                    return Ok(false);
                }
                if !take(node, row, &mut found) {
                    return Ok(false);
                }
                since += row.len() + 1;
                if since >= LOOKS_EVERY {
                    since = 0;
                    cancel::check()?;
                }
                if found.capacity() > charged {
                    if found.len() > IDS_MOST * 4 || !held.hold_for_a_memo(((found.capacity() - charged) * 8) as u64) {
                        return Ok(false);
                    }
                    charged = found.capacity();
                }
            }
            Ok(true)
        })?;
        if !whole {
            counted!("interp.far ends given up as they were carried back");
            return Ok(None);
        }
    }
    Ok(Some(found))
}

/// Ask the thread that builds adjacency tables for the ones of `types` in `dir`,
/// where there is one: nothing is built here.
fn ask_for_the_table(g: &Graph, dir: Dir, types: &Option<Vec<u32>>, asks: usize) {
    if !g.adj_build_on_thread.get() || matches!(types, Some(v) if v.is_empty()) {
        return;
    }
    for tag in [b'O', b'I'] {
        let wanted = matches!((dir, tag), (Dir::Both, _) | (Dir::Out, b'O') | (Dir::In, b'I'));
        if wanted {
            g.with_hop_table(tag, types, asks, |_| ());
        }
    }
}

/// A row a hop makes: the place of the row it was made from, its end and its
/// relationship.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Made {
    /// The place among the rows the hop begins at.
    pub row: u32,
    /// The node it ends at.
    pub end: u64,
    /// The relationship.
    pub rel: u64,
}

/// What the hop in `dir` over the one type `types` costs from the nodes `starts`,
/// one a row, and from the `ends` it may end at.
#[must_use]
pub fn sides(g: &Graph, starts: &[u64], dir: Dir, types: &[String], ends: &NodeSet) -> Choice {
    let tokens = g.type_tokens_peek(types);
    let from = rows_of(g, starts, dir, &tokens, u64::MAX);
    let behind = rows_of(g, ends.ids(), dir.flipped(), &tokens, u64::MAX);
    // No more rows than the rows before have entries; and as many as the ends have
    // where each node stands once. One that stands often makes more, which is what
    // the hop's allowance ends.
    let most = from.map_or(u64::MAX, |s| s.rows).min(behind.map_or(u64::MAX, |s| s.rows));
    Choice {
        written: "from the rows before",
        other: "from the ends",
        written_side: from.map(|s| Side {
            work: Work::NONE.walk(starts.len() as u64, s.rows).probes(s.rows, ends.probed()).rows_made(most, 3),
            how: s.how,
        }),
        other_side: behind.map(|s| Side {
            work: Work::NONE
                .sorted(starts.len() as u64)
                .walk(ends.len() as u64, s.rows)
                .probes(s.rows, Probed::Sorted(starts.len()))
                .rows_made(most, 3)
                .sorted(most),
            how: s.how,
        }),
    }
}

/// THE HOP FROM ITS ENDS: every relationship of the one type in `types` from a
/// node of `starts`, one a row and any of them twice, in `dir` to a node of
/// `ends`, a row each in the very order the hop from its rows makes them: by row,
/// and each row's relationships from the last of its table's row to the first.
///
/// `None`, nothing kept, where that order is not known (no direction, several
/// types or any), a table is not held, the reader is not shown every row, or the
/// allowance, which pays for the rows made too, is spent.
///
/// # Errors
///
/// A stop of the statement.
pub fn from_behind(
    g: &Graph,
    starts: &[u64],
    dir: Dir,
    types: &[String],
    ends: &NodeSet,
    allowance: &Allowance,
) -> Result<Option<Vec<Made>>, RunError> {
    let tokens = g.type_tokens_peek(types);
    let (Some(one), Ok(_)) = (&tokens, u32::try_from(starts.len())) else { return Ok(None) };
    if one.len() != 1 || dir == Dir::Both || g.in_txn_with_writes() || !g.a_row_is_sorted_by_peer(dir, &tokens) {
        return Ok(None);
    }
    // As `learn` looks, whoever calls: the tables hold what such a reader is not shown.
    if access::rows_restricted_now() {
        return Ok(None);
    }
    if starts.is_empty() || ends.is_empty() {
        return Ok(Some(Vec::new()));
    }
    // Each start with its rows: a node stands once a row.
    let mut rows: Vec<(u64, u32)> = starts.iter().zip(0u32..).map(|(id, row)| (*id, row)).collect();
    rows.sort_unstable();
    let mut held = stmt_memory::Charge::new();
    if !held.hold_for_a_memo((rows.capacity() * 16) as u64) {
        return Ok(None);
    }
    // ROWS ARE NOT ENTRIES: a node that stands in many rows makes one of each for one
    // entry. So the rows are spent from the allowance and charged before they are
    // made, and the stop is heard by rows as by entries.
    let mut made: Vec<Made> = Vec::new();
    let mut since = 0usize;
    let whole = walked(g, ends.ids(), dir.flipped(), &tokens, allowance, &mut |end, row, _| {
        for e in row {
            let from = rows.partition_point(|(id, _)| *id < e.peer);
            let its = &rows[from..from + rows[from..].partition_point(|(id, _)| *id == e.peer)];
            if !allowance.spend(Work::NONE.rows_made(its.len() as u64, 3)) {
                return false;
            }
            if made.capacity() - made.len() < its.len() {
                let more = its.len().max(made.len() / 2).max(LOOKS_EVERY);
                if !held.hold_for_a_memo((more * std::mem::size_of::<Made>()) as u64) {
                    return false;
                }
                made.reserve_exact(more);
            }
            for some in its.chunks(LOOKS_EVERY) {
                made.extend(some.iter().map(|(_, row)| Made { row: *row, end, rel: e.rel }));
                since += some.len();
                if since >= LOOKS_EVERY {
                    since = 0;
                    if cancel::cancel_requested() {
                        return false;
                    }
                }
            }
        }
        true
    })?;
    cancel::check()?;
    if whole.is_none() {
        counted!("interp.rows made by a hop from its ends that was given up", made.len() as u64);
        return Ok(None);
    }
    made.sort_unstable_by(|a, b| a.row.cmp(&b.row).then(b.end.cmp(&a.end)).then(b.rel.cmp(&a.rel)));
    counted!("interp.a hop was made from its ends", made.len() as u64);
    Ok(Some(made))
}

impl Graph {
    /// Whether the one side's table of `types` in `dir` is held and each row of it
    /// stands by its peers.
    fn a_row_is_sorted_by_peer(&self, dir: Dir, types: &Option<Vec<u32>>) -> bool {
        let tag = if dir == Dir::In { b'I' } else { b'O' };
        let map = self.adj_tables.load();
        let Some(slot) = map.get(&(tag, types.clone().unwrap_or_default())) else { return false };
        slot.peek().as_ref().is_some_and(|snap| snap.value.sorted_by_peer)
    }
}

/// The properties `e` reads of a name.
fn props_of(e: &Expr, out: &mut BTreeSet<String>) {
    match e {
        Expr::Prop(of, p) => {
            if matches!(**of, Expr::Var(_)) {
                out.insert(p.clone());
            }
        }
        Expr::And(l, r) | Expr::Or(l, r) | Expr::Xor(l, r) | Expr::Bin(_, l, r) | Expr::In(l, r) => {
            props_of(l, out);
            props_of(r, out);
        }
        Expr::Not(x) | Expr::IsNull { of: x, .. } => props_of(x, out),
        _ => {}
    }
}

/// Whether `e` is a value written down or handed over.
fn is_a_value(e: &Expr) -> bool {
    match e {
        Expr::Null | Expr::Bool(_) | Expr::Int(_) | Expr::Float(_) | Expr::Str(_) | Expr::Param(_) => true,
        Expr::Neg(x) => matches!(**x, Expr::Int(_) | Expr::Float(_)),
        _ => false,
    }
}

/// Whether the condition `e` answers true, false or null for every row and never
/// an error, by its form: comparisons, `IN` and `IS NULL` over names, their
/// properties and values, joined by `AND`, `OR`, `XOR` and `NOT`. A bare property
/// is none, which fails where it holds a text; nor a call, nor arithmetic.
#[must_use]
pub fn cannot_raise(e: &Expr, params: &BTreeMap<String, Value>) -> bool {
    let side = |e: &Expr| match e {
        Expr::Var(_) => true,
        Expr::Prop(of, _) => matches!(**of, Expr::Var(_)),
        Expr::Param(name) => params.contains_key(name),
        e => is_a_value(e),
    };
    match e {
        Expr::Bool(_) => true,
        Expr::And(l, r) | Expr::Or(l, r) | Expr::Xor(l, r) => cannot_raise(l, params) && cannot_raise(r, params),
        Expr::Not(x) => cannot_raise(x, params),
        Expr::IsNull { of, .. } => side(of),
        Expr::Bin(BinOp::Eq | BinOp::Neq | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge, l, r) => side(l) && side(r),
        Expr::In(l, r) => {
            side(l)
                && match &**r {
                    Expr::List(items) => items.iter().all(side),
                    Expr::Param(name) => matches!(params.get(name), Some(Value::List(_))),
                    _ => false,
                }
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

    use engram_key::{Namespace, Realm};
    use engram_store::Store;

    use super::*;

    const GIVEN_UP: &str = "interp.rows made by a hop from its ends that was given up";

    /// One shelf that holds one box fifty times.
    fn world() -> (Graph, u64, NodeSet) {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let node = |label: &str| g.create_node(&[label.to_string()], &BTreeMap::new()).expect("a node");
        let (shelf, bx) = (node("Shelf"), node("Box"));
        for _ in 0..50 {
            g.create_rel(shelf, "HOLDS", bx, &BTreeMap::new()).expect("a relationship");
        }
        g.set_degree_table_after(0);
        g.adjacent_slim_for_each(shelf, Dir::Both, &g.type_tokens_peek(&["HOLDS".to_string()]), |_| ());
        (g, shelf, NodeSet::of(vec![bx]))
    }

    /// The hop from the box with the shelf in `rows` rows: what it made, and how many
    /// rows it had made where it was given up.
    fn made(
        (g, shelf, ends): &(Graph, u64, NodeSet),
        rows: usize,
        allowance: &Allowance,
    ) -> (Result<Option<Vec<Made>>, RunError>, u64) {
        let types = ["HOLDS".to_string()];
        let (got, t) =
            engram_observe::with_trace(|| from_behind(g, &vec![*shelf; rows], Dir::Out, &types, ends, allowance));
        (got, t.counters().get(GIVEN_UP).copied().unwrap_or(0))
    }

    /// FIFTY ENTRIES THAT MAKE A MILLION ROWS end as the statement's share would be
    /// passed, not after them; with room, they are made.
    #[test]
    fn rows_that_would_take_too_much_of_a_share_are_not_made() {
        let _alone = stmt_memory::alone();
        let world = world();
        let all = || Allowance::of(Work::NONE.walk(0, u64::MAX));
        let was = (
            stmt_memory::STATEMENT_POOL.swap(4 << 20, Relaxed),
            stmt_memory::STATEMENT_SHARE_FLOOR.swap(4 << 20, Relaxed),
        );
        let (got, rows) =
            stmt_memory::with_meter(Some(stmt_memory::test_meter(9_318)), || made(&world, 20_000, &all()));
        stmt_memory::STATEMENT_POOL.store(was.0, Relaxed);
        stmt_memory::STATEMENT_SHARE_FLOOR.store(was.1, Relaxed);
        assert!(matches!(got, Ok(None)), "the rows passed the statement's share");
        assert!((1..200_000).contains(&rows), "{rows} rows were made of a million before it was given up");
        let (whole, _) = made(&world, 2_000, &all());
        assert_eq!(whole.expect("no stop").expect("made").len(), 100_000);
    }

    /// The allowance pays for rows: one of 200,000 entries is spent by the first few
    /// entries of a node in 20,000 rows. And a stop is heard as they are made.
    #[test]
    fn an_allowance_ends_the_rows_a_node_in_many_rows_makes() {
        let world = world();
        let (got, rows) = made(&world, 20_000, &Allowance::of(Work::NONE.walk(1, 200_000)));
        assert!(matches!(got, Ok(None)), "an allowance for few rows paid for a million");
        assert!(rows <= 100_000, "{rows} rows were made on an allowance of 200,000 entries");
        let stop = Some(Arc::new(AtomicBool::new(true)));
        let all = Allowance::of(Work::NONE.walk(0, u64::MAX));
        let (stopped, _) = cancel::with_cancel(stop, || made(&world, 20_000, &all));
        assert!(matches!(stopped, Err(RunError::Cancelled)), "a stop was not heard as rows were made");
    }
}
