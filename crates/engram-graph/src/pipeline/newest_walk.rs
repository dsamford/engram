//! THE WALK, the other side of the first rows behind a set of nodes
//! ([`super::newest_k`]): the index over the first key of ORDER BY, read from the
//! page's end of it, each entry's node asked which of the sources it leads to. It
//! ends once the page is full and the next key is past the page's last.
//!
//! WHICH SIDE is by cost ([`crate::planner_cost`]): the gather reads every end
//! there is, and the walk as many entries as it takes until the page is full,
//! were the ends spread among the index's entries as all its nodes are. That is a
//! guess, so the walk must be cheaper by the margin of a guess, and it has an
//! allowance: spent, the gather begins from the sources afresh. Nothing of the
//! walk's was handed on by then. No index and no table is built to choose or to
//! walk: one that is not at hand leaves the gather, which pays rent for it
//! ([`pay_rent`]).
//!
//! WHAT IT ANSWERS is more than the page: every row whose first key is not past
//! the page's last one's, in the order the hop would have made them. The sort
//! behind compares every key, and of equal rows keeps those made first.
//!
//! ROWS ARE NOT ENTRIES: a source that stands in many rows makes one of each for one
//! entry, and a page may ask a million. So the rows are spent from the allowance and
//! charged to the statement before they are made, a stop is heard as they are, and a
//! walk that would take too much of the statement's share is given up for the gather,
//! which holds a page alone.
//!
//! A READER WHO IS NOT SHOWN EVERYTHING has every end gathered: the index and the
//! tables hold what such a reader is not shown.
//!
//! A KEY BEHIND THE FIRST IS READ FOR THE PAGE ALONE, where the general plan
//! reads it for every end and fails the statement where it can't be told of one.
//! So the walk is taken only where none can fail: a property by itself, or a
//! conversion of one whose index at hand shows no value it would refuse.

use super::newest_k::Asked;
use super::*;

use engram_cypher::ast::BinOp;
use engram_store::{IndexKey, RangeIndex};

use crate::interp::{entries_in_order, ranges_in_order};
use crate::planner_cost::{Allowance, Choice, How, Pick, Probed, Side, Size, Work, held_from, rows_of, weights};
use crate::stmt_memory::Charge;

/// The most rows held past the page for having its last one's key. A longer
/// group is the gather's, which holds a page alone.
const TIES_MOST: usize = 4_096;

/// The most relationships of one entry's node that are walked for it.
const ROW_MOST: usize = 4_096;

/// How many rows are made between two looks at the statement's stop.
const LOOKS_EVERY: usize = 4_096;

#[cfg(any(test, feature = "race-hooks-for-test"))]
std::thread_local! {
    static ALWAYS: Cell<bool> = const { Cell::new(false) };
}

/// Have this thread's statements walk wherever a walk can answer, whatever it costs.
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn always_walk_for_the_first_rows_for_test(on: bool) {
    ALWAYS.with(|a| a.set(on));
}

/// Whether a test has every walk taken that can answer.
fn always() -> bool {
    #[cfg(any(test, feature = "race-hooks-for-test"))]
    return ALWAYS.with(Cell::get);
    #[cfg(not(any(test, feature = "race-hooks-for-test")))]
    false
}

/// What the conditions on the end say of the key it is ordered by, where that is all they say.
struct Bounds {
    of: Vec<(BinOp, Value)>,
    /// `IS NOT NULL`.
    is_there: bool,
}

/// [`Bounds`] of `wheres` on `end`'s `prop`; `None` where one says something else, or can't be told.
fn bounds_of(graph: &Graph, end: &str, prop: &str, wheres: &[WherePred], params: &BTreeMap<String, Value>) -> Option<Bounds> {
    let empty_vm = VarMap::new();
    let scope = Scope::over(params, &empty_vm, graph.statement_ms(), graph.zone_provider());
    let is_it = |e: &Expr| prop_of_var(e) == Some((end, prop));
    let told = |e: &Expr| if reads_a_name(e) { None } else { eval_with(e, &scope, None).ok() };
    let mut bounds = Bounds { of: Vec::new(), is_there: false };
    for c in wheres.iter().flat_map(|w| w.expr.conjuncts()) {
        match c {
            Expr::IsNull { of, negated: true } if is_it(of) => bounds.is_there = true,
            Expr::Bin(op, a, b) => {
                let (op, value) = if is_it(a) {
                    (*op, told(b)?)
                } else if is_it(b) {
                    let turned = match op {
                        BinOp::Lt => BinOp::Gt,
                        BinOp::Le => BinOp::Ge,
                        BinOp::Gt => BinOp::Lt,
                        BinOp::Ge => BinOp::Le,
                        _ => return None,
                    };
                    (turned, told(a)?)
                } else {
                    return None;
                };
                if !matches!(op, BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge) {
                    return None;
                }
                bounds.of.push((op, value));
            }
            _ => return None,
        }
    }
    Some(bounds)
}

/// Whether no node of `labels` holds a value of `prop` that a conversion to a number refuses, by the index of one
/// of them at hand: numbers and texts alone, and none left out.
fn is_told_everywhere(graph: &Graph, labels: Option<&[String]>, prop: &str) -> bool {
    labels.into_iter().flatten().any(|label| {
        graph.label_index_at_hand(label, prop).is_some_and(|index| {
            let greatest = index.max_key_below(&IndexKey::Unordered([0xFF; 16]));
            index.unindexable() == 0 && greatest.is_none_or(|k| k.class() <= IndexKey::Str(Vec::new()).class())
        })
    })
}

/// Whether `key`, one behind the first, can be told of every row there is.
fn cannot_fail(graph: &Graph, core: &CorePlan, key: &Expr) -> bool {
    match key {
        Expr::Prop(base, prop) => matches!(base.as_ref(), Expr::Var(_)) && !graph.is_encrypted_property(prop),
        Expr::Call { name, args, distinct: false, star: false } => match (name.to_ascii_lowercase().as_str(), args.as_slice()) {
            ("tointeger" | "tofloat", [one]) => prop_of_var(one)
                .is_some_and(|(var, prop)| cannot_fail(graph, core, one) && is_told_everywhere(graph, core_var_labels(core, var), prop)),
            ("coalesce", args) => args.iter().all(|a| cannot_fail(graph, core, a)),
            _ => false,
        },
        Expr::Null | Expr::Bool(_) | Expr::Int(_) | Expr::Float(_) | Expr::Str(_) => true,
        _ => false,
    }
}

/// One row the walk found.
struct Found<'a> {
    /// The key its end was filed under.
    key: &'a IndexKey,
    source_row: usize,
    end: u64,
    rel: u64,
    type_token: u32,
    /// Whether the hop meets it among its source's incoming ones.
    comes_in: bool,
}

/// How the gather would read the ends: what it costs.
#[derive(Clone, Copy)]
pub(super) enum Reads {
    /// So many values of each in columns that are kept.
    Kept(u64),
    /// The label's columns whole, of so many nodes.
    Whole(u64),
    /// Each by its record.
    Records,
}

/// The two sides' costs for `sources`, whose ends are `ends`; `None` where one can't be told. `entries`: how many
/// the index has, or would have, in the page's bounds.
fn choice(sources: u64, ends: Option<Size>, page: u64, entries: u64, all: u64, reads: Reads, is_held: bool) -> Choice {
    let gather = ends.map(|e| {
        let made = Work::NONE.walk(sources, e.rows).rows_made(e.rows, 2).sorted(e.rows);
        let work = match reads {
            Reads::Kept(n) => made.column_values(e.rows.saturating_mul(n)),
            Reads::Whole(nodes) => made.column_rows(nodes),
            Reads::Records => made.records(e.rows),
        };
        Side { work, how: e.how }
    });
    let walk = ends.filter(|e| e.rows > 0 && entries > 0).map(|e| {
        // Entries for each row found, were the ends spread as the index's nodes are.
        let looked = u128::from(entries) * u128::from(page) / u128::from(e.rows);
        let looked = u64::try_from(looked).unwrap_or(u64::MAX).max(page).min(entries);
        let each = (all / entries).max(1);
        let made = Work::NONE.rows_made(page.min(e.rows), 3);
        Side { work: asked_of(looked, looked.saturating_mul(each), sources, is_held).and(made), how: e.how.and(How::Average) }
    });
    Choice { written: "every end gathered", other: "an index walked in the page's order", written_side: gather, other_side: walk }
}

/// The work of asking `nodes` entries' nodes, of `rows` relationships together, whether they lead to one of `sources`.
fn asked_of(nodes: u64, rows: u64, sources: u64, is_held: bool) -> Work {
    let walked = if is_held { Work::NONE.walk_alone(nodes, rows) } else { Work::NONE.walk_in_the_store(nodes, rows) };
    walked.probes(rows, Probed::Sorted(usize::try_from(sources).unwrap_or(usize::MAX)))
}

/// Say what each side was reckoned at: `PROFILE` names them among what the statement chose.
fn tell(choice: &Choice) {
    let entries = |side: Option<Side>| side.map(|s| s.work.tenths().div_ceil(weights::ENTRY));
    let (Some(gather), Some(walk)) = (entries(choice.written_side), entries(choice.other_side)) else {
        counted!("interp.pipeline first rows: no cost is known, every end is gathered");
        return;
    };
    counted!("interp.pipeline first rows: a gather of every end was reckoned at, in entries", gather);
    counted!("interp.pipeline first rows: a walk of the index was reckoned at, in entries", walk);
    if choice.written_side.is_some_and(|s| s.how == How::Measured) {
        counted!("interp.pipeline first rows: the ends were counted, the walk is by averages");
    } else {
        counted!("interp.pipeline first rows: the ends were sampled, the walk is by averages");
    }
}

/// How a gather of `ends` rows would read what `ask` wants of the end of `hop`.
fn reads_of(graph: &Graph, ask: &Asked, hop: &Hop, ends: u64) -> Reads {
    let [label] = hop.labels.as_slice() else {
        return Reads::Records;
    };
    let wanted: BTreeSet<&String> = ask.props[ask.end].iter().chain(ask.of_the_end.iter().flat_map(|p| &p.props)).collect();
    if wanted.iter().all(|p| graph.prop_column(label, p, false).is_some()) {
        return Reads::Kept(wanted.len() as u64);
    }
    let nodes = graph.count_label_nodes(label);
    if whole_label_worth(usize::try_from(ends).unwrap_or(usize::MAX), nodes) { Reads::Whole(nodes) } else { Reads::Records }
}

/// The property the page of `core` is ordered by and the bounds it is asked in, where a walk of an index over it can
/// answer: as far as the statement and its reader tell.
fn walkable<'a>(
    graph: &Graph,
    core: &CorePlan,
    hop: &Hop,
    ask: &'a Asked,
    params: &BTreeMap<String, Value>,
) -> Option<(&'a str, Bounds)> {
    let (_, prop) = ask.keys.first().and_then(prop_of_var)?;
    if crate::access::rows_restricted_now() {
        return None;
    }
    if graph.is_encrypted_property(prop) || !graph.property_seek_enabled() || graph.in_txn_with_writes() {
        return None;
    }
    let bounds = bounds_of(graph, &hop.var, prop, &ask.of_the_end, params)?;
    if !ask.keys[1..].iter().all(|key| cannot_fail(graph, core, key)) {
        return None;
    }
    Some((prop, bounds))
}

impl Bounds {
    /// Whether a node without the property is outside them.
    fn ask_that_it_is_there(&self) -> bool {
        self.is_there || !self.of.is_empty()
    }
}

/// The index over `prop` at hand for the end of `hop`: one of a label of it, else over every node, which says nothing
/// of a node of the label that lacks the property.
fn index_at_hand<'a>(graph: &Graph, hop: &'a Hop, prop: &str, is_bounded: bool) -> Option<(Option<&'a String>, std::sync::Arc<RangeIndex>)> {
    let of_a_label = hop.labels.iter().find_map(|l| Some((Some(l), graph.label_index_at_hand(l, prop)?)));
    of_a_label.or_else(|| if is_bounded { graph.partition_index_at_hand(prop).map(|i| (None, i)) } else { None })
}

/// Whether the page of `core` behind `hop` may be walked for as the graph stands: EXPLAIN says of one that may that
/// the side is chosen by cost.
pub(super) fn may_be_walked_for(graph: &Graph, core: &CorePlan, hop: &Hop, ask: &Asked, params: &BTreeMap<String, Value>) -> bool {
    walkable(graph, core, hop, ask, params).is_some_and(|(prop, bounds)| index_at_hand(graph, hop, prop, bounds.ask_that_it_is_there()).is_some())
}

/// The rows the page of `core` is among, behind `sources` over `hop`, by the index over its first key: a chunk of
/// every variable of `core`, its rows in the order the hop makes them, and what they hold of the statement's memory.
/// `None`: the gather is to answer.
pub(super) fn by_the_index(
    graph: &Graph,
    core: &CorePlan,
    hop: &Hop,
    ask: &Asked,
    sources: &DataChunk,
    params: &BTreeMap<String, Value>,
) -> Result<Option<(DataChunk, Charge)>, RunError> {
    let page = topk_cap(graph, core, params)?;
    // A page of none, or a chunk that says more than its rows.
    if page == 0 || sources.live() == 0 || !sources.prov.is_empty() || !sources.weights.is_empty() {
        return Ok(None);
    }
    let Some((prop, bounds)) = walkable(graph, core, hop, ask, params) else {
        return Ok(None);
    };
    // The sources' nodes, and with their rows.
    let mut held = Charge::new();
    if !held.hold_for_a_memo(sources.live() as u64 * 24) {
        return Ok(None);
    }
    let types = graph.type_tokens_peek(&hop.types);
    let nodes: Vec<u64> = sources.selection.iter().map(|&r| sources.ids[hop.src][r]).collect();
    let ends = rows_of(graph, &nodes, hop.dir, &types, u64::MAX);
    let is_held = held_from(graph, hop.dir.flipped(), &types);
    let all = graph.type_edge_estimate(&types);
    let reads = reads_of(graph, ask, hop, ends.map_or(0, |e| e.rows));
    let desc = core.proj.order[0].desc;
    // The commits so far: what the index says of its label's nodes is compared with their count.
    let before = graph.cache_vintage();
    let is_bounded = bounds.ask_that_it_is_there();
    let Some((label, index)) = index_at_hand(graph, hop, prop, is_bounded) else {
        counted!("interp.pipeline first rows: no index is at hand");
        pay_rent(graph, hop, prop, is_bounded, |nodes| choice(sources.live() as u64, ends, page as u64, nodes, all, reads, is_held));
        return Ok(None);
    };
    let lacks = !is_bounded && label.is_none_or(|l| graph.count_label_nodes(l) != index.len() as u64);
    let Some((ranges, stops)) = ranges_in_order(&index, &bounds.of, bounds.is_there, desc, lacks) else {
        return Ok(None);
    };
    if !is_bounded && (before.is_none() || graph.cache_vintage() != before) {
        return Ok(None);
    }
    let entries: u64 = ranges.iter().map(|(lo, hi)| index.range_count_about(lo, hi) as u64).sum();
    let made = choice(sources.live() as u64, ends, page as u64, entries, all, reads, is_held);
    tell(&made);
    let allowance = match (made.pick(), made.written_side, made.other_side) {
        _ if always() => Allowance::of(Work::NONE.records(u64::MAX)),
        (Pick::Other, Some(gather), Some(walk)) => Allowance::of(walk.work.and(walk.work).min(gather.work.share(1, 2))),
        _ => return Ok(None),
    };
    let members = if hop.labels.is_empty() { None } else { Some(graph.members_all(&hop.labels).map_err(RunError::Graph)?) };
    let mut by_node: Vec<(u64, usize)> = sources.selection.iter().map(|&r| (sources.ids[hop.src][r], r)).collect();
    by_node.sort_unstable();
    // One that begins another path, or is its path's only one, minds none gone over before.
    let used = if hop.track && !hop.reset { sources.used_rels.as_slice() } else { &[] };
    let wanted = Wanted { sources: &by_node, used, hop, types: &types, members: members.as_ref(), page, is_held };
    let Some(found) = walk(graph, &wanted, &index, &ranges, desc, &allowance, &mut held)? else {
        counted!("interp.pipeline first rows: the walk was given up, every end is gathered");
        return Ok(None);
    };
    // Past where the index has an order there may be more.
    if stops && found.len() < page {
        counted!("interp.pipeline first rows: the walk was given up, every end is gathered");
        return Ok(None);
    }
    // The keys as they are read again, and the chunk's columns.
    let a_row = std::mem::size_of::<(u64, Value)>() + 24 + 8 * (sources.ids.len() + 2);
    if !held.hold_for_a_memo((found.len() * a_row) as u64) {
        counted!("interp.pipeline first rows: the walk was given up, every end is gathered");
        return Ok(None);
    }
    if !still_stand(graph, &found, prop)? {
        counted!("interp.pipeline first rows: an end moved as the index was walked, every end is gathered");
        return Ok(None);
    }
    counted!("interp.pipeline first rows behind a set by an index");
    let mut ids: Vec<Vec<u64>> = sources.ids.iter().map(|col| found.iter().map(|f| col[f.source_row]).collect()).collect();
    ids.push(found.iter().map(|f| f.end).collect());
    if hop.rel_var.is_some() {
        ids.push(found.iter().map(|f| f.rel).collect());
    }
    Ok(Some((DataChunk::from_columns(core.vars.clone(), core.var_kinds.clone(), ids), held)))
}

/// What the walk asks of each entry's node.
struct Wanted<'a> {
    /// The sources, each with its row, ascending: a node of two rows twice.
    sources: &'a [(u64, usize)],
    /// The relationships each source row's pattern has gone over, where the hop has to mind them.
    used: &'a [Vec<u64>],
    /// The hop as it is written, from a source to an end.
    hop: &'a Hop,
    types: &'a Option<Vec<u32>>,
    /// The members of the end's labels, where the pattern says any.
    members: Option<&'a crate::MembersView>,
    /// SKIP and LIMIT together, one at the least.
    page: usize,
    is_held: bool,
}

/// Add to `found` a row for each of `its`, the source rows of one node, that `e` leads to from the entry of `like`.
/// `false`, and none made, where they would be more than `most` in all, the allowance doesn't pay for them, or they
/// would take too much of the statement's share; and, some made, where the statement is stopped.
fn make_rows<'a>(
    found: &mut Vec<Found<'a>>,
    its: &[(u64, usize)],
    used: &[Vec<u64>],
    like: &Found<'a>,
    most: usize,
    allowance: &Allowance,
    held: &mut Charge,
) -> bool {
    if found.len().saturating_add(its.len()) > most || !allowance.spend(Work::NONE.rows_made(its.len() as u64, 3)) {
        return false;
    }
    if found.capacity() - found.len() < its.len() {
        let more = its.len().max(found.len() / 2).max(64);
        if !held.hold_for_a_memo((more * std::mem::size_of::<Found>()) as u64) {
            return false;
        }
        found.reserve_exact(more);
    }
    for (i, &(_, source_row)) in its.iter().enumerate() {
        if i % LOOKS_EVERY == LOOKS_EVERY - 1 && crate::cancel::cancel_requested() {
            return false;
        }
        // A pattern takes a relationship once.
        if used.get(source_row).is_some_and(|used| used.contains(&like.rel)) {
            continue;
        }
        found.push(Found { source_row, ..*like });
    }
    true
}

/// The rows of `wanted` from `ranges` of `index`, in the page's order, charged to `held`. `None` where it gave up:
/// its allowance is spent, or a quarter of it with hardly a row found; more rows than are held have the key of the
/// page's last; they would take too much of the statement's share; or an end has more relationships than are walked
/// for one.
fn walk<'a>(
    graph: &Graph,
    wanted: &Wanted<'_>,
    index: &'a RangeIndex,
    ranges: &'a [(IndexKey, IndexKey)],
    desc: bool,
    allowance: &Allowance,
    held: &mut Charge,
) -> Result<Option<Vec<Found<'a>>>, RunError> {
    let all = allowance.left();
    let most = wanted.page.saturating_add(TIES_MOST);
    let mut found: Vec<Found<'a>> = Vec::new();
    let gave_up = |found: &[Found<'_>]| {
        counted!("interp.pipeline rows made by a walk that was given up", found.len() as u64);
        Ok(None)
    };
    // Seen from the end the hop is turned round.
    let sides: &[(Dir, bool)] = match wanted.hop.dir {
        Dir::Out => &[(Dir::In, false)],
        Dir::In => &[(Dir::Out, true)],
        Dir::Both => &[(Dir::In, false), (Dir::Out, true)],
    };
    for (i, (key, body)) in ranges.iter().flat_map(|range| entries_in_order(index, range, desc)).enumerate() {
        if crate::cancel::every(i as u32) {
            crate::cancel::check()?;
        }
        if found.get(wanted.page - 1).is_some_and(|last| last.key != key) {
            break;
        }
        let Ok(end) = <[u8; 8]>::try_from(body).map(u64::from_be_bytes) else {
            continue;
        };
        let (mut walked, mut fits) = (0u64, true);
        // A node of another label takes no place.
        if wanted.members.is_none_or(|m| graph.members_contains(m, end)) {
            let mut long = Vec::new();
            for &(dir, comes_in) in sides {
                graph.adjacent_slim_for_each_or_rows(end, dir, wanted.types, ROW_MOST, &mut long, |e| {
                    walked += 1;
                    if !fits {
                        return;
                    }
                    // A loop is met once by a hop of either direction, among the source's outgoing ones.
                    if comes_in && e.peer == end && sides.len() == 2 {
                        return;
                    }
                    let from = wanted.sources.partition_point(|(node, _)| *node < e.peer);
                    let its = &wanted.sources[from..];
                    let its = &its[..its.partition_point(|(node, _)| *node == e.peer)];
                    if !its.is_empty() {
                        let like = Found { key, source_row: 0, end, rel: e.rel, type_token: e.type_token, comes_in };
                        fits = make_rows(&mut found, its, wanted.used, &like, most, allowance, held);
                    }
                });
            }
            if !fits {
                // Where it is a stop, the statement ends.
                crate::cancel::check()?;
            }
            if !fits || !long.is_empty() {
                return gave_up(&found);
            }
        }
        if !allowance.spend(asked_of(1, walked, wanted.sources.len() as u64, wanted.is_held)) {
            return gave_up(&found);
        }
        let spent = all.tenths() - allowance.left().tenths();
        if spent > all.tenths() / 4 && found.len() < wanted.page.div_ceil(4) {
            return gave_up(&found);
        }
    }
    // As the hop makes them: by source row, and of one its adjacency backwards.
    found.sort_unstable_by(|a, b| {
        let of = |f: &Found<'_>| (f.comes_in, f.type_token, f.end, f.rel);
        a.source_row.cmp(&b.source_row).then_with(|| of(b).cmp(&of(a)))
    });
    Ok(Some(found))
}

/// Whether every row's end still holds the key it was found by: read again, for the index, the relationships and
/// the records are of moments close together and not of one.
fn still_stand(graph: &Graph, found: &[Found<'_>], prop: &str) -> Result<bool, RunError> {
    let mut by_end: Vec<(u64, &IndexKey)> = found.iter().map(|f| (f.end, f.key)).collect();
    by_end.sort_unstable_by_key(|(end, _)| *end);
    by_end.dedup_by_key(|(end, _)| *end);
    let ids: Vec<u64> = by_end.iter().map(|(end, _)| *end).collect();
    let now = graph.column_entries_gather(crate::ColumnFamily::Nodes, prop, &ids).map_err(RunError::Graph)?;
    let is_as_filed = |((id, value), (end, key)): (&(u64, Value), &(u64, &IndexKey))| id == end && Graph::index_key_of(value).as_ref() == Some(*key);
    Ok(now.len() == by_end.len() && now.iter().zip(&by_end).all(is_as_filed))
}

/// THE RENT of an index nobody declared: a gather that a walk would have beaten, had the index been at hand, pays
/// what it is about to do, reckoned in records read. Once the gathers have done what a build does, whose records
/// in a row are cheaper than each by its id, the index is asked of the build thread. Nobody waits for it, and its room is the
/// graph's share's, as any index's: where there is none it is not made. Without that thread nothing is asked.
fn pay_rent(graph: &Graph, hop: &Hop, prop: &str, is_bounded: bool, choice: impl Fn(u64) -> Choice) {
    if !graph.index_build_on_thread.get() {
        return;
    }
    // The smallest of the end's labels, else every node: and that says nothing of one that lacks the property.
    let label = smallest_label_name(graph, &hop.labels);
    if label.is_none() && !is_bounded {
        return;
    }
    let nodes = label.as_ref().map_or_else(|| graph.node_count_estimate(), |l| graph.count_label_nodes(l));
    let made = choice(nodes);
    let (Pick::Other, Some(gather)) = (made.pick(), made.written_side) else {
        return;
    };
    let records = gather.work.tenths() / weights::RECORD;
    if graph.walk_rents.is_paid(label.as_deref(), prop, records, |read| graph.columnar_column_budget(read) as u64 >= nodes) {
        counted!("interp.pipeline first rows: an index was asked for, the gathers having paid for it");
        graph.ask_for_range_index(label.as_deref(), prop);
    }
}

/// What the gathers have read for want of an index, by its label and property. They go with the graph, and with
/// what it keeps where its keys are destroyed ([`Graph::forget_all_cached`]): they name its labels and properties.
#[derive(Default)]
pub(crate) struct WalkRents(std::sync::Mutex<BTreeMap<(Option<String>, String), u64>>);

impl WalkRents {
    /// Accounts held at most; past it they all begin again.
    const ACCOUNTS_MOST: usize = 1_024;

    /// Let go of every account.
    pub(crate) fn forget(&self) {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(|e| e.into_inner()));
    }

    /// Pay `records` more: whether the account `is_full` with them. It begins again then.
    fn is_paid(&self, label: Option<&str>, prop: &str, records: u64, is_full: impl Fn(usize) -> bool) -> bool {
        let mut accounts = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let key = (label.map(str::to_string), prop.to_string());
        if accounts.len() >= Self::ACCOUNTS_MOST && !accounts.contains_key(&key) {
            accounts.clear();
        }
        let read = accounts.entry(key).or_default();
        *read = read.saturating_add(records);
        let is = is_full(usize::try_from(*read).unwrap_or(usize::MAX));
        if is {
            *read = 0;
        }
        is
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering::Relaxed;

    use engram_cypher::parse_statement;
    use engram_cypher::stmt::Query;
    use engram_key::{Namespace, Realm};
    use engram_store::Store;

    use super::*;
    use crate::stmt_memory;

    const GIVEN_UP: &str = "interp.pipeline rows made by a walk that was given up";

    /// One sailor with fifty entries, no two of one tide.
    struct World {
        graph: Graph,
        sailor: u64,
        index: Arc<RangeIndex>,
        plan: CorePlan,
    }

    fn world() -> World {
        let graph = Graph::new(Store::new(), Realm(1), Namespace(1));
        let node = |label: &str, tide: i64| {
            graph.create_node(&[label.to_string()], &BTreeMap::from([("tide".to_string(), Value::Int(tide))])).expect("a node")
        };
        let sailor = node("Sailor", 0);
        for tide in 0..50 {
            graph.create_rel(sailor, "SIGNED", node("Entry", tide), &BTreeMap::new()).expect("a relationship");
        }
        let src = "MATCH (s:Sailor)-[:SIGNED]->(e:Entry) RETURN e.tide AS t ORDER BY e.tide DESC LIMIT 20";
        let Query::Single(q) = parse_statement(src).expect("parses") else { panic!("one query") };
        let plan = recognise_core(&q).expect("a chain");
        let index = graph.range_index_look("tide", Some("Entry")).index().expect("an index");
        World { graph, sailor, index, plan }
    }

    impl World {
        /// The walk with the sailor in `rows` rows, for a page of `page`: how many rows it found, and how many it
        /// had made where it was given up.
        fn walked(&self, rows: usize, page: usize, allowance: &Allowance) -> (Result<Option<usize>, RunError>, u64) {
            let sources: Vec<(u64, usize)> = (0..rows).map(|row| (self.sailor, row)).collect();
            let hop = self.plan.hops.last().expect("a hop");
            let types = self.graph.type_tokens_peek(&hop.types);
            let wanted = Wanted { sources: &sources, used: &[], hop, types: &types, members: None, page, is_held: true };
            let (ranges, _) = ranges_in_order(&self.index, &[], false, true, false).expect("ranges");
            let (got, c) = engram_observe::with_counters(|| {
                let mut held = Charge::new();
                walk(&self.graph, &wanted, &self.index, &ranges, true, allowance, &mut held).map(|found| found.map(|f| f.len()))
            });
            (got, c.get(GIVEN_UP).copied().unwrap_or(0))
        }
    }

    fn plenty() -> Allowance {
        Allowance::of(Work::NONE.records(u64::MAX))
    }

    /// FIFTY ENTRIES THAT MAKE A MILLION ROWS for a page of as many are left as the statement's share would be
    /// passed; with room they are made.
    #[test]
    fn rows_that_would_take_too_much_of_a_share_are_not_made() {
        let _alone = stmt_memory::alone();
        let world = world();
        let was = (stmt_memory::STATEMENT_POOL.swap(4 << 20, Relaxed), stmt_memory::STATEMENT_SHARE_FLOOR.swap(4 << 20, Relaxed));
        let (got, rows) = stmt_memory::with_meter(Some(stmt_memory::test_meter(9_419)), || world.walked(20_000, 1_000_000, &plenty()));
        stmt_memory::STATEMENT_POOL.store(was.0, Relaxed);
        stmt_memory::STATEMENT_SHARE_FLOOR.store(was.1, Relaxed);
        assert!(matches!(got, Ok(None)), "the rows passed the statement's share: {got:?}");
        assert!((1..200_000).contains(&rows), "{rows} rows were made of a million before it was given up");
        let (whole, _) = world.walked(2_000, 1_000_000, &plenty());
        assert_eq!(whole.expect("no stop"), Some(100_000), "with room each entry makes a row of every one the sailor stands in");
    }

    /// THE ALLOWANCE PAYS FOR ROWS, and no more of one key are made than are held past a page: a sailor in twenty
    /// thousand rows makes none for a page of twenty.
    #[test]
    fn an_allowance_and_a_page_end_the_rows_a_source_in_many_rows_makes() {
        let world = world();
        let (got, rows) = world.walked(20_000, 1_000_000, &Allowance::of(Work::NONE.walk(1, 200_000)));
        assert!(matches!(got, Ok(None)), "an allowance for few rows paid for a million: {got:?}");
        assert!(rows <= 100_000, "{rows} rows were made on an allowance of 200,000 entries");
        let (got, rows) = world.walked(20_000, 20, &plenty());
        assert!(matches!(got, Ok(None)) && rows == 0, "{rows} rows of one key were made for a page of twenty: {got:?}");
    }

    /// A STOP IS HEARD AS THE ROWS OF ONE ENTRY ARE MADE.
    #[test]
    fn a_stop_is_heard_by_rows() {
        let its: Vec<(u64, usize)> = (0..20_000).map(|row| (7, row)).collect();
        let key = IndexKey::Int(1);
        let like = Found { key: &key, source_row: 0, end: 1, rel: 2, type_token: 3, comes_in: false };
        let mut found = Vec::new();
        let stop = Some(Arc::new(AtomicBool::new(true)));
        let whole = crate::cancel::with_cancel(stop, || make_rows(&mut found, &its, &[], &like, usize::MAX, &plenty(), &mut Charge::new()));
        assert!(!whole && found.len() < LOOKS_EVERY, "{} rows were made of a statement that was stopped", found.len());
    }

    /// WHAT READS PAID FOR AN INDEX is kept under the names of a label and a property, and goes with everything else
    /// a graph keeps as its keys are destroyed.
    #[test]
    fn the_names_an_index_was_paid_for_under_go_with_the_graphs_caches() {
        let World { graph, .. } = world();
        assert!(!graph.walk_rents.is_paid(Some("Entry"), "tide", 1, |_| false));
        let kept = || graph.walk_rents.0.lock().expect("the accounts").len();
        assert_eq!(kept(), 1, "the premise: an account is kept");
        graph.forget_all_cached();
        assert_eq!(kept(), 0, "a graph whose keys are gone keeps the names of its labels and properties");
    }
}
