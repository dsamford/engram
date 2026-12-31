//! WHAT A ROAD COSTS, in one unit, for every choice between two roads that give
//! the same rows: the only place that holds a weight, a margin or an allowance.
//!
//! THE UNIT is a tenth of reading one relationship entry in a row of an
//! adjacency table. Every weight is a time per piece of work beside that one, as
//! `plancost` (engram-bench) times them over a made-up graph on the server's
//! allocator. None is fitted to a query: a choice that goes wrong is wrong in its
//! count of work, and is mended there.
//!
//! WHAT IS COUNTED is, wherever it can be, the nodes in hand: the length of each
//! one's own row ([`rows_of`]). An average cannot see one node with a million
//! relationships among ten thousand with three. Where the nodes are not known yet
//! there is an average ([`fan_of`]), and where the numbers are guessed the other
//! road must be cheaper by [`MARGIN_GUESSED`] and not by a little.
//!
//! WHERE THERE IS NO NUMBER nothing is guessed in its place: the function says
//! `None`, [`cheaper`] keeps the road as it is written, and EXPLAIN says that no
//! cost is known. No table, index, column or sketch is built to learn a cost.
//!
//! A CHOICE IS THE SAME EACH TIME IT IS ASKED of the same state: strides are
//! fixed, a tie keeps the written road, and no clock is read. Commits between
//! two askings may move it; both roads give the same rows.

use std::cell::Cell;
use std::fmt;

use engram_cypher::Expr;
use engram_observe::counted;

use crate::{DEGREE_TABLE_MAX_ID, Dir, Graph};

/// Tenths of the unit's entry: what one of each piece of work takes.
pub mod weights {
    /// One relationship entry of a row in hand.
    pub const ENTRY: u64 = 10;
    /// One node's row begun, its table borrowed once for all of them.
    pub const ROW_BEGUN: u64 = 50;
    /// One node's row begun through the accessor of a single node.
    pub const ROW_BEGUN_ALONE: u64 = 1_000;
    /// One node's row begun with no table held: a span opened in the store.
    pub const ROW_BEGUN_IN_THE_STORE: u64 = 250_000;
    /// One relationship key read in the store.
    pub const ENTRY_IN_THE_STORE: u64 = 3_800;
    /// One id asked of a set held as bits.
    pub const PROBE_BITS: u64 = 10;
    /// One id asked of a sorted set, for each halving of it.
    pub const PROBE_HALVING: u64 = 5;
    /// One row of a chunk made, beside its columns.
    pub const ROW_MADE: u64 = 20;
    /// One column of one row made.
    pub const COLUMN_MADE: u64 = 10;
    /// One node's value where its label's column is read whole from the store.
    pub const COLUMN_ROW: u64 = 300;
    /// One value looked up in a column held.
    pub const COLUMN_VALUE: u64 = 40;
    /// One record read by its id, however many of its properties are asked.
    pub const RECORD: u64 = 10_000;
    /// One element sorted, for each halving of their number.
    pub const SORT_HALVING: u64 = 10;
}

/// How many times cheaper another road must be where both costs were measured
/// on the nodes in hand, in quarters: one and a quarter.
const MARGIN_MEASURED_QUARTERS: u64 = 5;

/// The same where a number is a sample's or an average: four. A sample can miss
/// the one node whose row is most of the work.
const MARGIN_GUESSED_QUARTERS: u64 = 16;

/// How many times cheaper another road must be where a cost is guessed.
pub const MARGIN_GUESSED: u64 = MARGIN_GUESSED_QUARTERS / 4;

/// The most rows measured one by one for a cost; of more nodes a stride is.
const MEASURED_MOST: usize = 65_536;

/// The most nodes whose rows are counted in the store where no table is held.
const COUNTED_IN_THE_STORE_MOST: usize = 64;

/// Where a number comes from, the best first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum How {
    /// Counted on the very nodes.
    Measured,
    /// Counted on a stride of them, and scaled.
    Sampled,
    /// An average of the graph, or a sketch's share.
    Average,
}

impl How {
    /// Both numbers are in it: the worse of the two.
    #[must_use]
    pub fn and(self, other: How) -> How {
        self.max(other)
    }
}

impl fmt::Display for How {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            How::Measured => "measured",
            How::Sampled => "sampled",
            How::Average => "by averages",
        })
    }
}

/// A number of rows, and where it comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Size {
    /// How many.
    pub rows: u64,
    /// By what.
    pub how: How,
    /// The count ended at its caller's limit: there are these and more.
    pub at_least: bool,
}

/// How many adjacency rows expanding `ids` in `dir` over `types` reads, a node
/// that stands twice counted twice. From the tables held, one that is behind too,
/// which is closely enough for a cost. `None` where one of them is not held, or
/// may not serve: none is built, and [`rows_in_the_store`] may be asked.
///
/// Counted no further than past `stop_at`, once the road is known to be the dearer.
#[must_use]
pub fn rows_of(g: &Graph, ids: &[u64], dir: Dir, types: &Option<Vec<u32>>, stop_at: u64) -> Option<Size> {
    let exactly = |rows| Some(Size { rows, how: How::Measured, at_least: false });
    if ids.is_empty() || matches!(types, Some(v) if v.is_empty()) {
        return exactly(0);
    }
    if !g.adj_tables_usable() {
        return None;
    }
    let stride = ids.len().div_ceil(MEASURED_MOST);
    let map = g.adj_tables.load();
    let mut key = (b'O', types.clone().unwrap_or_default());
    let (mut counted, mut taken) = (0u64, 0u64);
    for &tag in sides(dir) {
        key.0 = tag;
        let published = map.get(&key)?.peek();
        let table = &published.as_ref()?.value;
        for (i, &id) in ids.iter().step_by(stride).enumerate() {
            if id > DEGREE_TABLE_MAX_ID {
                return None;
            }
            if counted.saturating_mul(stride as u64) > stop_at
                || (crate::cancel::every(i as u32) && crate::cancel_requested())
            {
                counted!("planner.rows counted no further than a cost's limit");
                let how = if stride == 1 { How::Measured } else { How::Sampled };
                return Some(Size { rows: counted.saturating_mul(stride as u64), how, at_least: true });
            }
            counted = counted.saturating_add(table.slice(id).len() as u64);
            taken += 1;
        }
    }
    if stride == 1 {
        return exactly(counted);
    }
    counted!("planner.rows of many nodes were counted by a stride");
    let all = ids.len() as u128 * sides(dir).len() as u128;
    let rows = u64::try_from(u128::from(counted) * all / u128::from(taken.max(1))).unwrap_or(u64::MAX);
    Some(Size { rows, how: How::Sampled, at_least: false })
}

/// [`rows_of`] for a few nodes whose table is not held: their relationships'
/// keys counted in the store, no further than `stop_at`. `None` for more nodes
/// than a cost is worth ([`weights::ROW_BEGUN_IN_THE_STORE`] each).
#[must_use]
pub fn rows_in_the_store(g: &Graph, ids: &[u64], dir: Dir, types: &Option<Vec<u32>>, stop_at: u64) -> Option<Size> {
    if ids.len() > COUNTED_IN_THE_STORE_MOST {
        return None;
    }
    let mut rows = 0u64;
    let mut key = Vec::with_capacity(13);
    for &id in ids {
        for &tag in sides(dir) {
            key.clear();
            key.push(tag);
            key.extend_from_slice(&id.to_be_bytes());
            let mut count = |key: &[u8]| {
                g.store.for_each_key_span(&g.index, key, u64::MAX, &mut |_| {
                    rows += 1;
                    rows <= stop_at
                });
            };
            match types {
                None => count(&key),
                Some(types) => {
                    for t in types {
                        key.truncate(1 + 8);
                        key.extend_from_slice(&t.to_be_bytes());
                        count(&key);
                    }
                }
            }
            if rows > stop_at || crate::cancel_requested() {
                return Some(Size { rows, how: How::Measured, at_least: true });
            }
        }
    }
    counted!("planner.rows of a few nodes were counted in the store", rows);
    Some(Size { rows, how: How::Measured, at_least: false })
}

/// The sides of the adjacency a hop in `dir` reads.
fn sides(dir: Dir) -> &'static [u8] {
    match dir {
        Dir::Out => b"O",
        Dir::In => b"I",
        Dir::Both => b"OI",
    }
}

/// How many relationships of `types` a node of `from` has to nodes of `to` in
/// `dir`, on average: for nodes that are not known yet. By a sample of them where
/// the tables are held, and kept; else all there are of `types` over the nodes,
/// wherever they lead, which is more. `None` where there is no node to take an
/// average of. An average, always.
#[must_use]
pub fn fan_of(g: &Graph, from: &[String], dir: Dir, types: &[String], to: &[String]) -> Option<f64> {
    let nodes = match from.iter().map(|l| g.committed_label_count(l)).min() {
        Some(n) => n,
        None => g.node_count_estimate(),
    };
    if nodes == 0 {
        return None;
    }
    let tokens = g.type_tokens_peek(types);
    if held_from(g, Dir::Both, &tokens) {
        return Some(crate::few_starts::reading_theirs_alone(|| g.hop_fanout(from, dir, types, to)));
    }
    let all = g.type_edge_estimate(&tokens).saturating_mul(sides(dir).len() as u64);
    Some(all as f64 / nodes as f64)
}

/// Whether every table a hop over `types` in `dir` reads is held, a stale one too:
/// nothing is built to learn it.
pub(crate) fn held_from(g: &Graph, dir: Dir, types: &Option<Vec<u32>>) -> bool {
    sides(dir).iter().all(|tag| is_held(g, *tag, types))
}

/// Whether the table of `types` on one side is held, a stale one too.
fn is_held(g: &Graph, tag: u8, types: &Option<Vec<u32>>) -> bool {
    g.adj_tables.load().get(&(tag, types.clone().unwrap_or_default())).is_some_and(|slot| slot.peek().is_some())
}

/// How many nodes of `labels` hold what the inline map `props` asks, by the
/// sketches held fresh of its keys' properties: a key without one keeps all it is
/// asked of. `None` where no key has one; none is made for it.
#[must_use]
pub fn kept_by(g: &Graph, labels: &[String], props: &Expr) -> Option<Size> {
    let share = g.selectivity_by_fresh_sketches(labels, props)?;
    let nodes = labels.iter().map(|l| g.committed_label_count(l)).min()?;
    let rows = (nodes as f64 * share.clamp(0.0, 1.0)).ceil() as u64;
    Some(Size { rows, how: How::Average, at_least: false })
}

/// A set of ids as it is asked whether it holds one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probed {
    /// One bit an id.
    Bits,
    /// Sorted, of this many ids.
    Sorted(usize),
}

/// Work to be done, in tenths of an entry read ([`weights`]). Each method adds
/// `n` pieces of a kind; none passes the largest number.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Work(u64);

impl Work {
    /// No work.
    pub const NONE: Work = Work(0);

    /// The work in tenths of an entry read.
    #[must_use]
    pub fn tenths(self) -> u64 {
        self.0
    }

    /// Both.
    #[must_use]
    pub fn and(self, other: Work) -> Work {
        Work(self.0.saturating_add(other.0))
    }

    /// A share of it: `of` over `whole`, nothing of nothing.
    #[must_use]
    pub fn share(self, of: u64, whole: u64) -> Work {
        let part = u128::from(self.0) * u128::from(of) / u128::from(whole.max(1));
        Work(u64::try_from(part).unwrap_or(u64::MAX))
    }

    fn plus(self, n: u64, each: u64) -> Work {
        Work(self.0.saturating_add(n.saturating_mul(each)))
    }

    /// `nodes`' rows begun and `entries` read of them, in a table borrowed once.
    #[must_use]
    pub fn walk(self, nodes: u64, entries: u64) -> Work {
        self.plus(nodes, weights::ROW_BEGUN).plus(entries, weights::ENTRY)
    }

    /// The same, each row through the accessor of a single node.
    #[must_use]
    pub fn walk_alone(self, nodes: u64, entries: u64) -> Work {
        self.plus(nodes, weights::ROW_BEGUN_ALONE).plus(entries, weights::ENTRY)
    }

    /// The same in the store, no table held.
    #[must_use]
    pub fn walk_in_the_store(self, nodes: u64, entries: u64) -> Work {
        self.plus(nodes, weights::ROW_BEGUN_IN_THE_STORE).plus(entries, weights::ENTRY_IN_THE_STORE)
    }

    /// `n` ids asked of a set.
    #[must_use]
    pub fn probes(self, n: u64, set: Probed) -> Work {
        let each = match set {
            Probed::Bits => weights::PROBE_BITS,
            Probed::Sorted(len) => halvings(len as u64).saturating_mul(weights::PROBE_HALVING),
        };
        self.plus(n, each)
    }

    /// `n` rows of `columns` columns made.
    #[must_use]
    pub fn rows_made(self, n: u64, columns: u64) -> Work {
        self.plus(n, weights::ROW_MADE.saturating_add(columns.saturating_mul(weights::COLUMN_MADE)))
    }

    /// `n` values looked up in a column held.
    #[must_use]
    pub fn column_values(self, n: u64) -> Work {
        self.plus(n, weights::COLUMN_VALUE)
    }

    /// `n` nodes' values where a label's column is read whole.
    #[must_use]
    pub fn column_rows(self, n: u64) -> Work {
        self.plus(n, weights::COLUMN_ROW)
    }

    /// `n` records read by their ids, once each however many properties.
    #[must_use]
    pub fn records(self, n: u64) -> Work {
        self.plus(n, weights::RECORD)
    }

    /// `n` elements sorted.
    #[must_use]
    pub fn sorted(self, n: u64) -> Work {
        self.plus(n, halvings(n).saturating_mul(weights::SORT_HALVING))
    }
}

/// How often `n` is halved until one is left, one at the least.
fn halvings(n: u64) -> u64 {
    u64::from(u64::BITS - n.saturating_sub(1).leading_zeros()).max(1)
}

/// One of two roads: its work, and the worst of the numbers in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Side {
    /// What it does.
    pub work: Work,
    /// By what its numbers were had.
    pub how: How,
}

/// The road that is taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pick {
    /// The one the statement is written for.
    Written,
    /// The other.
    Other,
}

/// The cheaper road. The other one is taken only where it is cheaper by the
/// margin of the worse number in either: a quarter where both were measured,
/// [`MARGIN_GUESSED`] times where one was not. A road whose cost is not known is
/// not compared, and the written one stands.
#[must_use]
pub fn cheaper(written: Option<Side>, other: Option<Side>) -> Pick {
    let (Some(written), Some(other)) = (written, other) else {
        return Pick::Written;
    };
    let quarters = match written.how.and(other.how) {
        How::Measured => MARGIN_MEASURED_QUARTERS,
        How::Sampled | How::Average => MARGIN_GUESSED_QUARTERS,
    };
    let (a, b) = (u128::from(written.work.0) * 4, u128::from(other.work.0) * u128::from(quarters));
    if b < a { Pick::Other } else { Pick::Written }
}

/// What a side road may spend before it is given up: spent as it runs, so that a
/// wrong number costs time, and no more than this.
#[derive(Debug)]
pub struct Allowance {
    left: Cell<u64>,
}

impl Allowance {
    /// All of `work`.
    #[must_use]
    pub fn of(work: Work) -> Allowance {
        Allowance { left: Cell::new(work.0) }
    }

    /// A quarter of the road it is to make cheaper: for what is learnt before
    /// that road is taken, and lost where it does not help.
    #[must_use]
    pub fn to_learn(road: Work) -> Allowance {
        Allowance::of(Work(road.0 / 4))
    }

    /// Twice what a road was reckoned at: for the road chosen, given up for the
    /// written one where its cost was wrong.
    #[must_use]
    pub fn to_walk(road: Work) -> Allowance {
        Allowance::of(Work(road.0.saturating_mul(2)))
    }

    /// Spend `work`: whether it was there to spend. Once it was not, nothing is.
    #[must_use]
    pub fn spend(&self, work: Work) -> bool {
        match self.left.get().checked_sub(work.0) {
            Some(left) => {
                self.left.set(left);
                true
            }
            None => {
                self.left.set(0);
                counted!("planner.a side road's allowance was spent");
                false
            }
        }
    }

    /// What is left.
    #[must_use]
    pub fn left(&self) -> Work {
        Work(self.left.get())
    }
}

/// A choice as it was made, for EXPLAIN and for the plan's trace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Choice {
    /// The written road, in a few words: "from the start".
    pub written: &'static str,
    /// The other: "from the far end".
    pub other: &'static str,
    /// What the written one costs, where it is known.
    pub written_side: Option<Side>,
    /// What the other costs, where it is known.
    pub other_side: Option<Side>,
}

impl Choice {
    /// The road taken ([`cheaper`]).
    #[must_use]
    pub fn pick(&self) -> Pick {
        cheaper(self.written_side, self.other_side)
    }
}

impl fmt::Display for Choice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (taken, its, left, others) = match self.pick() {
            Pick::Written => (self.written, self.written_side, self.other, self.other_side),
            Pick::Other => (self.other, self.other_side, self.written, self.written_side),
        };
        let cost = |f: &mut fmt::Formatter<'_>, side: Option<Side>| match side {
            Some(s) => write!(f, "{} entries, {}", s.work.0.div_ceil(weights::ENTRY), s.how),
            None => f.write_str("cost not known"),
        };
        write!(f, "{taken} (")?;
        cost(f, its)?;
        write!(f, "), not {left} (")?;
        cost(f, others)?;
        f.write_str(")")
    }
}

/// Told once a road has run, what it was reckoned to give and what it gave: a
/// number wrong by more than the margin is counted.
pub fn note_outcome(reckoned: Size, rows: u64) {
    let (a, b) = (reckoned.rows.max(1), rows.max(1));
    let over = !reckoned.at_least && a > b.saturating_mul(MARGIN_GUESSED);
    if over || b > a.saturating_mul(MARGIN_GUESSED) {
        counted!("planner.a cost's number was wrong by more than its margin");
    }
}

/// THE PIECES THE WEIGHTS ARE TIMED BY (`plancost`): each does `n` of one kind of
/// work with the code a road does it with, and answers what it read, so that
/// nothing is left out as unused. For the bench alone; nothing here chooses.
#[doc(hidden)]
pub mod pieces {
    use super::{Dir, Graph, sides};

    /// The rows of `ids` walked in a table borrowed once; `None` without one.
    #[must_use]
    pub fn walk(g: &Graph, ids: &[u64], dir: Dir, types: &Option<Vec<u32>>) -> Option<u64> {
        let mut sum = 0u64;
        for &tag in sides(dir) {
            sum = g.with_hop_table(tag, types, ids.len(), |table| {
                let table = table?;
                Some(ids.iter().flat_map(|id| table.slice(*id)).fold(sum, |a, e| a.wrapping_add(e.peer)))
            })?;
        }
        Some(sum)
    }

    /// The same, each row through the accessor of one node.
    #[must_use]
    pub fn walk_alone(g: &Graph, ids: &[u64], dir: Dir, types: &Option<Vec<u32>>) -> u64 {
        let mut sum = 0u64;
        for id in ids {
            g.adjacent_slim_for_each(*id, dir, types, |e| sum = sum.wrapping_add(e.peer));
        }
        sum
    }

    /// The same with every key read in the store.
    #[must_use]
    pub fn walk_in_the_store(g: &Graph, ids: &[u64], dir: Dir, types: &Option<Vec<u32>>) -> u64 {
        ids.chunks(super::COUNTED_IN_THE_STORE_MOST)
            .filter_map(|ids| super::rows_in_the_store(g, ids, dir, types, u64::MAX))
            .map(|s| s.rows)
            .sum()
    }

    /// `ids` asked of the column of `label`'s `prop`, held; `None` where it is not.
    #[must_use]
    pub fn column_values(g: &Graph, label: &str, prop: &str, ids: &[u64]) -> Option<u64> {
        let Some(crate::PropColumn::Values(col)) = g.prop_column(label, prop, false) else {
            return None;
        };
        Some(ids.iter().filter(|id| col.binary_search_by_key(*id, |(at, _)| *at).is_ok()).count() as u64)
    }

    /// `ids`' records read for `prop`, each by its id; how many hold it.
    #[must_use]
    pub fn records(g: &Graph, prop: &str, ids: &[u64]) -> Option<u64> {
        let got = g.column_entries_gather(crate::ColumnFamily::Nodes, prop, ids).ok()?;
        Some(got.len() as u64)
    }
}
