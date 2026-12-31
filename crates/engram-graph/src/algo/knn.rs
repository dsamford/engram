//! `engram.algo.knn.*`: for each node the ones nearest to it by the values of
//! their properties, by looking at every pair; or, where the call asks for an
//! approximate search and for that alone, by `knn_descent`.
//!
//! # What it costs, and when that is known
//!
//! Every node is compared with every other, number by number: nodes times nodes
//! times the numbers a node has. For properties that hold one number that is
//! known before a value is read. For lists it is known with the first length,
//! which is every list's: that is found in the first nodes that hold one, and the
//! price asked before the others are read. A set of whole numbers has a length of
//! its own, so there the price grows as they are read, and the call is refused
//! where it passes the ceiling. An exact search answers of every pair or not at
//! all.
//!
//! # What is compared
//!
//! A number scores `1 / (1 + |a - b|)`; a list of whole numbers as a set, JACCARD
//! or OVERLAP; a list of numbers or a vector COSINE, EUCLIDEAN or PEARSON; several
//! properties the mean of their scores. A node that lacks one of the properties,
//! or holds something no metric compares, is left out and counted.
//!
//! Where no metric is named, what every node holds decides, and never which of
//! them is read first: lists of whole numbers are sets where all are, and vectors
//! where one list has a fraction; numbers on some nodes and lists on others are
//! refused.

use std::collections::{BTreeMap, BTreeSet};

use engram_cypher::Value;
use engram_observe::counted;

use super::knn_descent::{Compared, Found};
use super::modes::{AlgoConfig, AlgoResult, AlgoValues};
use super::pairs::{Pairs, unread};
use super::ranking::{Best, HELD_BYTES, Keep, PAIR_BYTES, Steps, both_lengths, over, ranked};
use super::run::AlgoError;
use crate::cancel::{cancel_requested, every};
use crate::scoped_exec::{ScopedExec, SerialExec};
use crate::stmt_memory::Charge;
use crate::{ColumnFamily, Graph};

pub(super) const NAME: &str = "engram.algo.knn";

/// How many of the nearest a node keeps where the call does not say.
const TOP_K: i64 = 10;

/// How many nodes' values are read in one gather, whose values are let go of
/// before the next: a few until the length of a list is known, and then about
/// this many numbers.
const FEW: usize = 256;
const NUMBERS_AT_ONCE: usize = 1 << 18;

/// How the values of one property are compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueMetric {
    /// Two sets of whole numbers: what they share, of all that either has.
    Jaccard,
    /// What they share, of the smaller of the two.
    Overlap,
    /// Two vectors: the cosine of the angle between them.
    Cosine,
    /// `1 / (1 + d)` of the distance between them.
    Euclidean,
    /// Their correlation.
    Pearson,
}

impl ValueMetric {
    fn named(name: &str) -> Option<ValueMetric> {
        const NAMES: [(&str, ValueMetric); 5] = [
            ("JACCARD", ValueMetric::Jaccard),
            ("OVERLAP", ValueMetric::Overlap),
            ("COSINE", ValueMetric::Cosine),
            ("EUCLIDEAN", ValueMetric::Euclidean),
            ("PEARSON", ValueMetric::Pearson),
        ];
        NAMES.iter().find(|(n, _)| name.eq_ignore_ascii_case(n)).map(|(_, m)| *m)
    }

    fn of_sets(self) -> bool {
        matches!(self, ValueMetric::Jaccard | ValueMetric::Overlap)
    }
}

/// One property nodes are compared by, `None` for the metric its values take by
/// themselves (`DEFAULT`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComparedProperty {
    /// The property.
    pub property: String,
    /// The metric it was given.
    pub metric: Option<ValueMetric>,
}

/// What `nodeProperties` says: a name, a map of name to metric, or a list of
/// either.
pub(super) fn parse(config: &BTreeMap<String, Value>) -> Result<Vec<ComparedProperty>, String> {
    const FORM: &str = "`nodeProperties` must be a property's name, a map of names to metrics, or a list of either";
    fn named(value: &Value, into: &mut Vec<ComparedProperty>) -> Result<(), String> {
        match value {
            Value::Str(property) => into.push(ComparedProperty { property: property.clone(), metric: None }),
            Value::Map(entries) => {
                for (property, metric) in entries {
                    let Value::Str(metric) = metric else {
                        return Err(FORM.into());
                    };
                    let metric = if metric.eq_ignore_ascii_case("DEFAULT") {
                        None
                    } else {
                        Some(ValueMetric::named(metric).ok_or(
                            "a metric of `nodeProperties` must be DEFAULT, JACCARD, OVERLAP, COSINE, EUCLIDEAN or \
                             PEARSON",
                        )?)
                    };
                    into.push(ComparedProperty { property: property.clone(), metric });
                }
            }
            _ => return Err(FORM.into()),
        }
        Ok(())
    }
    let mut out = Vec::new();
    match config.get("nodeProperties") {
        None | Some(Value::Null) => {}
        Some(Value::List(items)) => {
            for item in items.iter() {
                named(item, &mut out)?;
            }
        }
        Some(value) => named(value, &mut out)?,
    }
    let names: BTreeSet<&String> = out.iter().map(|c| &c.property).collect();
    if names.len() < out.len() {
        return Err("`nodeProperties` names a property twice, and it would count twice".into());
    }
    Ok(out)
}

/// One value, as it is compared.
enum Read {
    Whole(i64),
    Number(f64),
    /// As it was given where no metric is named: it may be a vector yet.
    Set(Vec<i64>),
    Vector(Vec<f64>),
}

/// The values of one property, of the nodes that hold every one, in the order of
/// the nodes.
enum Column {
    /// Whole numbers alone: two far from zero are a whole number apart, which
    /// they are not as floats.
    Whole(Vec<i64>),
    Numbers(Vec<f64>),
    Sets {
        starts: Vec<u64>,
        items: Vec<i64>,
        overlap: bool,
    },
    Vectors {
        metric: ValueMetric,
        width: usize,
        first: u64,
        at: Vec<f64>,
        squares: Vec<f64>,
    },
}

fn finite(xs: Vec<f64>) -> Option<Vec<f64>> {
    (!xs.is_empty() && xs.iter().all(|x| x.is_finite())).then_some(xs)
}

/// `value` as `metric` takes it, or, where none is named, as what it is; `None`
/// for one that isn't compared.
fn read(value: &Value, metric: Option<ValueMetric>) -> Option<Read> {
    let number = metric.is_none();
    let set = metric.is_none_or(ValueMetric::of_sets);
    let vector = metric.is_none_or(|m| !m.of_sets());
    match value {
        Value::Int(i) if number => Some(Read::Whole(*i)),
        Value::Float(f) if number && f.is_finite() => Some(Read::Number(*f)),
        Value::List(items) if !items.is_empty() => {
            if set {
                let whole = items.iter().map(|x| match x {
                    Value::Int(i) => Some(*i),
                    _ => None,
                });
                if let Some(mut xs) = whole.collect::<Option<Vec<i64>>>() {
                    if metric.is_some() {
                        xs.sort_unstable();
                        xs.dedup();
                    }
                    return Some(Read::Set(xs));
                }
            }
            if !vector {
                return None;
            }
            let numbers = items.iter().map(|x| match x {
                Value::Int(i) => Some(*i as f64),
                Value::Float(f) => Some(*f),
                _ => None,
            });
            finite(numbers.collect::<Option<Vec<f64>>>()?).map(Read::Vector)
        }
        Value::Vector(x) if vector => finite(x.to_f64()).map(Read::Vector),
        _ => None,
    }
}

/// The lists of whole numbers met under a property no metric is named for: they
/// are vectors after all once one list has a fraction, and then of one length.
struct WholeLists {
    /// The first node that holds one, and how long it is.
    node: u64,
    length: usize,
    /// The first node whose list has another length.
    other: Option<u64>,
}

fn two_lengths(node: u64, first: u64, property: &str) -> AlgoError {
    AlgoError::Semantic(format!(
        "{NAME}: node {node} and node {first} hold lists of two lengths under `{property}`, between which there is no \
         distance"
    ))
}

impl Column {
    /// A column of `read`'s kind with room for `nodes`, whose first is `node`.
    fn of(read: &Read, metric: Option<ValueMetric>, nodes: usize, node: u64) -> Column {
        match read {
            Read::Whole(_) => Column::Whole(Vec::with_capacity(nodes)),
            Read::Number(_) => Column::Numbers(Vec::with_capacity(nodes)),
            Read::Set(_) => {
                Column::Sets { starts: vec![0], items: Vec::new(), overlap: metric == Some(ValueMetric::Overlap) }
            }
            Read::Vector(xs) => Column::Vectors {
                metric: metric.unwrap_or(ValueMetric::Cosine),
                width: xs.len(),
                first: node,
                at: Vec::with_capacity(nodes.saturating_mul(xs.len())),
                squares: Vec::new(),
            },
        }
    }

    /// How many numbers a node has here; a set's are counted as they come.
    fn width(&self) -> u64 {
        match self {
            Column::Whole(_) | Column::Numbers(_) => 1,
            Column::Sets { .. } => 0,
            Column::Vectors { width, .. } => *width as u64,
        }
    }

    /// The numbers its sets hold together.
    fn in_sets(&self) -> u64 {
        if let Column::Sets { items, .. } = self { items.len() as u64 } else { 0 }
    }

    /// How many of them are the `v`th node's.
    fn in_set(&self, v: usize) -> u64 {
        if let Column::Sets { starts, .. } = self { starts[v + 1] - starts[v] } else { 0 }
    }

    /// The bytes it comes to with `nodes` nodes.
    fn bytes(&self, nodes: u64) -> u64 {
        match self {
            Column::Whole(_) | Column::Numbers(_) => nodes.saturating_mul(8),
            Column::Sets { starts, items, .. } => ((starts.capacity() + items.capacity()) as u64).saturating_mul(8),
            Column::Vectors { width, .. } => nodes.saturating_mul((*width as u64 + 1).saturating_mul(8)),
        }
    }

    fn push(&mut self, read: Read) {
        if let (Column::Whole(xs), Read::Number(_)) = (&*self, &read) {
            // The first with a fraction: what stands so far goes with it.
            let mut all = Vec::with_capacity(xs.capacity());
            all.extend(xs.iter().map(|x| *x as f64));
            *self = Column::Numbers(all);
        }
        match (self, read) {
            (Column::Whole(xs), Read::Whole(x)) => xs.push(x),
            (Column::Numbers(xs), Read::Whole(x)) => xs.push(x as f64),
            (Column::Numbers(xs), Read::Number(x)) => xs.push(x),
            (Column::Sets { starts, items, .. }, Read::Set(xs)) => {
                items.extend_from_slice(&xs);
                starts.push(items.len() as u64);
            }
            (Column::Vectors { at, .. }, Read::Vector(xs)) => at.extend_from_slice(&xs),
            // `knn_values` hands on what the column holds and nothing else.
            _ => {}
        }
    }

    /// What `sets` holds, as the vectors of this column.
    fn take_over(&mut self, sets: &Column) {
        if let (Column::Vectors { at, .. }, Column::Sets { items, .. }) = (self, sets) {
            at.extend(items.iter().map(|x| *x as f64));
        }
    }

    /// Make a set of each list held as it was given: ascending, each number once.
    /// False once told to stop.
    fn as_sets(&mut self) -> bool {
        let Column::Sets { starts, items, .. } = self else {
            return true;
        };
        let (mut from, mut to) = (0usize, 0usize);
        for (v, begins) in starts.iter_mut().enumerate().skip(1) {
            if every(v as u32) && cancel_requested() {
                return false;
            }
            let end = *begins as usize;
            items[from..end].sort_unstable();
            let start = to;
            for at in from..end {
                if to == start || items[to - 1] != items[at] {
                    items[to] = items[at];
                    to += 1;
                }
            }
            from = end;
            *begins = to as u64;
        }
        items.truncate(to);
        true
    }

    /// Work out what a comparison needs of each vector by itself: for PEARSON it
    /// is taken from its mean first. False once told to stop.
    fn settle(&mut self) -> bool {
        let Column::Vectors { metric, width, at, squares, .. } = self else {
            return true;
        };
        if *metric == ValueMetric::Euclidean {
            return true;
        }
        squares.reserve_exact(at.len() / *width);
        let mut steps = Steps::default();
        for row in at.chunks_mut(*width) {
            // Neither score knows a vector's length, so one whose squares a
            // float cannot hold is compared at the length of its largest.
            let largest = row.iter().fold(0.0f64, |most, x| most.max(x.abs()));
            if largest > 0.0 && !(1e-140..=1e140).contains(&largest) {
                row.iter_mut().for_each(|x| *x /= largest);
            }
            if *metric == ValueMetric::Pearson {
                // One value throughout varies with nothing, and what rounding
                // leaves of it less its mean would be taken for a direction.
                let flat = row.iter().all(|x| *x == row[0]);
                let mean = row.iter().sum::<f64>() / *width as f64;
                row.iter_mut().for_each(|x| *x = if flat { 0.0 } else { *x - mean });
            }
            squares.push(row.iter().map(|x| x * x).sum());
            if steps.stop_after(*width) {
                return false;
            }
        }
        true
    }

    /// How alike the `a`th and the `b`th node are here, and the steps it took.
    fn alike(&self, a: usize, b: usize) -> (f64, usize) {
        match self {
            Column::Whole(xs) => (1.0 / (1.0 + xs[a].abs_diff(xs[b]) as f64), 1),
            Column::Numbers(xs) => (1.0 / (1.0 + (xs[a] - xs[b]).abs()), 1),
            Column::Sets { starts, items, overlap } => {
                let set = |v: usize| &items[starts[v] as usize..starts[v + 1] as usize];
                let (one, other) = (set(a), set(b));
                let shared = in_both(one, other) as f64;
                let (x, y) = (one.len() as f64, other.len() as f64);
                (over(shared, if *overlap { x.min(y) } else { x + y - shared }), one.len() + other.len())
            }
            Column::Vectors { metric, width, at, squares, .. } => {
                let (one, other) = (&at[a * width..(a + 1) * width], &at[b * width..(b + 1) * width]);
                let pairs = one.iter().zip(other);
                let score = if *metric == ValueMetric::Euclidean {
                    1.0 / (1.0 + pairs.map(|(x, y)| (x - y) * (x - y)).sum::<f64>().sqrt())
                } else {
                    over(pairs.map(|(x, y)| x * y).sum(), both_lengths(squares[a], squares[b])).clamp(-1.0, 1.0)
                };
                (score, *width)
            }
        }
    }
}

/// What `columns` come to with `nodes` nodes, and the nodes' ids and places.
fn bytes_of<'a>(columns: impl Iterator<Item = &'a Column>, nodes: u64) -> u64 {
    columns.fold(nodes.saturating_mul(8 + 4), |sum, c| sum.saturating_add(c.bytes(nodes)))
}

/// How many numbers two ascending lists without repeats have in common.
fn in_both(mut one: &[i64], mut other: &[i64]) -> usize {
    let mut shared = 0;
    while let (Some(x), Some(y)) = (one.first(), other.first()) {
        match x.cmp(y) {
            std::cmp::Ordering::Less => one = &one[1..],
            std::cmp::Ordering::Greater => other = &other[1..],
            std::cmp::Ordering::Equal => {
                shared += 1;
                (one, other) = (&one[1..], &other[1..]);
            }
        }
    }
    shared
}

/// The steps of comparing `nodes` nodes, each with every other, that have
/// `width` numbers each and `in_sets` in all their sets.
fn steps_of(nodes: u64, width: u64, in_sets: u64) -> u64 {
    nodes.saturating_mul(nodes).saturating_mul(width).saturating_add(nodes.saturating_mul(in_sets).saturating_mul(2))
}

/// How many of the nearest a node keeps, of `nodes`.
fn kept_of_each(cfg: &AlgoConfig, nodes: u64) -> u64 {
    (cfg.pairs.top_k.unwrap_or(TOP_K) as u64).min(nodes.saturating_sub(1)).max(1)
}

/// The steps the call takes over `nodes` nodes, as [`steps_of`] counts them; of
/// an approximate search the least it can take, the rest being counted as it goes.
fn price(cfg: &AlgoConfig, nodes: u64, width: u64, in_sets: u64) -> u64 {
    match &cfg.pairs.approximate {
        None => steps_of(nodes, width, in_sets),
        Some(asked) => asked.least_steps(nodes, kept_of_each(cfg, nodes), width, in_sets),
    }
}

pub(super) const STEPS: &str = "steps between pairs of nodes";
const HOLDS: &str = "bytes of working set";

impl Graph {
    /// The nodes a call compares, ascending, and the graph's last commit before
    /// they and their values were read: a commit that lands after it leaves the
    /// answer stale, never marked newer than what it was computed from. Their ids
    /// and their places are on `held` before they are gathered.
    fn knn_nodes(&self, cfg: &AlgoConfig, held: &mut Charge) -> Result<(Vec<u64>, u64), AlgoError> {
        if let Some(handle) = &cfg.named {
            let g = self.named_projection(handle).map_err(AlgoError::Semantic)?;
            return Ok((g.ids.clone(), g.as_of));
        }
        let as_of = self.commit_seq();
        let labels = &cfg.projection.labels;
        let most = if labels.is_empty() {
            self.count_all_nodes()
        } else {
            labels.iter().fold(0u64, |n, l| n.saturating_add(self.count_label_nodes(l)))
        };
        self.algo_hold(NAME, "nodes", most, self.algo_node_ceiling(), "ENGRAM_ALGO_NODE_CEILING")?;
        self.algo_hold_bytes(NAME, HOLDS, most.saturating_mul(8))?;
        held.set(most.saturating_mul(8 + 4)).map_err(AlgoError::from_run)?;
        let mut ids: Vec<u64> = Vec::with_capacity(most as usize);
        if labels.is_empty() {
            ids.extend(self.members(None).map_err(unread)?.iter());
        } else {
            for l in labels {
                ids.extend(self.members(Some(l)).map_err(unread)?.iter());
            }
        }
        ids.sort_unstable();
        ids.dedup();
        Ok((ids, as_of))
    }

    /// An empty column of `read`'s kind for the property `p`, met at node `id`,
    /// with room for `nodes`: what comparing by it costs is asked first.
    fn knn_column(
        &self,
        cfg: &AlgoConfig,
        nodes: usize,
        (p, id): (usize, u64),
        columns: &[Option<Column>],
        read: &Read,
        held: &mut Charge,
    ) -> Result<Column, AlgoError> {
        let metric = cfg.node_properties[p].metric;
        let column = Column::of(read, metric, 0, id);
        let others = || columns.iter().enumerate().filter(move |(q, _)| *q != p).filter_map(|(_, c)| c.as_ref());
        let width: u64 = others().chain([&column]).map(Column::width).sum();
        self.algo_hold_work(NAME, STEPS, price(cfg, nodes as u64, width, 0))?;
        // One whose place it takes stands beside it until it has.
        let before = columns[p].as_ref().map_or(0, |c| c.bytes(nodes as u64));
        let bytes = bytes_of(others().chain([&column]), nodes as u64).saturating_add(before);
        self.algo_hold_bytes(NAME, HOLDS, bytes)?;
        held.set(bytes).map_err(AlgoError::from_run)?;
        Ok(Column::of(read, metric, nodes, id))
    }

    /// The values of `ids`, and which of them hold every one, by their places.
    ///
    /// The properties are ones the call's configuration names, which
    /// `access::hold_call` held to the session before this; they are read as a
    /// projection's weights are: in gathers of what is committed, or, in a
    /// transaction with writes of its own, each node through them.
    fn knn_values(
        &self,
        ids: &[u64],
        cfg: &AlgoConfig,
        held: &mut Charge,
    ) -> Result<(Vec<Column>, Vec<u32>), AlgoError> {
        let by = &cfg.node_properties;
        let nodes = ids.len() as u64;
        let own_writes = self.in_txn_with_writes();
        let want: BTreeSet<String> = by.iter().map(|c| c.property.clone()).collect();
        let mut columns: Vec<Option<Column>> = by.iter().map(|_| None).collect();
        let mut whole: Vec<Option<WholeLists>> = by.iter().map(|_| None).collect();
        let mut kept: Vec<u32> = Vec::with_capacity(ids.len());
        let mut at = 0usize;
        while at < ids.len() {
            let width: u64 = columns.iter().flatten().map(Column::width).sum();
            let many = if columns.iter().all(Option::is_some) {
                (NUMBERS_AT_ONCE / (width as usize).max(1)).clamp(16, 4096)
            } else {
                FEW
            };
            let part = &ids[at..(at + many).min(ids.len())];
            let mut gathered: Vec<Vec<(u64, Value)>> = Vec::with_capacity(by.len());
            if !own_writes {
                for c in by {
                    gathered.push(self.column_entries_gather(ColumnFamily::Nodes, &c.property, part).map_err(unread)?);
                }
            }
            for (k, id) in part.iter().enumerate() {
                if every((at + k) as u32) && cancel_requested() {
                    return Err(AlgoError::Cancelled);
                }
                let node = if own_writes { self.node_projected(*id, &want).map_err(unread)? } else { None };
                let mut values: Vec<Read> = Vec::with_capacity(by.len());
                for (p, c) in by.iter().enumerate() {
                    let value = match &node {
                        Some(Value::Node { props, .. }) => props.get(&c.property),
                        _ => gathered.get(p).and_then(|column| {
                            column.binary_search_by_key(id, |(of, _)| *of).ok().map(|found| &column[found].1)
                        }),
                    };
                    let Some(mut value) = value.and_then(|v| read(v, c.metric)) else {
                        continue;
                    };
                    if let (None, Read::Set(xs)) = (c.metric, &value) {
                        let met = whole[p].get_or_insert(WholeLists { node: *id, length: xs.len(), other: None });
                        if met.other.is_none() && xs.len() != met.length {
                            met.other = Some(*id);
                        }
                    }
                    let number = matches!(value, Read::Whole(_) | Read::Number(_));
                    if columns[p].as_ref().is_some_and(|c| matches!(c, Column::Whole(_) | Column::Numbers(_)) != number) {
                        return Err(AlgoError::Semantic(format!(
                            "{NAME}: some nodes hold a number under `{}` and others a list, as node {id} shows, and \
                             nothing says which to compare: name a metric to compare the lists, or call it over nodes \
                             that hold one of the two",
                            c.property
                        )));
                    }
                    if let (Some(Column::Sets { .. }), Read::Vector(xs)) = (&columns[p], &value) {
                        // The first list with a fraction: those before it are
                        // vectors too.
                        if let Some(met) = &whole[p] {
                            if let Some(other) = met.other {
                                return Err(two_lengths(other, met.node, &c.property));
                            }
                            if xs.len() != met.length {
                                return Err(two_lengths(*id, met.node, &c.property));
                            }
                        }
                        let mut column = self.knn_column(cfg, ids.len(), (p, *id), &columns, &value, held)?;
                        if let Some(sets) = &columns[p] {
                            column.take_over(sets);
                        }
                        columns[p] = Some(column);
                    }
                    let as_vector = match (&columns[p], &value) {
                        (Some(Column::Vectors { .. }), Read::Set(xs)) => Some(xs.iter().map(|x| *x as f64).collect()),
                        _ => None,
                    };
                    if let Some(xs) = as_vector {
                        value = Read::Vector(xs);
                    }
                    if columns[p].is_none() {
                        // The first of its kind says how long every one is:
                        // priced before the others are read.
                        columns[p] = Some(self.knn_column(cfg, ids.len(), (p, *id), &columns, &value, held)?);
                    }
                    if let (Read::Vector(xs), Some(Column::Vectors { width, first, .. })) = (&value, &columns[p]) {
                        if xs.len() != *width {
                            return Err(two_lengths(*id, *first, &c.property));
                        }
                    }
                    values.push(value);
                }
                // One property lacking, and it is compared by none.
                if values.len() == by.len() {
                    for (column, value) in columns.iter_mut().zip(values) {
                        if let Some(column) = column {
                            column.push(value);
                        }
                    }
                    kept.push((at + k) as u32);
                }
            }
            at += part.len();
            // Sets grow as they are read, and their price with them.
            let in_sets = columns.iter().flatten().map(Column::in_sets).sum::<u64>();
            if in_sets > 0 {
                self.algo_hold_work(NAME, STEPS, price(cfg, kept.len() as u64, 0, in_sets))?;
                let bytes = bytes_of(columns.iter().flatten(), nodes);
                self.algo_hold_bytes(NAME, HOLDS, bytes)?;
                held.set(bytes).map_err(AlgoError::from_run)?;
            }
        }
        for column in columns.iter_mut().flatten() {
            if !column.as_sets() {
                return Err(AlgoError::Cancelled);
            }
        }
        // A property nobody holds leaves nobody to compare.
        Ok((columns.into_iter().flatten().collect(), kept))
    }

    /// Compare every node of the call that holds a value with every other, or,
    /// where the call asks for an approximate search, with those it comes upon.
    pub(super) fn algo_knn(&self, cfg: &AlgoConfig, exec: &dyn ScopedExec) -> Result<AlgoResult, AlgoError> {
        let by = &cfg.node_properties;
        if by.is_empty() {
            return Err(AlgoError::Semantic(format!(
                "{NAME}: needs `nodeProperties`, the properties its nodes are compared by"
            )));
        }
        let mut held = Charge::new();
        let (ids, as_of) = self.knn_nodes(cfg, &mut held)?;
        let nodes = ids.len() as u64;
        // One number a property is the least it can be.
        self.algo_hold_work(NAME, STEPS, price(cfg, nodes, by.len() as u64, 0))?;
        held.set(nodes.saturating_mul(8 + 4)).map_err(AlgoError::from_run)?;
        let (mut columns, kept) = self.knn_values(&ids, cfg, &mut held)?;
        let count = kept.len() as u64;
        let width: u64 = columns.iter().map(Column::width).sum();
        let in_sets: u64 = columns.iter().map(Column::in_sets).sum();
        let per_node = kept_of_each(cfg, count);
        // A node that keeps every other is compared with every other: nothing is
        // left to search for.
        let search = cfg.pairs.approximate.as_ref().filter(|_| count > per_node + 1);
        let steps = if search.is_some() { price(cfg, count, width, in_sets) } else { steps_of(count, width, in_sets) };
        self.algo_hold_work(NAME, STEPS, steps)?;

        let fixed = bytes_of(columns.iter(), nodes)
            .saturating_add(count.saturating_mul(per_node).saturating_mul(2 * PAIR_BYTES))
            .saturating_add(nodes.saturating_mul(2 * 8))
            .saturating_add(search.map_or(0, |asked| asked.bytes(count, per_node)));
        // A search marks for each node at hand whom it was compared with.
        let marks = if search.is_some() { count.saturating_mul(4) } else { 0 };
        let worker = per_node.saturating_mul(HELD_BYTES).saturating_add(marks);
        self.algo_hold_bytes(NAME, HOLDS, fixed.saturating_add(worker))?;
        let alone = SerialExec;
        let long = steps >= (self.algo_min_vertices() as u64).saturating_mul(16);
        let exec: &dyn ScopedExec = if long { exec } else { &alone };
        let fit = self.algo_byte_ceiling().saturating_sub(fixed) / worker.max(1);
        let workers = (exec.width().max(1) as u64).min(fit.max(1));
        held.set(fixed.saturating_add(worker.saturating_mul(workers))).map_err(AlgoError::from_run)?;
        for column in &mut columns {
            if !column.settle() {
                return Err(AlgoError::Cancelled);
            }
        }
        let cutoff = cfg.pairs.cutoff.unwrap_or(0.0);
        let alike = |a: u32, b: u32| {
            let (mut sum, mut walked) = (0.0, 0);
            for column in &columns {
                let (score, steps) = column.alike(a as usize, b as usize);
                sum += score;
                walked += steps;
            }
            (sum / columns.len() as f64, walked)
        };
        let Found { rows, rounds, converged } = if let Some(asked) = search {
            let in_set = |v: u32| columns.iter().map(|c| c.in_set(v as usize)).sum::<u64>();
            let sets: Option<&(dyn Fn(u32) -> u64 + Sync)> = if in_sets > 0 { Some(&in_set) } else { None };
            let of = Compared { nodes: kept.len(), width, in_sets: sets, alike: &alike };
            let mut found = self.knn_descent(&of, asked, per_node as usize, exec, workers as usize)?;
            found.rows.only_from(cutoff);
            // What it calls a node is a place among those compared.
            found.rows.others.iter_mut().for_each(|o| *o = kept[*o as usize]);
            found
        } else {
            let keep = Keep { most: per_node as usize, lowest: false, cutoff };
            let row = |a: u32, _: &mut (), best: &mut Best, taken: &mut Steps| {
                for (b, place) in kept.iter().enumerate() {
                    if b == a as usize {
                        continue;
                    }
                    let (score, walked) = alike(a, b as u32);
                    best.offer(*place, score);
                    if taken.stop_after(walked) {
                        return true;
                    }
                }
                false
            };
            let rows = ranked(kept.len(), exec, workers as usize, keep, &|| (), &row).ok_or(AlgoError::Cancelled)?;
            Found { rows, rounds: 1, converged: true }
        };
        // The rows are of the nodes compared: every other's is empty.
        let mut starts = Vec::with_capacity(ids.len() + 1);
        let mut at = 0usize;
        for v in 0..ids.len() {
            starts.push(rows.starts[at]);
            if kept.get(at) == Some(&(v as u32)) {
                at += 1;
            }
        }
        starts.push(rows.starts[at]);
        counted!("algo.runs");
        Ok(AlgoResult {
            algorithm: NAME.to_string(),
            ids,
            values: AlgoValues::Pairs(Pairs {
                starts,
                others: rows.others,
                scores: rows.scores,
                compared: count,
                left_out: nodes - count,
                exact: search.is_none(),
            }),
            as_of,
            iterations: rounds,
            graphalytics: false,
            converged,
            outside: 0,
            relationships: 0,
            extra: Vec::new(),
            computed_from: self.algo_read(cfg, by.iter().map(|c| c.property.clone()).collect()),
        })
    }
}
