//! A result that is pairs of nodes and how alike they are: what it holds, the
//! rows each mode answers of it, and the configuration its algorithms take.
//!
//! Every other algorithm answers a value for a node. This one answers a node
//! for a node, so its rows are `node1`, `node2` and `similarity`, and what
//! `mutate` keeps of it is read by `engram.algo.result.pairs`.

use std::collections::BTreeMap;

use engram_cypher::Value;

use super::Refusal;
use super::knn_descent::{self, Approximate};
use super::modes::{AlgoConfig, AlgoResult, ComputedFrom, distribution};
use super::proc::{CallError, Row, whole};
use super::run::AlgoError;
use crate::cancel::{check, every};
use crate::stmt_memory::Charge;
use crate::{Graph, GraphError};

/// For each node of a result, the nodes it is paired with, the best first, and
/// how alike the two are.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Pairs {
    /// Where each node's pairs start, and where the last one's end: one more
    /// than the result has nodes.
    pub starts: Vec<u64>,
    /// The other node of each pair, as its place among the result's nodes.
    pub others: Vec<u32>,
    /// How alike the two are.
    pub scores: Vec<f64>,
    /// How many nodes were compared.
    pub compared: u64,
    /// How many were left out: a node outside the cutoffs of its degree, or
    /// without a value to compare.
    pub left_out: u64,
    /// Whether every pair was looked at.
    pub exact: bool,
}

impl Pairs {
    /// How many bytes it holds.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.starts.len() * 8 + self.others.len() * 4 + self.scores.len() * 8
    }

    /// Each pair, by the places of its two nodes, and its score.
    pub(super) fn each(&self) -> impl Iterator<Item = (usize, usize, f64)> + '_ {
        self.starts.windows(2).enumerate().flat_map(move |(v, span)| {
            (span[0] as usize..span[1] as usize).map(move |at| (v, self.others[at] as usize, self.scores[at]))
        })
    }
}

/// What an algorithm that compares nodes is asked for, as the configuration says
/// it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PairConfig {
    /// `similarityMetric`: how two sets of neighbours are compared.
    pub metric: SetMetric,
    /// `topK`: how many of the most alike a node keeps.
    pub top_k: Option<i64>,
    /// `bottomK`: how many of the least alike it keeps.
    pub bottom_k: Option<i64>,
    /// `topN`: how many of the most alike pairs are kept of all; 0 is all.
    pub top_n: Option<i64>,
    /// `bottomN`: how many of the least alike.
    pub bottom_n: Option<i64>,
    /// `similarityCutoff`: the least score a pair is answered with.
    pub cutoff: Option<f64>,
    /// `degreeCutoff`: the fewest neighbours a node is compared with.
    pub degree_cutoff: Option<i64>,
    /// `upperDegreeCutoff`: the most.
    pub upper_degree_cutoff: Option<i64>,
    /// `sampleRate` or `deltaThreshold`: the nearest are looked for and not every
    /// pair. Never where neither is given.
    pub approximate: Option<Approximate>,
    /// `writeRelationshipType`: the type of the relationships `write` makes.
    pub write_type: Option<String>,
}

/// How two sets are compared.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SetMetric {
    /// What they share, of all that either has.
    #[default]
    Jaccard,
    /// What they share, of the smaller of the two.
    Overlap,
    /// What they share, of the two sizes' geometric mean.
    Cosine,
}

/// The keys that mean something only where nodes are compared.
const COMPARES: &[&str] = &[
    "nodeProperties",
    "similarityMetric",
    "topK",
    "bottomK",
    "topN",
    "bottomN",
    "similarityCutoff",
    "degreeCutoff",
    "upperDegreeCutoff",
    "sampleRate",
    "deltaThreshold",
    "randomJoins",
    "randomSeed",
    "writeRelationshipType",
];

/// The keys that say what `write` makes, and nothing to any other mode.
const WRITES: &[&str] = &["writeRelationshipType", "writeProperty"];

/// What each algorithm that compares nodes takes: any other key would change
/// nothing there and look as if it had.
const TAKES: &[(&str, &[&str])] = &[
    (
        "engram.algo.nodesimilarity.",
        &[
            "nodeLabels",
            "relationshipTypes",
            "orientation",
            "relationshipWeightProperty",
            "projection",
            "similarityMetric",
            "topK",
            "bottomK",
            "topN",
            "bottomN",
            "similarityCutoff",
            "degreeCutoff",
            "upperDegreeCutoff",
            "concurrency",
            "mutateKey",
            "keep",
            "writeRelationshipType",
            "writeProperty",
        ],
    ),
    (
        "engram.algo.knn.",
        &[
            "nodeLabels",
            "projection",
            "nodeProperties",
            "topK",
            "similarityCutoff",
            "sampleRate",
            "deltaThreshold",
            "maxIterations",
            "randomJoins",
            "randomSeed",
            "concurrency",
            "mutateKey",
            "keep",
            "writeRelationshipType",
            "writeProperty",
        ],
    ),
];

/// Refuse a key the called procedure makes nothing of, where it is one of these
/// algorithms or the key is one of theirs.
pub(super) fn refuse_keys(name: &str, config: Option<&Value>) -> Result<(), String> {
    let Some(Value::Map(config)) = config else {
        return Ok(());
    };
    let takes = TAKES.iter().find(|(of, _)| name.starts_with(of)).map(|(_, keys)| *keys);
    for (key, value) in config {
        if matches!(value, Value::Null) {
            continue;
        }
        match takes {
            Some(keys) if !keys.contains(&key.as_str()) => {
                return Err(format!("`{key}` changes nothing of `{name}`, which takes {}", keys.join(", ")));
            }
            Some(_) if WRITES.contains(&key.as_str()) && !name.ends_with(".write") => {
                return Err(format!("`{key}` changes nothing of `{name}`: it says what the `write` mode makes"));
            }
            Some(_) if key == "maxIterations" && !knn_descent::asked(config) => {
                return Err(knn_descent::of_no_use(key));
            }
            None if COMPARES.contains(&key.as_str()) => {
                return Err(format!("`{key}` belongs to the algorithms that compare nodes; `{name}` compares none"));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Why a key another graph library takes here is not taken.
pub(super) fn not_offered(key: &str) -> Option<String> {
    let why = match key {
        "useComponents" => "nodes in different components are compared like any others, and share nothing",
        "initialSampler" => "an approximate search starts from nodes drawn evenly from all",
        "perturbationRate" => "an approximate search never takes a node for one that is more alike",
        _ => return None,
    };
    Some(format!("`{key}` is not offered: {why}"))
}

/// The number under `key`.
pub(super) fn number(config: &BTreeMap<String, Value>, key: &str) -> Result<Option<f64>, String> {
    match config.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Int(i)) => Ok(Some(*i as f64)),
        Some(Value::Float(f)) if !f.is_nan() => Ok(Some(*f)),
        Some(_) => Err(format!("`{key}` must be a number")),
    }
}

impl PairConfig {
    /// What the configuration's keys say.
    pub(super) fn parse(config: &BTreeMap<String, Value>) -> Result<PairConfig, String> {
        let count = |key: &str, least: i64| -> Result<Option<i64>, String> {
            match whole(key, config.get(key))? {
                Some(n) if n < least => Err(format!("`{key}` must be at least {least}, got {n}")),
                n => Ok(n),
            }
        };
        let metric = match config.get("similarityMetric") {
            None | Some(Value::Null) => SetMetric::Jaccard,
            Some(Value::Str(m)) if m.eq_ignore_ascii_case("JACCARD") => SetMetric::Jaccard,
            Some(Value::Str(m)) if m.eq_ignore_ascii_case("OVERLAP") => SetMetric::Overlap,
            Some(Value::Str(m)) if m.eq_ignore_ascii_case("COSINE") => SetMetric::Cosine,
            Some(_) => return Err("`similarityMetric` must be JACCARD, OVERLAP or COSINE".into()),
        };
        let write_type = match config.get("writeRelationshipType") {
            None | Some(Value::Null) => None,
            Some(Value::Str(name)) if !name.is_empty() => Some(name.clone()),
            Some(_) => return Err("`writeRelationshipType` must be the name of a relationship type".into()),
        };
        let asked = PairConfig {
            metric,
            top_k: count("topK", 1)?,
            bottom_k: count("bottomK", 1)?,
            top_n: count("topN", 0)?,
            bottom_n: count("bottomN", 0)?,
            cutoff: number(config, "similarityCutoff")?,
            degree_cutoff: count("degreeCutoff", 1)?,
            upper_degree_cutoff: count("upperDegreeCutoff", 1)?,
            approximate: knn_descent::parse(config)?,
            write_type,
        };
        if asked.top_k.is_some() && asked.bottom_k.is_some() {
            return Err("`topK` keeps the most alike and `bottomK` the least alike: one of them, not both".into());
        }
        if asked.top_n.is_some_and(|n| n > 0) && asked.bottom_n.is_some_and(|n| n > 0) {
            return Err("`topN` keeps the most alike and `bottomN` the least alike: one of them, not both".into());
        }
        Ok(asked)
    }
}

/// A failed read as the run's: a stop is a stop, and a share is the share.
pub(super) fn unread(e: GraphError) -> AlgoError {
    match e {
        GraphError::Cancelled => AlgoError::Cancelled,
        GraphError::StatementMemory { held_mb } => AlgoError::StatementMemory { held_mb },
        e => AlgoError::Graph(e),
    }
}

/// The bytes one row of pairs holds as it is made, and bound to its names
/// beside no other: a name of up to sixteen bytes each.
const ROW: u64 = (std::mem::size_of::<Row>() + 4 * std::mem::size_of::<(&'static str, Value)>()) as u64;
const BOUND: u64 =
    (std::mem::size_of::<crate::interp::Row>() + 4 * (std::mem::size_of::<(String, Value)>() + 16)) as u64;

impl Graph {
    /// Refuse `measured` of `what` past the graph's ceiling `ceiling`, which
    /// `lever` moves.
    pub(super) fn algo_hold(
        &self,
        algorithm: &str,
        what: &'static str,
        measured: u64,
        ceiling: u64,
        lever: &'static str,
    ) -> Result<(), AlgoError> {
        if measured <= ceiling {
            return Ok(());
        }
        Err(AlgoError::Refused(Refusal { algorithm: algorithm.to_string(), what, measured, ceiling, lever }))
    }

    /// [`Graph::algo_hold`] of the byte ceiling.
    pub(super) fn algo_hold_bytes(&self, algorithm: &str, what: &'static str, measured: u64) -> Result<(), AlgoError> {
        self.algo_hold(algorithm, what, measured, self.algo_byte_ceiling(), "ENGRAM_ALGO_BYTE_CEILING")
    }

    /// [`Graph::algo_hold`] of the work ceiling.
    pub(super) fn algo_hold_work(&self, algorithm: &str, what: &'static str, measured: u64) -> Result<(), AlgoError> {
        self.algo_hold(algorithm, what, measured, self.algo_work_ceiling(), "ENGRAM_ALGO_WORK_CEILING")
    }

    /// What a run read: `properties`, or, over a projection built from rows,
    /// whatever its statement could.
    pub(super) fn algo_read(&self, cfg: &AlgoConfig, properties: Vec<String>) -> ComputedFrom {
        if cfg.named.is_none() {
            return ComputedFrom::Properties(properties);
        }
        let mut unread = crate::access::current().map(|s| s.denied_props.clone()).unwrap_or_default();
        unread.extend(self.withheld_names().into_keys());
        ComputedFrom::RowsReadingAllBut(unread)
    }

    /// One row a pair, by its first node's id and the best first. Both copies
    /// its rows stand in are priced before the first is made: there may be
    /// `topK` for each node.
    pub(super) fn algo_pair_rows(
        &self,
        of: &AlgoResult,
        pairs: &Pairs,
        held: &mut Charge,
    ) -> Result<Vec<Row>, CallError> {
        let count = pairs.others.len() as u64;
        self.algo_hold_bytes(&of.algorithm, "bytes of rows to answer", count.saturating_mul(ROW + BOUND))
            .map_err(|e| CallError::Semantic(e.to_string()))?;
        held.set(count.saturating_mul(ROW))?;
        let mut rows = Vec::with_capacity(pairs.others.len());
        for (i, (one, other, score)) in pairs.each().enumerate() {
            if every(i as u32) {
                check()?;
            }
            rows.push(vec![
                ("node1", Value::Int(of.ids[one] as i64)),
                ("node2", Value::Int(of.ids[other] as i64)),
                ("similarity", Value::Float(score)),
                ("asOf", of.as_of_value()),
            ]);
        }
        Ok(rows)
    }

    /// The one row `stats` answers.
    pub(super) fn algo_pair_stats(
        &self,
        of: &AlgoResult,
        pairs: &Pairs,
        held: &mut Charge,
    ) -> Result<Vec<Row>, CallError> {
        check()?;
        // The scores are sorted in a copy.
        held.set((pairs.scores.len() as u64).saturating_mul(std::mem::size_of::<f64>() as u64))?;
        let of_scores: BTreeMap<String, Value> = distribution(&pairs.scores).into_iter().collect();
        Ok(vec![vec![
            ("nodeCount", Value::Int(of.ids.len() as i64)),
            ("relationshipCount", Value::Int(of.relationships as i64)),
            ("nodesCompared", Value::Int(pairs.compared as i64)),
            ("nodesLeftOut", Value::Int(pairs.left_out as i64)),
            ("similarityPairs", Value::Int(pairs.others.len() as i64)),
            ("exact", Value::Bool(pairs.exact)),
            ("iterations", Value::Int(i64::from(of.iterations))),
            ("converged", Value::Bool(of.converged)),
            ("similarityDistribution", Value::Map(of_scores)),
            ("asOf", Value::Int(of.as_of as i64)),
            ("outsideProjection", Value::Int(of.outside as i64)),
        ]])
    }
}

/// The one row `mutate` answers of a result of pairs, `None` for any other.
pub(super) fn receipt(key: &str, of: &AlgoResult) -> Option<Row> {
    let super::AlgoValues::Pairs(pairs) = &of.values else {
        return None;
    };
    Some(vec![
        ("mutateKey", Value::Str(key.to_string())),
        ("nodeCount", Value::Int(of.ids.len() as i64)),
        ("nodesCompared", Value::Int(pairs.compared as i64)),
        ("nodesLeftOut", Value::Int(pairs.left_out as i64)),
        ("similarityPairs", Value::Int(pairs.others.len() as i64)),
        ("exact", Value::Bool(pairs.exact)),
        ("iterations", Value::Int(i64::from(of.iterations))),
        ("converged", Value::Bool(of.converged)),
        ("asOf", Value::Int(of.as_of as i64)),
    ])
}
