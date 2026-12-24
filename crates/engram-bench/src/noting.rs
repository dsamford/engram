//! What a write costs one graph at one writer and at many, in the build that
//! serves (`notingcost`; ledger L-1116, remediation plan G9).
//!
//! # The question
//!
//! A bookmark names the latest of its graph's commits a read could have
//! seen, so every commit of a graph is entered among its unnoted commits as
//! the store allocates it and noted once its rows are visible: one
//! `fetch_max` and a short section of the graph's latch of unnoted commits at
//! each end, on every commit of the graph, a bulk-ingest row put included.
//! Many writers of one graph share that latch's cache line. The budget weighs
//! the noting alone against a commit: the noting a small part of a commit at
//! every writer count.
//!
//! The noting alone is timed by engram-graph's
//! `what_noting_a_commits_point_costs_at_n_writers`, through measurement
//! levers the hygiene gate holds to that crate's own tests. Those test
//! binaries are built with engram-graph's test features: a `Graph` there
//! carries the race hooks' fields, and every commit reads the hooks' flags
//! and the commit word's lever, which no serving build has. engram-bench
//! enables none of them, so the commits are timed here, as a serving build
//! makes them.
//!
//! # A sample
//!
//! `writers` threads, released together, each making `ops` operations of one
//! shape into one fresh graph in memory:
//!
//! - [`Shape::RowPuts`]: autocommitting one node after another;
//! - [`Shape::ShortTransactions`]: committing two nodes at a time;
//! - [`Shape::BulkIngest`]: loading [`PAIRS`] pairs with bulk ingest on, which
//!   commits every row put.
//!
//! Its figures are the wall time from the release to the last writer's end,
//! and how far the graph's commit sequence moved: the commits the operations
//! made, so the commits a bulk load makes are counted, not assumed.
//!
//! # A sample is quoted only if every commit it timed was noted
//!
//! [`refused`]: the graph's visible point must be its noted point once the
//! writers have ended (none of its commits left between its rows becoming
//! visible and the graph noting it), and its sequence must have moved by at
//! least the commits the operations make — one a row put, one a
//! transaction, one a pair for a bulk load, whose rows bulk ingest commits
//! one by one. A load that committed once is a load without bulk ingest.
//! That the same statements leave none of their commits unnoted, which only
//! engram-graph's own tests can read, is held there
//! (`every_commit_the_noting_harness_times_is_noted`).

use std::collections::BTreeMap;
use std::sync::Barrier;
use std::time::Instant;

use engram_cypher::Value;
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The pairs one bulk load writes, as engram-graph's suite check loads them.
pub const PAIRS: usize = 2_000;

/// A shape of write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// Each writer autocommitting one node after another.
    RowPuts,
    /// Each writer committing two nodes in one transaction, one after another.
    ShortTransactions,
    /// Each writer loading [`PAIRS`] pairs with bulk ingest on.
    BulkIngest,
}

impl Shape {
    /// Every shape, in the order a sample's rotation starts from.
    pub const ALL: [Shape; 3] = [Shape::RowPuts, Shape::ShortTransactions, Shape::BulkIngest];

    /// Its name in a report.
    pub fn name(self) -> &'static str {
        match self {
            Shape::RowPuts => "row puts",
            Shape::ShortTransactions => "short transactions",
            Shape::BulkIngest => "bulk-ingest loads of 2,000 pairs",
        }
    }

    /// The fewest commits one operation makes: a row put and a transaction
    /// one each, a bulk load one for each pair, since bulk ingest commits
    /// every row put.
    pub fn least_commits(self) -> u64 {
        match self {
            Shape::RowPuts | Shape::ShortTransactions => 1,
            Shape::BulkIngest => PAIRS as u64,
        }
    }
}

/// What one sample measured.
#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    /// Its shape.
    pub shape: Shape,
    /// Its writers.
    pub writers: usize,
    /// Each writer's operations.
    pub ops: usize,
    /// The wall time from the writers' release to the last one's end, ns.
    pub wall_ns: u64,
    /// How far the graph's commit sequence moved: the commits made.
    pub commits: u64,
    /// The graph's visible point once the writers had ended.
    pub visible_point: u64,
    /// And its noted point.
    pub commit_point: u64,
}

impl Sample {
    /// The wall time per writer's operation, ns.
    pub fn ns_an_op(&self) -> f64 {
        self.wall_ns as f64 / self.ops.max(1) as f64
    }

    /// The commits an operation made, on average.
    pub fn commits_an_op(&self) -> f64 {
        self.commits as f64 / (self.writers * self.ops).max(1) as f64
    }

    /// The wall time per writer's commit, ns.
    pub fn ns_a_commit(&self) -> f64 {
        self.ns_an_op() / self.commits_an_op().max(f64::MIN_POSITIVE)
    }

    /// The commits a second across the writers.
    pub fn commits_a_second(&self) -> f64 {
        self.commits as f64 * 1e9 / self.wall_ns.max(1) as f64
    }
}

fn props(pairs: &[(&str, Value)]) -> BTreeMap<String, Value> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

/// Writer `w`'s `n` operations of `shape` on `g`; `load` is its bulk load's
/// statement, for [`Shape::BulkIngest`].
fn work(shape: Shape, g: &Graph, w: usize, n: usize, load: Option<&engram_cypher::stmt::Stmt>) -> Result<(), String> {
    for i in 0..n as i64 {
        let id = (w as i64) << 32 | i;
        match shape {
            Shape::RowPuts => {
                g.create_node(&["N".into()], &props(&[("i", Value::Int(id))])).map_err(|e| format!("a row put: {e}"))?;
            }
            Shape::ShortTransactions => {
                g.begin_txn().map_err(|e| format!("begin: {e}"))?;
                g.create_node(&["T".into()], &props(&[("i", Value::Int(id))])).map_err(|e| format!("a node: {e}"))?;
                g.create_node(&["T".into()], &props(&[("i", Value::Int(-id))])).map_err(|e| format!("a node: {e}"))?;
                g.commit_txn().map_err(|e| format!("commit: {e}"))?;
            }
            Shape::BulkIngest => {
                let load = load.ok_or("a bulk load with no statement")?;
                std::hint::black_box(run_stmt(g, load, BTreeMap::new()).map_err(|e| format!("a bulk load: {e}"))?);
            }
        }
    }
    Ok(())
}

/// One sample: `writers` writers making `ops` operations each of `shape` on
/// a fresh graph, released together.
pub fn sample(shape: Shape, writers: usize, ops: usize) -> Result<Sample, String> {
    let writers = writers.max(1);
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    let bulk = shape == Shape::BulkIngest;
    if bulk {
        g.set_bulk_ingest(true).map_err(|e| format!("bulk ingest on: {e}"))?;
    }
    // Each writer's load, parsed before the clock starts.
    let parsed = if bulk { writers } else { 0 };
    let loads: Vec<engram_cypher::stmt::Stmt> = (0..parsed)
        .map(|w| {
            engram_cypher::parse_any(&format!(
                "UNWIND range(1, {PAIRS}) AS i CREATE (:B {{w: {w}, i: i}})-[:R {{w: i}}]->(:C {{i: i}})"
            ))
            .map_err(|e| format!("the bulk load parses: {e}"))
        })
        .collect::<Result<_, _>>()?;
    let before = g.commit_seq();
    let start = Barrier::new(writers + 1);
    let (wall, failed) = std::thread::scope(|s| {
        let hs: Vec<_> = (0..writers)
            .map(|w| {
                let (g, start, load) = (&g, &start, loads.get(w));
                s.spawn(move || {
                    start.wait();
                    work(shape, g, w, ops, load)
                })
            })
            .collect();
        start.wait();
        let t = Instant::now();
        let failed: Vec<String> = hs
            .into_iter()
            .filter_map(|h| match h.join() {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(e),
                Err(_) => Some("a writer panicked".into()),
            })
            .collect();
        (t.elapsed(), failed)
    });
    if let Some(e) = failed.first() {
        return Err(format!("{} at {writers} writer(s): {e}", shape.name()));
    }
    if bulk {
        g.set_bulk_ingest(false).map_err(|e| format!("bulk ingest off: {e}"))?;
    }
    Ok(Sample {
        shape,
        writers,
        ops,
        wall_ns: u64::try_from(wall.as_nanos()).unwrap_or(u64::MAX),
        commits: g.commit_seq() - before,
        visible_point: g.visible_point(),
        commit_point: g.commit_point(),
    })
}

/// Why `s` cannot be quoted, or `None`: every commit it timed was noted, and
/// its operations made the commits they make at least.
pub fn refused(s: &Sample) -> Option<String> {
    if s.visible_point != s.commit_point {
        return Some(format!(
            "the visible point {} is not the noted point {}: a commit was left between its rows becoming visible \
             and the graph noting it",
            s.visible_point, s.commit_point
        ));
    }
    let made = (s.writers * s.ops) as u64;
    let least = made * s.shape.least_commits();
    if s.commits < least {
        let why = if s.shape == Shape::BulkIngest {
            ": a load whose rows bulk ingest did not commit one by one"
        } else {
            ""
        };
        return Some(format!(
            "{} commit(s) published, where the writers' {made} operation(s) make {least} at least{why}",
            s.commits
        ));
    }
    None
}
