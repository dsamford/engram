#![allow(clippy::disallowed_methods)]
//! What the cancellation checkpoints cost (remediation plan §4, RP3), in two
//! builds and two arms.
//!
//! # The two arms, in one binary
//!
//! Arms interleaved, medians of eleven with ranges, each sample five
//! executions of the shape:
//!
//! - no flag installed, as an embedding runs a statement: every checkpoint
//!   reads the thread-local and finds nothing;
//! - a clear flag installed, as the server installs one for every statement
//!   it runs: every checkpoint reads the thread-local and loads the flag, one
//!   relaxed load. The budget is none measurable on an analytical shape.
//!
//! In the checked build, arm identity is checked both ways, on every shape:
//! run with its flag set, the flagged arm answers `Cancelled`, and the
//! unflagged arm, with no flag to set, answers its rows. That shows the flag
//! installed for the arm reaches the statement — `run_stmt` reads it at
//! entry, before any clause runs — and no more: whether the checkpoints on a
//! shape's own path read it is the cancellation corpus's to show
//! (`a_cancelled_statement_stops_within_a_second_of_its_flag`), by setting
//! the flag while the shape runs. In the build with the checkpoints compiled
//! out, a set flag stops nothing: the no-flag and clear-flag arms run the
//! same code, and only the builds are told apart (below). In both builds the
//! two arms must answer alike.
//!
//! # The two builds
//!
//! Both arms pay the checkpoint's thread-local read, so the arms measure the
//! flag's load and nothing under it. What the checkpoints cost against none
//! at all is the same binary built with `--features no-cancel-checkpoints`,
//! which compiles every checkpoint to nothing: on a streamed chain above all,
//! whose checkpoint is once per row a clause takes (the `UNWIND x UNWIND x
//! UNWIND` product below), and on a write, whose checkpoint is once per row
//! it writes (the `UNWIND ... CREATE` below, on a fresh graph each run), or
//! once per delete (the `DETACH DELETE` below, of a chain of nodes made for
//! each run: each delete a node's and its relationships').
//!
//! The builds are told apart by what a set flag does, asserted on every
//! shape: the checked build answers `Cancelled` and fires the checkpoint's
//! event, the compiled-out build answers the shape's rows and fires nothing.
//! [`the_two_builds_are_told_apart_by_a_set_flag`] asserts it in the
//! ordinary suite, on a small graph.
//!
//! `twobuilds` (engram-bench) builds both and runs them interleaved, reading
//! each process's `{"build", "shape", "arm", "value", "unit"}` lines:
//!
//! ```text
//! cargo run --release -p engram-bench --bin twobuilds -- --feature no-cancel-checkpoints \
//!   --runs 7 -- test --release -p engram-graph --test cancellation_checkpoint_cost \
//!   -- --ignored --exact what_the_cancellation_checkpoints_cost --nocapture
//! ```
//!
//! `ENGRAM_MEASURE_SAMPLES` sets the samples per arm (eleven by default), to
//! keep a run of many processes bounded.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`.

// THE ALLOCATOR THE SERVER RUNS ON. The benchmark machine runs this measurement
// built for musl, whose system allocator is a single arena: concurrent
// allocation serialises on its lock and multi-GB churn collapses it
// (engram-server's Cargo.toml), so a figure taken on it would not be the
// server's. musl-only, as in `engram-server`; `build-v12-pod.sh` refuses a
// measurement binary built without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, QueryResult, RunError, run_stmt, with_cancel};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const VERTICES: u64 = 20_000;
const OUT_DEGREE: u64 = 10;
const SAMPLES: usize = 11;
const RUNS_PER_SAMPLE: usize = 5;

/// The event a checkpoint fires when it stops a statement.
const STOPPED: &str = "interp.a cancelled statement stopped at a checkpoint";

/// This build, as its checkpoints make it.
const BUILD: &str = if cfg!(feature = "no-cancel-checkpoints") {
    "checkpoints compiled out"
} else {
    "checkpoints checked"
};

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.total_cmp(b));
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

fn samples() -> usize {
    std::env::var("ENGRAM_MEASURE_SAMPLES").ok().and_then(|s| s.parse().ok()).filter(|n| *n > 0).unwrap_or(SAMPLES)
}

/// `vertices` `:V` nodes with `OUT_DEGREE` weighted `:E` edges each, to
/// pseudo-random others.
fn loaded(vertices: u64) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let mut ids = Vec::with_capacity(vertices as usize);
    for i in 0..vertices {
        let mut m = BTreeMap::new();
        m.insert("id".to_string(), Value::Int(i as i64));
        ids.push(g.create_node(&["V".into()], &m).expect("node"));
    }
    for i in 0..vertices {
        for k in 1..=OUT_DEGREE {
            let j = (i * 7_919 + k * 104_729) % vertices;
            if j == i {
                continue;
            }
            let mut m = BTreeMap::new();
            m.insert("w".to_string(), Value::Int(((i + k) % 13 + 1) as i64));
            g.create_rel(ids[i as usize], "E", ids[j as usize], &m).expect("rel");
        }
    }
    g
}

/// A graph nothing has written to, for a write shape's every run.
fn fresh() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

/// `n` `:S` nodes, each joined to the next by a `:T` relationship: what the
/// delete shape deletes, a graph of its own for each run.
fn chain(n: u64) -> Graph {
    let g = fresh();
    let mut last = None;
    for i in 0..n {
        let mut m = BTreeMap::new();
        m.insert("id".to_string(), Value::Int(i as i64));
        let id = g.create_node(&["S".into()], &m).expect("node");
        if let Some(prev) = last {
            g.create_rel(prev, "T", id, &BTreeMap::new()).expect("rel");
        }
        last = Some(id);
    }
    g
}

/// The graph a shape runs on.
#[derive(Clone, Copy)]
enum On {
    /// The loaded graph, which no shape writes to.
    Loaded,
    /// A graph nothing has written to, made for each run: a write's.
    Fresh,
    /// A [`chain`] as long as the loaded graph has vertices, made for each
    /// run: a delete's.
    Chain,
}

/// The graph of its own a run of a shape on `on` takes, made before its
/// clock starts; `vertices` is the loaded graph's.
fn own(on: On, vertices: u64) -> Graph {
    match on {
        On::Loaded | On::Fresh => fresh(),
        On::Chain => chain(vertices),
    }
}

/// Build identity, on one shape: `run` with a set flag answers `Cancelled`
/// and fires the checkpoint's event in the checked build, and answers its
/// rows, firing nothing, in the build with the checkpoints compiled out.
fn assert_this_build(name: &str, run: impl FnOnce(Option<Arc<AtomicBool>>) -> Result<QueryResult, RunError>) {
    let set = Some(Arc::new(AtomicBool::new(true)));
    let (answer, trace) = engram_observe::with_trace(|| run(set));
    let stopped = trace.sometimes_hit().contains(STOPPED);
    if cfg!(feature = "no-cancel-checkpoints") {
        assert!(
            answer.is_ok() && !stopped,
            "{name}: the build with its checkpoints compiled out was stopped by a set flag \
             (answered {:?}, the checkpoint's event fired: {stopped}): its checkpoints are still compiled in",
            answer.as_ref().map(|r| r.rows.len()),
        );
    } else {
        assert!(
            matches!(answer, Err(RunError::Cancelled)) && stopped,
            "{name}: the checked build was not stopped by a set flag (answered {:?}, the checkpoint's \
             event fired: {stopped})",
            answer.as_ref().map(|r| r.rows.len()),
        );
    }
}

/// The shapes: the name, the statement, and the graph each run of it takes
/// ([`On`]).
fn shapes() -> Vec<(&'static str, &'static str, On)> {
    vec![
        ("two-hop count", "MATCH (a:V)-[:E]->(b:V)-[:E]->(c:V) RETURN count(*) AS n", On::Loaded),
        (
            "three-hop count, filtered",
            "MATCH (a:V)-[:E]->(b:V)-[:E]->(c:V)-[:E]->(d:V) WHERE a.id < 4000 RETURN count(*) AS n",
            On::Loaded,
        ),
        (
            "variable-length, distinct ends",
            "MATCH (a:V)-[:E*1..3]->(b) WHERE a.id < 2000 RETURN count(DISTINCT b) AS n",
            On::Loaded,
        ),
        (
            "grouped aggregation, top 10",
            "MATCH (a:V)-[r:E]->(b:V) RETURN a.id % 100 AS k, count(*) AS n, sum(r.w + b.id) AS s \
             ORDER BY s DESC LIMIT 10",
            On::Loaded,
        ),
        (
            "a streamed product",
            "MATCH (a:V) WHERE a.id < 600 MATCH (b:V) WHERE b.id < 600 AND a.id + b.id = 599 \
             RETURN count(*) AS n",
            On::Loaded,
        ),
        (
            "a streamed chain of lists",
            "UNWIND range(1, 150) AS a UNWIND range(1, 150) AS b UNWIND range(1, 150) AS c \
             WITH a, b, c WHERE a + b + c = 300 RETURN count(*) AS n",
            On::Loaded,
        ),
        (
            "pagerank, 20 rounds",
            "CALL engram.algo.pagerank.stream({nodeLabels: ['V'], relationshipTypes: ['E'], \
             maxIterations: 20, tolerance: -1.0}) YIELD score RETURN sum(score) AS s",
            On::Loaded,
        ),
        // Once per row it writes: the write clause's checkpoint.
        ("an UNWIND-driven CREATE, 20,000 rows", "UNWIND range(1, 20000) AS i CREATE (:W {i: i})", On::Fresh),
        // Once per delete, a node's and its relationships' before it (ledger
        // L-1717): a chain of as many nodes as the loaded graph has, 20,000
        // where the measurement runs it.
        ("a DETACH DELETE of a chain", "MATCH (n:S) DETACH DELETE n", On::Chain),
    ]
}

/// The graph a shape runs on: the loaded one, or — for a write or a
/// delete — `own_one`, a graph of its own.
fn target<'g>(loaded: &'g Graph, own_one: &'g Graph, on: On) -> &'g Graph {
    match on {
        On::Loaded => loaded,
        On::Fresh | On::Chain => own_one,
    }
}

/// Which build this is, told by what a set flag does — on a graph small
/// enough for the ordinary suite, over every shape the measurement times.
#[test]
fn the_two_builds_are_told_apart_by_a_set_flag() {
    const SMALL: u64 = 500;
    let g = loaded(SMALL);
    for (name, q, on) in shapes() {
        let q = parse_any(q).expect("parses");
        let one = own(on, SMALL);
        let graph = target(&g, &one, on);
        assert_this_build(name, |flag| with_cancel(flag, || run_stmt(graph, &q, BTreeMap::new())));
    }
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_the_cancellation_checkpoints_cost() {
    let g = loaded(VERTICES);
    let samples = samples();
    println!("{{\"build\":\"{BUILD}\"}}");
    eprintln!("{BUILD}, {samples} samples per arm of {RUNS_PER_SAMPLE} runs each");
    let no_flag = || None::<Arc<AtomicBool>>;
    let clear_flag = || Some(Arc::new(AtomicBool::new(false)));
    for (name, q, on) in shapes() {
        let q = parse_any(q).expect("parses");
        let run = |one: &Graph, flag: Option<Arc<AtomicBool>>| {
            with_cancel(flag, || run_stmt(target(&g, one, on), &q, BTreeMap::new()))
        };
        // Build identity: what a set flag does in this build.
        assert_this_build(name, |flag| run(&own(on, VERTICES), flag));
        // The arms answer alike.
        let answer = run(&own(on, VERTICES), no_flag()).expect("runs");
        assert_eq!(
            run(&own(on, VERTICES), clear_flag()).expect("runs").rows,
            answer.rows,
            "{name}: the arms answer alike"
        );
        // Warm both arms once, then interleave, the order swapped each
        // sample. A write or a delete runs on a graph of its own each time,
        // made before its clock starts.
        let mut times: [Vec<f64>; 2] = [Vec::new(), Vec::new()];
        for s in 0..samples {
            let order = if s % 2 == 0 { [0, 1] } else { [1, 0] };
            for arm in order {
                let graphs: Vec<Graph> = (0..RUNS_PER_SAMPLE).map(|_| own(on, VERTICES)).collect();
                let t = Instant::now();
                for one in &graphs {
                    let flag = if arm == 0 { no_flag() } else { clear_flag() };
                    std::hint::black_box(run(one, flag).expect("runs"));
                }
                times[arm].push(t.elapsed().as_secs_f64() * 1e3 / RUNS_PER_SAMPLE as f64);
            }
        }
        let [none, flagged] = times;
        let (a, alo, ahi) = median(none);
        let (b, blo, bhi) = median(flagged);
        eprintln!(
            "{name:<38} no flag {a:>9.2} ms [{alo:.2}..{ahi:.2}]   clear flag {b:>9.2} ms [{blo:.2}..{bhi:.2}]   {:+.2}%",
            (b - a) / a * 100.0
        );
        println!("{{\"build\":\"{BUILD}\",\"shape\":\"{name}\",\"arm\":\"no flag\",\"value\":{a},\"unit\":\"ms\"}}");
        println!("{{\"build\":\"{BUILD}\",\"shape\":\"{name}\",\"arm\":\"clear flag\",\"value\":{b},\"unit\":\"ms\"}}");
    }
}
