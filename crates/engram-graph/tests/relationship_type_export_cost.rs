#![allow(clippy::disallowed_methods)]
//! What exporting one relationship type costs (the follow-up L-1356): one
//! binary, arms interleaved, medians of 7 with ranges.
//!
//! With no index by type, the export walked every relationship of the graph
//! a chunk of ids at a time and point-read each one's type and ends. It still
//! does when no population is current and the type's relationships are past
//! the statement's share of the row budget: a budget of one row is the A arm,
//! that walk. It takes the type's ids and ends from the type's population
//! instead: built from the type's adjacency table when none is current
//! (cold; ledger L-2287), or served current by the shared cache (warm).
//! Each arm is told by the counter it fires, in an untimed pass.
//! Two shapes, each in a graph of two million relationships of another type
//! sealed into one segment: a type of 5, and the type of the two million.
//! Before each timed export of every arm, untimed, one relationship of the
//! type is made and deleted, which moves the type's population past current;
//! the warm arm then exports once, untimed, to build it again.
//!
//! The budget the change is held to: no arm slower than the walk it
//! replaces at either shape, and a small type's export no longer
//! proportional to the graph's relationships when its population is warm.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use engram_cypher::{Value, parse_statement};
use engram_graph::export::{ExportFile, ExportSink, ExportWriter, ExportWritten};
use engram_graph::{Graph, RelRow, RunError, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const NODES: usize = 1_000;
/// Relationships of the large type: every pair of the nodes, twice.
const LARGE: usize = 2 * NODES * NODES;
const REPS: usize = 7;

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    run_query(g, &parse_statement(q).expect("parses"), BTreeMap::new()).map(|r| r.rows)
}

fn ok(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run(g, q).unwrap_or_else(|e| panic!("{q}: {e}"))
}

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.total_cmp(b));
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

/// A sink that writes nothing and counts what it was given.
struct Sink(Arc<AtomicU64>);

struct Writer(Arc<AtomicU64>);

impl ExportSink for Sink {
    fn create(&self, _file: &ExportFile<'_>) -> Result<Box<dyn ExportWriter>, String> {
        Ok(Box::new(Writer(Arc::clone(&self.0))))
    }
}

impl ExportWriter for Writer {
    fn record(&mut self, _json: &[u8]) -> Result<(), String> {
        Ok(())
    }
    fn relationship(&mut self, _rel: RelRow) -> Result<(), String> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn finish(self: Box<Self>, _rows: u64) -> Result<ExportWritten, String> {
        Ok(ExportWritten {
            path: "discarded".into(),
            key: Some("the rig's".into()),
            note: None,
        })
    }
    fn abandon(self: Box<Self>) {}
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Arm {
    /// The walk of every relationship: no population current, and the type
    /// past a row budget of one.
    Walk,
    /// The population, built by the export.
    Cold,
    /// The population, current in the shared cache.
    Warm,
}

/// The counter each arm fires, once, in an export.
fn fired(arm: Arm) -> &'static str {
    match arm {
        Arm::Walk => "graph.export relationship populations not built: past the row budget",
        Arm::Cold => "graph.relationship populations built",
        Arm::Warm => "graph.export relationship populations reused",
    }
}

/// Milliseconds one export of `ty` takes under `arm`, and the rows it wrote;
/// with `check`, untimed, under a trace that says the arm ran.
fn export(g: &Graph, ty: &str, arm: Arm, rows: &AtomicU64, check: bool) -> (f64, u64) {
    // Untimed: the type's population moved past current, for every arm.
    ok(g, &format!("MATCH (a:N {{i: 1}}), (b:N {{i: 2}}) CREATE (a)-[:{ty} {{probe: true}}]->(b)"));
    ok(g, &format!("MATCH (:N {{i: 1}})-[r:{ty} {{probe: true}}]->(:N {{i: 2}}) DELETE r"));
    let q = format!("CALL engram.export.file('{ty}', 'x.jsonl', {{relationships: true}}) YIELD rows RETURN rows");
    if arm == Arm::Warm {
        ok(g, &q);
    }
    g.set_row_budget((arm == Arm::Walk).then_some(1));
    rows.store(0, Ordering::Relaxed);
    let ms = if check {
        let (_, trace) = engram_observe::with_trace(|| ok(g, &q));
        assert_eq!(trace.counters().get(fired(arm)).copied(), Some(1), "{ty}: the arm did not run as it is named");
        0.0
    } else {
        let t = Instant::now();
        ok(g, &q);
        t.elapsed().as_secs_f64() * 1e3
    };
    g.set_row_budget(None);
    (ms, rows.load(Ordering::Relaxed))
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_exporting_one_relationship_type_costs() {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let t = Instant::now();
    ok(&g, &format!("UNWIND range(1, {NODES}) AS i CREATE (:N {{i: i}})"));
    for k in 0..20 {
        ok(&g, &format!("MATCH (a:N) WHERE a.i % 20 = {k} MATCH (b:N) UNWIND [1, 2] AS rep CREATE (a)-[:KNOWS]->(b)"));
    }
    ok(&g, "UNWIND range(1, 5) AS i MATCH (a:N {i: i}), (b:N {i: i + 1}) CREATE (a)-[:PAID]->(b)");
    store.seal();
    println!(
        "loaded {NODES} nodes, {LARGE} KNOWS and 5 PAID in {:.1} s ({} segment(s))",
        t.elapsed().as_secs_f64(),
        store.segment_count()
    );
    let rows = Arc::new(AtomicU64::new(0));
    g.set_export_sink(Some(Arc::new(Sink(Arc::clone(&rows)))));
    for (ty, want) in [("PAID", 5u64), ("KNOWS", LARGE as u64)] {
        let arms = [(Arm::Walk, "walk of every relationship (A)"), (Arm::Cold, "population, built (B cold)"), (Arm::Warm, "population, cached (B warm)")];
        let mut times: Vec<Vec<f64>> = vec![Vec::new(); arms.len()];
        // One untimed pass of each arm, which says it ran as named, then
        // the reps, interleaved.
        for (arm, _) in arms {
            export(&g, ty, arm, &rows, true);
        }
        for _ in 0..REPS {
            for (i, (arm, _)) in arms.iter().enumerate() {
                let (ms, wrote) = export(&g, ty, *arm, &rows, false);
                assert_eq!(wrote, want, "{ty}: the export wrote {wrote} relationships");
                times[i].push(ms);
            }
        }
        println!("{ty} ({want} of {} relationships):", LARGE + 5);
        let (walk, _, _) = median(times[0].clone());
        for ((_, name), t) in arms.iter().zip(times) {
            let all = t.iter().map(|ms| format!("{ms:.1}")).collect::<Vec<_>>().join(" ");
            let (m, lo, hi) = median(t);
            println!(
                "  {name:32} {m:10.1} ms ({lo:.1}-{hi:.1})  {:+6.1}% against A   [{all}]",
                (m - walk) / walk * 100.0
            );
        }
    }
}
