// A real clock: what is measured is wall time, and nothing here runs in the
// simulation.
#![allow(clippy::disallowed_methods)]
//! What charging a DISTINCT aggregate for what it keeps costs a row (ledger
//! L-2624), as a measurement of its arms.
//!
//! A measurement, not a gate, `#[ignore]`d: none runs on the development
//! machine, and where it runs is the owner's to place. It is a delta against
//! the base: run in release, `--ignored --nocapture`, in the tree with the
//! change and in its base with this file alone added, so the two binaries
//! differ by the change and nothing else. A ratio across two binaries carries
//! a few percent of layout alone, so the base is measured against itself
//! first, two builds of it, and each comparison pairs its rounds.
//!
//! The graph is `ENGRAM_MEASURE_ROWS` leaves (1,000,000 by default) under
//! sixteen hubs. Each arm folds every leaf a row at a time on the statement's
//! thread, grouped by its hub, under a governed ceiling, so every statement
//! is metered, and no pool:
//!
//! - **plain**: `count(l.v)`, which keeps nothing of its values, the floor;
//! - **few distinct**: `count(DISTINCT l.v)` over ten values;
//! - **all different**: `count(DISTINCT l.id)`, every value kept;
//! - **collect distinct**: `size(collect(DISTINCT l.v))`, a set and a list;
//! - **distinct nodes**: `count(DISTINCT hub)`, grouped by the leaf's value.
//!
//! `ENGRAM_MEASURE_SAMPLES` samples an arm (7 by default), the arms in turn
//! each round, after one unmeasured run of each; the median and the range,
//! in nanoseconds a row.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Instant;

use engram_cypher::parse_any;
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::STATEMENT_POOL;
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const HUBS: i64 = 16;

fn env_or(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn run(g: &Graph, q: &str) {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{q}`: {e}"));
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture, in this tree and in its base"]
fn what_charging_a_distinct_aggregate_for_what_it_keeps_costs_a_row() {
    let rows = i64::try_from(env_or("ENGRAM_MEASURE_ROWS", 1_000_000)).unwrap_or(i64::MAX).max(HUBS);
    let samples = usize::try_from(env_or("ENGRAM_MEASURE_SAMPLES", 7)).unwrap_or(7).max(1);
    let per_hub = rows / HUBS;
    let g = Graph::new(Store::new(), Realm(2_625), Namespace(1));
    run(&g, &format!("UNWIND range(0, {}) AS h CREATE (:Hub {{id: h}})", HUBS - 1));
    run(
        &g,
        &format!(
            "MATCH (hub:Hub) UNWIND range(0, {}) AS k \
             CREATE (hub)-[:R]->(:Leaf {{id: hub.id * {per_hub} + k, v: k % 10}})",
            per_hub - 1
        ),
    );
    let _ = g.warm();
    g.set_columnar_scans(false);
    let was = (MEMORY_MAX_MB.swap(64_000, Relaxed), STATEMENT_POOL.swap(0, Relaxed));
    let by_hub = "MATCH (hub:Hub)-[:R]->(l:Leaf) WITH hub, {agg} AS n RETURN count(n) AS groups";
    let arms: [(&str, String); 5] = [
        ("plain", by_hub.replace("{agg}", "count(l.v)")),
        ("few distinct", by_hub.replace("{agg}", "count(DISTINCT l.v)")),
        ("all different", by_hub.replace("{agg}", "count(DISTINCT l.id)")),
        ("collect distinct", by_hub.replace("{agg}", "size(collect(DISTINCT l.v))")),
        (
            "distinct nodes",
            "MATCH (hub:Hub)-[:R]->(l:Leaf) WITH l.v AS v, count(DISTINCT hub) AS n RETURN count(n) AS groups".into(),
        ),
    ];
    for (_, q) in &arms {
        run(&g, q);
    }
    let mut taken: Vec<Vec<u128>> = vec![Vec::with_capacity(samples); arms.len()];
    for _ in 0..samples {
        for (i, (_, q)) in arms.iter().enumerate() {
            let at = Instant::now();
            run(&g, q);
            taken[i].push(at.elapsed().as_nanos());
        }
    }
    MEMORY_MAX_MB.store(was.0, Relaxed);
    STATEMENT_POOL.store(was.1, Relaxed);
    let leaves = u128::try_from(per_hub * HUBS).unwrap_or(1).max(1);
    println!("{} leaves, {samples} samples an arm, ns a row: median [least, most]", per_hub * HUBS);
    for ((name, _), mut ns) in arms.iter().zip(taken) {
        ns.sort_unstable();
        println!(
            "  {name:>16}: {:>8.1} [{:.1}, {:.1}]",
            ns[ns.len() / 2] as f64 / leaves as f64,
            ns[0] as f64 / leaves as f64,
            ns[ns.len() - 1] as f64 / leaves as f64
        );
    }
}
