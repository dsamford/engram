//! A tree of a shortest path with an upper bound that is larger than its graph may keep serves
//! the rest of its statement's rows from the same start: they walk once. It is on the
//! statement's meter while it is kept, and goes with the statement.
//!
//! One test in this file, since it sets the process's own limits.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR, last_statement_peak, statement_bytes};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const DOTS: usize = 300;
const ENDS: usize = 1_000;

/// What a node of a tree is counted at.
const NODE_BYTES: u64 = 64;

const BUILT: &str = "graph.bfs forward trees built";

fn node(g: &Graph, label: &str) -> u64 {
    g.create_node(&[label.to_string()], &BTreeMap::new()).expect("a node")
}

fn join(g: &Graph, from: u64, to: u64) {
    g.create_rel(from, "STEP", to, &BTreeMap::new())
        .expect("a relationship");
}

/// A start and a ring of dots after it, a thousand ends each behind a dot, and twenty nodes
/// beside the start that lead where it leads.
fn dots() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let all: Vec<u64> = (0..DOTS).map(|_| node(&g, "Dot")).collect();
    for i in 0..DOTS {
        join(&g, all[i], all[(i + 1) % DOTS]);
        join(&g, all[i], all[(7 * i + 3) % DOTS]);
    }
    join(&g, node(&g, "Start"), all[0]);
    for i in 0..ENDS {
        join(&g, all[i % DOTS], node(&g, "End"));
    }
    for _ in 0..20 {
        join(&g, node(&g, "Beside"), all[0]);
    }
    join(&g, all[DOTS / 2], node(&g, "Finish"));
    g
}

/// The answer, and how many trees were built for it.
fn run(g: &Graph, q: &str) -> (Vec<Vec<Value>>, u64) {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let (answer, counters) = engram_observe::with_counters(|| run_stmt(g, &stmt, BTreeMap::new()));
    let answer = answer.unwrap_or_else(|e| panic!("`{q}`: {e}"));
    (answer.rows, counters.get(BUILT).copied().unwrap_or(0))
}

#[test]
fn a_thousand_rows_from_one_start_walk_once_past_the_bound_and_leave_nothing() {
    let g = dots();
    let one = "MATCH (a:Start), (b:End), p = shortestPath((a)-[:STEP*..500]->(b)) \
               RETURN count(*) AS n, sum(length(p)) AS steps";
    // The far end is the same for all, and as far from each.
    let all = "MATCH (a:Beside), (b:Finish), p = allShortestPaths((a)-[:STEP*..500]->(b)) \
               RETURN count(DISTINCT a) AS n, max(length(p)) AS steps";
    MEMORY_MAX_MB.store(1_000, Relaxed);
    STATEMENT_POOL.store(64 << 20, Relaxed);
    STATEMENT_SHARE_FLOOR.store(64 << 20, Relaxed);
    let (want, _) = run(&g, one);
    let (want_all, _) = run(&g, all);
    assert_eq!(
        (&want[0][0], &want_all[0][0]),
        (&Value::Int(ENDS as i64), &Value::Int(20)),
        "every row has its path"
    );

    // A hundred bytes, which is less than two nodes: the graph keeps none.
    g.set_prop_column_budget(400);
    for again in 0..2 {
        assert_eq!(
            run(&g, one),
            (want.clone(), 1),
            "run {again}: a thousand rows from one start walk once, and find what they did"
        );
        let whole = (1 + DOTS + ENDS + 1) as u64 * NODE_BYTES;
        assert!(
            last_statement_peak() >= whole,
            "the tree they share is their statement's: {}",
            last_statement_peak()
        );
        assert_eq!(statement_bytes(), 0, "nothing of it is held after the statement");
        assert_eq!(g.memory_report().path_trees, 0, "and the graph keeps none");
        assert_eq!(
            run(&g, all),
            (want_all.clone(), 1),
            "run {again}: twenty rows to one end look back from it once"
        );
        assert_eq!(statement_bytes(), 0, "nothing of it is held after the statement");
    }
}
