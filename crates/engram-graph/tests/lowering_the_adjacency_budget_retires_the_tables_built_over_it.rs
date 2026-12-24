//! Lowering a graph's adjacency entry budget retires the tables already
//! built over it (remediation plan M40).
//!
//! The budget is the most entries one adjacency table may hold. It was
//! checked only where a table is built, so a table built — or adopted from
//! disk at boot — under a larger budget stayed resident, and went on being
//! repaired, when the budget was lowered. A server lowers it: each graph is
//! handed its realm's share of one process budget, and the share falls as
//! other realms' graphs open. A realm that built while few realms were held
//! kept its larger tables, and realms arriving one at a time approached the
//! process budget times the harmonic sum of their number. The property-column
//! cache never had the gap: its budget evicts when it is set.
//!
//! A retired table costs its graph a rebuild or a per-node walk, never an
//! answer: the statement below is asked before and after, and answers the
//! same.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// Relationships created: each adjacency table of the graph holds this many
/// entries.
const EDGES: usize = 60;

fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run_stmt(g, &parse_any(q).expect("parse"), BTreeMap::new()).expect("run").rows
}

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, &format!("UNWIND range(1, {EDGES}) AS i CREATE (:A {{i: i}})-[:R]->(:B {{i: i}})"));
    g
}

const HOPS: &str = "MATCH (a:A)-[:R]->(b:B) RETURN count(*) AS n";

#[test]
fn lowering_the_adjacency_budget_retires_the_tables_built_over_it() {
    let g = graph();
    // Built under a budget every table fits.
    g.set_adj_table_max_entries(100);
    let _ = g.warm();
    let built = g.memory_report().adjacency_tables;
    assert!(built > 0, "the warm built no adjacency table to retire");
    assert_eq!(run(&g, HOPS), vec![vec![Value::Int(EDGES as i64)]]);

    // A budget they still fit retires nothing.
    g.set_adj_table_max_entries(EDGES);
    assert_eq!(g.memory_report().adjacency_tables, built, "a table within the lowered budget was retired");

    // A budget below them: none of them stays.
    g.set_adj_table_max_entries(EDGES / 2);
    let report = g.memory_report();
    assert_eq!(
        (report.adjacency_tables, report.adjacency_bytes),
        (0, 0),
        "{built} table(s) of {EDGES} entries stayed resident under a budget of {} entries: the budget binds \
         only the tables built after it is lowered",
        EDGES / 2
    );
    // The next reader declines under the new budget, and answers the same.
    assert_eq!(run(&g, HOPS), vec![vec![Value::Int(EDGES as i64)]]);
    assert_eq!(g.memory_report().adjacency_tables, 0, "a table over the budget was built again");

    // Raised again, tables are built again on demand, and raising retires none.
    g.set_adj_table_max_entries(100);
    let _ = g.warm();
    let rebuilt = g.memory_report().adjacency_tables;
    assert!(rebuilt > 0);
    g.set_adj_table_max_entries(1_000);
    assert_eq!(g.memory_report().adjacency_tables, rebuilt, "raising the budget retired a table");
    assert_eq!(run(&g, HOPS), vec![vec![Value::Int(EDGES as i64)]]);
}

#[test]
fn a_budget_of_no_entries_switches_tables_off_and_the_next_budget_binds_them() {
    // `0` is not a size: it switches tables off — the tests and the
    // simulation set it to reach the per-node walk, and set a budget again
    // to go on repairing the tables they had — and retires nothing.
    let g = graph();
    g.set_adj_table_max_entries(100);
    let _ = g.warm();
    let built = g.memory_report().adjacency_tables;
    assert!(built > 0, "the warm built no adjacency table");
    g.set_adj_table_max_entries(0);
    assert_eq!(g.memory_report().adjacency_tables, built, "switching tables off retired them");
    let (rows, trace) = engram_observe::with_trace(|| run(&g, HOPS));
    assert_eq!(rows, vec![vec![Value::Int(EDGES as i64)]]);
    assert!(
        trace.events().iter().any(|e| e.name == "graph.adjacency table declined by the entry budget"),
        "the statement did not walk under a budget that switches tables off"
    );
    // The budget after the zero binds what was built before it: tables of
    // sixty entries, built under a hundred and kept through the zero, are
    // retired by fifty — a budget RAISED from zero, and still below them.
    g.set_adj_table_max_entries(EDGES / 2);
    assert_eq!(
        g.memory_report().adjacency_tables,
        0,
        "tables built under a larger budget and kept through a zero stayed resident under a smaller one"
    );
    assert_eq!(run(&g, HOPS), vec![vec![Value::Int(EDGES as i64)]]);
}
