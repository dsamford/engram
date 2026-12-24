//! An EXISTS chain's first-hop memo sees a nested subquery read its start
//! (ledger L-2431).
//!
//! An EXISTS body that is a chain from the row's one bound variable, whose
//! remainder past the first hop reads nothing of that start, is answered
//! once per distinct first-hop end and kept per end
//! (`exists_by_first_hop_memo`). What the remainder reads was collected with
//! the expressions' free variables, which never look inside a subquery: a
//! nested EXISTS in the body's WHERE that read the start passed, ran in a
//! remainder seeded with the end alone, and so matched with the start
//! unbound. Each answer here is held to an oracle computed apart from the
//! engine, and the memo still answers a remainder that does not read the
//! start.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn node(g: &Graph, label: &str, n: i64) -> u64 {
    g.create_node(&[label.to_string()], &BTreeMap::from([("n".to_string(), Value::Int(n))])).expect("node")
}

/// Four pilots, each tying two crates of its own, every crate stowed in the
/// one depot; the even pilots are in the crew, the odd ones in none.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    let depot = node(&g, "Depot", 1);
    let crew = node(&g, "Crew", 1);
    for p in 0..4i64 {
        let pilot = node(&g, "Pilot", p);
        if p % 2 == 0 {
            g.create_rel(pilot, "IN", crew, &none).expect("in");
        }
        for k in 0..2 {
            let c = node(&g, "Crate", 2 * p + k);
            g.create_rel(pilot, "TIES", c, &none).expect("ties");
            g.create_rel(c, "STOWED_IN", depot, &none).expect("stowed");
        }
    }
    g
}

fn run(g: &Graph, src: &str) -> (Vec<(i64, bool)>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()));
    let mut rows: Vec<(i64, bool)> = r
        .unwrap_or_else(|e| panic!("{src}: {e}"))
        .rows
        .into_iter()
        .map(|row| match row.as_slice() {
            [Value::Int(p), Value::Bool(b)] => (*p, *b),
            other => panic!("not a pilot and a truth: {other:?}"),
        })
        .collect();
    rows.sort_unstable();
    (rows, c.into_iter().collect())
}

/// A NESTED SUBQUERY THAT READS THE START: the body holds for a pilot in
/// the crew, so for the even pilots alone.
#[test]
fn a_nested_subquery_reading_the_start_is_answered_for_each_start() {
    let g = estate();
    let src = "MATCH (p:Pilot) RETURN p.n, \
               EXISTS { (p)-[:TIES]->(:Crate)-[:STOWED_IN]->(:Depot) WHERE EXISTS { (p)-[:IN]->(:Crew) } }";
    let (rows, _) = run(&g, src);
    let want: Vec<(i64, bool)> = (0..4).map(|p| (p, p % 2 == 0)).collect();
    assert_eq!(rows, want, "{src}");
}

/// THE MEMO STILL ANSWERS a remainder that reads nothing of the start, a
/// nested subquery that reads only the remainder's own variables included.
#[test]
fn the_memo_still_answers_a_remainder_that_does_not_read_the_start() {
    let g = estate();
    let src = "MATCH (p:Pilot) RETURN p.n, \
               EXISTS { (p)-[:TIES]->(c:Crate)-[:STOWED_IN]->(:Depot) WHERE EXISTS { (c)-[:STOWED_IN]->(:Depot {n: 1}) } }";
    let (rows, c) = run(&g, src);
    let want: Vec<(i64, bool)> = (0..4).map(|p| (p, true)).collect();
    assert_eq!(rows, want, "{src}");
    assert!(
        c.get("interp.exists remainder evaluated for its first-hop memo").copied().unwrap_or(0) > 0,
        "the first-hop memo was not used: {c:?}"
    );
}
