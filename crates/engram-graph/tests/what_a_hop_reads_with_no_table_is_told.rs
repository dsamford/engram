#![allow(clippy::disallowed_methods)]
//! What a statement spends reading every relationship of a sparse type, and
//! reading the rows of nodes no adjacency table serves, is told by names of
//! their own (ledger L-2782). A statement could walk the graph's whole out
//! side for a type of a few relationships, once, and its slow line gave the
//! time as "execute" and no more.
//!
//! One test: the clock is the process's.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use engram_cypher::parse_any;
use engram_graph::{Graph, SPENT_KINDS, SpentOn, run_stmt, set_spent_clock, take_spent};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The time, in microseconds: a millisecond more at every look.
static NOW: AtomicU64 = AtomicU64::new(1);

const CARRIED: &str = "interp.hop's ends carried back from the nodes a sparse type leaves from";

fn run(g: &Graph, src: &str) -> ([u64; SPENT_KINDS], BTreeMap<String, u64>, usize) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let _ = take_spent();
    let (rows, counters) = engram_observe::with_counters(|| run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e}")).rows.len());
    (take_spent(), counters.into_iter().collect(), rows)
}

#[test]
fn a_population_and_the_rows_no_table_serves_are_told_apart() {
    set_spent_clock(Box::new(|| NOW.fetch_add(1_000, Relaxed)));
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    // No table is ever built.
    g.set_degree_table_after(u64::MAX);
    for src in [
        "UNWIND range(0, 9) AS i CREATE (:Plan {n: i})",
        "UNWIND range(0, 199) AS k CREATE (:Step {id: k})",
        "MATCH (p:Plan), (s:Step) WHERE s.id % 10 = p.n CREATE (p)-[:OF_STEPS]->(s)",
        "MATCH (s:Step) WHERE s.id % 40 = 0 CREATE (s)-[:OF_ASKS {weight: s.id}]->(:Ask {id: s.id})",
    ] {
        run(&g, src);
    }
    let src = "MATCH (p:Plan)-[:OF_STEPS]->(s:Step)-[a:OF_ASKS]->(c:Ask) RETURN p.n AS p, s.id AS s, c.id AS c, a.weight AS w ORDER BY p, s, c";
    let (spent, c, rows) = run(&g, src);
    assert_eq!(rows, 5);
    assert_eq!(c.get(CARRIED), Some(&1), "the premise: the sparse type's relationships were all read: {c:#?}");
    let of = |spent: &[u64; SPENT_KINDS], on: SpentOn| spent[on as usize];
    assert!(of(&spent, SpentOn::RelPopulation) >= 1_000, "the relationships of the type were read and not told: {spent:?}");
    assert!(of(&spent, SpentOn::AdjacencyWalk) >= 1_000, "rows were read with no table and not told: {spent:?}");
    assert_eq!(of(&spent, SpentOn::Adjacency), 0, "a table that was never built was told: {spent:?}");

    // Kept, the population is read no more.
    let (spent, _, rows) = run(&g, src);
    assert_eq!(rows, 5);
    assert_eq!(of(&spent, SpentOn::RelPopulation), 0, "a population that was kept was told as read: {spent:?}");
    assert!(of(&spent, SpentOn::AdjacencyWalk) >= 1_000, "{spent:?}");
}
