//! A guard written beside what it guards, `d <> 0 AND 10 / d > 5`, raises
//! nothing for the row the guard rejects, in either order of its conjuncts
//! (ledger L-2251).
//!
//! Neo4j answers every statement here; engram raised a division by zero.
//! The evaluator's AND and OR now decide as Neo4j's do, and each statement
//! below takes that through a different road to its WHERE: a WITH over an
//! UNWIND (the battery's 19 to 21), a read's MATCH, a read with an
//! aggregate, a write's MATCH, an OPTIONAL MATCH, a list comprehension and a
//! CASE. A row no guard rejects still raises.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, RunError, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn try_run(g: &Graph, src: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || run_query(g, &q, BTreeMap::new()));
    match r {
        Ok(r) => {
            g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}"));
            Ok(r.rows)
        }
        Err(e) => {
            g.rollback_owned(txn);
            Err(e)
        }
    }
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    try_run(g, src).unwrap_or_else(|e| panic!("run {src}: {e:?}"))
}

/// Six `:G` nodes, `d` from 0 to 5, each with an `:R` to a `:H` of the same
/// `d`.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(0, 5) AS d CREATE (:G {d: d})-[:R]->(:H {d: d})");
    g
}

fn int(rows: &[Vec<Value>]) -> i64 {
    match rows.first().and_then(|r| r.first()) {
        Some(Value::Int(n)) => *n,
        other => panic!("{other:?}"),
    }
}

/// The battery's 19 to 21, as written there.
#[test]
fn a_with_over_an_unwind_answers_as_neo4j_does() {
    let g = estate();
    assert_eq!(int(&run(&g, "UNWIND [1] AS x WITH x WHERE false AND (1/0 > 0) RETURN count(x)")), 0, "19");
    assert_eq!(int(&run(&g, "UNWIND [0, 1] AS d WITH d WHERE d <> 0 AND 10 / d > 5 RETURN count(d)")), 1, "20");
    assert_eq!(int(&run(&g, "UNWIND [0, 1] AS d WITH d WHERE 10 / d > 5 AND d <> 0 RETURN count(d)")), 1, "21");
    assert_eq!(int(&run(&g, "UNWIND [0, 1] AS d WITH d WHERE d = 0 OR 10 / d > 5 RETURN count(d)")), 2);
    assert_eq!(int(&run(&g, "UNWIND [0, 1] AS d WITH d WHERE 10 / d > 5 OR d = 0 RETURN count(d)")), 2);
}

/// Each road to a WHERE over the graph's rows, the guard on either side.
/// `10 / d > 1` is true of d = 1 to 5 (integer division: 10, 5, 3, 2, 2).
#[test]
fn every_road_to_a_where_takes_the_guard_on_either_side() {
    for (guard_first, guard_last) in [
        (
            "MATCH (g:G) WHERE g.d <> 0 AND 10 / g.d > 1 RETURN count(g)",
            "MATCH (g:G) WHERE 10 / g.d > 1 AND g.d <> 0 RETURN count(g)",
        ),
        (
            "MATCH (g:G) WHERE g.d <> 0 AND 10 / g.d > 1 RETURN g.d ORDER BY g.d LIMIT 1",
            "MATCH (g:G) WHERE 10 / g.d > 1 AND g.d <> 0 RETURN g.d ORDER BY g.d LIMIT 1",
        ),
        (
            "MATCH (g:G)-[:R]->(h:H) WHERE h.d <> 0 AND 10 / h.d > 1 RETURN count(h)",
            "MATCH (g:G)-[:R]->(h:H) WHERE 10 / h.d > 1 AND h.d <> 0 RETURN count(h)",
        ),
        (
            "MATCH (g:G) OPTIONAL MATCH (g)-[:R]->(h:H) WHERE h.d <> 0 AND 10 / h.d > 1 RETURN count(h)",
            "MATCH (g:G) OPTIONAL MATCH (g)-[:R]->(h:H) WHERE 10 / h.d > 1 AND h.d <> 0 RETURN count(h)",
        ),
        (
            "MATCH (g:G) WHERE g.d <> 0 AND 10 / g.d > 1 SET g.seen = true RETURN count(g)",
            "MATCH (g:G) WHERE 10 / g.d > 1 AND g.d <> 0 SET g.seen = true RETURN count(g)",
        ),
        (
            "MATCH (g:G) WITH collect(g.d) AS ds RETURN size([d IN ds WHERE d <> 0 AND 10 / d > 1])",
            "MATCH (g:G) WITH collect(g.d) AS ds RETURN size([d IN ds WHERE 10 / d > 1 AND d <> 0])",
        ),
        (
            "MATCH (g:G) RETURN sum(CASE WHEN g.d <> 0 AND 10 / g.d > 1 THEN 1 ELSE 0 END)",
            "MATCH (g:G) RETURN sum(CASE WHEN 10 / g.d > 1 AND g.d <> 0 THEN 1 ELSE 0 END)",
        ),
    ] {
        for src in [guard_first, guard_last] {
            let g = estate();
            let want = if src.contains("LIMIT 1") { 1 } else { 5 };
            match try_run(&g, src) {
                Ok(rows) => assert_eq!(int(&rows), want, "`{src}`"),
                Err(e) => panic!("`{src}` raised where its guard rejects the row: {e:?}"),
            }
        }
    }
}

/// With no guard, and with a guard that does not reject the row, the
/// division is the error it was.
#[test]
fn a_row_no_guard_rejects_still_raises() {
    let g = estate();
    for src in [
        "MATCH (g:G) WHERE 10 / g.d > 1 RETURN count(g)",
        "MATCH (g:G) WHERE g.d >= 0 AND 10 / g.d > 1 RETURN count(g)",
        "MATCH (g:G) WHERE 10 / g.d > 1 OR g.d = 99 RETURN count(g)",
        "UNWIND [0, 1] AS d WITH d WHERE d IS NOT NULL AND 10 / d > 5 RETURN count(d)",
    ] {
        assert!(try_run(&g, src).is_err(), "`{src}` answered: {:?}", try_run(&g, src));
    }
}
