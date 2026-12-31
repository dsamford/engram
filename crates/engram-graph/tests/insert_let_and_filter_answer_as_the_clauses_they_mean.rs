//! `INSERT`, `LET` and `FILTER` answer as the `CREATE` and the `WITH` they are
//! read as.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

#[track_caller]
fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_query(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("`{q}`: {e:?}")).rows
}

/// Three crates, of which two stand on a pallet.
fn yard() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(
        &g,
        "INSERT (a:Crate&Heavy {k: 1, w: 90})-[:ON {row: 1}]->(p:Pallet {k: 9}), \
         (:Crate {k: 2, w: 10})-[:ON {row: 2}]->(p), (:Crate {k: 3, w: 40})",
    );
    g
}

#[test]
fn insert_makes_what_create_makes() {
    let g = yard();
    let ints = |rows: &[[i64; 2]]| rows.iter().map(|r| r.iter().map(|&n| Value::Int(n)).collect()).collect::<Vec<Vec<_>>>();
    assert_eq!(run(&g, "MATCH (c:Crate:Heavy) RETURN c.k, c.w"), ints(&[[1, 90]]), "the labels INSERT gave");
    assert_eq!(
        run(&g, "MATCH (c:Crate)-[r:ON]->(:Pallet {k: 9}) RETURN c.k, r.row ORDER BY c.k"),
        ints(&[[1, 1], [2, 2]]),
        "the relationships INSERT made"
    );
}

#[test]
fn let_and_filter_answer_as_a_with_does() {
    let g = yard();
    for (written, meant) in [
        (
            "MATCH (c:Crate) LET heavy = c.w > 30 FILTER heavy RETURN c.k ORDER BY c.k",
            "MATCH (c:Crate) WITH c, c.w > 30 AS heavy WHERE heavy RETURN c.k ORDER BY c.k",
        ),
        (
            "MATCH (c:Crate) FILTER c.w > 30 RETURN c.k ORDER BY c.k",
            "MATCH (c:Crate) WHERE c.w > 30 RETURN c.k ORDER BY c.k",
        ),
        ("LET x = 1 LET y = x + 1 RETURN x, y", "WITH 1 AS x WITH x, x + 1 AS y RETURN x, y"),
        ("FILTER true RETURN 1 AS x", "RETURN 1 AS x"),
        ("FILTER null RETURN 1 AS x", "UNWIND [] AS x RETURN x"),
        (
            "MATCH (c:Crate) CALL { LET one = 1 RETURN one } RETURN c.k, one ORDER BY c.k",
            "MATCH (c:Crate) RETURN c.k, 1 AS one ORDER BY c.k",
        ),
        (
            "MATCH (c:Crate) CALL (c) { LET w = c.w * 2 RETURN w } RETURN c.k, w ORDER BY c.k",
            "MATCH (c:Crate) RETURN c.k, c.w * 2 AS w ORDER BY c.k",
        ),
        (
            "MATCH (c:Crate) WHERE EXISTS { MATCH (c)-[r:ON]->() LET row = r.row FILTER row > 1 RETURN row } RETURN c.k",
            "MATCH (c:Crate)-[r:ON]->() WHERE r.row > 1 RETURN c.k",
        ),
        (
            "MATCH (c:Crate) LET n = c.w RETURN count(*) AS c, sum(n) AS s",
            "MATCH (c:Crate) RETURN count(*) AS c, sum(c.w) AS s",
        ),
    ] {
        assert_eq!(run(&g, written), run(&g, meant), "`{written}` does not answer as `{meant}`");
    }
}

/// A row an OPTIONAL MATCH filled with nulls is a row, and a FILTER takes it.
#[test]
fn a_filter_after_an_optional_match_takes_the_row_of_nulls() {
    let g = yard();
    assert_eq!(
        run(&g, "MATCH (c:Crate) OPTIONAL MATCH (c)-[r:ON]->() FILTER r.row = 2 RETURN c.k"),
        vec![vec![Value::Int(2)]],
        "the rows a FILTER left after an OPTIONAL MATCH"
    );
}

/// The shortest way from the first dock to the third is closed, and a longer
/// one is open. A FILTER judges the shortest, and no other is looked for.
#[test]
fn a_filter_after_a_shortest_path_judges_the_shortest() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(
        &g,
        "INSERT (a:Dock {k: 1})-[:WAY {open: true}]->(:Dock {k: 2})-[:WAY {open: true}]->(c:Dock {k: 3}), \
         (a)-[:WAY {open: false}]->(c)",
    );
    let shortest = "MATCH (a:Dock {k: 1}), (c:Dock {k: 3}) MATCH p = shortestPath((a)-[r:WAY*]->(c))";
    assert_eq!(run(&g, &format!("{shortest} RETURN length(p)")), vec![vec![Value::Int(1)]], "the shortest way");
    let open = run(&g, &format!("{shortest} FILTER all(x IN r WHERE x.open) RETURN length(p)"));
    assert!(open.is_empty(), "a FILTER looked for another path than the shortest: {open:?}");
}
