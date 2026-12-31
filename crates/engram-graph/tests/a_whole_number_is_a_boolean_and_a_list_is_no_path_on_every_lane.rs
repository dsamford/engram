//! Two of Neo4j's answers, on every lane that gives one: `toBoolean()` of a whole
//! number, and `length()`, `nodes()` and `relationships()`, which take a path and
//! nothing else.
//!
//! The second could refuse a path where a road binds one as a list. So every road
//! that finds a path is asked for the three of it here: hops, repeated hops, the
//! shortest of them, patterns that repeat a part, a comprehension, a path a CREATE
//! or a MERGE makes, one carried through a WITH, a list, a sort and a CALL, and one
//! of a session that sees only some labels, whose statement asks `nodes()` of its
//! own accord.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::{EvalError, Value, parse_any};
use engram_graph::{AccessScope, Graph, RunError, Visibility, run_stmt, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    let params = BTreeMap::from([
        ("nought".to_string(), Value::Int(0)),
        ("two".to_string(), Value::Int(2)),
        ("list".to_string(), Value::List(vec![Value::Int(1), Value::Int(2)].into())),
    ]);
    run_stmt(g, &stmt, params).map(|r| r.rows)
}

fn ok(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run(g, q).unwrap_or_else(|e| panic!("`{q}`: {e}"))
}

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

/// Asked twice, so that the second finds the columns the first had made.
fn warm(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    ok(g, q);
    ok(g, q)
}

#[test]
fn a_whole_number_is_a_boolean_on_every_lane() {
    let g = graph();
    // From 0 to 2 in turn, over more members than a walk alone is taken for.
    ok(&g, "UNWIND range(0, 2999) AS i CREATE (:Crate {number: i, turn: i % 3})");
    let (yes, no, null) = (Value::Bool(true), Value::Bool(false), Value::Null);
    for columnar in [true, false] {
        g.set_columnar_scans(columnar);
        // Written out, given, and out of a row.
        assert_eq!(
            ok(&g, "RETURN toBoolean(0) AS a, toBoolean(1) AS b, toBoolean(2) AS c, toBoolean(-1) AS d"),
            [[no.clone(), yes.clone(), yes.clone(), yes.clone()]],
            "written out"
        );
        assert_eq!(
            ok(&g, "RETURN toBoolean($nought) AS a, toBooleanOrNull($two) AS b, toBooleanOrNull(1.0) AS c"),
            [[no.clone(), yes.clone(), null.clone()]],
            "given"
        );
        assert_eq!(
            ok(&g, "RETURN toBooleanList([1, 0, 2, 1.0, 'true']) AS l"),
            [[Value::List(vec![yes.clone(), no.clone(), yes.clone(), null.clone(), yes.clone()].into())]],
            "in a list"
        );
        for q in [
            "MATCH (n:Crate) WHERE toBoolean(n.turn) RETURN count(n) AS n",
            "MATCH (n:Crate) WHERE toBooleanOrNull(n.turn) RETURN count(n) AS n",
            "MATCH (n:Crate) WITH toBoolean(n.turn) AS b WHERE b RETURN count(b) AS n",
            "MATCH (n:Crate) WHERE toBooleanList([n.turn])[0] RETURN count(n) AS n",
        ] {
            assert_eq!(warm(&g, q), [[Value::Int(2_000)]], "columnar {columnar}: `{q}`");
        }
        assert_eq!(
            warm(&g, "MATCH (n:Crate) RETURN toBoolean(n.turn) AS b, count(*) AS n ORDER BY n"),
            [[no.clone(), Value::Int(1_000)], [yes.clone(), Value::Int(2_000)]],
            "columnar {columnar}: as what the rows are gathered by"
        );
        for q in ["RETURN toBoolean(1.0) AS b", "MATCH (n:Crate) RETURN toBoolean(n.turn * 1.0) AS b"] {
            assert!(
                matches!(run(&g, q), Err(RunError::Eval(EvalError::Type { .. }))),
                "columnar {columnar}: a float is taken: `{q}`"
            );
        }
    }
}

/// Four crates in a row, a, b, c, d, and one more relationship from a to c.
fn row_of_crates() -> Graph {
    let g = graph();
    ok(
        &g,
        "CREATE (a:Crate {name: 'a'})-[:UNDER]->(b:Crate {name: 'b'})-[:UNDER]->(c:Crate {name: 'c'})-[:UNDER]->\
         (d:Crate {name: 'd'}), (a)-[:BESIDE]->(c), (:Hidden {name: 'x'})-[:UNDER]->(a)",
    );
    g
}

/// Each binds one path `p` of so many relationships.
const PATHS: [(&str, i64); 15] = [
    ("MATCH p = (:Crate {name: 'a'})-[:UNDER]->(:Crate)", 1),
    ("MATCH p = (:Crate {name: 'd'})", 0),
    ("MATCH p = (:Crate {name: 'a'})-[:UNDER*2]->(:Crate)", 2),
    ("MATCH p = (:Crate {name: 'a'})-[r:UNDER*1..]->(:Crate {name: 'd'})", 3),
    ("MATCH p = (:Crate {name: 'd'})-[:UNDER*3]-(:Crate {name: 'a'})", 3),
    ("MATCH p = shortestPath((:Crate {name: 'a'})-[:UNDER|BESIDE*]->(:Crate {name: 'd'}))", 2),
    ("MATCH p = allShortestPaths((:Crate {name: 'a'})-[:UNDER*]->(:Crate {name: 'c'}))", 2),
    ("MATCH (a:Crate {name: 'a'}), (d:Crate {name: 'd'}) WITH shortestPath((a)-[:UNDER*]->(d)) AS p", 3),
    ("MATCH p = (:Crate {name: 'a'})-[:UNDER]->{2}(:Crate)", 2),
    ("MATCH p = (:Crate {name: 'a'}) ((x)-[:UNDER]->(y)){1,3} (:Crate {name: 'd'})", 3),
    ("MATCH p = SHORTEST 1 (:Crate {name: 'a'})-[:UNDER]->+(:Crate {name: 'c'})", 2),
    ("MATCH (a:Crate {name: 'a'}) UNWIND [q = (a)-[:UNDER*2]->(:Crate) | q] AS p", 2),
    ("MATCH q = (:Crate {name: 'a'})-[:UNDER]->(:Crate) WITH collect(q) AS qs UNWIND qs AS p", 1),
    ("MATCH q = (:Crate {name: 'a'})-[:UNDER*2]->(:Crate) WITH DISTINCT q ORDER BY length(q) LIMIT 5 WITH q AS p", 2),
    ("CALL { MATCH q = (:Crate {name: 'a'})-[:UNDER*3]->(:Crate) RETURN q } WITH q AS p", 3),
];

const ASKED: &str = " RETURN length(p) AS l, size(nodes(p)) AS n, size(relationships(p)) AS r";

#[test]
fn a_path_is_one_whatever_road_found_it() {
    let g = row_of_crates();
    let of = |hops: i64| [[Value::Int(hops), Value::Int(hops + 1), Value::Int(hops)]];
    for columnar in [true, false] {
        g.set_columnar_scans(columnar);
        for (find, hops) in PATHS {
            // All three, and each alone: a path read for its length is walked without its nodes.
            assert_eq!(warm(&g, &format!("{find}{ASKED}")), of(hops), "columnar {columnar}: `{find}`");
            for (asked, want) in [("length(p)", hops), ("size(nodes(p))", hops + 1), ("size(relationships(p))", hops)] {
                let q = format!("{find} RETURN {asked} AS v");
                assert_eq!(warm(&g, &q), [[Value::Int(want)]], "columnar {columnar}: `{q}`");
            }
        }
        // None at all is null for each.
        assert_eq!(
            ok(
                &g,
                "OPTIONAL MATCH p = (:Crate {name: 'd'})-[:UNDER]->() RETURN length(p) AS l, nodes(p) AS n, relationships(p) AS r"
            ),
            [[Value::Null, Value::Null, Value::Null]]
        );
    }
    // One a write makes.
    for (make, hops) in [
        ("CREATE p = (:Shelf {at: 1})-[:HOLDS]->(:Shelf {at: 2})", 1),
        ("MERGE p = (:Shelf {at: 3})-[:HOLDS]->(:Shelf {at: 4})", 1),
        // And finds.
        ("MERGE p = (:Shelf {at: 3})-[:HOLDS]->(:Shelf {at: 4})", 1),
    ] {
        assert_eq!(ok(&g, &format!("{make}{ASKED}")), of(hops), "`{make}`");
    }
}

/// A session that may not see a label: its repeated hops are held to what it sees by
/// a question to `nodes()` of the path, which its statement never wrote.
#[test]
fn a_session_that_sees_some_labels_walks_its_paths() {
    let g = row_of_crates();
    let scope = Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: BTreeSet::from(["Hidden".to_string()]) },
        ..AccessScope::default()
    });
    for (q, want) in [
        ("MATCH p = (:Crate {name: 'a'})-[:UNDER*1..3]->(e) RETURN count(p) AS n", 3),
        ("MATCH (:Crate {name: 'a'})-[:UNDER*1..3]->(e) RETURN count(e) AS n", 3),
        ("MATCH p = (:Crate {name: 'b'})-[:UNDER*1..3]-(e) RETURN count(p) AS n", 3),
    ] {
        let rows = with_access(Some(Arc::clone(&scope)), || run(&g, q)).unwrap_or_else(|e| panic!("`{q}`: {e}"));
        assert_eq!(rows, [[Value::Int(want)]], "`{q}`");
    }
}

#[test]
fn a_list_is_no_path_on_any_lane() {
    let g = row_of_crates();
    for columnar in [true, false] {
        g.set_columnar_scans(columnar);
        for name in ["length", "nodes", "relationships"] {
            for (what, q) in [
                ("a list written out", format!("RETURN {name}([1, 2]) AS v")),
                ("a list given", format!("RETURN {name}($list) AS v")),
                ("an empty list", format!("RETURN {name}([]) AS v")),
                ("a list a row holds", format!("MATCH (n:Crate) RETURN {name}([n.name]) AS v")),
                ("a hop's relationships", format!("MATCH (:Crate {{name: 'a'}})-[r:UNDER*2]->() RETURN {name}(r) AS v")),
                ("a path's nodes", format!("MATCH p = (:Crate {{name: 'a'}})-[:UNDER]->() RETURN {name}(nodes(p)) AS v")),
            ] {
                let got = run(&g, &q);
                assert!(
                    matches!(got, Err(RunError::Eval(EvalError::Type { .. }))),
                    "{name}() of {what}, columnar {columnar}: `{q}`: {got:?}"
                );
            }
        }
    }
}
