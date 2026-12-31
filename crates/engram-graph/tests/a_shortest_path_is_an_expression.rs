#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! `shortestPath(..)` and `allShortestPaths(..)` as an expression answer what a `MATCH` of
//! the same path between the same two nodes does: a path or null, and the list of them.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use engram_cypher::stmt::{Clause, Query};
use engram_cypher::{Expr, Value, parse_statement};
use engram_graph::{AccessScope, Graph, Visibility, run_query, with_access, with_cancel};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_query(g, &stmt, BTreeMap::new()).map(|r| r.rows).map_err(|e| format!("{e:?}"))
}

/// `q` answers what `want` does.
#[track_caller]
fn same(g: &Graph, q: &str, want: &str) {
    let want = run(g, want).unwrap_or_else(|e| panic!("`{want}`: {e}"));
    assert_eq!(run(g, q), Ok(want), "`{q}`");
}

/// Eight towns: two ways of two roads from 0 to 3, one of three beside them, a road on to 4,
/// and none to or from 5.
fn towns() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(0, 7) AS i CREATE (:Town {k: i, even: i % 2 = 0})").expect("towns");
    run(
        &g,
        "UNWIND [[0, 1], [1, 3], [0, 2], [2, 3], [0, 6], [6, 7], [7, 3], [3, 4]] AS e \
         MATCH (a:Town {k: e[0]}), (b:Town {k: e[1]}) CREATE (a)-[:ROAD]->(b)",
    )
    .expect("roads");
    g
}

fn ends(a: i64, b: i64) -> String {
    format!("MATCH (a:Town {{k: {a}}}), (b:Town {{k: {b}}})")
}

const ONE: &str = "shortestPath((a)-[:ROAD*]->(b))";
const ALL: &str = "allShortestPaths((a)-[:ROAD*]->(b))";

#[test]
fn it_is_the_path_a_match_finds() {
    let g = towns();
    for (a, b) in [(0, 1), (0, 4), (2, 4), (6, 3)] {
        same(&g, &format!("{} RETURN {ONE} AS p", ends(a, b)), &format!("{} MATCH p = {ONE} RETURN p", ends(a, b)));
    }
    for walk in ["*", "*..5", "*1..2", "*0.."] {
        let one = format!("shortestPath((a)-[:ROAD{walk}]-(b))");
        same(&g, &format!("{} RETURN length({one}) AS n", ends(0, 3)), "RETURN 2 AS n");
        let all = format!("allShortestPaths((a)-[:ROAD{walk}]-(b))");
        same(
            &g,
            &format!("{} UNWIND {all} AS p RETURN [n IN nodes(p) | n.k] AS ks ORDER BY ks", ends(0, 3)),
            "UNWIND [[0, 1, 3], [0, 2, 3]] AS ks RETURN ks",
        );
    }
    same(&g, &format!("{} RETURN length(shortestPath((a)-->(b))) AS n", ends(0, 1)), "RETURN 1 AS n");
    // What an end asks of itself is asked of the row's node.
    for (end, n) in [
        ("b:Town", "3"),
        ("b:Village", "null"),
        ("b {k: 4}", "3"),
        ("b {k: 3}", "null"),
        ("b WHERE b.even", "3"),
        ("b WHERE NOT b.even", "null"),
    ] {
        same(
            &g,
            &format!("{} RETURN length(shortestPath((a)-[:ROAD*]->({end}))) AS n", ends(0, 4)),
            &format!("RETURN {n} AS n"),
        );
    }
}

#[test]
fn no_path_is_null_and_no_paths_are_an_empty_list() {
    let g = towns();
    for (a, b) in [(0, 5), (5, 0), (4, 0)] {
        same(&g, &format!("{} RETURN {ONE} AS p, {ALL} AS ps", ends(a, b)), "RETURN null AS p, [] AS ps");
    }
    same(&g, &format!("{} RETURN shortestPath((a)-[:ROAD*..2]->(b)) AS p", ends(0, 4)), "RETURN null AS p");
    same(
        &g,
        &format!(
            "{} RETURN shortestPath((a)-[:RAIL*]->(b)) AS p, allShortestPaths((a)-[:RAIL*]->(b)) AS ps",
            ends(0, 4)
        ),
        "RETURN null AS p, [] AS ps",
    );
    // An end that is null has no path to it, and no list of them either.
    for q in [
        format!("MATCH (a:Town {{k: 0}}) OPTIONAL MATCH (b:Village) RETURN {ONE} AS p, {ALL} AS ps"),
        format!("MATCH (b:Town {{k: 0}}) OPTIONAL MATCH (a:Village) RETURN {ONE} AS p, {ALL} AS ps"),
    ] {
        assert_eq!(run(&g, &q), Ok(vec![vec![Value::Null, Value::Null]]), "a null end: `{q}`");
    }
}

#[test]
fn it_stands_wherever_an_expression_does() {
    let g = towns();
    let from = "MATCH (a:Town {k: 0}), (b:Town) WHERE b.k > 0";
    let reached = "UNWIND [[1, 1], [2, 1], [3, 2], [4, 3], [5, null], [6, 1], [7, 2]] AS r";
    same(
        &g,
        &format!("{from} RETURN b.k AS k, length({ONE}) AS n ORDER BY k"),
        &format!("{reached} RETURN r[0] AS k, r[1] AS n"),
    );
    same(
        &g,
        &format!("{from} WITH b, {ONE} AS p WHERE p IS NOT NULL RETURN b.k AS k ORDER BY k"),
        "UNWIND [1, 2, 3, 4, 6, 7] AS k RETURN k",
    );
    same(&g, &format!("{from} AND length({ONE}) = 2 RETURN b.k AS k ORDER BY k"), "UNWIND [3, 7] AS k RETURN k");
    same(&g, &format!("{from} AND {ONE} IS NULL RETURN b.k AS k"), "RETURN 5 AS k");
    same(&g, &format!("{from} RETURN b.k AS k ORDER BY length({ONE}) DESC, k LIMIT 2"), "UNWIND [5, 4] AS k RETURN k");
    // A grouping key that is ordered by as it was written.
    same(
        &g,
        &format!("{from} RETURN length({ONE}) AS n, count(*) AS c ORDER BY length({ONE})"),
        "UNWIND [[1, 3], [2, 2], [3, 1], [null, 1]] AS r RETURN r[0] AS n, r[1] AS c",
    );
    same(
        &g,
        &format!("{from} RETURN size({ALL}) AS ways, count(*) AS n ORDER BY ways"),
        "UNWIND [[0, 1], [1, 4], [2, 2]] AS r RETURN r[0] AS ways, r[1] AS n",
    );
    same(
        &g,
        &format!(
            "{} RETURN CASE WHEN a.k = 0 THEN length({ONE}) ELSE -1 END AS n, [length({ONE}), size({ALL})] AS l",
            ends(0, 3)
        ),
        "RETURN 2 AS n, [2, 2] AS l",
    );
    same(
        &g,
        "MATCH (a:Town {k: 0}), (b:Town) WITH a, b ORDER BY b.k WITH a, collect(b) AS bs \
         RETURN [x IN bs WHERE x.k > 2 | length(shortestPath((a)-[:ROAD*]->(x)))] AS ns",
        "RETURN [2, 3, null, 1, 2] AS ns",
    );
    same(&g, &format!("{} CALL (a, b) {{ RETURN length({ONE}) AS n }} RETURN n", ends(0, 4)), "RETURN 3 AS n");
    same(&g, &format!("{} SET b.far = length({ONE}) RETURN b.far AS n", ends(0, 4)), "RETURN 3 AS n");
    // Its column is named by its text.
    let stmt = parse_statement(&format!("{} RETURN {ONE}", ends(0, 4))).expect("a statement");
    assert_eq!(run_query(&g, &stmt, BTreeMap::new()).expect("answered").columns, [ONE]);
}

/// An end nothing binds is refused by its name, where a pattern would look for it.
#[test]
fn an_unbound_end_is_refused_by_its_name() {
    let g = towns();
    for q in [
        "MATCH (a:Town {k: 0}) RETURN shortestPath((a)-[:ROAD*]->(nowhere)) AS p",
        "MATCH (b:Town {k: 4}) RETURN allShortestPaths((nowhere)-[:ROAD*]->(b)) AS p",
        "MATCH (a:Town {k: 0}) WHERE shortestPath((a)-[:ROAD*]->(nowhere)) IS NULL RETURN a.k AS k",
        "MATCH (a:Town {k: 0}) WITH a, shortestPath((a)-[:ROAD*]->(nowhere)) AS p RETURN p",
        "MATCH (a:Town {k: 0}), (nowhere:Town {k: 1}) WITH a RETURN shortestPath((a)-[:ROAD*]->(nowhere)) AS p",
    ] {
        let said = run(&g, q).expect_err(q);
        assert!(said.contains("nowhere"), "`{q}`: {said}");
    }
    // And where a pass took the test of its ends away, the search refuses it.
    let mut stmt = parse_statement("MATCH (a:Town {k: 0}) RETURN shortestPath((a)-[:ROAD*]->(nowhere)) AS p")
        .expect("a statement");
    let Query::Single(q) = &mut stmt else { panic!("one query") };
    let Some(Clause::Return { proj }) = q.clauses.last_mut() else { panic!("a RETURN") };
    let Expr::Case { otherwise: Some(search), .. } = proj.items[0].expr.clone() else { panic!("a test and a search") };
    proj.items[0].expr = *search;
    let said = run_query(&g, &stmt, BTreeMap::new()).map(|r| r.rows).map_err(|e| format!("{e:?}"));
    assert!(said.as_ref().is_err_and(|e| e.contains("nowhere")), "a search with no end was made: {said:?}");
}

/// An end is a node, and the two are two: anything else is refused before a search is made.
#[test]
fn an_end_is_a_node_and_not_the_other_end() {
    let g = towns();
    for (q, says) in [
        ("MATCH (a:Town {k: 0}) WITH a, 5 AS b RETURN shortestPath((a)-[:ROAD*]->(b)) AS p", "integer"),
        ("MATCH (b:Town {k: 0}) WITH b, 'x' AS a RETURN allShortestPaths((a)-[:ROAD*]->(b)) AS p", "string"),
        ("MATCH (a:Town {k: 0})-[b:ROAD]->() RETURN shortestPath((a)-[:ROAD*]->(b)) AS p", "relationship"),
    ] {
        let said = run(&g, q);
        assert!(
            said.as_ref().is_err_and(|e| e.contains(says) && e.contains("must be a node")),
            "an end that is no node was searched for: `{q}`: {said:?}"
        );
    }
    for path in [ONE, ALL, "shortestPath((a)-[:ROAD]-(b))", "shortestPath((a)-[:ROAD*1..3]-(b))"] {
        let q = format!("{} RETURN {path} AS p", ends(3, 3));
        let said = run(&g, &q);
        assert!(
            said.as_ref().is_err_and(|e| e.contains("are the same node")),
            "a way from a node to itself was searched for: `{q}`: {said:?}"
        );
    }
}

/// A session that may not see all is refused it, as it is refused the path of a MATCH: the
/// shortest path over hidden nodes is not the shortest it may see.
#[test]
fn a_session_that_sees_part_is_refused_it() {
    let g = towns();
    let hides = |labels: &[&str], types: &[&str]| {
        let all_but = |xs: &[&str]| Visibility { only: None, hidden: xs.iter().map(|x| x.to_string()).collect() };
        Arc::new(AccessScope { labels: all_but(labels), types: all_but(types), denied_props: BTreeSet::new() })
    };
    for scope in [hides(&["Secret"], &[]), hides(&[], &["HIDDEN"])] {
        for q in [
            format!("{} RETURN {ONE} AS p", ends(0, 4)),
            format!("{} RETURN size({ALL}) AS n", ends(0, 4)),
            format!("{} WHERE {ONE} IS NOT NULL RETURN 1 AS x", ends(0, 4)),
            format!("{} RETURN [x IN [1] | length({ONE})] AS l", ends(0, 4)),
            format!("{} MATCH p = {ONE} RETURN p", ends(0, 4)),
        ] {
            let said = with_access(Some(Arc::clone(&scope)), || run(&g, &q));
            assert!(
                said.as_ref().is_err_and(|e| e.contains("a shortest path is refused")),
                "a session that sees part was answered: `{q}`: {said:?}"
            );
        }
    }
}

/// Asked for the same ends again and again it is still searched between two nodes: the form
/// that answers a comprehension once for every value of an end would leave the end open.
#[test]
fn many_rows_do_not_leave_an_end_open() {
    let g = towns();
    let q = format!(
        "MATCH (a:Town {{k: 0}}), (b:Town) WHERE b.k IN [1, 3, 4] UNWIND range(1, 12) AS again RETURN b.k AS k, length({ONE}) AS n"
    );
    let stmt = parse_statement(&q).expect("a statement");
    let (rows, fired) = engram_observe::with_counters(|| run_query(&g, &stmt, BTreeMap::new()).expect("answered").rows);
    assert_eq!(rows.len(), 36);
    for r in &rows {
        let want = match r[0] {
            Value::Int(1) => 1,
            Value::Int(3) => 2,
            _ => 3,
        };
        assert_eq!(r[1], Value::Int(want), "{r:?}");
    }
    assert_eq!(
        fired.get("interp.comprehension evaluated once for every correlated value"),
        None,
        "a shortest path was searched with an end left open"
    );
}

/// Twelve nodes each joined to each, among which there are more ways than can be walked, and
/// one that nothing is joined to.
fn knots() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(1, 12) AS i CREATE (:Knot {k: i})").expect("knots");
    run(&g, "MATCH (a:Knot), (b:Knot) WHERE a.k < b.k CREATE (a)-[:TIED]->(b)").expect("ties");
    run(&g, "CREATE (:Loose {k: 0})").expect("a loose end");
    g
}

/// [`run`], stopped after twenty seconds.
fn run_for_a_while(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let stop = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));
    let (flag, over) = (Arc::clone(&stop), Arc::clone(&done));
    let timer = std::thread::spawn(move || {
        for _ in 0..200 {
            if over.load(Relaxed) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        flag.store(true, Relaxed);
    });
    let said = with_cancel(Some(stop), || run(g, q));
    done.store(true, Relaxed);
    timer.join().expect("the timer");
    said
}

/// Where the first search finds no path, the walk that gathers all of them is not begun.
#[test]
fn no_way_to_an_end_is_known_from_one_search() {
    let g = knots();
    let q = "MATCH (a:Knot {k: 1}), (b:Loose) RETURN allShortestPaths((a)-[:TIED*]-(b)) AS ps";
    let said = run_for_a_while(&g, q);
    assert_eq!(said, Ok(vec![vec![Value::List(Vec::new().into())]]), "every way was walked to an end none leads to");
}

/// Where a path may have no relationship, a node's own is the shortest to itself, and no other
/// is walked: of an expression and of a MATCH alike.
#[test]
fn a_node_is_its_own_path_of_no_step() {
    let g = knots();
    let ends = "MATCH (a:Knot {k: 1}), (b:Knot {k: 1})";
    for (q, want) in [
        (format!("{ends} RETURN length(shortestPath((a)-[:TIED*0..]-(b))) AS n"), 0),
        (format!("{ends} RETURN size(allShortestPaths((a)-[:TIED*0..]-(b))) AS n"), 1),
        (format!("{ends} MATCH p = shortestPath((a)-[:TIED*0..]-(b)) RETURN length(p) AS n"), 0),
    ] {
        assert_eq!(run_for_a_while(&g, &q), Ok(vec![vec![Value::Int(want)]]), "every way back was walked: `{q}`");
    }
}
