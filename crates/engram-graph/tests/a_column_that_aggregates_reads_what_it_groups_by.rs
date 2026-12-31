//! What stands beside an aggregate in one column has to be a column of its own, as in Neo4j: the rows are then grouped by
//! it, and the column has one value. A statement that breaks the rule is refused whatever the graph holds.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_query(g, &stmt, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn graphs() -> [(&'static str, Graph); 2] {
    let new = || Graph::new(Store::new(), Realm(1), Namespace(1));
    let full = new();
    run(&full, "CREATE (:P {a: 1, b: 2}), (:P {a: 1, b: 3}), (:P {a: 2, b: 4})").expect("seed");
    [("with nodes", full), ("empty", new())]
}

#[test]
fn what_is_no_column_is_refused_whatever_the_graph_holds() {
    for (how, g) in graphs() {
        for q in [
            "MATCH (n:P) RETURN n.a + count(*) AS x",
            "MATCH (n:P) RETURN n.a AS a, n.a + n.b + count(*) AS x",
            "MATCH (n:P) RETURN n.b AS b, toString(n.a) + count(*) AS x",
            "MATCH (n:P) WITH n.a + count(*) AS x RETURN x",
            "MATCH (n:P) RETURN [n.a, count(*)] AS x",
            "MATCH (n:P) RETURN {a: n.a, c: count(*)} AS x",
            "MATCH (n:P) RETURN CASE WHEN n.a > 1 THEN count(*) ELSE 0 END AS x",
            "MATCH (n:P) RETURN [y IN collect(n.b) WHERE y > n.a | y] AS x",
            "UNWIND [1, 2] AS i RETURN count(*) + i AS x",
            // In a CALL's body: rows of its own, in each form of it.
            "CALL { MATCH (n:P) RETURN n.a + count(*) AS x } RETURN x",
            "CALL { MATCH (n:P) RETURN n.a + n.b + count(*) AS x } RETURN x",
            "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) RETURN n.a + i + count(*) AS x } RETURN i, x",
            "CALL { RETURN 1 AS x UNION ALL MATCH (n:P) RETURN n.a + count(*) AS x } RETURN x",
            "CALL { CALL { MATCH (n:P) RETURN n.a + count(*) AS y } RETURN y AS x } RETURN x",
            "CALL { MATCH (n:P) WITH n.a + count(*) AS c CREATE (:Q {c: c}) }",
            "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) WITH n.a + count(*) AS c CREATE (:Q {c: c}) } IN TRANSACTIONS",
            // In a subquery expression's, wherever the expression stands.
            "RETURN COLLECT { MATCH (n:P) RETURN n.a + count(*) } AS x",
            "RETURN COUNT { MATCH (n:P) RETURN n.a + count(*) AS c } AS x",
            "UNWIND [1, 2] AS i WITH i WHERE EXISTS { MATCH (n:P) RETURN n.a + count(*) AS c } RETURN i",
            "RETURN [y IN [1] | size(COLLECT { MATCH (n:P) RETURN n.a + count(*) })] AS x",
            // A name from around that the body makes anew is the body's own.
            "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) WITH n, n.a AS i RETURN count(n) + i AS x } RETURN x",
            "UNWIND [1, 2] AS i CALL { WITH i MATCH (n:P) WITH n, n.a AS i RETURN count(n) + i AS x } RETURN x",
            "UNWIND [1, 2] AS i CALL { WITH i WITH i + 1 AS i MATCH (n:P) RETURN count(n) + i AS x } RETURN x",
            "UNWIND [1, 2] AS i CALL { WITH i MATCH (n:P) WITH n UNWIND [1, 2] AS i RETURN count(n) + i AS x } RETURN x",
        ] {
            let e = run(&g, q).expect_err(q);
            assert!(e.contains("AmbiguousAggregationExpression"), "{how}: `{q}`: {e}");
        }
    }
}

#[test]
fn what_is_a_column_or_reads_nothing_is_answered() {
    for (how, g) in graphs() {
        for q in [
            "MATCH (n:P) RETURN n.a AS a, n.a + count(*) AS x",
            "MATCH (n:P) RETURN n, n.a + count(*) AS x",
            "MATCH (n:P) WITH n.a AS a, n.b AS b RETURN a, a + sum(b) AS x",
            "MATCH (n:P) RETURN *, n.a + count(*) AS x",
            "MATCH (n:P) RETURN [y IN collect(n.b) WHERE y > 2 | y + 1] AS x",
            "MATCH (n:P) RETURN reduce(s = 0, y IN collect(n.b) | s + y) AS x",
            "MATCH (n:P) RETURN sum(n.a + n.b) / 2 AS x",
            "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) WITH count(n) AS c RETURN c AS x } RETURN i, x",
            "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) WITH count(n) AS c RETURN c + i AS x } RETURN i, x",
            "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) RETURN sum(n.a * i) + 1 AS x } RETURN i, x",
            "UNWIND [1, 2] AS i RETURN COLLECT { MATCH (n:P) WHERE n.a = i RETURN count(n) + 1 } AS x",
            "UNWIND [1, 2] AS i RETURN i, COUNT { MATCH (n:P) WHERE n.a = i } + i AS x",
        ] {
            assert!(run(&g, q).is_ok(), "{how}: `{q}`: {:?}", run(&g, q));
        }
        // A parameter and a literal are the same for every row.
        let stmt = parse_statement("MATCH (n:P) RETURN count(*) + $p + 1 - 1 AS x").expect("parses");
        let nodes = run(&g, "MATCH (n:P) RETURN count(*) AS x").expect("counted");
        let given = BTreeMap::from([("p".to_string(), Value::Int(0))]);
        assert_eq!(run_query(&g, &stmt, given).expect("a parameter beside an aggregate").rows, nodes, "{how}");
    }
}

/// WHAT A BODY HAS FROM AROUND IS ONE VALUE for all its rows, and is there where it finds none: the count and the row's
/// own number, for each row around. Neo4j refuses these.
#[test]
fn a_name_from_around_a_body_is_one_value() {
    let int = Value::Int;
    for (how, g) in graphs() {
        run(&g, "CREATE (:H {i: 1}), (:H {i: 2})").expect("seed");
        let c = if how == "empty" { 0 } else { 3 };
        for q in [
            "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) RETURN count(n) + i AS x } RETURN i, x",
            "UNWIND [1, 2] AS i CALL (*) { MATCH (n:P) RETURN count(n) + i AS x } RETURN i, x",
            "UNWIND [1, 2] AS i CALL { WITH i MATCH (n:P) RETURN count(n) + i AS x } RETURN i, x",
            // Handed on by a WITH, under its name and another.
            "UNWIND [1, 2] AS i CALL { WITH i MATCH (n:P) WITH i, n RETURN count(n) + i AS x } RETURN i, x",
            "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) WITH n, i AS k RETURN count(n) + k AS x } RETURN i, x",
            "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) WITH * RETURN count(n) + i AS x } RETURN i, x",
            // In a WITH of the body, an arm, a body in a body, a compound, a list.
            "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) WITH count(n) + i AS c RETURN c AS x } RETURN i, x",
            "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) RETURN count(n) + i AS x UNION MATCH (n:P) RETURN i + count(n) AS x } \
             RETURN i, x",
            "UNWIND [1, 2] AS i CALL (i) { CALL (i) { MATCH (n:P) RETURN count(n) + i AS y } RETURN y AS x } RETURN i, x",
            "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) RETURN i * 2 + count(n) - i AS x } RETURN i, x",
            "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) RETURN [i, count(n)][1] + i AS x } RETURN i, x",
            // A map's entry, a node's property, and the node itself.
            "UNWIND [{x: 1}, {x: 2}] AS m CALL (m) { MATCH (n:P) RETURN count(n) + m.x AS x } RETURN m.x AS i, x",
            "MATCH (h:H) CALL (h) { MATCH (n:P) RETURN count(n) + h.i AS x } RETURN h.i AS i, x ORDER BY i",
            "MATCH (h:H) CALL (h) { MATCH (n:P) RETURN {h: h, c: count(n)} AS m } RETURN h.i AS i, m.c + m.h.i AS x ORDER BY i",
            // In a body that writes.
            "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) WITH count(n) + i AS c CREATE (q:Q {c: c}) RETURN q.c AS x } RETURN i, x",
            // Read from outside in a subquery expression.
            "UNWIND [1, 2] AS i RETURN i, COLLECT { MATCH (n:P) RETURN count(n) + i }[0] AS x",
            "UNWIND [1, 2] AS i RETURN i, [y IN [i] | COLLECT { MATCH (n:P) RETURN count(n) + y }[0]][0] AS x",
        ] {
            let want = vec![vec![int(1), int(c + 1)], vec![int(2), int(c + 2)]];
            assert_eq!(run(&g, q), Ok(want), "a name from around, {how}: `{q}`");
        }
        // An aggregate alone is one row, whatever it counts.
        for (q, want) in [
            (
                "UNWIND [1, 2] AS i RETURN i, COUNT { MATCH (n:P) RETURN count(n) + i AS c } AS x",
                vec![vec![int(1), int(1)], vec![int(2), int(1)]],
            ),
            (
                "UNWIND [1, 2] AS i WITH i WHERE EXISTS { MATCH (n:P) RETURN count(n) + i AS c } RETURN i",
                vec![vec![int(1)], vec![int(2)]],
            ),
        ] {
            assert_eq!(run(&g, q), Ok(want), "a name from around, {how}: `{q}`");
        }
    }
}

/// A body in a body has what it has itself, over no row too, and never what the one around it has under the same name.
#[test]
fn a_body_in_a_body_stands_on_its_own_names() {
    let int = Value::Int;
    for (how, g) in graphs() {
        let c = if how == "empty" { 0 } else { 3 };
        // `10 AS j` is a column to group by: where there is no row, there is no group either.
        let grouped = vec![vec![int(1), int(c + 11)], vec![int(2), int(c + 12)]];
        // The inner one's `i` is 10, and the outer one's its own again behind it.
        for (q, want) in [
            (
                "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) WITH count(n) + i AS c, 10 AS j \
                 CALL { WITH j WITH j AS i MATCH (z:Nobody) RETURN count(z) + i AS y } RETURN c + y AS x } RETURN i, x",
                if how == "empty" { Vec::new() } else { grouped },
            ),
            (
                "UNWIND [1, 2] AS i CALL (i) { WITH i, 10 AS j \
                 CALL { WITH j WITH j AS i MATCH (z:Nobody) RETURN count(z) + i AS y } \
                 WITH i, y MATCH (z:Nobody) RETURN count(z) + i AS x } RETURN i, x",
                vec![vec![int(1), int(1)], vec![int(2), int(2)]],
            ),
        ] {
            assert_eq!(run(&g, q), Ok(want), "a body in a body, {how}: `{q}`");
        }
    }
    // This inner one takes nothing from around, and its own `i` has no row to be read from: whatever it is told, it is
    // not how many hold the outer one's 1 and 2.
    let [(_, g), _] = graphs();
    let q = "UNWIND [1, 2] AS i CALL (i) { MATCH (n:P) WITH count(n) + i AS c \
             CALL { MATCH (z:Nobody) WITH z, z.a AS i \
                    RETURN CASE count(z) WHEN 0 THEN COUNT { MATCH (p:P) WHERE p.a = i } END AS y } \
             RETURN y AS x } RETURN i, x";
    let outer = vec![vec![int(1), int(2)], vec![int(2), int(1)]];
    assert_ne!(run(&g, q), Ok(outer), "an inner body stands on what the body around has: `{q}`");
}
