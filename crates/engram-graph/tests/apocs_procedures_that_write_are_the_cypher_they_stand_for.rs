//! `apoc.create.node`, `apoc.create.relationship`, `apoc.create.addLabels`, `apoc.merge.node` and
//! `apoc.merge.relationship`: each leaves the graph the Cypher it stands for leaves, and is held to what that is.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Params = BTreeMap<String, Value>;

fn with(g: &Graph, q: &str, params: Params) -> Result<Vec<Vec<Value>>, String> {
    let stmt = parse_statement(q).map_err(|e| format!("parse: {e}"))?;
    let (txn, r) = g.with_autocommit_txn(g.open_txn(), || run_query(g, &stmt, params));
    match r {
        Ok(r) => g.commit_owned(txn).map(|()| r.rows).map_err(|e| e.to_string()),
        Err(e) => {
            g.rollback_owned(txn);
            Err(e.to_string())
        }
    }
}

fn ok(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    with(g, q, params()).unwrap_or_else(|e| panic!("`{q}`: {e}"))
}

fn text(s: &str) -> Value {
    Value::Str(s.into())
}

fn params() -> Params {
    BTreeMap::from([
        ("labels".to_string(), Value::List(vec![text("Person"), text("Admin")].into())),
        ("props".to_string(), Value::Map(BTreeMap::from([("name".to_string(), text("Ada")), ("age".to_string(), Value::Int(36))]))),
        ("type".to_string(), text("KNOWS")),
    ])
}

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ok(&g, "CREATE (:Person {id: 1, name: 'a'})-[:KNOWS {since: 1}]->(:Person {id: 2, name: 'b'})");
    g
}

/// Every node and every relationship, as values.
fn all(g: &Graph) -> Vec<Vec<Value>> {
    let mut out = ok(g, "MATCH (n) UNWIND labels(n) + [''] AS l WITH n, l ORDER BY l WITH n, collect(l) AS ls RETURN ls, properties(n) AS p ORDER BY toString(n.id), n.name");
    out.extend(ok(g, "MATCH (a)-[r]->(b) RETURN type(r) AS t, properties(r) AS p, a.name AS a, b.name AS b ORDER BY t, a, b"));
    out
}

#[test]
fn each_leaves_what_its_cypher_leaves() {
    for (apoc, cypher) in [
        ("CALL apoc.create.node(['Person', 'Admin'], {name: 'Ada', age: 36}) YIELD node RETURN node.name AS v", "CREATE (node:Person:Admin {name: 'Ada', age: 36}) RETURN node.name AS v"),
        ("CALL apoc.create.node($labels, $props) YIELD node AS made RETURN labels(made) AS v", "CREATE (n:Person:Admin {name: 'Ada', age: 36}) RETURN labels(n) AS v"),
        ("CALL apoc.create.node([], null) YIELD node RETURN labels(node) AS v", "CREATE (n) RETURN labels(n) AS v"),
        // Labels and properties of each row.
        ("UNWIND [{l: ['A'], p: {k: 1}}, {l: ['B', 'A'], p: {}}] AS row CALL apoc.create.node(row.l, row.p) YIELD node RETURN count(node) AS v", "CREATE (:A {k: 1}), (:B:A) RETURN 2 AS v"),
        ("MATCH (a {id: 1}), (b {id: 2}) CALL apoc.create.relationship(b, 'LIKES', {w: 2}, a) YIELD rel RETURN type(rel) AS v", "MATCH (a {id: 1}), (b {id: 2}) CREATE (b)-[r:LIKES {w: 2}]->(a) RETURN type(r) AS v"),
        // The ends from expressions, the type from a parameter.
        ("MATCH p = (:Person {id: 1})-->() CALL apoc.create.relationship(nodes(p)[1], $type, null, nodes(p)[0]) YIELD rel RETURN type(rel) AS v", "MATCH (a {id: 1})-->(b) CREATE (b)-[r:KNOWS]->(a) RETURN type(r) AS v"),
        ("MATCH (n:Person {id: 1}) CALL apoc.create.addLabels(n, ['Admin', 'Person']) YIELD node RETURN labels(node) AS v", "MATCH (n:Person {id: 1}) SET n:Admin:Person RETURN labels(n) AS v"),
        ("MATCH (n:Person) WITH collect(n) AS ns CALL apoc.create.addLabels(ns, $labels) YIELD node RETURN count(node) AS v", "MATCH (n:Person) SET n:Admin RETURN count(n) AS v"),
        // Found, and made.
        ("CALL apoc.merge.node(['Person'], {id: 1}, {made: true}, {seen: true}) YIELD node RETURN node.name AS v", "MERGE (n:Person {id: 1}) ON CREATE SET n += {made: true} ON MATCH SET n += {seen: true} RETURN n.name AS v"),
        ("CALL apoc.merge.node(['Person'], {id: 9}, {made: true}, {seen: true}) YIELD node RETURN node.made AS v", "MERGE (n:Person {id: 9}) ON CREATE SET n += {made: true} ON MATCH SET n += {seen: true} RETURN n.made AS v"),
        ("UNWIND [1, 9, 9] AS id CALL apoc.merge.node(['Person'], {id: id}) YIELD node RETURN count(node) AS v", "UNWIND [1, 9, 9] AS id MERGE (n:Person {id: id}) RETURN count(n) AS v"),
        ("MATCH (a {id: 1}), (b {id: 2}) CALL apoc.merge.relationship(a, 'KNOWS', {}, {made: 1}, b, {seen: 1}) YIELD rel RETURN rel.seen AS v", "MATCH (a {id: 1}), (b {id: 2}) MERGE (a)-[r:KNOWS]->(b) ON CREATE SET r += {made: 1} ON MATCH SET r += {seen: 1} RETURN r.seen AS v"),
        ("MATCH (a {id: 1}), (b {id: 2}) CALL apoc.merge.relationship(a, $type, {since: 2}, {made: 1}, b) YIELD rel RETURN rel.made AS v", "MATCH (a {id: 1}), (b {id: 2}) MERGE (a)-[r:KNOWS {since: 2}]->(b) ON CREATE SET r += {made: 1} RETURN r.made AS v"),
        // A condition after YIELD keeps rows, and takes back nothing that was written.
        ("UNWIND [1, 2] AS k CALL apoc.create.node(['A'], {k: k}) YIELD node WHERE node.k > 1 RETURN node.k AS v", "CREATE (:A {k: 1}), (:A {k: 2}) RETURN 2 AS v"),
        // Asked for nothing, it gives the rows back as they were.
        ("UNWIND [1, 2] AS k CALL apoc.create.node(['A'], {k: k}) RETURN sum(k) AS v", "CREATE (:A {k: 1}), (:A {k: 2}) RETURN 3 AS v"),
    ] {
        let (a, c) = (graph(), graph());
        assert_eq!(ok(&a, apoc), ok(&c, cypher), "`{apoc}`");
        assert_eq!(all(&a), all(&c), "`{apoc}` left another graph");
    }
}

/// A call that ends its statement answers what it made, with no `YIELD` or with `YIELD *`, as any procedure's does; before
/// `FINISH` it answers nothing.
#[test]
fn a_call_that_ends_the_statement_answers_what_it_made() {
    for (bare, whole) in [
        ("CALL apoc.create.node(['A'], {k: 1})", "CALL apoc.create.node(['A'], {k: 1}) YIELD node RETURN node"),
        ("CALL apoc.create.node(['A'], {k: 1}) YIELD *", "CALL apoc.create.node(['A'], {k: 1}) YIELD node RETURN node"),
        ("CALL apoc.create.node(['A'], {k: 1});", "CALL apoc.create.node(['A'], {k: 1}) YIELD node RETURN node"),
        (
            "MATCH (n:Person {id: 1}) CALL apoc.create.addLabels(n, ['X'])",
            "MATCH (n:Person {id: 1}) CALL apoc.create.addLabels(n, ['X']) YIELD node RETURN node",
        ),
        (
            "MATCH (a {id: 1}), (b {id: 2}) CALL apoc.create.relationship(a, 'T', {}, b)",
            "MATCH (a {id: 1}), (b {id: 2}) CALL apoc.create.relationship(a, 'T', {}, b) YIELD rel RETURN rel",
        ),
    ] {
        let (a, b) = (graph(), graph());
        let rows = ok(&a, bare);
        assert_eq!(rows.len(), 1, "`{bare}`");
        assert_eq!(rows, ok(&b, whole), "`{bare}`");
        assert_eq!(all(&a), all(&b), "`{bare}` left another graph");
    }
    // Each arm of a union ends its own.
    let g = graph();
    let both = ok(&g, "CALL apoc.create.node(['A'], {k: 1}) UNION ALL CALL apoc.create.node(['B'], {k: 2})");
    assert_eq!(both.len(), 2, "{both:?}");
    assert!(both.iter().all(|r| matches!(r[..], [Value::Node { .. }])), "{both:?}");
    let g = graph();
    assert_eq!(ok(&g, "CALL apoc.create.node(['A'], {k: 1}) FINISH"), Vec::<Vec<Value>>::new());
    assert_eq!(ok(&g, "MATCH (a:A) RETURN count(a) AS n"), vec![vec![Value::Int(1)]]);
    let refused = with(&g, "MATCH (n) CALL apoc.create.node(['A'], {}) YIELD * RETURN n", params());
    assert!(refused.is_err(), "`YIELD *` in a longer statement was read: {refused:?}");
}

#[test]
fn what_a_call_does_not_take_is_refused_with_nothing_written() {
    let g = graph();
    let before = all(&g);
    for (q, says) in [
        ("CALL apoc.merge.node(['Person'], $props) YIELD node RETURN node", "a map written out"),
        ("MATCH (a {id: 1}), (b {id: 2}) CALL apoc.merge.relationship(a, 'T', $props, {}, b) YIELD rel RETURN rel", "a map written out"),
        ("CALL apoc.create.node(['Person']) YIELD node RETURN node", "the labels and the properties"),
        ("CALL apoc.create.node(['Person'], {}) YIELD value RETURN value", "YIELD node"),
        ("CALL apoc.create.node([null], {}) YIELD node RETURN node", "must not be null"),
        ("CALL apoc.create.node([''], {}) YIELD node RETURN node", "must not be the empty string"),
        ("MATCH (a {id: 1}) CALL apoc.create.relationship(a, ['A', 'B'], {}, a) YIELD rel RETURN rel", "exactly one name"),
        ("CALL apoc.create.node(['A'], 7) YIELD node RETURN node", "must be a map"),
        ("CALL apoc.create.addLabels(7, ['A']) YIELD node RETURN node", ""),
        // A name that is held.
        ("MATCH (node:Person) CALL apoc.create.node(['A'], {}) YIELD node RETURN node", "already declared"),
        // What is not here says what is.
        ("CALL apoc.periodic.iterate('MATCH (n) RETURN n', 'DELETE n', {})", "IN TRANSACTIONS"),
        ("CALL apoc.load.json('x')", "LOAD CSV"),
        ("CALL apoc.nothing.known()", "procedure `apoc.nothing.known`"),
        ("RETURN apoc.util.md5(['a']) AS v", "apoc.util.sha256"),
    ] {
        match with(&g, q, params()) {
            Err(e) => assert!(e.contains(says), "`{q}`: {e}"),
            Ok(rows) => panic!("`{q}` answered {rows:?}"),
        }
        assert_eq!(all(&g), before, "`{q}` was refused, and wrote");
    }
}

/// A CONSTRAINT holds what a call writes as what is written: a property that is required has to be in the call's map, and
/// one that is unique is.
#[test]
fn a_constraint_is_asked_as_of_the_cypher() {
    let g = graph();
    for ddl in ["CREATE CONSTRAINT a FOR (n:Card) REQUIRE n.no IS NOT NULL", "CREATE CONSTRAINT b FOR (n:Card) REQUIRE n.no IS UNIQUE"] {
        let stmt = engram_cypher::parse_any(ddl).expect("parses");
        run_stmt(&g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("`{ddl}`: {e}"));
    }
    ok(&g, "CALL apoc.create.node(['Card'], {no: 1}) YIELD node RETURN node");
    for q in ["CALL apoc.create.node(['Card'], {no: 1}) YIELD node RETURN node", "CALL apoc.create.node(['Card'], {x: 1}) YIELD node RETURN node"] {
        with(&g, q, params()).expect_err(q);
    }
    ok(&g, "CALL apoc.merge.node(['Card'], {no: 1}, {}, {seen: 1}) YIELD node RETURN node");
    assert_eq!(ok(&g, "MATCH (c:Card) RETURN count(c) AS n, sum(c.seen) AS s"), vec![vec![Value::Int(1), Value::Int(1)]]);
}
