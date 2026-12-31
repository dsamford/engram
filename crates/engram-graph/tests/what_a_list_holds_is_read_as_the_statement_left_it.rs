//! A list, a map or a path holds its nodes and relationships as a variable does: a clause, a
//! FOREACH or a CALL's body that reads one of them reads it as the statement has left it.
//! Each case is asked twice, by the node's own name and by what holds it, on a graph each.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Answer = Result<Vec<Vec<Value>>, String>;

fn answer(g: &Graph, src: &str) -> Answer {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    answer(g, src).unwrap_or_else(|e| panic!("{src}: {e}"))
}

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE (:N {x: 0, old: true})-[:R {x: 0}]->(:M {x: 5})");
    g
}

/// `src` on a graph of its own: what it answers, and what it leaves.
fn asked(src: &str) -> (Answer, Vec<Vec<Value>>) {
    let g = graph();
    let r = answer(&g, src);
    let left = run(&g, "MATCH (n) RETURN labels(n) AS l, properties(n) AS p ORDER BY id(n)");
    (r, left)
}

/// Case, by what holds the node, by its name, and what is left in `n.x`.
type Write = (&'static str, &'static str, &'static str, i64);

const WRITES: &[Write] = &[
    (
        "a list, unwound under its rows",
        "MATCH (n:N) WITH collect(n) AS ns UNWIND [1, 2] AS i UNWIND ns AS m SET m.x = m.x + 1",
        "MATCH (n:N) UNWIND [1, 2] AS i SET n.x = n.x + 1",
        2,
    ),
    (
        "a list, CALL",
        "MATCH (n:N) WITH collect(n) AS ns UNWIND [1, 2] AS i CALL { WITH ns UNWIND ns AS m SET m.x = m.x + 1 }",
        "MATCH (n:N) UNWIND [1, 2] AS i CALL { WITH n SET n.x = n.x + 1 }",
        2,
    ),
    (
        "a list, two CALLs",
        "MATCH (n:N) WITH collect(n) AS ns CALL { WITH ns UNWIND ns AS m SET m.x = m.x + 1 } \
         CALL { WITH ns UNWIND ns AS m SET m.x = m.x + 1 }",
        "MATCH (n:N) CALL { WITH n SET n.x = n.x + 1 } CALL { WITH n SET n.x = n.x + 1 }",
        2,
    ),
    (
        "a list, two clauses",
        "MATCH (n:N) WITH collect(n) AS ns UNWIND ns AS m SET m.x = m.x + 1 WITH ns UNWIND ns AS o SET o.x = o.x + 1",
        "MATCH (n:N) SET n.x = n.x + 1 WITH n SET n.x = n.x + 1",
        2,
    ),
    (
        "a list, FOREACH in FOREACH",
        "MATCH (n:N) WITH collect(n) AS ns FOREACH (i IN [1, 2] | FOREACH (m IN ns | SET m.x = m.x + 1))",
        "MATCH (n:N) FOREACH (i IN [1, 2] | SET n.x = n.x + 1)",
        2,
    ),
    (
        "twice in a list",
        "MATCH (n:N) UNWIND [n, n] AS m SET m.x = m.x + 1",
        "MATCH (n:N) UNWIND [1, 2] AS i SET n.x = n.x + 1",
        2,
    ),
    (
        "twice in a FOREACH's list",
        "MATCH (n:N) FOREACH (m IN [n, n] | SET m.x = m.x + 1)",
        "MATCH (n:N) FOREACH (i IN [1, 2] | SET n.x = n.x + 1)",
        2,
    ),
    (
        "a map, CALL",
        "MATCH (n:N) WITH {it: n} AS h UNWIND [1, 2] AS i CALL { WITH h WITH h.it AS m SET m.x = m.x + 1 }",
        "MATCH (n:N) UNWIND [1, 2] AS i CALL { WITH n SET n.x = n.x + 1 }",
        2,
    ),
    (
        "a path, CALL",
        "MATCH p = (:N)-[:R]->(:M) UNWIND [1, 2] AS i CALL { WITH p UNWIND nodes(p)[0..1] AS m SET m.x = m.x + 1 }",
        "MATCH (n:N) UNWIND [1, 2] AS i CALL { WITH n SET n.x = n.x + 1 }",
        2,
    ),
    (
        "read before the SET",
        "MATCH (n:N) WITH collect(n) AS ns UNWIND ns AS m SET m.x = m.x + 1 \
         WITH ns UNWIND ns AS o WITH o, o.x + 1 AS y SET o.x = y",
        "MATCH (n:N) SET n.x = n.x + 1 WITH n, n.x + 1 AS y SET n.x = y",
        2,
    ),
    (
        "read in the SET's value",
        "MATCH (n:N) WITH n, [n] AS ns UNWIND [1, 2] AS i SET n.x = head(ns).x + 1",
        "MATCH (n:N) UNWIND [1, 2] AS i SET n.x = n.x + 1",
        2,
    ),
    (
        "read in a MERGE's items",
        "MATCH (n:N) WITH n, [n] AS ns UNWIND [1, 2] AS i MERGE (k:K {i: i}) ON CREATE SET n.x = ns[0].x + 1",
        "MATCH (n:N) UNWIND [1, 2] AS i MERGE (k:K {i: i}) ON CREATE SET n.x = n.x + 1",
        2,
    ),
    (
        "read in a MERGE's own pattern",
        "MATCH (n:N) WITH n, [n] AS ns UNWIND [1, 2] AS i MERGE (k:K {of: ns[0].x}) ON CREATE SET n.x = n.x + 1",
        "MATCH (n:N) UNWIND [1, 2] AS i MERGE (k:K {of: n.x}) ON CREATE SET n.x = n.x + 1",
        2,
    ),
    (
        "read in a FOREACH's list",
        "MATCH (n:N) WITH n, [n] AS ns UNWIND [1, 2] AS i FOREACH (v IN [m IN ns | m.x] | SET n.x = v + 1)",
        "MATCH (n:N) UNWIND [1, 2] AS i FOREACH (v IN [n.x] | SET n.x = v + 1)",
        2,
    ),
];

#[test]
fn a_second_write_is_made_from_the_firsts_value() {
    let mut wrong = Vec::new();
    for (case, held, named, x) in WRITES {
        for (how, src) in [("held", held), ("named", named)] {
            let g = graph();
            run(&g, src);
            let left = run(&g, "MATCH (n:N) RETURN n.x AS x");
            if left != [[Value::Int(*x)]] {
                wrong.push(format!("{case}, {how}: {left:?}"));
            }
        }
        assert_eq!(run_and_leave(held), run_and_leave(named), "a second write lost the first, held or named: {case}");
    }
    assert!(wrong.is_empty(), "a second write lost the first: {wrong:#?}");
}

/// What a statement leaves of every node but how many there are of each kind and what they hold.
fn run_and_leave(src: &str) -> Vec<Vec<Value>> {
    asked(src).1
}

/// Before the write, by what holds the node, by its name. The write goes by the name.
const READS: &[(&str, &str)] = &[
    ("SET n.x = 2 RETURN ns[0].x AS v", "SET n.x = 2 RETURN n.x AS v"),
    ("SET n.x = 2 RETURN [m IN ns | m.x] AS v", "SET n.x = 2 RETURN [n.x] AS v"),
    ("SET n.x = 2 RETURN ns AS v", "SET n.x = 2 RETURN [n] AS v"),
    ("SET n.x = 2 WITH ns UNWIND ns AS m RETURN m.x AS v", "SET n.x = 2 RETURN n.x AS v"),
    ("SET n.x = 2 WITH ns UNWIND ns AS m RETURN m AS v", "SET n.x = 2 RETURN n AS v"),
    ("SET n.x = 2 WITH ns WHERE any(m IN ns WHERE m.x > 0) RETURN 1 AS v", "SET n.x = 2 WITH n WHERE n.x > 0 RETURN 1 AS v"),
    ("SET n.x = 2 RETURN properties(ns[0]) AS v", "SET n.x = 2 RETURN properties(n) AS v"),
    ("SET n.x = 2 RETURN reduce(s = 0, m IN ns | s + m.x) AS v", "SET n.x = 2 RETURN n.x AS v"),
    ("SET n.new = 7 RETURN ns[0].new AS v", "SET n.new = 7 RETURN n.new AS v"),
    ("REMOVE n.old RETURN ns[0].old AS v", "REMOVE n.old RETURN n.old AS v"),
    ("REMOVE n.old RETURN keys(ns[0]) AS v", "REMOVE n.old RETURN keys(n) AS v"),
    ("SET n:Full RETURN ns[0]:Full AS v", "SET n:Full RETURN n:Full AS v"),
    ("SET n:Full RETURN [m IN ns WHERE m:Full | 1] AS v", "SET n:Full RETURN [1] AS v"),
    ("SET n:Full REMOVE n:N RETURN labels(ns[0]) AS v", "SET n:Full REMOVE n:N RETURN labels(n) AS v"),
    ("SET n.x = 2 WITH {of: ns} AS h RETURN h.of[0].x AS v", "SET n.x = 2 RETURN n.x AS v"),
    ("WITH n, {of: n} AS h SET n.x = 2 RETURN h.of.x AS v", "SET n.x = 2 RETURN n.x AS v"),
    ("WITH n, {of: n} AS h SET n.x = 2 RETURN h AS v", "SET n.x = 2 RETURN {of: n} AS v"),
    ("WITH n, [[n]] AS h SET n.x = 2 RETURN h[0][0].x AS v", "SET n.x = 2 RETURN n.x AS v"),
    ("WITH n, [{of: [n]}] AS h SET n.x = 2 RETURN h[0].of[0].x AS v", "SET n.x = 2 RETURN n.x AS v"),
    ("SET n.x = 2 WITH ns CALL { WITH ns RETURN ns[0].x AS v } RETURN v", "SET n.x = 2 WITH n CALL { WITH n RETURN n.x AS v } RETURN v"),
    ("SET n.x = 9 RETURN EXISTS { MATCH (o:M) WHERE o.x < ns[0].x } AS v", "SET n.x = 9 RETURN EXISTS { MATCH (o:M) WHERE o.x < n.x } AS v"),
    ("SET n.x = 2 CREATE (k:K {of: ns[0].x}) RETURN k.of AS v", "SET n.x = 2 CREATE (k:K {of: n.x}) RETURN k.of AS v"),
    ("SET n.x = 2 MERGE (k:K {of: ns[0].x}) RETURN k.of AS v", "SET n.x = 2 MERGE (k:K {of: n.x}) RETURN k.of AS v"),
    ("CALL { WITH n SET n.x = 2 } RETURN ns[0].x AS v", "CALL { WITH n SET n.x = 2 } RETURN n.x AS v"),
    ("FOREACH (m IN ns | SET m.x = 2) RETURN ns[0].x AS v", "FOREACH (i IN [1] | SET n.x = 2) RETURN n.x AS v"),
    ("FOREACH (m IN ns | SET m.x = 2) RETURN n.x AS v", "FOREACH (i IN [1] | SET n.x = 2) RETURN n.x AS v"),
    ("MERGE (k:K {i: 1}) ON CREATE SET n.x = 2 RETURN ns[0].x AS v", "MERGE (k:K {i: 1}) ON CREATE SET n.x = 2 RETURN n.x AS v"),
    (
        "CALL db.create.setNodeVectorProperty(n, 'v', [1.0, 2.0]) RETURN ns[0].v AS v",
        "CALL db.create.setNodeVectorProperty(n, 'v', [1.0, 2.0]) RETURN n.v AS v",
    ),
    // Deleted: refused in the same words where its values are read, and still there to return.
    ("SET n.x = 2 DETACH DELETE n RETURN ns[0].x AS v", "SET n.x = 2 DETACH DELETE n RETURN n.x AS v"),
    ("SET n.x = 2 DETACH DELETE n RETURN size(ns) AS v", "SET n.x = 2 DETACH DELETE n RETURN count(n) AS v"),
];

#[test]
fn a_list_is_read_after_a_write_as_the_name_is() {
    for (held, named) in READS {
        let (held, named) = (format!("MATCH (n:N) WITH n, collect(n) AS ns {held}"), format!("MATCH (n:N) WITH n {named}"));
        assert_eq!(asked(&held), asked(&named), "`{held}` is not answered as `{named}`");
    }
}

#[test]
fn a_path_and_a_relationship_are_read_after_a_write_as_the_names_are() {
    for (held, named) in [
        ("SET n.x = 2 RETURN [q IN nodes(p) | q.x] AS v", "SET n.x = 2 RETURN [n.x, m.x] AS v"),
        ("SET m.x = 2 RETURN nodes(p) AS v", "SET m.x = 2 RETURN [n, m] AS v"),
        ("SET r.x = 2 RETURN [q IN relationships(p) | q.x] AS v", "SET r.x = 2 RETURN [r.x] AS v"),
        ("SET r.x = 2 RETURN relationships(p) AS v", "SET r.x = 2 RETURN [r] AS v"),
        ("WITH n, r, m, p, [r] AS rs SET r.x = 2 RETURN rs[0].x AS v", "SET r.x = 2 RETURN r.x AS v"),
        ("SET r.x = 2 DELETE r RETURN relationships(p)[0].x AS v", "SET r.x = 2 DELETE r RETURN r.x AS v"),
    ] {
        let from = "MATCH p = (n:N)-[r:R]->(m:M)";
        assert_eq!(asked(&format!("{from} {held}")), asked(&format!("{from} {named}")), "`{held}` is not answered as `{named}`");
    }
}

/// Gathered by both arms of a UNION.
#[test]
fn a_list_of_a_unions_rows_is_read_after_a_write() {
    let g = graph();
    let src = "CALL { MATCH (n:N) RETURN n AS q UNION MATCH (n:N) RETURN n AS q } WITH collect(q) AS ns \
               MATCH (n:N) SET n.x = 2 RETURN [m IN ns | m.x] AS v";
    assert_eq!(run(&g, src), run(&g, "RETURN [2] AS v"));
}

/// A VALUE read out of a node before the write is a value, and stays; and what is gathered
/// after it sees it.
#[test]
fn a_value_gathered_before_a_write_stays() {
    for (src, v) in [
        ("MATCH (n:N) WITH n, collect(n.x) AS xs SET n.x = 2 RETURN xs AS v", 0),
        ("MATCH (n:N) WITH n, {x: n.x} AS h SET n.x = 2 RETURN [h.x] AS v", 0),
        ("MATCH (n:N) SET n.x = 2 WITH collect(n) AS ns RETURN [m IN ns | m.x] AS v", 2),
        ("MATCH (n:N) SET n.x = 2 WITH collect(n.x) AS xs RETURN xs AS v", 2),
    ] {
        assert_eq!(asked(src).0, Ok(vec![vec![Value::List(vec![Value::Int(v)].into())]]), "{src}");
    }
}

const AGAIN: &str = "interp.an entity inside a value was read again for what the statement wrote";
const THROUGH: &str = "interp.a list was gone through for what its statement wrote";
const COPIED: &str = "interp.a list was copied for what its statement wrote";

/// How many entities inside values were read again, how often a list was gone through and how
/// often it was copied.
fn price(src: &str) -> [u64; 3] {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(0, 199) AS k CREATE (:N {k: k, x: 0})");
    let (_, c) = engram_observe::with_counters(|| run(&g, src));
    [AGAIN, THROUGH, COPIED].map(|name| c.get(name).copied().unwrap_or(0))
}

/// THE PRICE IS THE WRITES': a list is gone through once, and a row reads again what the row
/// before it wrote and nothing else.
#[test]
fn a_long_list_costs_what_was_written_and_not_its_length() {
    const LISTED: &str = "MATCH (n:N) WITH n ORDER BY n.k WITH collect(n) AS ns UNWIND range(0, 99) AS i";
    // Nothing written: nothing looked at.
    assert_eq!(price(&format!("{LISTED} RETURN sum(ns[i].x) AS s")), [0, 0, 0]);
    assert_eq!(price(&format!("{LISTED} WITH ns, i CREATE (:K {{of: ns[i].x}})")), [0, 0, 0]);
    // The hundredth write is read by no row after it, and by no clause.
    let one_a_row = format!("{LISTED} CALL {{ WITH ns, i WITH ns[i] AS m SET m.x = m.x + 1 }} RETURN count(*) AS n");
    assert_eq!(price(&one_a_row), [99, 1, 1], "a row went through the whole list for what one row wrote");
    // The rows share what the clause after them reads.
    let read_after = format!("{LISTED} WITH ns, ns[i] AS m SET m.x = 1 RETURN sum(ns[0].x) AS s");
    assert_eq!(price(&read_after), [100, 1, 1], "each row was given a list of its own");
}
