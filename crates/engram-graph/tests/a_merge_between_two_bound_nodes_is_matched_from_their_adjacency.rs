//! A MERGE of one relationship between two nodes its row has bound is
//! matched from the adjacency between them (ledger L-2242).
//!
//! `MATCH (a:..), (c:..) MERGE (a)-[v:T]->(c)` is the write an application
//! makes most. The general matcher answers it through the expansion every hop
//! takes: a frame stack, a trail of the nodes passed, a copy of the row at
//! each step. On the exposure projection's repro a MERGE cost 23 µs, 4 µs of
//! it reading the relationship; 80,000 of them were 1.9 s of the statement's
//! 5.3 s.
//!
//! Held here: the shape is matched from the adjacency (the counter), and
//! answers and leaves what the general matcher does, which the same
//! statement takes when its pattern is given a path variable; a relationship made
//! earlier in the transaction or the statement is found; several
//! relationships of the type between the two are all matched; a start
//! deleted earlier in the statement is the error it was; and every other
//! shape is left to the general matcher.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, QueryResult, RunError, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const DIRECT: &str = "interp.merge matched a relationship between two bound nodes from their adjacency";

fn try_run(g: &Graph, src: &str) -> (Result<QueryResult, RunError>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()))
}

fn run(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let (r, c) = try_run(g, src);
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c)
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// Ten `A`s and ten `C`s; `a_k` already `T`-related to `c_k` for even `k`,
/// twice over for `k = 4`.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for src in [
        "UNWIND range(0, 9) AS k CREATE (:A {k: k}), (:C {k: k})",
        "MATCH (a:A), (c:C {k: a.k}) WHERE a.k % 2 = 0 CREATE (a)-[:T {made: 'before'}]->(c)",
        "MATCH (a:A {k: 4}), (c:C {k: 4}) CREATE (a)-[:T {made: 'twice'}]->(c)",
    ] {
        run(&g, src);
    }
    g
}

const EVERY_T: &str =
    "MATCH (a:A)-[v:T]->(c:C) RETURN a.k AS a, c.k AS c, v.made AS made, v.n AS n, v.seen AS seen ORDER BY a, c, made";

/// The shape, and the same statement through the general matcher (its
/// pattern given a path variable, which this path leaves alone): the same
/// rows, the same relationships afterwards.
#[test]
fn the_shape_answers_and_leaves_what_the_general_matcher_does() {
    let direct = "MATCH (a:A), (c:C {k: a.k}) MERGE (a)-[v:T]->(c) \
                  ON CREATE SET v.made = 'now', v.n = a.k ON MATCH SET v.seen = c.k \
                  RETURN a.k, v.made ORDER BY a.k, v.made";
    let general = direct.replace("MERGE (a)-[v:T]->(c)", "MERGE p = (a)-[v:T]->(c)");
    let (subject, oracle) = (estate(), estate());
    for pass in ["first", "second"] {
        let (got, c) = run(&subject, direct);
        // Ten rows in: one a pair. Eleven out where one pair holds two.
        assert_eq!(count(&c, DIRECT), 10, "{pass}: {c:#?}");
        let (want, oc) = run(&oracle, &general);
        assert_eq!(count(&oc, DIRECT), 0, "{pass}: the oracle is the general matcher's: {oc:#?}");
        assert_eq!(got, want, "{pass}");
        assert_eq!(got.len(), 11, "{pass}: both relationships of the pair that holds two are matched");
        assert_eq!(run(&subject, EVERY_T).0, run(&oracle, EVERY_T).0, "{pass}");
    }
    // Made where there was none, once; found where there was one.
    let (made, _) = run(&subject, "MATCH (:A)-[v:T {made: 'now'}]->(:C) RETURN count(v)");
    assert_eq!(made, [vec![Value::Int(5)]]);
    let (all, _) = run(&subject, "MATCH (:A)-[v:T]->(:C) RETURN count(v)");
    assert_eq!(all, [vec![Value::Int(11)]], "a second run made nothing");
}

/// Written against the arrow, and with no variable on the relationship.
#[test]
fn either_direction_and_an_unnamed_relationship() {
    let g = estate();
    let (rows, c) = run(&g, "MATCH (a:A {k: 2}), (c:C {k: 2}) MERGE (c)<-[v:T]-(a) RETURN v.made");
    assert_eq!(rows, [vec![Value::Str("before".into())]], "found against the arrow");
    assert_eq!(count(&c, DIRECT), 1, "{c:#?}");
    // The other way round there is none: one is made, from c to a.
    let (rows, c) = run(&g, "MATCH (a:A {k: 2}), (c:C {k: 2}) MERGE (c)-[v:T]->(a) ON CREATE SET v.made = 'back' RETURN v.made");
    assert_eq!(rows, [vec![Value::Str("back".into())]]);
    assert_eq!(count(&c, DIRECT), 1, "{c:#?}");
    let (rows, _) = run(&g, "MATCH (c:C {k: 2})-[v:T]->(a:A {k: 2}) RETURN count(v)");
    assert_eq!(rows, [vec![Value::Int(1)]]);
    let (rows, c) = run(&g, "MATCH (a:A {k: 1}), (c:C {k: 1}) MERGE (a)-[:T]->(c) RETURN count(*)");
    assert_eq!(rows, [vec![Value::Int(1)]]);
    assert_eq!(count(&c, DIRECT), 1, "{c:#?}");
    let (rows, _) = run(&g, "MATCH (a:A {k: 1}), (c:C {k: 1}) MERGE (a)-[:T]->(c) RETURN count(*)");
    assert_eq!(rows, [vec![Value::Int(1)]]);
    let (rows, _) = run(&g, "MATCH (:A {k: 1})-[v:T]->(:C {k: 1}) RETURN count(v)");
    assert_eq!(rows, [vec![Value::Int(1)]], "made once, then found");
}

/// A relationship made earlier in the statement, by an earlier row of the
/// same MERGE, and one made earlier in the transaction, are found.
#[test]
fn what_the_statement_and_its_transaction_made_is_found() {
    let g = estate();
    // Three rows of the one pair: the first makes it, the others find it.
    let (rows, c) = run(
        &g,
        "MATCH (a:A {k: 3}), (c:C {k: 3}) UNWIND [1, 2, 3] AS i MERGE (a)-[v:T]->(c) \
         ON CREATE SET v.n = 1 ON MATCH SET v.n = v.n + 1 RETURN v.n ORDER BY v.n",
    );
    assert_eq!(count(&c, DIRECT), 3, "{c:#?}");
    assert_eq!(rows.len(), 3);
    let (rows, _) = run(&g, "MATCH (:A {k: 3})-[v:T]->(:C {k: 3}) RETURN count(v), max(v.n)");
    assert_eq!(rows, [vec![Value::Int(1), Value::Int(3)]]);

    g.begin_txn().expect("begin");
    run(&g, "MATCH (a:A {k: 5}), (c:C {k: 5}) CREATE (a)-[:T {made: 'in the transaction'}]->(c)");
    let (rows, c) = run(&g, "MATCH (a:A {k: 5}), (c:C {k: 5}) MERGE (a)-[v:T]->(c) RETURN v.made");
    assert_eq!(rows, [vec![Value::Str("in the transaction".into())]]);
    assert_eq!(count(&c, DIRECT), 1, "{c:#?}");
    g.commit_txn().expect("commit");
    let (rows, _) = run(&g, "MATCH (:A {k: 5})-[v:T]->(:C {k: 5}) RETURN count(v)");
    assert_eq!(rows, [vec![Value::Int(1)]]);
}

/// A start deleted earlier in the statement: the error the general matcher
/// gives, and nothing made.
#[test]
fn a_start_deleted_earlier_in_the_statement_is_the_error_it_was() {
    let direct = "MATCH (a:A {k: 9}), (c:C {k: 9}) DELETE a MERGE (a)-[v:T]->(c) RETURN count(v)";
    let general = direct.replace("MERGE (a)-[v:T]->(c)", "MERGE p = (a)-[v:T]->(c)");
    let (subject, oracle) = (estate(), estate());
    let (got, _) = try_run(&subject, direct);
    let (want, _) = try_run(&oracle, &general);
    assert!(want.is_err(), "the general matcher refuses a deleted start: {want:?}");
    assert_eq!(format!("{:?}", got.map(|r| r.rows)), format!("{:?}", want.map(|r| r.rows)));
    // And no relationship was made to the end from a node that is gone.
    for g in [&subject, &oracle] {
        assert_eq!(run(g, "MATCH ()-[v:T]->(:C {k: 9}) RETURN count(v)").0, [vec![Value::Int(0)]]);
    }
}

/// Every other shape is the general matcher's, and answers as it did.
#[test]
fn every_other_shape_is_left_to_the_general_matcher() {
    for (what, merge, rows) in [
        ("a map on the relationship and one on an end", "MERGE (a)-[v:T {made: 'before'}]->(:C {k: 6})", 1),
        ("no direction", "MERGE (a)-[v:T]-(c)", 1),
        ("an end the row has not bound", "MERGE (a)-[v:T]->(d:C {k: 6})", 1),
        ("a path variable", "MERGE p = (a)-[v:T]->(c)", 1),
        ("two hops", "MERGE (a)-[v:T]->(c)-[:U]->(:D {k: 1})", 1),
    ] {
        let g = estate();
        let (got, c) = run(&g, &format!("MATCH (a:A {{k: 6}}), (c:C {{k: 6}}) {merge} RETURN count(*)"));
        assert_eq!(count(&c, DIRECT), 0, "{what}: {c:#?}");
        assert_eq!(got, [vec![Value::Int(rows)]], "{what}");
    }
    // An end that is the start.
    let g = estate();
    let (got, c) = run(&g, "MATCH (a:A {k: 6}) WITH a, a AS c MERGE (a)-[v:T]->(c) RETURN count(*)");
    assert_eq!(count(&c, DIRECT), 0, "{c:#?}");
    assert_eq!(got, [vec![Value::Int(1)]]);
    let (loops, _) = run(&g, "MATCH (a:A {k: 6})-[v:T]->(a) RETURN count(v)");
    assert_eq!(loops, [vec![Value::Int(1)]], "the self-loop was made once");
    // A node bound to null is no node: the general matcher's, whatever it
    // answers.
    let (_, c) = try_run(&g, "MATCH (a:A {k: 7}) OPTIONAL MATCH (c:NoSuch) MERGE (a)-[v:T]->(c) RETURN count(*)");
    assert_eq!(count(&c, DIRECT), 0, "{c:#?}");
}
