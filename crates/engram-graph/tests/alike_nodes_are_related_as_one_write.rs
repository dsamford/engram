//! `write` of `engram.algo.nodeSimilarity` and `engram.algo.knn` makes a
//! relationship of the type it is given for each pair `stream` answers, with the
//! similarity under the property it is given. They are one write: where one is
//! refused, by the session's write scope or by a rule it breaks, none is there.
//! What cannot be made is refused before anything is compared, and what it would
//! hold before the first is made.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, RunError, Visibility, WriteScope, run_stmt, with_write_scope};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, src: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows)
}

fn ok(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    run(g, src).unwrap_or_else(|e| panic!("`{src}`: {e}"))
}

fn refused(g: &Graph, src: &str) -> String {
    match run(g, src) {
        Err(e) => e.to_string(),
        Ok(rows) => panic!("`{src}` was answered: {rows:?}"),
    }
}

/// Four readers of three books, aged 30 to 33.
fn library() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ok(
        &g,
        "CREATE (x:Book), (y:Book), (z:Book), \
                (a:Reader {age: 30})-[:BORROWED]->(x), (a)-[:BORROWED]->(y), \
                (b:Reader {age: 31})-[:BORROWED]->(y), (b)-[:BORROWED]->(z), \
                (c:Reader {age: 32})-[:BORROWED]->(x), (c)-[:BORROWED]->(y), \
                (d:Reader {age: 33})-[:BORROWED]->(z)",
    );
    g
}

const BY_BOOKS: &str = "nodeLabels: ['Reader', 'Book'], relationshipTypes: ['BORROWED'], topK: 2";
const BY_AGE: &str = "nodeLabels: ['Reader'], nodeProperties: 'age', topK: 2";
const TO: &str = "writeRelationshipType: 'ALIKE', writeProperty: 'score'";

/// Every `ALIKE` there is.
fn related(g: &Graph) -> Vec<Vec<Value>> {
    ok(g, "MATCH (a)-[r:ALIKE]->(b) RETURN id(a) AS a, id(b) AS b, r.score AS s ORDER BY a, s DESC, b")
}

fn streamed(g: &Graph, algorithm: &str, of: &str) -> Vec<Vec<Value>> {
    ok(
        g,
        &format!(
            "CALL engram.algo.{algorithm}.stream({{{of}}}) YIELD node1, node2, similarity \
             RETURN node1, node2, similarity"
        ),
    )
}

#[test]
fn it_relates_each_pair_that_stream_answers() {
    for (algorithm, of) in [("nodeSimilarity", BY_BOOKS), ("knn", BY_AGE)] {
        let g = library();
        let want = streamed(&g, algorithm, of);
        assert!(want.len() >= 6, "the premise: pairs: {want:?}");
        let write = format!(
            "CALL engram.algo.{algorithm}.write({{{of}, {TO}}}) \
             YIELD writeRelationshipType, writeProperty, nodesCompared, relationshipsWritten, exact \
             RETURN writeRelationshipType, writeProperty, nodesCompared, relationshipsWritten, exact"
        );
        let count = want.len() as i64;
        let receipt = vec![vec![
            Value::Str("ALIKE".into()),
            Value::Str("score".into()),
            Value::Int(4),
            Value::Int(count),
            Value::Bool(true),
        ]];
        assert_eq!(ok(&g, &write), receipt, "{algorithm}");
        assert_eq!(related(&g), want, "{algorithm}: not the pairs `stream` answers");
        // As the server runs it, in the statement's transaction, which may still
        // be undone.
        let (txn, again) = g.with_autocommit_txn(g.open_txn(), || run(&g, &write));
        assert_eq!(again.expect("written"), receipt);
        g.rollback_owned(txn);
        assert_eq!(related(&g).len(), want.len(), "{algorithm}: a write undone left some");
        // It makes them again, and takes none for those that are there.
        ok(&g, &write);
        assert_eq!(related(&g).len(), 2 * want.len(), "{algorithm}");
    }
}

/// Two rows that ask the same are two calls, as they are of any procedure that
/// makes something.
#[test]
fn each_row_it_is_called_for_makes_them_again() {
    for (algorithm, of) in [("nodeSimilarity", BY_BOOKS), ("knn", BY_AGE)] {
        let g = library();
        let once = streamed(&g, algorithm, of).len();
        let write = format!(
            "UNWIND [1, 2] AS i CALL engram.algo.{algorithm}.write({{{of}, {TO}}}) YIELD relationshipsWritten \
             RETURN sum(relationshipsWritten) AS n"
        );
        assert_eq!(ok(&g, &write), vec![vec![Value::Int(2 * once as i64)]]);
        assert_eq!(related(&g).len(), 2 * once, "{algorithm}: fewer are there than the answer says were made");
    }
}

/// Two readers alike are alike both ways about, by the same score: the second
/// relationship breaks the rule, after the first was made.
#[test]
fn a_rule_broken_midway_leaves_none() {
    let g = library();
    ok(&g, "CREATE CONSTRAINT one_of_a_score FOR ()-[r:ALIKE]-() REQUIRE r.score IS UNIQUE");
    let write = format!("CALL engram.algo.knn.write({{{BY_AGE}, {TO}}}) YIELD exact RETURN exact");
    let broken = run(&g, &write);
    assert!(
        matches!(broken, Err(RunError::Graph(GraphError::ConstraintViolation(_)))),
        "refused as a `CREATE` of the same is: {broken:?}"
    );
    assert_eq!(related(&g), Vec::<Vec<Value>>::new(), "a write that was refused left some");
}

#[test]
fn a_session_that_may_not_write_the_type_or_the_property_makes_none() {
    let g = library();
    let hide = |names: &[&str]| Visibility { only: None, hidden: names.iter().map(|n| n.to_string()).collect() };
    let hidden = WriteScope { types: hide(&["ALIKE"]), ..WriteScope::default() };
    let only = Visibility { only: Some(BTreeSet::from(["BORROWED".to_string()])), hidden: BTreeSet::new() };
    let others = WriteScope { types: only, ..WriteScope::default() };
    let property = WriteScope { denied_props: BTreeSet::from(["score".to_string()]), ..WriteScope::default() };
    let end = WriteScope { labels: hide(&["Reader"]), ..WriteScope::default() };
    for (algorithm, of) in [("nodeSimilarity", BY_BOOKS), ("knn", BY_AGE)] {
        let write = format!("CALL engram.algo.{algorithm}.write({{{of}, {TO}}}) YIELD exact RETURN exact");
        for (scope, names) in [(&hidden, "ALIKE"), (&others, "ALIKE"), (&property, "score")] {
            match with_write_scope(Some(Arc::new(scope.clone())), || run(&g, &write)) {
                Err(RunError::Forbidden(m)) => assert!(m.contains(names), "{m}"),
                other => panic!("{algorithm} wrote past the session's scope: {other:?}"),
            }
        }
        assert!(related(&g).is_empty());
        // What a `CREATE` between two such nodes is let or refused, this is too.
        let create = "MATCH (a:Reader {age: 30}), (b:Reader {age: 31}) CREATE (a)-[:ALIKE {score: 1.0}]->(b)";
        let created = with_write_scope(Some(Arc::new(end.clone())), || run(&g, create)).is_ok();
        ok(&g, "MATCH ()-[r:ALIKE]->() DELETE r");
        let written = with_write_scope(Some(Arc::new(end.clone())), || run(&g, &write)).is_ok();
        assert_eq!(written, created, "{algorithm}: an end is held as a `CREATE` holds it");
        ok(&g, "MATCH ()-[r:ALIKE]->() DELETE r");
    }
}

#[test]
fn what_cannot_be_made_is_refused_before_anything_is_compared() {
    let g = library();
    // One step is too many: what is refused with other words was not priced.
    g.set_algo_work_ceiling(0);
    for (algorithm, of) in [("nodeSimilarity", BY_BOOKS), ("knn", BY_AGE)] {
        let write = |to: &str| format!("CALL engram.algo.{algorithm}.write({{{of}{to}}}) YIELD exact RETURN exact");
        for (to, says) in [
            ("", "needs a `writeRelationshipType`"),
            (", writeProperty: 'score'", "needs a `writeRelationshipType`"),
            (", writeRelationshipType: 'ALIKE'", "needs a `writeProperty`"),
            (", writeRelationshipType: 'ALIKE', writeProperty: ''", "needs a `writeProperty`"),
            (", writeRelationshipType: '', writeProperty: 'score'", "must be the name of a relationship type"),
            (", writeRelationshipType: ['ALIKE'], writeProperty: 'score'", "must be the name of a relationship type"),
        ] {
            let e = refused(&g, &write(to));
            assert!(e.contains(says), "{algorithm} {to}: {e}");
        }
        g.begin_txn().expect("begin");
        let e = refused(&g, &write(&format!(", {TO}")));
        g.rollback_txn();
        assert!(e.contains("cannot run inside an open transaction"), "{e}");
        let e = refused(&g, &write(&format!(", {TO}")));
        assert!(e.contains("ENGRAM_ALGO_WORK_CEILING"), "the premise: nothing can be compared: {e}");
    }
    let e = refused(&g, "CALL engram.algo.pageRank.write({writeRelationshipType: 'ALIKE', writeProperty: 'rank'})");
    assert!(e.contains("`writeRelationshipType` belongs to the algorithms that compare nodes"), "{e}");
}

/// A hundred readers keep ten each: a thousand relationships.
#[test]
fn what_it_would_hold_is_asked_before_the_first() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ok(&g, "UNWIND range(1, 100) AS i CREATE (:Reader {age: i})");
    let of = "nodeLabels: ['Reader'], nodeProperties: 'age'";
    let write =
        format!("CALL engram.algo.knn.write({{{of}, {TO}}}) YIELD relationshipsWritten RETURN relationshipsWritten");
    g.set_algo_byte_ceiling(1_000_000);
    let stats = format!("CALL engram.algo.knn.stats({{{of}}}) YIELD similarityPairs RETURN similarityPairs");
    assert_eq!(ok(&g, &stats), vec![vec![Value::Int(1_000)]], "the premise: they can be compared");
    let e = refused(&g, &write);
    assert!(e.contains("bytes of relationships to write") && e.contains("ENGRAM_ALGO_BYTE_CEILING"), "{e}");
    assert!(related(&g).is_empty());
    g.set_algo_byte_ceiling(2_000_000);
    assert_eq!(ok(&g, &write), vec![vec![Value::Int(1_000)]]);
}
