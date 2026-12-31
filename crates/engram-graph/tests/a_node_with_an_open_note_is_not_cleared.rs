//! A statement deletes a node's links only where no open note is linked to the node: `NOT
//! EXISTS { (a)<-[:B]-(f:Note) WHERE f.state IN ['open'] }`. A note that comes to be one by
//! another transaction's commit, linked, opened or given its label, after the statement
//! looked or visible and not yet recorded as it looks, keeps the links.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, GraphTxn, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows
}

/// The one number a statement answers.
fn count(g: &Graph, src: &str) -> i64 {
    match run(g, src).as_slice() {
        [row] => match row.as_slice() {
            [Value::Int(n)] => *n,
            other => panic!("{src}: {other:?}"),
        },
        other => panic!("{src}: {other:?}"),
    }
}

fn commit(g: &Graph, src: &str) {
    let (txn, _) = g.with_txn(g.open_txn(), || run(g, src));
    g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}"));
}

const GUARD: &str = "NOT EXISTS { (a)<-[:B]-(f:Note) WHERE f.state IN ['open'] }";

fn clear(id: i64) -> String {
    format!("MATCH (a:Item {{id: {id}}}) WHERE {GUARD} MATCH (a)-[l:A]->(o) DELETE l RETURN count(*) AS n")
}

/// Item 1 has five `A` out, and into it a `B` from the closed note 1 and from the node `Loose`
/// 1, which is open and no note. Item 2 has an open note, item 3 none. Many other notes are
/// closed. What the guard is asked by is at hand.
fn graph(indexed: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE INDEX item_id FOR (n:Item) ON (n.id)");
    if indexed {
        run(&g, "CREATE INDEX note_state FOR (n:Note) ON (n.state)");
    }
    run(&g, "UNWIND range(1, 3) AS i CREATE (:Item {id: i})");
    run(&g, "UNWIND range(1, 5) AS k CREATE (:Thing {k: k})");
    run(&g, "MATCH (a:Item), (o:Thing) CREATE (a)-[:A]->(o)");
    run(&g, "UNWIND range(1, 600) AS k CREATE (:Note {k: k, state: CASE k WHEN 2 THEN 'open' ELSE 'closed' END})");
    run(&g, "CREATE (:Loose {k: 1, state: 'open'})");
    run(&g, "MATCH (a:Item {id: 1}), (f:Note {k: 1}) CREATE (f)-[:B]->(a)");
    run(&g, "MATCH (a:Item {id: 1}), (f:Loose {k: 1}) CREATE (f)-[:B]->(a)");
    run(&g, "MATCH (a:Item {id: 2}), (f:Note {k: 2}) CREATE (f)-[:B]->(a)");
    g.set_precision_locking(true);
    g.set_degree_table_after(0);
    for _ in 0..2 {
        let reads = format!("MATCH (a:Item) WHERE {GUARD} RETURN a.id AS i ORDER BY i");
        let free = vec![vec![Value::Int(1)], vec![Value::Int(3)]];
        assert_eq!(run(&g, &reads), free, "the premise");
        run(&g, "MATCH (f:Note) RETURN f.state AS s, count(f) AS n");
        let (txn, again) = g.with_txn(g.open_txn(), || run(&g, &reads));
        assert_eq!(again, free, "the premise, in a transaction");
        g.rollback_owned(txn);
    }
    g
}

fn links(g: &Graph, id: i64) -> i64 {
    count(g, &format!("MATCH (:Item {{id: {id}}})-[l:A]->() RETURN count(l) AS n"))
}

/// How a note comes to keep item 1.
const COMES: [(&str, &str); 4] = [
    ("an open note is linked", "MATCH (a:Item {id: 1}), (f:Note {k: 2}) CREATE (f)-[:B]->(a)"),
    ("a new open note is linked", "MATCH (a:Item {id: 1}) CREATE (:Note {k: 700, state: 'open'})-[:B]->(a)"),
    ("its note is opened", "MATCH (f:Note {k: 1}) SET f.state = 'open'"),
    ("an open node of it is made a note", "MATCH (f:Loose {k: 1}) SET f:Note"),
];

fn refused(g: &Graph, txn: GraphTxn) -> bool {
    match g.commit_owned(txn) {
        Ok(()) => false,
        Err(GraphError::TxnConflict) => true,
        Err(e) => panic!("the commit failed otherwise than by a conflict: {e:?}"),
    }
}

#[test]
fn with_no_open_note_they_go_and_with_one_they_stay() {
    for indexed in [false, true] {
        let g = graph(indexed);
        assert_eq!((count(&g, &clear(2)), links(&g, 2)), (0, 5), "an open note, an index: {indexed}");
        assert_eq!((count(&g, &clear(1)), links(&g, 1)), (5, 0), "a closed one, an index: {indexed}");
        assert_eq!((count(&g, &clear(3)), links(&g, 3)), (5, 0), "none, an index: {indexed}");
    }
}

/// COMMITTED AFTER THE STATEMENT LOOKED: its commit is refused, and run again nothing goes.
#[test]
fn a_note_that_comes_after_the_look_refuses_the_delete() {
    let mut went = Vec::new();
    for indexed in [false, true] {
        for (what, theirs) in COMES {
            let g = graph(indexed);
            let (txn, deleted) = g.with_txn(g.open_txn(), || count(&g, &clear(1)));
            assert_eq!(deleted, 5, "the premise: it looked before: {what}");
            commit(&g, theirs);
            let end = refused(&g, txn);
            println!("VERDICT {what}, an index: {indexed}: after the look: refused {end}");
            let again = count(&g, &clear(1));
            if !end || again != 0 || links(&g, 1) != 5 {
                went.push(format!("{what}, an index: {indexed}: refused {end}, {} left", links(&g, 1)));
            }
        }
    }
    assert!(went.is_empty(), "links went past an open note that came after the look: {went:#?}");
}

/// VISIBLE AND NOT YET RECORDED as the statement looks: it finds the note, or its commit is
/// refused.
#[test]
fn a_note_not_yet_recorded_as_the_statement_looks_keeps_them() {
    let mut went = Vec::new();
    for indexed in [false, true] {
        for (what, theirs) in COMES {
            let g = graph(indexed);
            let kept: Arc<Mutex<Option<(GraphTxn, i64)>>> = Arc::default();
            let keep = Arc::clone(&kept);
            g.set_commit_window_hook_for_test(Some(Arc::new(move |g: &Graph, _: u64| {
                *keep.lock().unwrap_or_else(|e| e.into_inner()) = Some(g.with_txn(g.open_txn(), || count(g, &clear(1))));
            })));
            commit(&g, theirs);
            g.set_commit_window_hook_for_test(None);
            let ran = kept.lock().unwrap_or_else(|e| e.into_inner()).take();
            let (txn, deleted) = ran.expect("it ran in the window");
            let end = refused(&g, txn);
            println!("VERDICT {what}, an index: {indexed}: not yet recorded: deleted {deleted}, refused {end}");
            if links(&g, 1) != 5 {
                went.push(format!("{what}, an index: {indexed}: deleted {deleted}, refused {end}, {} left", links(&g, 1)));
            }
            assert_eq!(count(&g, &clear(1)), 0, "run again: {what}, an index: {indexed}");
        }
    }
    assert!(went.is_empty(), "links went past an open note the look was not told of: {went:#?}");
}
