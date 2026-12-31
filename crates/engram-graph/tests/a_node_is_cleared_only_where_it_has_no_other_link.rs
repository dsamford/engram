//! A statement deletes a node's links, or the node, only where the node has no link of
//! another kind: it counts every link and the ones of its own kinds, and goes on where they
//! are as many. One of another kind that was there before, that another transaction commits
//! after the count, or that is visible and not yet recorded as the statement counts, keeps
//! what the statement would have deleted.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, GraphTxn, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Answer = Result<Vec<Vec<Value>>, RunError>;

fn asked(g: &Graph, src: &str) -> Answer {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows)
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    asked(g, src).unwrap_or_else(|e| panic!("run {src}: {e:?}"))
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

const EVERY: &str = "COUNT { (a)-[]->() } + COUNT { (a)<-[]-() }";
const ITS_OWN: &str = "COUNT { (a)-[:A]->() } + COUNT { (a)<-[:B]-() }";

/// Deletes the `A` links of the items `found` finds, `limit` at most, where each has none
/// but its `A` out and its `B` in.
fn links_of(found: &str, limit: usize) -> String {
    format!(
        "{found} WHERE {EVERY} = {ITS_OWN} MATCH (a)-[l:A]->(o) WITH a, l, o ORDER BY a.id, o.k LIMIT {limit} \
         DELETE l RETURN count(*) AS n"
    )
}

/// Deletes the items `found` finds that have no link.
fn node_of(found: &str) -> String {
    format!("{found} WHERE {EVERY} = 0 DELETE a RETURN count(*) AS n")
}

/// Item 1 has five `A` out and a `B` in, item 2 the same, items 3 and 4 no link. Every type
/// has its token, and the tables the counts are read from are at hand.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE INDEX item_id FOR (n:Item) ON (n.id)");
    run(&g, "UNWIND range(1, 4) AS i CREATE (:Item {id: i})");
    run(&g, "UNWIND range(1, 20) AS k CREATE (:Thing {k: k})");
    run(&g, "MATCH (a:Item), (o:Thing) WHERE a.id <= 2 AND o.k <= 5 CREATE (a)-[:A]->(o)");
    run(&g, "MATCH (a:Item), (o:Thing {k: 6}) WHERE a.id <= 2 CREATE (o)-[:B]->(a)");
    run(&g, "MATCH (a:Thing {k: 7}), (b:Thing {k: 8}) CREATE (a)-[:F]->(b)");
    g.set_precision_locking(true);
    g.set_degree_table_after(0);
    for _ in 0..2 {
        let reads = format!("MATCH (a:Item) RETURN a.id AS i, {EVERY} AS every, {ITS_OWN} AS own ORDER BY i");
        let told = run(&g, &reads);
        let row = |i, n| vec![Value::Int(i), Value::Int(n), Value::Int(n)];
        assert_eq!(told, vec![row(1, 6), row(2, 6), row(3, 0), row(4, 0)], "the premise");
        let (txn, again) = g.with_txn(g.open_txn(), || run(&g, &reads));
        assert_eq!(again, told, "the premise, in a transaction");
        g.rollback_owned(txn);
    }
    g
}

/// Of an item: whether it is there, and how many links it has, by a walk of them.
fn left(g: &Graph, id: i64) -> (i64, i64) {
    let there = count(g, &format!("MATCH (a:Item {{id: {id}}}) RETURN count(a) AS n"));
    (there, count(g, &format!("MATCH (a:Item {{id: {id}}})-[r]-() RETURN count(r) AS n")))
}

/// The two statements, each with the item it is run for and the links that item has.
fn both() -> [(&'static str, i64, i64, String); 2] {
    [
        ("its links", 1, 6, links_of("MATCH (a:Item {id: 1})", 1000)),
        ("the node", 3, 0, node_of("MATCH (a:Item {id: 3})")),
    ]
}

/// A link of another kind, out of the item and into it.
fn others(id: i64) -> [(&'static str, String); 2] {
    let found = format!("MATCH (a:Item {{id: {id}}}), (o:Thing {{k: 9}})");
    [("out", format!("{found} CREATE (a)-[:F]->(o)")), ("in", format!("{found} CREATE (o)-[:F]->(a)"))]
}

#[test]
fn a_link_of_another_kind_that_was_there_keeps_them() {
    for (what, id, links, delete) in both() {
        for (way, other) in others(id) {
            let g = graph();
            commit(&g, &other);
            assert_eq!(count(&g, &delete), 0, "{what}, a link {way}");
            assert_eq!(left(&g, id), (1, links + 1), "{what}, a link {way}");
        }
    }
}

/// COMMITTED AFTER THE COUNT and before the statement's own commit: that one is refused, and
/// run again nothing goes.
#[test]
fn a_link_committed_after_the_count_refuses_the_delete() {
    for (what, id, links, delete) in both() {
        for (way, other) in others(id) {
            let g = graph();
            let (txn, deleted) = g.with_txn(g.open_txn(), || count(&g, &delete));
            assert_eq!(deleted, links.clamp(1, 5), "the premise: it counted before the link: {what}, {way}");
            commit(&g, &other);
            let ended = g.commit_owned(txn);
            assert!(
                matches!(ended, Err(GraphError::TxnConflict)),
                "a delete stood beside a link of another kind committed since its count: {what}, {way}: {ended:?}"
            );
            assert_eq!(left(&g, id), (1, links + 1), "{what}, {way}");
            assert_eq!(count(&g, &delete), 0, "run again: {what}, {way}");
            assert_eq!(left(&g, id), (1, links + 1), "run again: {what}, {way}");
        }
    }
}

/// VISIBLE AND NOT YET RECORDED as the statement begins and counts: whatever it counted,
/// nothing goes. The statement says so, or its commit is refused.
#[test]
fn a_link_not_yet_recorded_as_the_statement_counts_keeps_them() {
    let (mut went, mut missed) = (Vec::new(), 0);
    for (what, id, links, delete) in both() {
        for (way, other) in others(id) {
            let g = graph();
            let kept: Arc<Mutex<Option<(GraphTxn, Answer)>>> = Arc::default();
            let (keep, src) = (Arc::clone(&kept), delete.clone());
            g.set_commit_window_hook_for_test(Some(Arc::new(move |g: &Graph, _: u64| {
                *keep.lock().unwrap_or_else(|e| e.into_inner()) = Some(g.with_txn(g.open_txn(), || asked(g, &src)));
            })));
            commit(&g, &other);
            g.set_commit_window_hook_for_test(None);
            let ran = kept.lock().unwrap_or_else(|e| e.into_inner()).take();
            let (txn, told) = ran.expect("it ran in the window");
            let end = match told {
                Ok(rows) => {
                    let kept_them = rows == vec![vec![Value::Int(0)]];
                    missed += usize::from(!kept_them);
                    match g.commit_owned(txn) {
                        Ok(()) if kept_them => "counted it",
                        Ok(()) => "MISSED IT AND STOOD",
                        Err(GraphError::TxnConflict) => "its commit was refused",
                        Err(e) => panic!("{what}, {way}: {e:?}"),
                    }
                }
                Err(RunError::Graph(GraphError::StillConnected(_))) => {
                    missed += 1;
                    g.rollback_owned(txn);
                    "missed it, and the delete found the node connected"
                }
                Err(RunError::Graph(GraphError::TxnConflict)) => {
                    g.rollback_owned(txn);
                    "its statement was refused"
                }
                Err(e) => panic!("{what}, {way}: {e:?}"),
            };
            println!("VERDICT {what}, a link {way}: {end}");
            let now = left(&g, id);
            if now != (1, links + 1) {
                went.push(format!("{what}, a link {way}: {end}: {now:?} left"));
            }
            assert_eq!(count(&g, &delete), 0, "run again: {what}, a link {way}");
        }
    }
    assert!(went.is_empty(), "a delete went past a link of another kind it had not counted: {went:#?}");
    assert!(missed > 0, "the premise: a count from the tables did not hold the link");
}

/// WITH NO OTHER LINK all go, and the count is of what went.
#[test]
fn with_no_other_link_they_go() {
    for (what, id, _, delete) in both() {
        for within in [false, true] {
            let g = graph();
            let deleted = if within {
                let (txn, n) = g.with_txn(g.open_txn(), || count(&g, &delete));
                g.commit_owned(txn).expect("nothing beside it");
                n
            } else {
                count(&g, &delete)
            };
            let what = format!("{what}, in a transaction: {within}");
            if id == 1 {
                assert_eq!((deleted, left(&g, 1)), (5, (1, 1)), "{what}: its `B` stays");
            } else {
                assert_eq!((deleted, left(&g, 3)), (1, (0, 0)), "{what}");
            }
            assert_eq!(left(&g, 2), (1, 6), "{what}: another item keeps its links");
            assert_eq!(count(&g, &delete), 0, "{what}: run again");
        }
    }
}

/// MORE LINKS THAN THE LIMIT: as many go as it says, in its order, and the next run takes
/// up where it ended.
#[test]
fn as_many_go_as_the_limit_says() {
    let g = graph();
    let delete = links_of("MATCH (a:Item {id: 1})", 3);
    assert_eq!(count(&g, &delete), 3);
    let still = run(&g, "MATCH (:Item {id: 1})-[:A]->(o) RETURN o.k AS k ORDER BY k");
    assert_eq!(still, vec![vec![Value::Int(4)], vec![Value::Int(5)]]);
    assert_eq!((count(&g, &delete), count(&g, &delete)), (2, 0));
}

/// ONE ID TWICE: the count is of rows, so a link or a node that two rows name is counted
/// twice and goes once, and the LIMIT is of rows too.
#[test]
fn an_id_given_twice_is_counted_twice_and_deleted_once() {
    let twice = |id: i64| format!("UNWIND [{id}, {id}] AS i MATCH (a:Item {{id: i}})");
    let g = graph();
    assert_eq!((count(&g, &links_of(&twice(1), 1000)), left(&g, 1)), (10, (1, 1)));
    assert_eq!((count(&g, &links_of(&twice(2), 3)), left(&g, 2)), (3, (1, 4)), "three rows, two links");
    assert_eq!((count(&g, &node_of(&twice(3))), left(&g, 3)), (2, (0, 0)));
}
