//! What a statement deleted stays deleted for the whole of it, a subquery a
//! planner serves by running a statement of its own included (ledger
//! L-2234).
//!
//! A binding is a snapshot: after `DELETE n` the row still carries `n` as it
//! was, and a read of its properties or labels is refused
//! (`DeletedEntityAccess`) by the statement's record of what it deleted. The
//! record was begun again at every entry to the statement runner, and two
//! planners enter it inside a statement: the scalar prelude's probe (`MATCH …
//! WITH <scalar> MATCH …`) and the collect-fed top-k's prefix. A `CALL {}` or
//! `COUNT {}` body of either shape, run after a DELETE, emptied the record,
//! and the read after it answered from the snapshot of a node that no longer
//! exists.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// A body the scalar prelude's probe serves: it reads nothing of its row.
const PRELUDE: &str = "MATCH (t:T) WITH t.v AS v MATCH (x:M) WHERE x.i <= v RETURN count(x) AS k";

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE (:N {name: 'gone'})-[:R {w: 7}]->(:K {name: 'kept'}), (:T {v: 2}), (:M {i: 1}), (:M {i: 2}), (:M {i: 3})")
        .expect("the graph");
    g
}

fn run(g: &Graph, src: &str) -> Result<Vec<Vec<Value>>, String> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new()).map(|r| r.rows).map_err(|e| format!("{e:?}"))
}

fn refused_as_deleted(g: &Graph, src: &str) {
    match run(g, src) {
        Err(e) => assert!(e.contains("Deleted"), "`{src}` failed otherwise: {e}"),
        Ok(rows) => panic!("`{src}` read what the statement deleted: {rows:?}"),
    }
}

/// The premise: the body alone answers, and a read of a deleted node with
/// no body between is refused.
#[test]
fn a_read_of_what_the_statement_deleted_is_refused() {
    let g = graph();
    assert_eq!(run(&g, PRELUDE), Ok(vec![vec![Value::Int(2)]]));
    refused_as_deleted(&g, "MATCH (n:N) DETACH DELETE n WITH n RETURN n.name");
    refused_as_deleted(&graph(), "MATCH (n:N)-[r:R]->() DELETE r WITH r RETURN r.w");
}

/// AFTER A BODY A PLANNER SERVES BY A STATEMENT OF ITS OWN, the read is
/// refused as it is with no body: a CALL's, and a COUNT's in a projection.
#[test]
fn a_body_that_re_enters_the_runner_does_not_forget_what_was_deleted() {
    refused_as_deleted(
        &graph(),
        &format!("MATCH (n:N) DETACH DELETE n WITH n CALL {{ {PRELUDE} }} RETURN n.name, k"),
    );
    refused_as_deleted(
        &graph(),
        "MATCH (n:N) DETACH DELETE n WITH n, COUNT { MATCH (t:T) WITH t.v AS v MATCH (x:M) WHERE x.i <= v RETURN x } AS k \
         RETURN n.name, k",
    );
    refused_as_deleted(
        &graph(),
        &format!("MATCH (n:N)-[r:R]->() DELETE r WITH r CALL {{ {PRELUDE} }} RETURN r.w, k"),
    );
    // What was not deleted is read as before, and the delete is done.
    let g = graph();
    assert_eq!(
        run(&g, &format!("MATCH (n:N)-[:R]->(o:K) DETACH DELETE n WITH o CALL {{ {PRELUDE} }} RETURN o.name, k")),
        Ok(vec![vec![Value::Str("kept".into()), Value::Int(2)]])
    );
    assert_eq!(run(&g, "MATCH (n:N) RETURN count(n)"), Ok(vec![vec![Value::Int(0)]]));
}

/// A NEW STATEMENT BEGINS WITH NOTHING DELETED: the record is the
/// statement's, not the thread's.
#[test]
fn the_next_statement_begins_with_nothing_deleted() {
    // A statement that failed on its read of a deleted node: whether or not
    // its delete stands, the next statement reads whatever node is there.
    let g = graph();
    refused_as_deleted(&g, "MATCH (n:N) DETACH DELETE n WITH n RETURN n.name");
    let after = run(&g, "MATCH (n:N) RETURN n.name").expect("the next statement reads the label");
    assert!(after.is_empty() || after == [vec![Value::Str("gone".into())]], "{after:?}");
    assert_eq!(run(&g, "MATCH (k:K) RETURN k.name"), Ok(vec![vec![Value::Str("kept".into())]]));
    // And after one that deleted and ended.
    let g = graph();
    run(&g, "MATCH (n:N) DETACH DELETE n").expect("the delete");
    run(&g, "CREATE (:N {name: 'again'})").expect("the create");
    assert_eq!(run(&g, "MATCH (n:N) RETURN n.name"), Ok(vec![vec![Value::Str("again".into())]]));
}
