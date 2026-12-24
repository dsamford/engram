#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A rival that commits inside a MERGE, after it has found no relationship
//! between its two bound nodes and before it creates one, leaves one
//! relationship (ledgers L-2243, L-2686).
//!
//! The rival lands where the race hook stands: the MERGE has looked, and has
//! written nothing. It creates, and its commit is refused, for the range of the
//! pair it read is one another has written since its snapshot, whichever road
//! looked: with no map on the relationship or with one, and through the
//! general matcher, which a path variable takes; with precision locking off
//! and on. Run again, it finds the rival's.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn try_commit(g: &Graph, src: &str) -> Result<(), GraphError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (txn, r) = g.with_txn(g.open_txn(), || run_stmt(g, &stmt, BTreeMap::new()));
    r.unwrap_or_else(|e| panic!("run {src}: {e:?}"));
    g.commit_owned(txn)
}

fn count(g: &Graph, pattern: &str) -> i64 {
    let stmt = parse_any(&format!("MATCH {pattern} RETURN count(*)")).expect("parse");
    match run_stmt(g, &stmt, BTreeMap::new()).expect("a count").rows[0][0] {
        Value::Int(n) => n,
        ref v => panic!("a count answered {v:?}"),
    }
}

#[test]
fn a_rival_inside_the_merge_leaves_one_relationship() {
    const BIND: &str = "MATCH (a:A {k: 1}), (c:C {k: 1})";
    for precision in [false, true] {
        for map in ["", " {q: 'x'}"] {
            for mine in [
                format!("{BIND} MERGE (a)-[v:T{map}]->(c)"),
                format!("{BIND} MERGE (c)<-[v:T{map}]-(a)"),
                format!("{BIND} MERGE p = (a)-[v:T{map}]->(c)"),
            ] {
                let said = format!("`{mine}`, precision locking {precision}");
                let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
                g.set_precision_locking(precision);
                try_commit(&g, "CREATE (:A {k: 1}), (:C {k: 1})").expect("the nodes");
                let landed = Arc::new(AtomicU64::new(0));
                g.set_merge_race_hook_for_test(Some(Arc::new({
                    let (other, landed) = (Arc::clone(&g), Arc::clone(&landed));
                    let rival = format!("{BIND} CREATE (a)-[:T{map}]->(c)");
                    move |_: &Graph| {
                        // Another thread: another session's transaction.
                        std::thread::scope(|s| {
                            s.spawn(|| try_commit(&other, &rival).expect("the rival commits"));
                        });
                        landed.fetch_add(1, Ordering::Relaxed);
                    }
                })));
                let done = try_commit(&g, &mine);
                g.set_merge_race_hook_for_test(None);
                assert_eq!(landed.load(Ordering::Relaxed), 1, "{said}: the rival landed inside the MERGE");
                assert!(matches!(done, Err(GraphError::TxnConflict)), "{said}: it committed beside its rival: {done:?}");
                assert_eq!(count(&g, "()-[:T]->()"), 1, "{said}: the rival's alone");
                try_commit(&g, &mine).unwrap_or_else(|e| panic!("{said}: run again: {e:?}"));
                assert_eq!(count(&g, "()-[:T]->()"), 1, "{said}: run again, it finds the rival's");
            }
        }
    }
}
