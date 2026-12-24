//! A NODE MADE BETWEEN THE SNAPSHOT AND THE WALK IS VALIDATED FROM THE
//! VERSION READ (ledger L-2522).
//!
//! A writing statement's walk reads its label's members as they stand when
//! it walks, after its transaction's snapshot. A member another transaction
//! made between the two is read at its first version, and the statement's
//! `WHERE` refuses it. Validated from the snapshot, as every read was, that
//! version alone refused the commit: a read conflict on the member's key, at
//! a version after the version the read was validated from, and no phantom,
//! since no predicate the statement registered matches the member. Validated
//! from the version it read, the store's clock taken before the walk, it
//! is admitted.
//!
//! The process-wide phantom count is read, so this file holds one test.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, GraphError, GraphTxn, run_query};
use engram_key::{Namespace, Realm};
use engram_store::{PHANTOM_CONFLICTS, Store};

const JOINED: &str = "MATCH (s:Src) MATCH (f:Far) WHERE f.key = s.key MERGE (s)-[:PAIR]->(f)";
/// A member the joined write's `WHERE` refuses: no `Src` asks for `k77`.
const BETWEEN: &str = "CREATE (:Far {id: 300, key: 'k77', note: 'n0', state: 'a'})";
const ADMITTED_BY_VERSION: &str = "store.a read admitted: nothing was committed to it after the version it read";
const PHANTOM: &str = "store.txn phantom conflicts";

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in [
        "UNWIND range(0, 199) AS i CREATE (:Far {id: i, key: 'k' + toString(i % 40), note: 'n0', state: 'a'})",
        "UNWIND range(1, 4) AS i CREATE (:Src {id: i, key: 'k' + toString(i)})",
    ] {
        rows(&g, q);
    }
    g.set_precision_locking(true);
    g
}

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows
}

/// The joined write run in a transaction opened before `BETWEEN` committed,
/// as an autocommit statement: the transaction, open, and the member's id.
fn joined_after_a_member_made(g: &Graph) -> (GraphTxn, u64) {
    let txn = g.open_txn();
    rows(g, BETWEEN);
    let id = match rows(g, "MATCH (f:Far {id: 300}) RETURN id(f) AS id").as_slice() {
        [row] => match row.as_slice() {
            [Value::Int(id)] => *id as u64,
            other => panic!("the member's id: {other:?}"),
        },
        other => panic!("one member made: {other:?}"),
    };
    let stmt = parse_statement(JOINED).unwrap_or_else(|e| panic!("parse {JOINED}: {e}"));
    let (txn, r) = g.with_autocommit_txn(txn, || run_query(g, &stmt, BTreeMap::new()));
    r.unwrap_or_else(|e| panic!("run {JOINED}: {e:?}"));
    (txn, id)
}

#[test]
fn a_member_made_between_the_snapshot_and_the_walk_refuses_the_commit_only_where_reads_stand_on_the_snapshot() {
    let phantoms = PHANTOM_CONFLICTS.load(Relaxed);

    // Every read validated from the snapshot.
    let g = graph();
    g.set_version_from_read_for_test(false);
    let (txn, id) = joined_after_a_member_made(&g);
    let (r, c) = engram_observe::with_counters(|| g.commit_owned_reporting(txn));
    let info = match r {
        Err((GraphError::TxnConflict, Some(info))) => info,
        other => panic!("validated from the snapshot, the member made meanwhile refuses the commit: {other:?}"),
    };
    let key = info.conflicting.first().expect("the key refused");
    println!(
        "refused on key {key:02x?}: read at {:?}, committed to at {:?}",
        info.read_at, info.moved_at
    );
    assert!(key.ends_with(&id.to_be_bytes()), "the key refused is the member's: {key:02x?}, id {id}");
    let read_at = info.read_at.expect("refused as a read");
    let moved_at = info.moved_at.expect("a commit moved it");
    assert!(moved_at > read_at, "committed to after the version the read was validated from: {read_at} {moved_at}");
    assert_eq!(c.get(PHANTOM).copied().unwrap_or(0), 0, "not as a phantom: {c:?}");
    assert_eq!(PHANTOM_CONFLICTS.load(Relaxed), phantoms, "the phantom count is unmoved");

    // Each read validated from the version it read.
    let g = graph();
    let (txn, _) = joined_after_a_member_made(&g);
    let (r, c) = engram_observe::with_counters(|| g.commit_owned_reporting(txn));
    if let Err((e, info)) = r {
        panic!("validated from the version it read, the member made before the walk is admitted: {e:?} {info:?}");
    }
    assert!(c.get(ADMITTED_BY_VERSION).copied().unwrap_or(0) >= 1, "admitted by the version it read: {c:?}");
    assert_eq!(PHANTOM_CONFLICTS.load(Relaxed), phantoms, "the phantom count is unmoved");
    assert_eq!(
        rows(&g, "MATCH (:Src)-[p:PAIR]->(:Far) RETURN count(p) AS n"),
        vec![vec![Value::Int(20)]],
        "each Src paired with the five Fars of its key"
    );
}
