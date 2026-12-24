//! An index probe after a write reads only the written nodes its value could
//! match (ledger L-2317).
//!
//! In a transaction that had written, every index probe took every node the
//! transaction had written as a candidate, and each was read in full to be
//! checked: a batch of k writes and p probes read k x p nodes. An UNWIND of
//! 10,000 articles that creates each and then seeks its interests by an index
//! did not finish in six minutes.
//!
//! Held here: such a batch reads a number of nodes in proportion to its rows;
//! and the transaction's own writes are still found, under the value they
//! have now and not the one they had: a node created and sought in one
//! statement, a key changed and a node deleted in an explicit transaction, an
//! integer key sought by an equal float, a key written twice.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const MATERIALISED: &str = "graph.nodes materialised in full";
const FOLDED: &str = "graph.index probe folded a transaction's writes into its overlay";

fn counted(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c.into_iter().collect())
}

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    counted(g, src).0
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// 300 interests with a declared index on `id`.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(&g, "UNWIND range(0, 299) AS k CREATE (:Cobble {id: k, name: 'i-' + toString(k)})");
    let index = parse_any("CREATE INDEX interest_id FOR (i:Cobble) ON (i.id)").expect("parse the index");
    run_stmt(&g, &index, BTreeMap::new()).expect("the index");
    g
}

/// A BATCH THAT CREATES AND THEN SEEKS reads nodes in proportion to its rows,
/// not to its rows times its writes, and makes every relationship. In a
/// transaction, as the server runs a statement: outside one, each write
/// commits as it is made and there is no overlay.
#[test]
fn a_batch_that_creates_and_then_seeks_reads_in_proportion_to_its_rows() {
    let g = estate();
    g.begin_txn().expect("begin");
    let (_, c) = counted(
        &g,
        "UNWIND range(0, 1999) AS a CREATE (art:Article {a: a}) WITH art, a UNWIND range(0, 3) AS j \
         MATCH (mi:Cobble {id: (a * 7 + j * 13) % 300}) CREATE (art)-[:DRIFTS_TO]->(mi)",
    );
    g.commit_txn().expect("commit");
    assert_eq!(rows(&g, "MATCH (:Article)-[r:DRIFTS_TO]->(:Cobble) RETURN count(r) AS n"), [vec![Value::Int(8_000)]]);
    assert!(count(&c, FOLDED) >= 1, "{c:#?}");
    // Before: about 8,000 probes x 1,000 written articles on average.
    assert!(count(&c, MATERIALISED) <= 40_000, "{} nodes read in full for 8,000 probes", count(&c, MATERIALISED));
}

/// A NODE CREATED AND SOUGHT in one statement is found; one created with a
/// key the probe does not ask for is not.
#[test]
fn a_node_created_in_the_statement_is_found_by_its_key() {
    let g = estate();
    assert_eq!(
        rows(
            &g,
            "CREATE (:Cobble {id: 5000}) CREATE (:Cobble {id: 5001}) WITH 1 AS x \
             MATCH (i:Cobble {id: 5000}) RETURN count(i) AS n, collect(i.id) AS ids"
        ),
        [vec![Value::Int(1), Value::List(vec![Value::Int(5000)].into())]]
    );
}

/// IN AN EXPLICIT TRANSACTION: a key changed is found under its new value and
/// not its old, a node deleted is not found, an integer key is found by an
/// equal float, a key written twice is found under the second, and all of it
/// is gone after a rollback.
#[test]
fn a_transactions_own_writes_are_found_under_the_values_they_have_now() {
    let g = estate();
    g.begin_txn().expect("begin");
    rows(&g, "MATCH (i:Cobble {id: 7}) SET i.id = 7007");
    rows(&g, "MATCH (i:Cobble {id: 8}) DETACH DELETE i");
    rows(&g, "CREATE (:Cobble {id: 9009})");
    rows(&g, "CREATE (n:Cobble {id: 9010}) SET n.id = 9011");
    let ask = |v: &str| rows(&g, &format!("MATCH (i:Cobble {{id: {v}}}) RETURN count(i) AS n"))[0][0].clone();
    assert_eq!(ask("7007"), Value::Int(1), "the new value");
    assert_eq!(ask("7"), Value::Int(0), "the old value");
    assert_eq!(ask("8"), Value::Int(0), "a deleted node");
    assert_eq!(ask("9009"), Value::Int(1), "a created node");
    assert_eq!(ask("9009.0"), Value::Int(1), "an integer key by an equal float");
    assert_eq!(ask("9010"), Value::Int(0), "a key written over");
    assert_eq!(ask("9011"), Value::Int(1), "the key written last");
    // A second statement's probe folds only the writes since the first's.
    rows(&g, "CREATE (:Cobble {id: 9012})");
    assert_eq!(ask("9012"), Value::Int(1), "a write after an earlier probe");
    assert_eq!(ask("9009"), Value::Int(1), "an earlier write still found");
    g.rollback_txn();
    assert_eq!(ask("7"), Value::Int(1), "the old value after the rollback");
    assert_eq!(ask("7007"), Value::Int(0), "the new value gone with the rollback");
    assert_eq!(ask("9009"), Value::Int(0), "a created node gone with the rollback");
    // A new transaction's probe does not see the last one's overlay.
    g.begin_txn().expect("begin again");
    rows(&g, "CREATE (:Cobble {id: 9100})");
    assert_eq!(ask("9009"), Value::Int(0), "the rolled-back transaction's write");
    assert_eq!(ask("9100"), Value::Int(1), "this transaction's write");
    g.commit_txn().expect("commit");
    assert_eq!(ask("9100"), Value::Int(1), "committed");
}
