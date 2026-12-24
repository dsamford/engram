#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A batch MERGE's rows cost what a row costs, not what the rows before them
//! do (ledger L-2680), and a count inside a transaction is what a count of
//! its rows gives.
//!
//! `UNWIND $rows AS row MERGE (v:C {k: row.k})` asked for the label's size at
//! every row, and the answer read every node the statement had made, one by
//! one: 250 point reads a row over 500 rows, 1,000 over 2,000.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const GETS: &str = "store.gets";

fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run_stmt(g, &parse_any(q).expect("parse"), BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e:?}")).rows
}

fn commit(g: &Graph, q: &str) {
    g.begin_txn().expect("begin");
    run(g, q);
    g.commit_txn().expect("commit");
}

fn count(g: &Graph, label: &str) -> i64 {
    match run(g, &format!("MATCH (v:{label}) RETURN count(v) AS n"))[..] {
        [ref r] => match r[..] {
            [Value::Int(n)] => n,
            _ => panic!("{r:?}"),
        },
        ref r => panic!("{r:?}"),
    }
}

fn graph(indexed: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    if indexed {
        run(&g, "CREATE INDEX c_k FOR (v:C) ON (v.k)");
    }
    commit(&g, "UNWIND range(0, 299) AS i CREATE (:C {k: 'old' + toString(i), n: i})");
    g
}

/// The point reads a row of a MERGE of `n` new keys and then, `n` times, of a
/// key there is: a seek that finds something is weighed against its label's
/// size, which the transaction's `n` rows are in (one that finds nothing asks
/// nothing, ledger L-2687).
fn gets_a_row(n: i64) -> f64 {
    let g = graph(true);
    g.begin_txn().expect("begin");
    let q = format!(
        "UNWIND range(1, {n}) AS i MERGE (v:C {{k: 'new' + toString(i)}}) SET v.n = i MERGE (o:C {{k: 'old1'}})"
    );
    let (_, t) = engram_observe::with_trace(|| run(&g, &q));
    g.commit_txn().expect("commit");
    assert_eq!(count(&g, "C"), 300 + n, "the fixture");
    t.counters().get(GETS).copied().unwrap_or(0) as f64 / n as f64
}

/// THE READS A ROW DO NOT FOLLOW THE BATCH.
#[test]
fn a_batch_merge_reads_as_much_a_row_whatever_its_rows() {
    let (few, many) = (gets_a_row(100), gets_a_row(800));
    assert!(many <= few + 8.0, "a MERGE's row reads the rows before it: {few:.1} reads a row over 100 rows, {many:.1} over 800");
}

/// THE COUNT IS THE ROWS': asked between the writes of one transaction that
/// makes, deletes, makes again, and takes the label off and puts it back, and
/// with another's commit between, it is what the transaction's rows say.
#[test]
fn a_count_between_a_transactions_writes_is_what_its_rows_say() {
    for indexed in [true, false] {
        let g = graph(indexed);
        g.begin_txn().expect("begin");
        assert_eq!(count(&g, "C"), 300);
        for (q, want) in [
            ("UNWIND range(1, 5) AS i CREATE (:C {k: 'a' + toString(i)})", 305),
            ("MATCH (v:C {k: 'a1'}) DELETE v", 304),
            ("CREATE (:C {k: 'a1'})", 305),
            ("MATCH (v:C {k: 'old7'}) DELETE v", 304),
            ("MATCH (v:C {k: 'old8'}) REMOVE v:C", 303),
            ("MATCH (v {k: 'old8'}) SET v:C", 304),
            ("MATCH (v:C {k: 'a2'}) REMOVE v:C", 303),
            ("MERGE (v:C {k: 'a3'}) SET v.n = 1", 303),
            ("MERGE (v:C {k: 'b'}) SET v.n = 1", 304),
        ] {
            run(&g, q);
            assert_eq!(count(&g, "C"), want, "after `{q}`, indexed {indexed}");
            let listed = run(&g, "MATCH (v:C) RETURN v.k AS k").len() as i64;
            assert_eq!(listed, want, "the fixture: the rows after `{q}`, indexed {indexed}");
        }
        g.commit_txn().expect("commit");
        assert_eq!(count(&g, "C"), 304, "committed, indexed {indexed}");
    }
}

/// ANOTHER'S COMMIT MOVES THE COUNT AS IT MOVES THE ROWS.
#[test]
fn a_count_beside_anothers_commit_is_what_the_rows_say() {
    let g = graph(true);
    let mine = g.open_txn();
    let (mine, _) = g.with_txn(mine, || run(&g, "UNWIND range(1, 5) AS i CREATE (:C {k: 'a' + toString(i)})"));
    let (mine, before) = g.with_txn(mine, || (count(&g, "C"), run(&g, "MATCH (v:C) RETURN v.k AS k").len() as i64));
    assert_eq!(before.0, before.1);
    commit(&g, "UNWIND range(1, 3) AS i CREATE (:C {k: 'theirs' + toString(i)})");
    let (mine, after) = g.with_txn(mine, || (count(&g, "C"), run(&g, "MATCH (v:C) RETURN v.k AS k").len() as i64));
    assert_eq!(after.0, after.1, "beside another's commit the count is not the rows'");
    // It counted what the other made more of, and wrote: its commit is refused.
    assert!(matches!(g.commit_owned(mine), Err(GraphError::TxnConflict)), "a count another moved was committed on");
    assert_eq!(count(&g, "C"), 303);
}
