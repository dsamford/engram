#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! Ledger L-2451: a transaction begun on its thread with `Graph::begin_txn`
//! and committed with `Graph::commit_txn` is guarded by its predicates as an
//! owned transaction committed with `Graph::commit_owned` is, and keeps the
//! test of its hops' ranges it had (ledger L-2285).
//!
//! T1 reads and writes; T2, on another thread, commits first; then T1
//! commits, through either API, and the counters its commit moved name what
//! refused it.
//! - A hop: T1 sets the Marker no `STOWED_IN` leaves; T2 stows the Marker.
//!   Under precision locking T1 is refused on the hop's range; with it off,
//!   T1 commits.
//! - A predicate: T1 finds no `(:Depot {n: 9})` and sets the Marker; T2
//!   makes a Depot. Under precision locking a Depot 9 refuses T1 as a
//!   phantom and nothing of T1 is published; a Depot 8 refuses nothing; with
//!   precision locking off T1 commits beside a Depot 9, as read-set
//!   validation alone admits, so what refuses it is the guard. `commit_txn`
//!   built no guard before, and T1 committed through it beside a Depot 9.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, GraphError, GraphTxn, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const READ: &str = "MATCH (d:Depot {n: 9}) RETURN count(d) AS k";
const WRITE: &str = "MATCH (m:Marker) SET m.seen = 1";
const ALONE: &str = "MATCH (m:Marker) WHERE NOT (m)-[:STOWED_IN]->(:Depot) SET m.seen = 1";
const STOW: &str = "MATCH (m:Marker), (d:Depot {n: 0}) CREATE (m)-[:STOWED_IN]->(d)";
const SEEN: &str = "MATCH (m:Marker) WHERE m.seen = 1 RETURN count(m) AS k";
const PHANTOM: &str = "store.txn phantom conflicts";
// The hop's range narrowed to its end's labels: a filtered range read.
const RANGE: &str = "store.txn conflicts on a filtered range read";

#[derive(Clone, Copy, Debug)]
enum Api {
    /// `Graph::begin_txn`, the statements on the thread, `Graph::commit_txn`.
    Thread,
    /// `Graph::open_txn`, the statements through `Graph::with_txn`,
    /// `Graph::commit_owned`.
    Owned,
}

/// The one count a statement returns.
fn count(g: &Graph, src: &str) -> i64 {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let r = run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}"));
    match r.rows.as_slice() {
        [row] => match row.as_slice() {
            [Value::Int(k)] => *k,
            other => panic!("{src}: one count, got {other:?}"),
        },
        other => panic!("{src}: one row, got {other:?}"),
    }
}

/// A statement inside `txn`, the transaction left open.
fn run_in(g: &Graph, txn: GraphTxn, src: &str) -> (GraphTxn, Vec<Vec<Value>>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (txn, r) = g.with_txn(txn, || run_query(g, &q, BTreeMap::new()));
    (txn, r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows)
}

/// A statement in a transaction of its own, committed.
fn stmt(g: &Graph, src: &str) {
    let (txn, _) = run_in(g, g.open_txn(), src);
    g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}"));
}

fn moved(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// T1's statements through `api`, T2's on another thread, then T1's commit:
/// its result, the counters the commit moved, and the graph after it.
fn stage(api: Api, precision: bool, reader: &[&str], maker: &str) -> (Result<(), GraphError>, BTreeMap<String, u64>, Graph) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_precision_locking(precision);
    stmt(&g, "CREATE (:Depot {n: 0}), (:Depot {n: 1}), (:Depot {n: 2}), (:Marker)");
    let mut owned = match api {
        Api::Thread => {
            g.begin_txn().expect("begin");
            None
        }
        Api::Owned => Some(g.open_txn()),
    };
    for src in reader {
        let rows = match owned.take() {
            None => {
                let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
                run_query(&g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows
            }
            Some(txn) => {
                let (txn, rows) = run_in(&g, txn, src);
                owned = Some(txn);
                rows
            }
        };
        if *src == READ {
            assert_eq!(rows, vec![vec![Value::Int(0)]], "{api:?}: T1 finds no Depot 9");
        }
    }
    std::thread::scope(|s| {
        s.spawn(|| stmt(&g, maker)).join().expect("T2's thread");
    });
    let (r, c) = engram_observe::with_counters(|| match owned {
        Some(txn) => g.commit_owned(txn),
        None => g.commit_txn(),
    });
    (r, c, g)
}

#[test]
fn a_transaction_begun_on_the_thread_is_guarded_by_its_predicates() {
    // What `commit_txn` tested before: a hop's range.
    for api in [Api::Owned, Api::Thread] {
        let (r, c, g) = stage(api, true, &[ALONE], STOW);
        assert!(matches!(r, Err(GraphError::TxnConflict)), "{api:?}: a Marker stowed meanwhile refuses T1, got {r:?}");
        assert_eq!((moved(&c, RANGE), moved(&c, PHANTOM)), (1, 0), "{api:?}: refused on the hop's range: {c:#?}");
        assert_eq!(count(&g, SEEN), 0, "{api:?}: nothing of T1 is published");
        println!("CASE {api:?} hop, precision locking on: refused on the hop's range");

        let (r, _, g) = stage(api, false, &[ALONE], STOW);
        assert!(r.is_ok(), "{api:?}: with precision locking off T1 commits, got {r:?}");
        assert_eq!(count(&g, SEEN), 1, "{api:?}: T1 is published");
        println!("CASE {api:?} hop, precision locking off: committed");
    }
    // What it did not: its predicates.
    for api in [Api::Owned, Api::Thread] {
        let (r, c, g) = stage(api, true, &[READ, WRITE], "CREATE (:Depot {n: 9})");
        assert!(matches!(r, Err(GraphError::TxnConflict)), "{api:?}: a Depot 9 made meanwhile refuses T1, got {r:?}");
        assert_eq!((moved(&c, PHANTOM), moved(&c, RANGE)), (1, 0), "{api:?}: refused by its predicates: {c:#?}");
        assert_eq!(count(&g, SEEN), 0, "{api:?}: nothing of T1 is published");
        assert_eq!(count(&g, READ), 1, "{api:?}: T2's Depot 9 stands");
        if let Api::Thread = api {
            g.begin_txn().expect("a refused commit leaves no transaction on the thread");
            g.rollback_txn();
        }
        println!("CASE {api:?} Depot 9, precision locking on: refused as a phantom");

        let (r, c, g) = stage(api, true, &[READ, WRITE], "CREATE (:Depot {n: 8})");
        assert!(r.is_ok(), "{api:?}: a Depot 8 refuses nothing, got {r:?}");
        assert_eq!(moved(&c, PHANTOM), 0, "{api:?}: a Depot 8 is no phantom");
        assert_eq!(count(&g, SEEN), 1, "{api:?}: T1 is published");
        println!("CASE {api:?} Depot 8, precision locking on: committed");

        let (r, c, g) = stage(api, false, &[READ, WRITE], "CREATE (:Depot {n: 9})");
        assert!(r.is_ok(), "{api:?}: with precision locking off T1 commits, got {r:?}");
        assert_eq!(moved(&c, PHANTOM), 0, "{api:?}: no guard, no phantom");
        assert_eq!(count(&g, SEEN), 1, "{api:?}: T1 is published");
        println!("CASE {api:?} Depot 9, precision locking off: committed");
    }
}
