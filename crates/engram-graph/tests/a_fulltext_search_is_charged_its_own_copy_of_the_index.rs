//! A FULLTEXT SEARCH INSIDE A TRANSACTION THAT HAS WRITTEN IS CHARGED THE COPY
//! IT MAKES OF THE INDEX.
//!
//! The index is every session's, so what the transaction has written is laid
//! over a copy of it, which holds the lengths of every document. The copy is
//! the statement's own, and is on its meter while it stands: a statement past
//! its share is refused by name instead of holding what no figure counts. A
//! search that needs no copy is charged none.
//!
//! The ceiling, the pool and the share floor are the process's: one test sets
//! them, and puts them back.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR, last_statement_peak};
use engram_graph::{Graph, QueryResult, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const DOCS: u64 = 5_000;
/// Fewer bytes than the least a copy holds for a document: its id and one
/// field's length, and the two lists that hold them.
const LEAST_A_DOC: u64 = 50;
const SEARCH: &str = "CALL db.index.fulltext.queryNodes('sheet_words', 'zebra') YIELD node RETURN count(node) AS k";

/// The process's three figures, put back when dropped.
struct Pool((u64, u64, u64));

impl Pool {
    fn of(pool: u64) -> Pool {
        Pool((MEMORY_MAX_MB.swap(1000, Relaxed), STATEMENT_POOL.swap(pool, Relaxed), STATEMENT_SHARE_FLOOR.swap(pool, Relaxed)))
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.0.0, Relaxed);
        STATEMENT_POOL.store(self.0.1, Relaxed);
        STATEMENT_SHARE_FLOOR.store(self.0.2, Relaxed);
    }
}

fn run(g: &Graph, src: &str) -> Result<QueryResult, RunError> {
    run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")), BTreeMap::new())
}

/// How many the search finds, and the most its statement held.
fn search(g: &Graph) -> (Value, u64) {
    let rows = run(g, SEARCH).expect("the search").rows;
    (rows[0][0].clone(), last_statement_peak())
}

#[test]
fn a_search_beside_its_transactions_writes_is_charged_its_copy_of_the_index() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE FULLTEXT INDEX sheet_words FOR (s:Sheet) ON EACH [s.note]").expect("the index");
    run(&g, &format!("UNWIND range(1, {DOCS}) AS i CREATE (:Sheet {{n: i, note: 'plain ' + toString(i)}})")).expect("sheets");
    run(&g, "CREATE (:Other {n: 0})").expect("another");
    let _pool = Pool::of(1 << 30);
    let (none, plain) = search(&g);
    assert_eq!(none, Value::Int(0));
    g.begin_txn().expect("begin");
    run(&g, "MATCH (o:Other) SET o.n = 1").expect("a write the index does not cover");
    let (none, beside) = search(&g);
    run(&g, "CREATE (:Sheet {n: 0, note: 'zebra'})").expect("a write it covers");
    let (one, copied) = search(&g);
    STATEMENT_POOL.store(DOCS * LEAST_A_DOC, Relaxed);
    STATEMENT_SHARE_FLOOR.store(DOCS * LEAST_A_DOC, Relaxed);
    let refused = run(&g, SEARCH);
    g.rollback_txn();
    assert_eq!((none, one), (Value::Int(0), Value::Int(1)), "the transaction's own sheet");
    let least = DOCS * LEAST_A_DOC;
    assert!(plain < least && beside < least, "a search that makes no copy is charged one: {plain} and {beside}");
    assert!(copied >= least, "the copy of an index of {DOCS} documents is not on the statement's meter: {copied} bytes");
    assert!(matches!(refused, Err(RunError::StatementMemory { .. })), "past its share, and not refused by name: {refused:?}");
}
