//! A session's transaction must survive being CONTINUED ON ANOTHER THREAD:
//! the statement run on the second thread reads what the first thread wrote,
//! and the commit publishes both.
//!
//! A session OWNS its `GraphTxn` and installs it into a thread-local only for
//! the duration of each statement (`Graph::with_txn`). Nothing ties a session
//! to one worker thread — a server that hands a session's next message to
//! whichever worker is free moves the transaction between threads between
//! statements. Two things have to hold for that to be sound, and this pins
//! both:
//!
//! * `GraphTxn` is `Send` (also asserted at compile time beside its
//!   definition, so a future non-thread-safe field fails the BUILD rather than
//!   this test);
//! * EVERYTHING the transaction needs travels inside the value. If any of its
//!   state had been left behind in the first thread's thread-locals — the
//!   buffered writes, or the touched-set that tells the derived structures what
//!   changed — the second thread would not see the first thread's node, or the
//!   commit would publish rows the indexes never hear about and a label scan
//!   after the commit would miss them.
#![allow(clippy::disallowed_methods)] // real threads are the subject of the test

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphTxn, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn count(g: &Graph, src: &str) -> i64 {
    match run(g, src)[0][0] {
        Value::Int(n) => n,
        ref other => panic!("{other:?}"),
    }
}

#[test]
fn a_transaction_moved_between_threads_reads_its_own_writes_and_commits_them() {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));

    // Thread A: open the transaction and run its first statement.
    let a = Arc::clone(&g);
    let txn: GraphTxn = std::thread::spawn(move || {
        let txn = a.open_txn();
        let (txn, ()) = a.with_txn(txn, || {
            run(&a, "CREATE (:Moved {who: 'a'})");
        });
        // Taken back out: nothing of the transaction stays on this thread.
        assert!(!a.in_txn(), "thread A still has the transaction installed after its statement");
        txn
    })
    .join()
    .expect("thread A does not panic");

    // Nothing is published yet: the main thread, with no transaction, sees none.
    assert_eq!(count(&g, "MATCH (n:Moved) RETURN count(n)"), 0, "a buffered write leaked before the commit");

    // Thread B: continue the SAME transaction, read A's write, add another, commit.
    let b = Arc::clone(&g);
    std::thread::spawn(move || {
        assert!(!b.in_txn(), "thread B starts with no transaction of its own");
        let (txn, seen) = b.with_txn(txn, || {
            let seen = count(&b, "MATCH (n:Moved {who: 'a'}) RETURN count(n)");
            run(&b, "CREATE (:Moved {who: 'b'})");
            (seen, count(&b, "MATCH (n:Moved) RETURN count(n)"))
        });
        assert_eq!(seen.0, 1, "thread B does not read the node thread A wrote in the same transaction");
        assert_eq!(seen.1, 2, "thread B does not read both of the transaction's writes");
        assert!(!b.in_txn());
        b.commit_owned(txn).expect("the moved transaction commits on thread B");
    })
    .join()
    .expect("thread B does not panic");

    // Committed: visible to a thread that took no part, by label scan and by
    // property — the derived structures heard about both writes.
    assert_eq!(count(&g, "MATCH (n:Moved) RETURN count(n)"), 2, "the commit did not publish both nodes");
    assert_eq!(count(&g, "MATCH (n:Moved {who: 'a'}) RETURN count(n)"), 1);
    assert_eq!(count(&g, "MATCH (n:Moved {who: 'b'}) RETURN count(n)"), 1);
}
