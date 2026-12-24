//! A statement that PANICS inside an installed transaction must not leave that
//! transaction installed on the thread it ran on.
//!
//! `Graph::with_txn` installs a session's transaction into thread-locals for
//! the duration of one statement and takes it back out afterwards.
//! `Graph::with_autocommit_txn` additionally raises the thread's "this is the
//! autocommit wrapper" flag around it. Both took the state back out on the
//! straight-line path ONLY: there was no drop guard, so a panic inside the
//! closure unwound straight past the uninstall.
//!
//! That matters because a panic is not the end of the thread. The Bolt server
//! runs each session's work under `catch_unwind` and keeps the WORKER alive,
//! and a worker multiplexes many sessions. With the transaction stranded in the
//! thread-local:
//!
//! * the next statement that thread runs — very possibly ANOTHER session's —
//!   reads through the dead transaction and sees a stranger's uncommitted
//!   writes (read-your-writes, for writes that are not yours);
//! * its own writes buffer into the dead transaction, which nobody owns and
//!   nobody will ever commit, so an "autocommit" write is acknowledged and then
//!   silently lost;
//! * with the autocommit flag stranded as well, a transaction a USER opens on
//!   that thread afterwards is reported as the server's single-statement
//!   wrapper, so the rules that exist for explicit transactions stop applying.
//!
//! Every assertion here is made on the SAME thread that panicked, because that
//! is the thread the defect poisons; the "is it really committed" reads are
//! made from another thread, because a stranded transaction would answer the
//! poisoned thread's own reads from its buffer and hide the loss.
#![allow(clippy::disallowed_methods)] // real threads: the second reader must not share the thread-local

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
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

/// `src`'s count as a thread that has never had a transaction installed sees
/// it: the COMMITTED store, with no buffer of this thread's in the way.
fn committed(g: &Graph, src: &str) -> i64 {
    std::thread::scope(|s| s.spawn(|| count(g, src)).join().expect("the reader does not panic"))
}

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

/// What the thread must look like once the panic has been caught: no
/// transaction, and writes that commit on their own.
fn the_thread_is_outside_any_transaction(g: &Graph) {
    assert!(!g.in_txn(), "the panicked statement's transaction is still installed on its thread");
    assert!(!g.in_explicit_txn(), "the thread still reports an explicit transaction");
    // The panicked transaction's write was only ever buffered. Read on THIS
    // thread it must be gone too — a stranded transaction would serve it back.
    assert_eq!(count(g, "MATCH (n:Doomed) RETURN count(n)"), 0, "a dead transaction's write is readable");
    // An autocommit write made now must really commit: visible to a thread
    // that shares nothing with this one, not parked in a buffer nobody owns.
    run(g, "CREATE (:After)");
    assert_eq!(committed(g, "MATCH (n:After) RETURN count(n)"), 1, "the write after the panic did not commit");
    assert_eq!(committed(g, "MATCH (n:Doomed) RETURN count(n)"), 0, "the panicked transaction's write was published");
}

#[test]
fn a_panic_inside_with_txn_uninstalls_the_transaction() {
    let g = graph();
    let txn = g.open_txn();
    let caught = catch_unwind(AssertUnwindSafe(|| {
        g.with_txn(txn, || {
            run(&g, "CREATE (:Doomed)");
            panic!("the statement dies with its write buffered");
        })
    }));
    assert!(caught.is_err(), "the closure panics, so `with_txn` must not return");
    the_thread_is_outside_any_transaction(&g);
}

#[test]
fn a_panic_inside_with_autocommit_txn_uninstalls_the_transaction() {
    let g = graph();
    let txn = g.open_txn();
    let caught = catch_unwind(AssertUnwindSafe(|| {
        g.with_autocommit_txn(txn, || {
            run(&g, "CREATE (:Doomed)");
            panic!("the statement dies with its write buffered");
        })
    }));
    assert!(caught.is_err(), "the closure panics, so `with_autocommit_txn` must not return");
    the_thread_is_outside_any_transaction(&g);
}

#[test]
fn a_panic_inside_with_autocommit_txn_clears_the_autocommit_flag() {
    // The flag is a separate thread-local from the transaction, so it is a
    // separate thing to strand. Asked on its own: after the panic, a
    // transaction the USER opens on this thread must be reported as explicit.
    // A stranded flag reports it as the server's wrapper instead.
    let g = graph();
    let txn = g.open_txn();
    let caught = catch_unwind(AssertUnwindSafe(|| {
        g.with_autocommit_txn(txn, || panic!("the statement dies inside the autocommit wrapper"))
    }));
    assert!(caught.is_err());
    let (txn, explicit) = g.with_txn(g.open_txn(), || g.in_explicit_txn());
    g.rollback_owned(txn);
    assert!(explicit, "a user's transaction is mistaken for the autocommit wrapper after a panic");
}

#[test]
fn the_ordinary_path_still_carries_the_transaction_forward() {
    // The guard must not change what a statement that does NOT panic gets:
    // the transaction back, with its writes still buffered, committable.
    let g = graph();
    let txn = g.open_txn();
    let (txn, inside) = g.with_txn(txn, || {
        run(&g, "CREATE (:Kept)");
        (g.in_txn(), g.in_explicit_txn())
    });
    assert_eq!(inside, (true, true), "an explicit transaction is installed while its statement runs");
    assert!(!g.in_txn(), "the transaction is taken back out when the statement returns");
    assert_eq!(committed(&g, "MATCH (n:Kept) RETURN count(n)"), 0, "buffered, not yet published");
    let (txn, inside) = g.with_autocommit_txn(txn, || {
        run(&g, "CREATE (:Kept)");
        (g.in_txn(), g.in_explicit_txn())
    });
    assert_eq!(inside, (true, false), "the autocommit wrapper is installed, and is not explicit");
    assert!(!g.in_txn());
    g.commit_owned(txn).expect("the carried transaction commits");
    assert_eq!(committed(&g, "MATCH (n:Kept) RETURN count(n)"), 2, "both statements' writes commit together");
}
