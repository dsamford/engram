//! A transaction begun through the C ABI publishes everything it wrote when
//! it is committed, and nothing when it is rolled back, when a statement in
//! it fails, or when its session is closed.
//!
//! # What this guards
//!
//! In Rust a transaction is a handle that borrows its session: it cannot be
//! used after it is committed, and dropping it rolls it back. C has no
//! borrow and no drop, so here a transaction is a state of the SESSION —
//! begun, used, ended — and every guarantee the handle gave by construction
//! has to be given by the state machine instead. Each test below is one of
//! those guarantees, restated for a caller who can do things in the wrong
//! order.
//!
//! The one that matters most is the failed statement. Over Bolt, "a
//! statement in this transaction failed" is carried by the connection's own
//! state. In-process there is no connection to carry it, and the tempting
//! shape — the transaction quietly ends, the session goes back to running
//! statements on their own — turns a program that ignored one error into a
//! program whose LATER writes are published one by one by a transaction that
//! no longer exists. So after a failure the session refuses everything until
//! the caller ends the transaction, and nothing of it is ever published.
//!
//! Each test opens its own database; none counts handles, because the tests
//! of one binary share the handle table.

#![allow(unsafe_code)]

mod common;

use std::ptr;

use common::*;
use engram_cypher::Value;

fn begin(session: u64, flags: u32, as_of: &str) -> Result<(), Failure> {
    // SAFETY: the bookmark is a live `&str`.
    checked(|e| unsafe { engram_session_begin(session, flags, as_of.as_ptr(), as_of.len(), e) })
}

/// Commit, and return the bookmark.
fn commit(session: u64) -> Result<String, Failure> {
    let mut error = u64::MAX;
    // SAFETY: the out-pointers are `text_of`'s locals, and `error` is one.
    text_of(|at, len| unsafe { engram_session_commit(session, at, len, &mut error) })
        .map_err(|status| take_error(status, error))
}

fn rollback(session: u64) -> Result<(), Failure> {
    // SAFETY: it takes no pointer but the error's.
    checked(|e| unsafe { engram_session_rollback(session, e) })
}

fn in_transaction(session: u64) -> bool {
    let mut open = -1i32;
    // SAFETY: `open` is a local.
    checked(|e| unsafe { engram_session_in_transaction(session, &mut open, e) }).expect("a session");
    open == 1
}

fn last_bookmark(session: u64) -> String {
    // SAFETY: the out-pointers are `text_of`'s locals.
    text_of(|at, len| unsafe { engram_session_last_bookmark(session, at, len, ptr::null_mut()) }).expect("a bookmark")
}

/// How many nodes carry `label`, as a second session sees it.
fn seen_by_another(db: u64, label: &str) -> i64 {
    let other = session(db).expect("another session");
    let n = count(other, &format!("MATCH (n:{label}) RETURN count(n)"));
    assert_eq!(close_session(other), 0);
    n
}

#[test]
fn a_committed_transaction_is_seen_by_everyone_and_not_before() {
    let db = open_memory();
    let s = session(db).expect("a session");
    assert!(!in_transaction(s));
    assert_eq!(last_bookmark(s), "", "nothing has finished yet");

    begin(s, 0, "").expect("a transaction begins");
    assert!(in_transaction(s));
    exec(s, "CREATE (:Draft {n: 1})").expect("a statement in it");
    exec(s, "CREATE (:Draft {n: 2})").expect("another");
    // Its own writes, read back inside it.
    assert_eq!(count(s, "MATCH (d:Draft) RETURN count(d)"), 2);
    // Nobody else's business yet.
    assert_eq!(seen_by_another(db, "Draft"), 0, "an open transaction's writes are not published");

    let bookmark = commit(s).expect("the commit");
    assert!(!bookmark.is_empty(), "a commit names the point it reached");
    assert!(!in_transaction(s));
    assert_eq!(last_bookmark(s), bookmark, "the session's bookmark is the commit's");
    assert_eq!(seen_by_another(db, "Draft"), 2);

    // A commit whose bookmark the caller did not ask for is still a commit.
    begin(s, 0, "").expect("again");
    exec(s, "CREATE (:Draft {n: 3})").expect("a statement");
    // SAFETY: both bookmark out-parameters may be null.
    checked(|e| unsafe { engram_session_commit(s, ptr::null_mut(), ptr::null_mut(), e) }).expect("the commit");
    assert_eq!(seen_by_another(db, "Draft"), 3);

    assert_eq!(close_session(s), 0);
    close(db).expect("the database closes");
}

#[test]
fn a_rolled_back_transaction_leaves_nothing() {
    let db = open_memory();
    let s = session(db).expect("a session");
    begin(s, 0, "").expect("a transaction");
    exec(s, "CREATE (:Gone)").expect("a statement");
    rollback(s).expect("the rollback");
    assert!(!in_transaction(s));
    assert_eq!(seen_by_another(db, "Gone"), 0);
    // And the session takes a statement of its own again.
    exec(s, "CREATE (:Kept)").expect("outside a transaction");
    assert_eq!(seen_by_another(db, "Kept"), 1);
    assert_eq!(close_session(s), 0);
    close(db).expect("the database closes");
}

#[test]
fn a_statement_that_fails_in_a_transaction_rolls_it_back_and_nothing_of_it_can_be_committed() {
    let db = open_memory();
    let s = session(db).expect("a session");
    begin(s, 0, "").expect("a transaction");
    exec(s, "CREATE (:Half {n: 1})").expect("a statement that succeeds");
    let failed = run(s, "CREATE (:Half {n: 1 / 0})").expect_err("a division by zero");
    assert_eq!(failed.code, code(ErrorCode::Argument));

    // A commit or a rollback is still owed, and the session says so.
    assert!(in_transaction(s), "a failed transaction is still the caller's to end");

    // Everything is refused until it is ended — above all a statement, which
    // must NOT now run on its own and be published.
    let refused = run(s, "CREATE (:Half {n: 3})").expect_err("the transaction failed");
    assert_eq!(refused.code, code(ErrorCode::TransactionState));
    assert_eq!(seen_by_another(db, "Half"), 0, "a statement after a failure was published on its own");
    let refused = begin(s, 0, "").expect_err("one is still open");
    assert_eq!(refused.code, code(ErrorCode::TransactionState));

    // A commit of it is refused, publishes nothing, and ends it.
    let refused = commit(s).expect_err("nothing of a failed transaction is committed");
    assert_eq!(refused.code, code(ErrorCode::TransactionState));
    assert!(!in_transaction(s), "a commit ends the transaction whatever it answers");
    assert_eq!(seen_by_another(db, "Half"), 0, "not even the statement that succeeded before the failure");

    // The session itself is fine.
    exec(s, "CREATE (:After)").expect("a statement of its own");
    assert_eq!(seen_by_another(db, "After"), 1);

    // The same again, ended by a rollback instead.
    begin(s, 0, "").expect("a transaction");
    exec(s, "CREATE (:Half)").expect("a statement");
    run(s, "RETURN 1 / 0").expect_err("a failure");
    rollback(s).expect("a rollback ends a failed transaction");
    assert!(!in_transaction(s));
    assert_eq!(seen_by_another(db, "Half"), 0);

    assert_eq!(close_session(s), 0);
    close(db).expect("the database closes");
}

#[test]
fn a_commit_or_a_rollback_with_nothing_open_is_refused_by_name() {
    let db = open_memory();
    let s = session(db).expect("a session");
    let refused = commit(s).expect_err("nothing to commit");
    assert_eq!(refused.code, code(ErrorCode::TransactionState));
    assert!(refused.message.contains("no transaction is open"), "{}", refused.message);
    assert_eq!(rollback(s).expect_err("nothing to roll back").code, code(ErrorCode::TransactionState));

    begin(s, 0, "").expect("a transaction");
    assert_eq!(
        begin(s, 0, "").expect_err("one inside another").code,
        code(ErrorCode::TransactionState)
    );
    // The refusal did not end the one that is open.
    assert!(in_transaction(s));
    exec(s, "CREATE (:Still)").expect("the transaction is still usable");
    commit(s).expect("and commits");
    assert_eq!(seen_by_another(db, "Still"), 1);

    // A flag the call does not know is refused, not ignored.
    assert_eq!(begin(s, 0x80, "").expect_err("an unknown flag").code, code(ErrorCode::InvalidArgument));
    assert!(!in_transaction(s));
    assert_eq!(close_session(s), 0);
    close(db).expect("the database closes");
}

#[test]
fn a_transaction_opened_for_reading_refuses_a_write() {
    let db = open_memory();
    let s = session(db).expect("a session");
    exec(s, "CREATE (:There)").expect("something to read");

    begin(s, ENGRAM_TX_READ_ONLY, "").expect("a read-only transaction");
    assert_eq!(count(s, "MATCH (t:There) RETURN count(t)"), 1);
    let refused = run(s, "CREATE (:NotAllowed)").expect_err("a write in a read-only transaction");
    assert_eq!(refused.code, code(ErrorCode::AccessMode), "{refused:?}");
    rollback(s).expect("ended");
    assert_eq!(seen_by_another(db, "NotAllowed"), 0);

    // The same choice for one statement on its own.
    let refused = run_with(s, "CREATE (:NotAllowed)", &[], ENGRAM_RUN_READ_ONLY).expect_err("held to reading");
    assert_eq!(refused.code, code(ErrorCode::AccessMode));
    free_result(run_with(s, "MATCH (t:There) RETURN t", &[], ENGRAM_RUN_READ_ONLY).expect("a read is a read"));
    // Inside a transaction the flag is the transaction's to give.
    begin(s, 0, "").expect("a transaction");
    let refused = run_with(s, "RETURN 1", &[], ENGRAM_RUN_READ_ONLY).expect_err("the transaction decides");
    assert_eq!(refused.code, code(ErrorCode::InvalidArgument));
    assert!(refused.message.contains("ENGRAM_TX_READ_ONLY"), "{}", refused.message);
    rollback(s).expect("ended");

    assert_eq!(close_session(s), 0);
    close(db).expect("the database closes");
}

#[test]
fn a_transaction_reads_the_graph_as_it_was_at_a_bookmark() {
    let db = open_memory();
    let s = session(db).expect("a session");
    exec(s, "CREATE (:Version {n: 1})").expect("the first version");
    let then = last_bookmark(s);
    assert!(!then.is_empty(), "a statement that finished leaves a bookmark");
    exec(s, "CREATE (:Version {n: 2})").expect("the second version");

    begin(s, 0, &then).expect("a transaction at a point in time");
    assert_eq!(
        query(s, "MATCH (v:Version) RETURN v.n ORDER BY v.n"),
        vec![vec![Value::Int(1)]],
        "the graph as it was at the bookmark"
    );
    rollback(s).expect("ended");
    assert_eq!(count(s, "MATCH (v:Version) RETURN count(v)"), 2, "and as it is now");

    // A bookmark this database did not issue is refused.
    let refused = begin(s, 0, "not-a-bookmark").expect_err("a bookmark from nowhere");
    assert_eq!(refused.code, code(ErrorCode::InvalidBookmark), "{refused:?}");
    assert!(!in_transaction(s));

    assert_eq!(close_session(s), 0);
    close(db).expect("the database closes");
}

#[test]
fn closing_a_session_rolls_its_transaction_back() {
    let db = open_memory();
    let s = session(db).expect("a session");
    begin(s, 0, "").expect("a transaction");
    exec(s, "CREATE (:Abandoned)").expect("a statement");
    assert_eq!(close_session(s), 0, "a session closes with a transaction open");
    assert_eq!(seen_by_another(db, "Abandoned"), 0, "closing the session published its transaction");
    close(db).expect("the database closes");
}

#[test]
fn two_transactions_that_write_the_same_thing_do_not_both_win() {
    let db = open_memory();
    let setup = session(db).expect("a session");
    exec(setup, "CREATE (:Counter {n: 0})").expect("a counter");
    let (a, b) = (session(db).expect("a"), session(db).expect("b"));

    begin(a, 0, "").expect("a begins");
    begin(b, 0, "").expect("b begins");
    exec(a, "MATCH (c:Counter) SET c.n = c.n + 1").expect("a writes");
    // The second writer of the same node: refused where it writes, or where
    // it commits — but never published on top of the first.
    let b_wrote = exec(b, "MATCH (c:Counter) SET c.n = c.n + 10");
    commit(a).expect("the first commit wins");
    let b_committed = match b_wrote {
        Ok(()) => commit(b).map(|_| ()),
        Err(conflict) => {
            rollback(b).expect("a failed transaction is ended");
            Err(conflict)
        }
    };
    match b_committed {
        // Both published, one after the other: then both changes are there.
        Ok(()) => assert_eq!(count(setup, "MATCH (c:Counter) RETURN c.n"), 11),
        // The loser is told, with a code it can retry on, and nothing of it
        // was published.
        Err(conflict) => {
            assert_eq!(conflict.code, code(ErrorCode::Conflict), "{conflict:?}");
            assert!(conflict.retryable, "a conflict is retryable");
            assert_eq!(conflict.category, ENGRAM_CATEGORY_TRANSIENT);
            assert_eq!(count(setup, "MATCH (c:Counter) RETURN c.n"), 1);
        }
    }
    assert!(!in_transaction(a) && !in_transaction(b));

    for s in [setup, a, b] {
        assert_eq!(close_session(s), 0);
    }
    close(db).expect("the database closes");
}
