#![allow(clippy::disallowed_methods)]
//! A transaction's writes are published together when it commits, and not
//! at all when it does not — whether it was rolled back, dropped, or had a
//! statement fail inside it.
//!
//! # What this guards
//!
//! Over Bolt, "a statement failed in this transaction" is carried by the
//! wire's own state: the connection is failed, and the only thing a driver
//! can send is the reset that rolls the transaction back. An in-process
//! session has no wire to hold that, and the first shape this could have
//! taken left the transaction open with the failed statement's partial
//! writes buffered in it — one `commit` away from being published. The
//! handle refuses everything after a failure, and these tests are what
//! holds it to that.

use engram::{Database, Error, ErrorCode, Options, TxOptions};

fn db() -> Database {
    Database::open(Options::in_memory().workers(2)).expect("an in-memory database opens")
}

fn count(db: &Database, label: &str) -> i64 {
    let mut s = db.session().expect("a session");
    s.run(&format!("MATCH (n:{label}) RETURN count(n)"), ())
        .expect("a count")
        .single()
        .and_then(|v| v.as_int())
        .expect("one integer")
}

#[test]
fn a_committed_transaction_is_seen_by_everyone_and_not_before() -> Result<(), Error> {
    let db = db();
    let mut s = db.session()?;
    let mut tx = s.begin()?;
    tx.run("CREATE (:Draft {n: 1})", ())?;
    tx.run("CREATE (:Draft {n: 2})", ())?;
    // Its own writes, read back inside it.
    let mine = tx.run("MATCH (d:Draft) RETURN count(d)", ())?.single();
    assert_eq!(mine.and_then(|v| v.as_int()), Some(2));
    // Nobody else's business yet.
    assert_eq!(
        count(&db, "Draft"),
        0,
        "an open transaction's writes are not published"
    );
    let bookmark = tx.commit()?;
    assert!(bookmark.is_some(), "a commit names the point it reached");
    assert_eq!(count(&db, "Draft"), 2);
    assert!(!s.in_transaction());
    db.close()?;
    Ok(())
}

#[test]
fn a_rolled_back_transaction_leaves_nothing() -> Result<(), Error> {
    let db = db();
    let mut s = db.session()?;
    let mut tx = s.begin()?;
    tx.run("CREATE (:Gone)", ())?;
    tx.rollback()?;
    assert_eq!(count(&db, "Gone"), 0);
    // And the session takes a statement again.
    s.run("CREATE (:Kept)", ())?;
    assert_eq!(count(&db, "Kept"), 1);
    db.close()?;
    Ok(())
}

#[test]
fn a_dropped_transaction_is_rolled_back() -> Result<(), Error> {
    let db = db();
    let mut s = db.session()?;
    {
        let mut tx = s.begin()?;
        tx.run("CREATE (:Dropped)", ())?;
    }
    assert!(!s.in_transaction());
    assert_eq!(count(&db, "Dropped"), 0);
    db.close()?;
    Ok(())
}

#[test]
fn a_statement_that_fails_in_a_transaction_rolls_it_back_and_nothing_of_it_can_be_committed()
-> Result<(), Error> {
    let db = db();
    let mut s = db.session()?;
    let mut tx = s.begin()?;
    tx.run("CREATE (:Half {n: 1})", ())?;
    let e = tx
        .run("CREATE (:Half {n: 1 / 0})", ())
        .expect_err("a division by zero");
    assert_eq!(e.code(), ErrorCode::Argument);

    // Everything after the failure is refused: the transaction is gone.
    let e = tx
        .run("CREATE (:Half {n: 3})", ())
        .expect_err("the transaction failed");
    assert_eq!(e.code(), ErrorCode::TransactionState);
    let e = tx
        .commit()
        .expect_err("nothing of a failed transaction is committed");
    assert_eq!(e.code(), ErrorCode::TransactionState);

    assert_eq!(
        count(&db, "Half"),
        0,
        "not even the statement that succeeded before it"
    );
    // The session itself is fine.
    s.run("CREATE (:After)", ())?;
    assert_eq!(count(&db, "After"), 1);
    db.close()?;
    Ok(())
}

#[test]
fn a_transaction_dropped_without_a_commit_publishes_nothing_and_the_session_begins_another() -> Result<(), Error> {
    // A statement on the session while its transaction is open does not
    // compile: the transaction borrows the session. What is left to check
    // is what the handle's drop does, since nothing else ends it.
    let db = db();
    let mut s = db.session()?;
    let mut tx = s.begin()?;
    tx.run("CREATE (:Dropped)", ())?;
    drop(tx);
    assert_eq!(count(&db, "Dropped"), 0, "a dropped transaction published its write");
    // The session is left with no transaction open: it begins another, and
    // that one commits.
    let mut again = s.begin()?;
    again.run("CREATE (:Second)", ())?;
    again.commit()?;
    assert_eq!(count(&db, "Second"), 1);
    assert_eq!(count(&db, "Dropped"), 0);
    db.close()?;
    Ok(())
}

#[test]
fn a_transaction_opened_for_reading_refuses_a_write() -> Result<(), Error> {
    let db = db();
    let mut s = db.session()?;
    s.run("CREATE (:Fact {v: 1})", ())?;
    let mut tx = s.begin_with(&TxOptions::read_only())?;
    let v = tx.run("MATCH (f:Fact) RETURN f.v", ())?.single();
    assert_eq!(v.and_then(|x| x.as_int()), Some(1));
    let e = tx
        .run("CREATE (:Fact {v: 2})", ())
        .expect_err("a write in a read transaction");
    assert_eq!(e.code(), ErrorCode::AccessMode);
    drop(tx);
    assert_eq!(count(&db, "Fact"), 1);
    db.close()?;
    Ok(())
}

/// The first column of each row, as integers.
fn ints(rows: engram::Rows<'_>) -> Vec<Option<i64>> {
    rows.map(|r| r.expect("a row").get(0).and_then(|v| v.as_int())).collect()
}

/// A transaction that has written nothing reads one snapshot, its graph as
/// it stood when the transaction began (L-1088), in process as over Bolt:
/// another session's commit between two of its statements is not seen by
/// the second, its rows or its count, whether the transaction was opened
/// for reading or not. Read row by row, the second statement saw it. Once
/// the transaction ends, the session sees the commit.
#[test]
fn a_transaction_that_has_written_nothing_reads_its_graph_as_it_began() -> Result<(), Error> {
    let db = db();
    db.session()?.run("CREATE (:Fact {v: 1})", ())?;
    let mut other = db.session()?;
    let facts = "MATCH (f:Fact) RETURN f.v ORDER BY f.v";
    for (n, options) in [(2, TxOptions::read_only()), (3, TxOptions::default())] {
        let mut s = db.session()?;
        let mut tx = s.begin_with(&options)?;
        let before = ints(tx.run(facts, ())?);
        other.run(&format!("CREATE (:Fact {{v: {n}}})"), ())?;
        assert_eq!(ints(tx.run(facts, ())?), before, "a statement after another session's commit saw it");
        let counted = tx.run("MATCH (f:Fact) RETURN count(f)", ())?.single().and_then(|v| v.as_int());
        assert_eq!(counted, Some(before.len() as i64), "a count after another session's commit saw it");
        tx.commit()?;
        assert_eq!(count(&db, "Fact"), n, "the session's next statement after the transaction");
    }
    db.close()?;
    Ok(())
}

/// A point-in-time transaction reads the past and names no point: neither
/// its statement nor its commit hands back a bookmark, and the session's
/// last bookmark stays where its own write left it. Taken back to the point
/// the transaction read, the session's chain would let a replica waiting on
/// it answer without that write.
#[test]
fn a_point_in_time_transaction_leaves_the_sessions_bookmark_where_its_writes_left_it() -> Result<(), Error> {
    let db = db();
    let mut s = db.session()?;
    s.run("CREATE (:Version {n: 1})", ())?;
    let then = s.last_bookmark().expect("a bookmark").to_string();
    s.run("CREATE (:Version {n: 2})", ())?;
    let written = s.last_bookmark().expect("a bookmark").to_string();
    assert_ne!(then, written, "the second write did not move the bookmark, so this proves nothing");
    let mut tx = s.begin_with(&TxOptions::as_of(then))?;
    let read = tx.run("MATCH (v:Version) RETURN count(v)", ())?;
    assert_eq!(read.summary().bookmark, None, "a statement in a point-in-time transaction named a point");
    assert_eq!(read.single().and_then(|v| v.as_int()), Some(1), "it read the past");
    assert_eq!(tx.commit()?, None, "a point-in-time transaction's commit named a point");
    assert_eq!(
        s.last_bookmark(),
        Some(written.as_str()),
        "a point-in-time transaction took the session's bookmark back"
    );
    db.close()?;
    Ok(())
}

#[test]
fn two_sessions_incrementing_one_counter_both_count() -> Result<(), Error> {
    // A statement that writes outside a transaction is a transaction of its
    // own, re-run when it loses a race: the same promise a Bolt client has.
    let db = db();
    db.session()?.run("CREATE (:Counter {hits: 0})", ())?;
    const EACH: i64 = 100;
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let db = db.clone();
            std::thread::spawn(move || -> Result<(), Error> {
                let mut s = db.session()?;
                for _ in 0..EACH {
                    s.run("MATCH (c:Counter) SET c.hits = c.hits + 1", ())?;
                }
                Ok(())
            })
        })
        .collect();
    for t in threads {
        t.join().expect("the thread ran")?;
    }
    let hits = db
        .session()?
        .run("MATCH (c:Counter) RETURN c.hits", ())?
        .single()
        .and_then(|v| v.as_int());
    assert_eq!(hits, Some(4 * EACH), "no increment was lost to a race");
    db.close()?;
    Ok(())
}
