#![allow(clippy::disallowed_methods)]
//! A transaction's read, however its statement was answered, is validated at
//! its commit (ledger L-2334), in process as over the wire.
//!
//! The book's promise (Transactions): while a transaction has written
//! nothing, its statements read its snapshot, and once it has written, its
//! commit validates what it read. An in-process session runs a transaction's
//! statements as a served one does: on the graph while it stands at the
//! transaction's snapshot, on a point-in-time view of it once it has moved.
//! These hold a booking decided on a read of free seats to that promise: a
//! commit from another session changes what the read saw before the booking
//! commits, and the booking must be refused as a conflict. And a read made
//! again after that commit, before any write, must answer as the first did.

use engram::{Database, Error, ErrorCode, Options, Rows};

/// Seats in the hall: past every columnar floor of the engine (its lean
/// column batch is 64).
const SEATS: i64 = 80;

const COUNT_FREE: &str = "MATCH (s:Seat) WHERE s.taken = false RETURN count(s) AS free";
const LIST_FREE: &str = "MATCH (s:Seat) WHERE s.taken = false RETURN s.n AS n ORDER BY n";
const TAKE_A_FREE_SEAT: &str = "MATCH (s:Seat {n: 1}) SET s.taken = true";
const FREE_A_TAKEN_SEAT: &str = "MATCH (s:Seat {n: 10}) SET s.taken = false";
const BOOK: &str = "MATCH (h:Hall {k: 1}) SET h.booked = 3";

/// Every row's first column, as integers.
fn ints(rows: Rows<'_>) -> Vec<i64> {
    let set = rows.into_result_set();
    (0..set.len())
        .map(|i| set.get(i, 0).and_then(|v| v.as_int()).expect("an integer"))
        .collect()
}

/// `SEATS` seats, the first three free, and a hall, with the label's columns
/// warm: read once outside any transaction, as a server's traffic would.
fn a_hall() -> Result<Database, Error> {
    let db = Database::open(Options::in_memory().workers(2))?;
    let mut s = db.session()?;
    s.run(
        &format!("UNWIND range(0, {}) AS n CREATE (:Seat {{n: n, taken: n >= 3}})", SEATS - 1),
        (),
    )?;
    s.run("CREATE (:Hall {k: 1, booked: 0})", ())?;
    for q in [COUNT_FREE, LIST_FREE, "MATCH (s:Seat) RETURN s.n, s.taken"] {
        s.run(q, ())?;
    }
    Ok(db)
}

/// T1 reads `read`, which must answer `want`; another session commits
/// `change`; T1 books the hall on the strength of its read and commits. What
/// T1's commit said.
fn book_on_a_read_changed_under_it(read: &str, want: &[i64], change: &str) -> Result<Result<(), Error>, Error> {
    let db = a_hall()?;
    let mut s1 = db.session()?;
    let mut s2 = db.session()?;
    let mut tx = s1.begin()?;
    let seen = ints(tx.run(read, ())?);
    assert_eq!(seen, want, "T1's read: {read}");
    s2.run(change, ())?;
    tx.run(BOOK, ())?;
    let committed = tx.commit().map(drop);
    drop(s1);
    drop(s2);
    db.close()?;
    Ok(committed)
}

#[test]
fn a_booking_decided_on_a_read_another_session_changed_is_refused_at_its_commit() -> Result<(), Error> {
    for (read, want) in [(COUNT_FREE, vec![3]), (LIST_FREE, vec![0, 1, 2])] {
        // A row it read, and a row its WHERE rejected.
        for change in [TAKE_A_FREE_SEAT, FREE_A_TAKEN_SEAT] {
            let committed = book_on_a_read_changed_under_it(read, &want, change)?;
            assert!(
                matches!(&committed, Err(e) if e.code() == ErrorCode::Conflict),
                "a booking decided on `{read}` was not refused as a conflict over `{change}`, committed by another \
                 session between the read and the commit: {committed:?}"
            );
        }
    }
    Ok(())
}

/// A seat the read's start map would match, made by another session after
/// the read: a phantom, which precision locking closes by default for a start
/// with a literal map (the book's Transactions, What it covers; a reading
/// statement's WHERE is not among what it covers).
#[test]
fn a_booking_is_refused_over_a_new_seat_its_read_would_have_counted() -> Result<(), Error> {
    for (read, want) in [
        ("MATCH (s:Seat {taken: false}) RETURN count(s) AS free", vec![3]),
        ("MATCH (s:Seat {taken: false}) RETURN s.n AS n ORDER BY n", vec![0, 1, 2]),
    ] {
        let committed = book_on_a_read_changed_under_it(read, &want, "CREATE (:Seat {n: 1000, taken: false})")?;
        assert!(
            matches!(&committed, Err(e) if e.code() == ErrorCode::Conflict),
            "a booking decided on `{read}` was not refused as a conflict over a seat its WHERE would keep, made by \
             another session between the read and the commit: {committed:?}"
        );
    }
    Ok(())
}

#[test]
fn a_transaction_that_has_written_nothing_reads_its_snapshot_in_process() -> Result<(), Error> {
    for read in [COUNT_FREE, LIST_FREE, "MATCH (s:Seat) WHERE s.taken = true RETURN count(s) AS taken"] {
        let db = a_hall()?;
        let mut s1 = db.session()?;
        let mut s2 = db.session()?;
        let mut tx = s1.begin()?;
        let first = ints(tx.run(read, ())?);
        s2.run(TAKE_A_FREE_SEAT, ())?;
        let again = ints(tx.run(read, ())?);
        tx.rollback()?;
        assert_eq!(first, again, "a transaction that had written nothing read a commit made after its snapshot: {read}");
        drop(s1);
        drop(s2);
        db.close()?;
    }
    Ok(())
}
