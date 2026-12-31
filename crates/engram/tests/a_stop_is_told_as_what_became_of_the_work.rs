#![allow(clippy::disallowed_methods)] // Another thread: a stop comes from outside.
//! A STATEMENT OR A TRANSACTION THAT ANSWERS AS STOPPED LEFT NOTHING, AND ONE
//! THAT LEFT SOMETHING ANSWERS AS DONE, at whatever moment the stop or the end
//! of its time reaches it, its commit's among them. No stop is left over for
//! what the session runs afterwards.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use engram::{Database, Error, ErrorCode, Options, RunOptions, Session, TxOptions};

const TRIES: i64 = 1_000;

/// So many are stopped, and so many done, before what became of them says
/// anything of a stop's moment; and the most tries that may take.
const OF_EACH: usize = 200;
const MOST_TRIES: i64 = 60_000;

/// Tries after the others, of growing length, for a time that ends between two
/// looks of a clock that looks ten times a second.
const LONG: i64 = 32;

fn database() -> Database {
    Database::open(Options::in_memory().workers(2)).expect("a database opens")
}

fn kept(s: &mut Session) -> BTreeSet<i64> {
    let rows = s.run("MATCH (n:Kept) RETURN n.k", ()).expect("the session goes on").into_result_set().into_rows();
    rows.map(|row| row.into_values()[0].as_int().expect("a number")).collect()
}

/// Which of the tries answered as done; every other failed as `stopped` says a
/// stop does.
fn done(answers: Vec<Result<(), Error>>, stopped: impl Fn(&Error) -> bool) -> BTreeSet<i64> {
    let mut done = BTreeSet::new();
    for (k, answer) in answers.into_iter().enumerate() {
        match answer {
            Ok(()) => {
                done.insert(k as i64);
            }
            Err(e) => assert!(stopped(&e), "try {k} failed for another reason than its stop: {e}"),
        }
    }
    done
}

/// Thousands of rows the try `k` counts once it has written: none but in the
/// long ones, and there from one to more than the clock's looks are apart.
fn thousands(k: i64) -> i64 {
    if k < TRIES { 0 } else { 1 << ((k - TRIES) % 16) }
}

const AND_COUNTS: &str = "CREATE (:Kept {k: $k}) WITH 1 AS one UNWIND range(1, $n) AS i UNWIND range(1, 1000) AS j \
                          RETURN count(j)";

/// [`alone`], or [`in_a_transaction`] where `explicit`, within `time`, with
/// what [`thousands`] says to count.
fn timed(s: &mut Session, k: i64, explicit: bool, time: Duration) -> Result<(), Error> {
    let n = thousands(k);
    match (n, explicit) {
        (0, false) => alone(s, k, &RunOptions::within(time)),
        (0, true) => in_a_transaction(s, k, &TxOptions::within(time)),
        (_, false) => s.run_with(AND_COUNTS, [("k", k), ("n", n)], &RunOptions::within(time)).map(drop),
        (_, true) => {
            let mut tx = s.begin_with(&TxOptions::within(time))?;
            tx.run(AND_COUNTS, [("k", k), ("n", n)]).map(drop)?;
            tx.commit().map(drop)
        }
    }
}

/// A statement of its own, and a transaction of two with its commit.
fn alone(s: &mut Session, k: i64, options: &RunOptions) -> Result<(), Error> {
    s.run_with("CREATE (:Kept {k: $k})", [("k", k)], options).map(drop)
}

fn in_a_transaction(s: &mut Session, k: i64, options: &TxOptions) -> Result<(), Error> {
    let mut tx = s.begin_with(options)?;
    tx.run("CREATE (:Kept {k: $k})", [("k", k)]).map(drop)?;
    tx.run("MATCH (n:Kept {k: $k}) SET n.seen = true", [("k", k)]).map(drop)?;
    tx.commit().map(drop)
}

#[test]
fn a_stop_at_any_moment_is_told_as_what_became_of_the_work() {
    for explicit in [false, true] {
        let db = database();
        let mut s = db.session().expect("a session");
        let stopper = s.stopper();
        let over = AtomicBool::new(false);
        let answers = std::thread::scope(|scope| {
            // Stops close together and then further and further apart, so
            // that some tries end among them and some between two.
            let stops = scope.spawn(|| {
                let mut apart = 1u32;
                while !over.load(Ordering::Acquire) {
                    stopper.stop();
                    for _ in 0..apart {
                        std::hint::spin_loop();
                    }
                    apart = if apart >= 1 << 18 { 1 } else { apart * 2 };
                }
            });
            let mut answers = Vec::new();
            let (mut stopped, mut ended) = (0, 0);
            while (stopped < OF_EACH || ended < OF_EACH) && (answers.len() as i64) < MOST_TRIES {
                let k = answers.len() as i64;
                let answer = match explicit {
                    false => alone(&mut s, k, &RunOptions::default()),
                    true => in_a_transaction(&mut s, k, &TxOptions::default()),
                };
                *if answer.is_ok() { &mut ended } else { &mut stopped } += 1;
                answers.push(answer);
            }
            over.store(true, Ordering::Release);
            stops.join().expect("the thread that stops");
            answers
        });
        let tries = answers.len();
        let done = done(answers, |e| e.code() == ErrorCode::StatementStopped);
        assert!(
            done.len() >= OF_EACH && tries - done.len() >= OF_EACH,
            "the premise: of {tries} tries {} were done, too few or too many to say what a stop does, explicit {explicit}",
            done.len()
        );
        assert_eq!(kept(&mut s), done, "what stands is not what answered as done, explicit {explicit}");
        // Told to stop all along, and nothing of it is left for the next.
        alone(&mut s, tries as i64, &RunOptions::default()).expect("a stop was left over");
        drop(s);
        db.close().expect("the database closes");
    }
}

#[test]
fn a_time_that_ends_at_any_moment_is_told_as_what_became_of_the_work() {
    for explicit in [false, true] {
        let db = database();
        let mut s = db.session().expect("a session");
        // None at all is a millisecond, and no end of time the database's own.
        let short = |k: i64| if k % 2 == 0 { Duration::ZERO } else { Duration::from_millis(1) };
        let tries = TRIES + LONG;
        let answers: Vec<_> = (0..tries).map(|k| timed(&mut s, k, explicit, short(k))).collect();
        let done = done(answers, |e| e.code() == ErrorCode::StatementTimedOut);
        assert!(
            !done.is_empty() && (done.len() as i64) < tries,
            "the premise: of {tries} tries {} were done, and not both of what may become of one is seen, explicit {explicit}",
            done.len()
        );
        assert_eq!(kept(&mut s), done, "what stands is not what answered as done, explicit {explicit}");
        alone(&mut s, tries, &RunOptions::within(Duration::MAX)).expect("a time without end");
        drop(s);
        db.close().expect("the database closes");
    }
}

/// With a transaction open and nothing running in it there is nothing to stop,
/// and it goes on to its commit.
#[test]
fn a_stop_between_two_statements_leaves_the_transaction_as_it_was() {
    let db = database();
    let mut s = db.session().expect("a session");
    let stopper = s.stopper();
    let mut tx = s.begin().expect("a transaction");
    tx.run("CREATE (:Kept {k: 1})", ()).map(drop).expect("the first");
    assert!(!stopper.stop(), "it says it stopped something, and nothing runs");
    tx.run("CREATE (:Kept {k: 2})", ()).map(drop).expect("the second");
    assert!(!stopper.stop());
    tx.commit().expect("committed");
    assert_eq!(kept(&mut s), BTreeSet::from([1, 2]));

    // A later session is another one, whatever its number.
    drop(s);
    let mut next = db.session().expect("a session");
    let over = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let stops = scope.spawn(|| {
            let mut any = false;
            while !over.load(Ordering::Acquire) {
                any |= stopper.stop();
            }
            any
        });
        let answers: Vec<_> = (10..200).map(|k| alone(&mut next, k, &RunOptions::default())).collect();
        over.store(true, Ordering::Release);
        assert!(!stops.join().expect("the thread that stops"), "it says it stopped something, and its session is gone");
        let failed = answers.into_iter().find_map(Result::err);
        assert!(failed.is_none(), "a stopper of a session that is gone stopped another's: {failed:?}");
    });
    drop(next);
    db.close().expect("the database closes");
}
