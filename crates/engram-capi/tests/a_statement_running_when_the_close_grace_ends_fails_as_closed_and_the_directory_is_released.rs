//! A statement still running when a close's grace ends is cancelled then:
//! it fails with `ENGRAM_ERR_CLOSED`, the close finishes, the handle ends,
//! and the data directory is released holding what was written in it.
//!
//! # What this guards
//!
//! A close waits its grace for the statements it was given, and cancels
//! what still runs when the grace is over. So the grace bounds the close: a
//! caller that asked for a fifth of a second is not kept for as long as the
//! statement would have run, and the directory is not left locked behind
//! it. A close that still cannot finish, because a thread did not stop even
//! after the cancel, answers `ENGRAM_ERR_CLOSE_INCOMPLETE` and leaves the
//! handle for the close that can; the safe layer's
//! `a_close_that_could_not_finish_leaves_the_handle_for_the_close_that_can`
//! holds that, since no statement this engine runs goes on past its cancel.
//!
//! Nothing here is pretended. The statement would run far longer than the
//! test, and the directory is a real one whose lock is taken again after.

// The test sleeps once, to let the engine take up a statement before the
// database is closed under it, and reads a clock to time the close.
#![allow(unsafe_code, clippy::disallowed_methods)]

mod common;

use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::*;

/// 2.7 × 10¹⁰ rows of a product of three lists, none of which passes its
/// filter: longer than any test waits.
const SLOW: &str = "UNWIND range(1, 3000) AS a UNWIND range(1, 3000) AS b UNWIND range(1, 3000) AS c \
                    WITH a, b, c WHERE a + b + c < 0 RETURN count(*) AS n";

fn health(db: u64) -> Result<i32, Failure> {
    let mut health = -1i32;
    // SAFETY: `health` is a local.
    checked(|e| unsafe { engram_database_health(db, &mut health, e) }).map(|()| health)
}

fn close_within(db: u64, grace_ms: u64) -> Result<(), Failure> {
    // SAFETY: the error pointer is `checked`'s local.
    checked(|e| unsafe { engram_database_close(db, grace_ms, e) })
}

#[test]
fn a_statement_running_when_the_close_grace_ends_fails_as_closed_and_the_directory_is_released() {
    let root = scratch_dir("close-cancels");
    let path = root.to_str().expect("a UTF-8 path");
    let durable = [("storage", "durable"), ("path", path), ("workers", "2")];
    let db = open(&durable).expect("a durable database");
    let s = session(db).expect("a session");
    exec(s, "CREATE (:Kept {n: 1})").expect("something to find again");

    let statement_done = AtomicBool::new(false);
    let grace = Duration::from_millis(200);
    std::thread::scope(|scope| {
        let runner = scope.spawn(|| {
            // The probe below is a call on this session too: a statement
            // that arrives while it holds the session is told busy, and is
            // simply made again.
            let ran = loop {
                match run(s, SLOW) {
                    Err(e) if e.code == code(ErrorCode::Busy) => std::thread::yield_now(),
                    ran => break ran,
                }
            };
            statement_done.store(true, Ordering::SeqCst);
            ran
        });
        // The session is busy once the statement holds it.
        while !statement_done.load(Ordering::SeqCst) {
            let mut open = -1i32;
            // SAFETY: `open` is a local, and the error pointer is null.
            if unsafe { engram_session_in_transaction(s, &mut open, ptr::null_mut()) } == code(ErrorCode::Busy) {
                break;
            }
            std::thread::yield_now();
        }
        // The engine is given a moment to take the statement up.
        std::thread::sleep(Duration::from_millis(150));
        assert!(!statement_done.load(Ordering::SeqCst), "the statement ended before the close: nothing is shown");

        let started = Instant::now();
        close_within(db, u64::try_from(grace.as_millis()).expect("a small grace"))
            .expect("the close finishes: what still ran when its grace ended was cancelled");
        let took = started.elapsed();
        assert!(took >= grace, "the close did not wait its grace: {took:?}");

        match runner.join().expect("the runner") {
            Ok(result) => {
                free_result(result);
                panic!("a statement of 2.7 × 10¹⁰ rows ran to its end under a close given {grace:?}");
            }
            Err(refused) => assert_eq!(
                refused.code,
                code(ErrorCode::Closed),
                "a statement the close cancelled once its grace was over: {refused:?}"
            ),
        }
    });

    // Finished: the handle names nothing, and the directory is free.
    assert_eq!(health(db).expect_err("ended").code, code(ErrorCode::InvalidHandle));
    assert_eq!(close_within(db, 0).expect_err("ended").code, code(ErrorCode::InvalidHandle));
    assert_eq!(close_session(s), 0);
    assert_eq!(live_handles(), 0);

    let again = open(&durable).expect("the directory opens again: the close released its lock");
    let s = session(again).expect("a session");
    assert_eq!(count(s, "MATCH (k:Kept) RETURN count(k)"), 1, "and it holds what was written");
    assert_eq!(close_session(s), 0);
    close(again).expect("closed");
    assert_eq!(live_handles(), 0);
    let _ = std::fs::remove_dir_all(&root);
}
