//! While a database is closing, another thread that asks how it is is told
//! `ENGRAM_HEALTH_CLOSING` — at once, not when the close has finished — and
//! a second close is refused as busy rather than queued behind the first.
//!
//! # What this guards
//!
//! A close takes as long as the statements that are running take, up to its
//! grace: thirty seconds by default. A host that watches its database's
//! health from another thread — every supervisor does — asks during that
//! time. Three wrong answers are possible, and each has a way of looking
//! right in a test that closes an idle database:
//!
//! * **The call waits.** The library's own health answer is behind the
//!   close. A health call that asked it would come back when the close did:
//!   a supervisor's probe that hangs for thirty seconds is a probe that
//!   times out, on a database that was closing cleanly.
//! * **The handle is already gone.** If the close ended the handle before
//!   it began, the probe would be told `ENGRAM_ERR_INVALID_HANDLE` for the
//!   whole of the close — "no such database", of one that is still
//!   finishing its statements — and `ENGRAM_HEALTH_CLOSING` would be a
//!   constant no call ever returns.
//! * **A second close joins the first.** Two threads that both decide to
//!   shut down must not both wait out the grace, or both close.
//!
//! So the close here is made slow on purpose: a statement long enough to be
//! caught is running when it starts, and the close waits for it. The health
//! calls are made WHILE the closing thread is still inside its call, and
//! each must have returned before that thread did.

// The test sleeps once, to let the engine take up a statement before the
// database is closed under it.
#![allow(unsafe_code, clippy::disallowed_methods)]

mod common;

use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// The longest a health call may take while a close is running. A call
/// that waited for the close would take as long as the statement the close
/// is waiting for — over a second; one that does not takes microseconds.
const PROMPT: Duration = Duration::from_millis(500);

use common::*;

fn health(db: u64) -> Result<i32, Failure> {
    let mut health = -1i32;
    // SAFETY: `health` is a local.
    checked(|e| unsafe { engram_database_health(db, &mut health, e) }).map(|()| health)
}

/// One attempt. `Some(())` when it was conclusive: a health call was
/// answered `CLOSING` while the close was still running.
fn attempt() -> Option<()> {
    let db = open_memory();
    let s = session(db).expect("a session");
    assert_eq!(health(db).expect("a database"), ENGRAM_HEALTH_READY);

    let statement_done = AtomicBool::new(false);
    let close_done = AtomicBool::new(false);
    let mut answered_while_closing = 0u32;
    let mut second_close = None;
    let mut slowest = Duration::ZERO;
    let mut seen_closing = false;

    std::thread::scope(|scope| {
        let runner = scope.spawn(|| {
            // The probe below is a call on this session too, and holds it
            // for an instant: a statement that arrives in that instant is
            // itself told busy, and is simply made again.
            let ran = loop {
                match run(s, "UNWIND range(1, 3000000) AS i RETURN count(i)") {
                    Err(e) if e.code == code(ErrorCode::Busy) => std::thread::yield_now(),
                    ran => break ran,
                }
            };
            statement_done.store(true, Ordering::SeqCst);
            ran
        });
        // Wait until the statement holds its session: a probe on it is told
        // busy. A close begun before the statement would have nothing to
        // wait for.
        while !statement_done.load(Ordering::SeqCst) {
            let mut open = -1i32;
            // SAFETY: `open` is a local, and the error pointer is null.
            if unsafe { engram_session_in_transaction(s, &mut open, ptr::null_mut()) } == code(ErrorCode::Busy) {
                break;
            }
            std::thread::yield_now();
        }
        // The session is held from the moment the call is made, which is
        // before the engine has taken the statement up. A close that
        // arrived in between would find nothing running, refuse the
        // statement, and finish at once — an attempt that shows nothing. So
        // the engine is given a moment to start.
        std::thread::sleep(Duration::from_millis(150));

        let closer = scope.spawn(|| {
            // SAFETY: the error pointer is `checked`'s local.
            let closed = checked(|e| unsafe { engram_database_close(db, 60_000, e) });
            close_done.store(true, Ordering::SeqCst);
            closed
        });

        // Ask, for as long as the close runs.
        while !close_done.load(Ordering::SeqCst) {
            let asked = Instant::now();
            let answer = health(db);
            // EVERY call is prompt, not only the ones that happened to be
            // counted below: no health call, made at any moment of a
            // close, waits for it.
            slowest = slowest.max(asked.elapsed());
            match answer {
                // The closing thread has not got as far as closing yet. It
                // is never the answer once closing has been.
                Ok(ENGRAM_HEALTH_READY) => {
                    assert!(!seen_closing, "a database that was closing answered that it is ready");
                }
                Ok(ENGRAM_HEALTH_CLOSING) => {
                    seen_closing = true;
                    // Counted only if the close was still running when the
                    // answer came back: an answer that arrived with the
                    // close is an answer that waited for it.
                    if !close_done.load(Ordering::SeqCst) {
                        answered_while_closing += 1;
                        if second_close.is_none() {
                            // SAFETY: the error pointer is `checked`'s local.
                            let second = checked(|e| unsafe { engram_database_close(db, 0, e) });
                            if !close_done.load(Ordering::SeqCst) {
                                second_close = Some(second);
                            }
                        }
                    }
                }
                // Seen only by a call that was under way as the close ended.
                Ok(ENGRAM_HEALTH_CLOSED) => {}
                Ok(other) => panic!("health answered {other}"),
                // The close has finished, and ended the handle.
                Err(e) => assert_eq!(e.code, code(ErrorCode::InvalidHandle), "{e:?}"),
            }
            std::thread::yield_now();
        }

        closer.join().expect("the closer").expect("the close, once the statement had finished");
        // The statement the close waited for ran to its end — or, if the
        // close reached the engine before the statement did, was refused by
        // a database that was closing. Either is the library's to decide;
        // this test is about what a health call is told meanwhile.
        match runner.join().expect("the runner") {
            Ok(result) => free_result(result),
            Err(refused) => assert!(
                refused.code == code(ErrorCode::Closed) || refused.code == code(ErrorCode::SessionClosed),
                "a statement caught by the close is refused as closed, or runs: {refused:?}"
            ),
        }
    });

    assert!(
        slowest < PROMPT,
        "a health call made while the database was closing took {slowest:?}: it waited for the close"
    );

    // Once the close has returned, the handle names nothing.
    assert_eq!(health(db).expect_err("closed").code, code(ErrorCode::InvalidHandle));
    assert_eq!(close(db).expect_err("closed once").code, code(ErrorCode::InvalidHandle));
    assert_eq!(close_session(s), 0);
    assert_eq!(live_handles(), 0);

    if answered_while_closing == 0 {
        return None;
    }
    // A second close, made while the first was running, was refused as busy
    // and closed nothing.
    let second = second_close?;
    assert_eq!(second.expect_err("a close was already under way").code, code(ErrorCode::Busy));
    Some(())
}

#[test]
fn a_database_that_is_closing_says_so_and_never_keeps_a_health_call_waiting() {
    for _ in 0..5 {
        if attempt().is_some() {
            return;
        }
    }
    panic!(
        "in five attempts no health call was answered ENGRAM_HEALTH_CLOSING while a close was running: the call \
         waits for the close, or the handle is gone for the whole of it — or the statement the close waits for \
         is too short to catch on this machine"
    );
}
