//! Two threads that call on one session at once: one runs, and the other is
//! told `ENGRAM_ERR_BUSY`, immediately. Neither waits, and nothing races.
//!
//! # What this guards
//!
//! A session is one conversation: a request, then its reply. Two callers
//! interleaved on one would each read the other's reply — a statement's rows
//! handed to the wrong thread, with no error anywhere. Rust's borrow checker
//! makes that unsayable; a C program, or a runtime that shares one session
//! between green threads, does it by accident.
//!
//! Two wrong answers to it are easy to build:
//!
//! * **Wait.** A lock that blocks the second caller is correct until the
//!   second caller is a callback the first is waiting on, and then it is a
//!   deadlock in someone else's process, with no error to read.
//! * **Race.** No lock at all.
//!
//! So the test hammers one session from several threads and holds every call
//! to one of exactly two outcomes — the right answer, or busy — and then
//! checks the books: every statement that was answered ran exactly once, and
//! every one that was refused did nothing. A race shows up as a wrong
//! answer, a lost write or a crash; a lock that waits shows up as no busy
//! at all, which the test also requires not to be the case.

#![allow(unsafe_code)]

mod common;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use common::*;

const THREADS: usize = 8;
const CALLS: usize = 150;

#[test]
fn two_threads_on_one_session_get_busy_not_a_data_race() {
    let db = open_memory();
    let shared = session(db).expect("a session");
    let busy_before = counter(ENGRAM_COUNTER_BUSY_REFUSALS);
    let (answered, refused) = (AtomicU64::new(0), AtomicU64::new(0));

    std::thread::scope(|scope| {
        for thread in 0..THREADS {
            let (answered, refused) = (&answered, &refused);
            scope.spawn(move || {
                for call in 0..CALLS {
                    // A write, so that a statement run twice — or half run —
                    // is visible in the count afterwards; and an answer only
                    // this call could be given.
                    let tag = (thread * CALLS + call) as i64;
                    match run(shared, &format!("CREATE (h:Hit {{tag: {tag}}}) RETURN h.tag")) {
                        Ok(result) => {
                            let got = rows(result);
                            assert_eq!(
                                got,
                                vec![vec![engram_cypher::Value::Int(tag)]],
                                "a call was handed another call's answer"
                            );
                            answered.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e) => {
                            assert_eq!(e.code, code(ErrorCode::Busy), "the only refusal is busy: {e:?}");
                            assert_eq!(e.category, ENGRAM_CATEGORY_MISUSE);
                            refused.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            });
        }
    });

    let (answered, refused) = (answered.into_inner(), refused.into_inner());
    assert_eq!(answered + refused, (THREADS * CALLS) as u64, "every call was answered or refused");
    assert!(
        refused > 0,
        "{THREADS} threads made {} calls on one session and none was refused: the latch waited, or the calls never \
         overlapped and this test tested nothing",
        THREADS * CALLS
    );
    assert!(answered > 0, "no call got through at all");
    assert_eq!(
        counter(ENGRAM_COUNTER_BUSY_REFUSALS) - busy_before,
        refused,
        "every busy refusal is counted where a host can read it"
    );

    // The books: a statement that was answered ran once, and one that was
    // refused did not run.
    assert_eq!(
        count(shared, "MATCH (h:Hit) RETURN count(h)") as u64,
        answered,
        "{answered} statements were answered and {refused} refused"
    );
    assert_eq!(
        count(shared, "MATCH (h:Hit) RETURN count(DISTINCT h.tag)") as u64,
        answered,
        "a statement ran twice"
    );

    // A result is one caller's at a time too: the cursor is state.
    let result = run(shared, "UNWIND range(1, 2000) AS i RETURN i").expect("a result");
    let (read, busy) = (AtomicU64::new(0), AtomicU64::new(0));
    std::thread::scope(|scope| {
        for _ in 0..4 {
            let (read, busy) = (&read, &busy);
            scope.spawn(move || {
                loop {
                    match next_row(result) {
                        Ok(true) => match read_int(result) {
                            Ok(_) => {
                                read.fetch_add(1, Ordering::Relaxed);
                            }
                            // Another thread moved the cursor on between
                            // this one's two calls, or holds it now.
                            Err(e) => {
                                assert!(
                                    e.code == code(ErrorCode::Busy) || e.code == code(ErrorCode::EndOfData),
                                    "{e:?}"
                                );
                                busy.fetch_add(1, Ordering::Relaxed);
                            }
                        },
                        Ok(false) => break,
                        Err(e) => {
                            assert_eq!(e.code, code(ErrorCode::Busy), "{e:?}");
                            busy.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            });
        }
    });
    assert!(read.into_inner() <= 2000, "a row was read twice");

    free_result(result);

    // Closing a session that is in use is refused, not waited for.
    //
    // The session is HELD while the close is tried: a statement is running
    // on it, and the close is not attempted until a probe on the same
    // session has itself been told busy — which is what proves the session
    // is held at that moment. A close that WAITED would return only once
    // the statement had finished, and one that returned then proves nothing
    // either way; so an attempt counts only if the statement was still
    // running when the close came back, and it must have come back busy.
    let mut shared = shared;
    let mut conclusive = false;
    for _ in 0..5 {
        let finished = AtomicBool::new(false);
        let mut closed = false;
        std::thread::scope(|scope| {
            let runner = scope.spawn(|| {
                // The probe below is a call on this session too, and holds
                // it for an instant: a statement that arrives in that
                // instant is itself told busy, and is simply made again.
                let ran = loop {
                    match run(shared, "UNWIND range(1, 3000000) AS i RETURN count(i)") {
                        Err(e) if e.code == code(ErrorCode::Busy) => std::thread::yield_now(),
                        ran => break ran,
                    }
                };
                finished.store(true, Ordering::SeqCst);
                ran
            });
            let mut held = false;
            while !finished.load(Ordering::SeqCst) {
                let mut open = -1i32;
                // SAFETY: `open` is a local, and the error pointer is null.
                let probe = unsafe { engram_session_in_transaction(shared, &mut open, std::ptr::null_mut()) };
                if probe == code(ErrorCode::Busy) {
                    held = true;
                    break;
                }
                assert_eq!(probe, 0, "a probe is answered or told busy");
                std::thread::yield_now();
            }
            if held {
                let status = close_session(shared);
                if !finished.load(Ordering::SeqCst) {
                    // The statement was still running when the close came
                    // back: it did not wait, and it must not have closed.
                    assert_eq!(
                        status,
                        code(ErrorCode::Busy),
                        "a close of a session in use did something other than refuse"
                    );
                    conclusive = true;
                } else {
                    // The close came back after the statement had finished.
                    // Either the statement ended in the instant between the
                    // probe and the close, or the close WAITED for it; one
                    // attempt cannot tell which. If it went through, the
                    // session is gone, and the next attempt needs another.
                    closed = status == 0;
                }
            }
            free_result(runner.join().expect("the runner").expect("the statement ran to its end"));
        });
        if conclusive {
            break;
        }
        if closed {
            shared = session(db).expect("another session, for another attempt");
        }
    }
    assert!(
        conclusive,
        "in five attempts the close of a session in use never came back while the statement was still \
         running: it WAITED for the statement — or the statement is too short to catch on this machine"
    );

    // The refused close closed nothing: the session still answers, and is
    // still the caller's to close.
    assert_eq!(count(shared, "RETURN 7"), 7);
    assert_eq!(close_session(shared), 0);
    close(db).expect("the database closes");
    assert_eq!(live_handles(), 0);
}
