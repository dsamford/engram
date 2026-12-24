//! A panic inside an exported function comes back as a status, with a fixed
//! message, and breaks the object it happened on — and nothing else.
//!
//! # What this guards
//!
//! Three separate failures, each of which a guard can have while looking
//! like a guard:
//!
//! * **The panic crosses.** An export whose work is not inside
//!   `catch_unwind` unwinds into a C frame. From Rust 1.81 that aborts the
//!   process: the host's process, ended by a library call. Here that is the
//!   whole test binary dying, which is as loud as a failure gets.
//! * **The payload leaks.** A panic message is built from whatever was in
//!   hand — a statement's text, a property's value. An error is a thing a
//!   host logs. The message handed back must be the fixed one, whatever the
//!   panic said.
//! * **The object goes on.** What a panic interrupted is half-done. If the
//!   session it happened on took the next statement, that statement would
//!   run on whatever state the unwind left. It must be refused — and the
//!   refusal must stop at that object: the database, its other sessions and
//!   the results already returned are untouched.
//!
//! A fourth, for the one thing a broken object is still good for:
//!
//! * **Closing a broken session speaks to the engine.** What the panic
//!   interrupted may have sent a request whose reply was never read. A
//!   rollback sent on that session would be answered with the stale reply.
//!   So a broken session is closed without being asked to roll back — its
//!   connection going away undoes its transaction — and a healthy one still
//!   is asked.
//!
//! # Why this test lives here and not in `tests/`
//!
//! It needs an export that panics, and a shipped library must not have one.
//! So the export exists only under `cfg(test)`, which only this crate's own
//! unit tests are built with. It is still a real export — `extern "C"`, its
//! body one guarded call — so what is tested is the path a C caller takes.

use std::ptr;
use std::sync::atomic::Ordering;

use engram::ErrorCode;

use super::marshal::ErrorOut;
use super::*;
use crate::safe::{guard, objects};

/// What the test's panic carries: something that must never reach a caller.
const SECRET: &str = "hunter2-the-password-in-the-panic";

/// Panic inside a call on `on` — while holding its latch, when it has one.
///
/// # Safety
///
/// `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_test_panic(on: u64, error_out: *mut EngramError) -> i32 {
    guard::call(
        on,
        // SAFETY: `error_out` is null or writable: the test passes a
        // pointer to a local, or null.
        unsafe { ErrorOut::new(error_out) },
        || objects::panic_inside(on, SECRET),
    )
}

/// Held by each test here that panics inside a call: the count of panics
/// caught at the boundary is the process's, and one test asserts it moved by
/// exactly its own panic, which the other's beside it moved again.
static PANICKING: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn code(e: ErrorCode) -> i32 {
    i32::from(e.number())
}

fn text(f: impl FnOnce(*mut *const u8, *mut usize) -> i32) -> String {
    let (mut at, mut len) = (ptr::null(), 0usize);
    assert_eq!(f(&mut at, &mut len), 0);
    // SAFETY: the call succeeded, so it wrote a pointer to `len` bytes that
    // live until the object is freed, which is after this.
    let bytes = unsafe { std::slice::from_raw_parts(at, len) };
    String::from_utf8(bytes.to_vec()).expect("UTF-8")
}

/// Run `statement` on `session`: the status, and the result's handle.
fn run(session: u64, statement: &str) -> (i32, u64) {
    let mut result = 0u64;
    // SAFETY: the statement is a live `&str`, there are no parameters, and
    // `result` is a local.
    let status = unsafe {
        engram_session_run(
            session,
            statement.as_ptr(),
            statement.len(),
            ptr::null(),
            0,
            0,
            &mut result,
            ptr::null_mut(),
        )
    };
    (status, result)
}

/// How many nodes carry `label`, as `session` sees it.
fn count(session: u64, label: &str) -> i64 {
    let (status, result) = run(session, &format!("MATCH (n:{label}) RETURN count(n)"));
    assert_eq!(status, 0);
    let (mut has_row, mut n) = (0i32, -1i64);
    // SAFETY: the out-parameters are locals, and `result` is a result the
    // call above returned.
    unsafe {
        assert_eq!(engram_result_next_row(result, &mut has_row, ptr::null_mut()), 0);
        assert_eq!(engram_read_int64(result, &mut n, ptr::null_mut()), 0);
        assert_eq!(engram_result_free(result), 0);
    }
    n
}

#[test]
fn a_broken_session_is_closed_without_being_asked_to_roll_back_and_its_transaction_is_still_undone() {
    const ROLLED_BACK: &str = "capi.a closing session's open transaction was rolled back";
    let _one = PANICKING.lock().unwrap_or_else(|e| e.into_inner());
    // SAFETY: every pointer passed below is to a live local or is null where
    // the header allows it, and every handle is one a call above returned.
    unsafe {
        let (mut options, mut db) = (0u64, 0u64);
        let (mut healthy, mut broken, mut witness) = (0u64, 0u64, 0u64);
        assert_eq!(engram_options_new(&mut options, ptr::null_mut()), 0);
        assert_eq!(engram_database_open(options, &mut db, ptr::null_mut()), 0);
        assert_eq!(engram_options_free(options), 0);
        for session in [&mut healthy, &mut broken, &mut witness] {
            assert_eq!(engram_session_open(db, session, ptr::null_mut()), 0);
        }

        // Both sessions are in a transaction that has written something.
        for (session, label) in [(healthy, "LeftByHealthy"), (broken, "LeftByBroken")] {
            assert_eq!(engram_session_begin(session, 0, ptr::null(), 0, ptr::null_mut()), 0);
            let (status, result) = run(session, &format!("CREATE (:{label})"));
            assert_eq!(status, 0);
            assert_eq!(engram_result_free(result), 0);
        }
        assert_eq!(engram_test_panic(broken, ptr::null_mut()), code(ErrorCode::Panicked));

        // The broken one is closed, and is NOT asked to roll back.
        let (status, trace) = engram_observe::with_trace(|| engram_session_close(broken));
        assert_eq!(status, 0, "a broken session could not be closed");
        assert!(
            !trace.sometimes_hit().contains(ROLLED_BACK),
            "a session a call panicked on was sent a rollback: its reply may be another request's"
        );
        // The healthy one is: the event is one that fires, so its absence
        // above is not the absence of a name nothing uses.
        let (status, trace) = engram_observe::with_trace(|| engram_session_close(healthy));
        assert_eq!(status, 0);
        assert!(trace.sometimes_hit().contains(ROLLED_BACK), "{:?}", trace.sometimes_hit());

        // Either way the transaction is undone: nothing of either is there.
        assert_eq!(count(witness, "LeftByHealthy"), 0);
        assert_eq!(count(witness, "LeftByBroken"), 0, "a broken session's transaction outlived its close");

        assert_eq!(engram_session_close(witness), 0);
        assert_eq!(engram_database_close(db, 5_000, ptr::null_mut()), 0);
    }
}

#[test]
fn a_panic_inside_a_call_returns_a_code_and_breaks_only_its_object() {
    let _one = PANICKING.lock().unwrap_or_else(|e| e.into_inner());
    // SAFETY: every pointer passed below is to a live local or is null where
    // the header allows it, and every handle is one a call above returned.
    unsafe {
        let (mut options, mut db, mut broken, mut bystander) = (0u64, 0u64, 0u64, 0u64);
        assert_eq!(engram_options_new(&mut options, ptr::null_mut()), 0);
        assert_eq!(engram_database_open(options, &mut db, ptr::null_mut()), 0);
        assert_eq!(engram_options_free(options), 0);
        assert_eq!(engram_session_open(db, &mut broken, ptr::null_mut()), 0);
        assert_eq!(engram_session_open(db, &mut bystander, ptr::null_mut()), 0);

        let (status, kept) = run(broken, "RETURN 41 + 1 AS answer");
        assert_eq!(status, 0);

        // The panic: a status, not an unwind and not an abort.
        let panics_before = crate::counters::PANICS_CAUGHT.load(Ordering::Relaxed);
        let mut error = 0u64;
        let (status, trace) = engram_observe::with_trace(|| engram_test_panic(broken, &mut error));
        assert_eq!(status, code(ErrorCode::Panicked));
        assert_eq!(crate::counters::PANICS_CAUGHT.load(Ordering::Relaxed), panics_before + 1);
        // The event the registration declares for it. Only this build has an
        // export that panics, so the C ABI's floor test, in tests/, leaves
        // the event to this one.
        assert!(
            trace.sometimes_hit().contains("capi.a panic was caught at the boundary"),
            "a caught panic fired no event: {:?}",
            trace.sometimes_hit()
        );

        // Its message is the fixed one, and nothing of what the panic said.
        assert_ne!(error, 0, "the caller asked for an error and was given one");
        let message = text(|at, len| engram_error_message(error, at, len));
        assert_eq!(message, guard::PANIC_MESSAGE);
        assert!(!message.contains(SECRET), "the panic's payload reached the caller: {message}");
        let mut reported = 0i32;
        assert_eq!(engram_error_code(error, &mut reported), 0);
        assert_eq!(reported, code(ErrorCode::Panicked));
        assert_eq!(engram_error_free(error), 0);

        // The session it happened on is broken: it takes nothing more.
        let (status, nothing) = run(broken, "RETURN 1");
        assert_eq!(status, code(ErrorCode::Panicked), "a broken session ran a statement");
        assert_eq!(nothing, 0, "a refused call wrote its out-parameter");
        let mut open = -1i32;
        assert_eq!(
            engram_session_in_transaction(broken, &mut open, ptr::null_mut()),
            code(ErrorCode::Panicked)
        );

        // Only it. The other session, the database, and the result the
        // broken session had already returned, are as they were.
        let (status, fresh) = run(bystander, "RETURN 1");
        assert_eq!(status, 0, "a panic on one session broke another");
        assert_eq!(engram_result_free(fresh), 0);
        let mut third = 0u64;
        assert_eq!(engram_session_open(db, &mut third, ptr::null_mut()), 0, "the database was broken");
        assert_eq!(engram_session_close(third), 0);
        let mut rows = 0u64;
        assert_eq!(engram_result_row_count(kept, &mut rows, ptr::null_mut()), 0);
        assert_eq!(rows, 1);
        let mut has_row = 0i32;
        assert_eq!(engram_result_next_row(kept, &mut has_row, ptr::null_mut()), 0);
        let mut answer = 0i64;
        assert_eq!(engram_read_int64(kept, &mut answer, ptr::null_mut()), 0);
        assert_eq!(answer, 42);
        assert_eq!(engram_result_free(kept), 0);

        // A broken object can still be freed — it is all it is good for.
        assert_eq!(engram_session_close(broken), 0, "a broken session could not be closed");
        assert_eq!(
            engram_session_close(broken),
            code(ErrorCode::InvalidHandle),
            "and once closed its handle names nothing"
        );

        // A panic on an object with no latch — the database — breaks it for
        // new calls, and what it had already issued goes on.
        assert_eq!(engram_test_panic(db, ptr::null_mut()), code(ErrorCode::Panicked));
        let mut refused = 0u64;
        assert_eq!(
            engram_session_open(db, &mut refused, ptr::null_mut()),
            code(ErrorCode::Panicked)
        );
        let (status, fresh) = run(bystander, "RETURN 2");
        assert_eq!(status, 0, "a session of a broken database handle still answers");
        assert_eq!(engram_result_free(fresh), 0);
        assert_eq!(engram_session_close(bystander), 0);
        assert_eq!(engram_database_close(db, 5_000, ptr::null_mut()), 0, "a broken database closes");
    }
}
