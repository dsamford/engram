//! The C ABI registers as a subsystem — crash points, `sometimes!` events,
//! counters, and gates with canaries — and the events it declares are ones
//! it actually fires.
//!
//! # What this guards
//!
//! D3's rule is that every subsystem declares its testability surface at
//! construction, in all four categories, so that "never observed" is a
//! finding and not a silence. Two ways to satisfy the letter and miss the
//! point are checked here:
//!
//! * **A registration that is incomplete** panics when it is registered.
//!   `cargo xtask d3` scans for the same thing in the source; this runs it.
//! * **A declared event that nothing fires.** A `sometimes!` in the
//!   registration with no call site behind it is a coverage claim nothing
//!   can ever meet. So each state the registration names is provoked,
//!   through the exported functions, under a trace, and the trace must hold
//!   every declared event and the counters by the names the registration
//!   gave them. One event no shipped build can fire, a panic caught at the
//!   boundary, is left to the unit test that can.
//!
//! The log callback is the process's, so this is one test in a binary of
//! its own.

// The test sleeps between its calls while another thread's call runs, which
// is what waiting for another thread is.
#![allow(unsafe_code, clippy::disallowed_methods)]

mod common;

use std::collections::BTreeSet;
use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use common::*;
use engram_c::CAbi;
use engram_observe::log::{Level, line};
use engram_observe::{Subsystem, register, with_trace};

/// The one declared event no shipped build can fire. See its assertion.
const PANIC_CAUGHT: &str = "capi.a panic was caught at the boundary";

/// While set, the log callback blocks inside its call, so lines queue
/// behind it.
static HOLD: Mutex<bool> = Mutex::new(false);
static RELEASED: Condvar = Condvar::new();

unsafe extern "C" fn held_log(_user: *mut c_void, _level: i32, _line: *const u8, _len: usize) {
    let mut held = HOLD.lock().expect("hold");
    while *held {
        held = RELEASED.wait(held).expect("released");
    }
}

fn hold_the_log(held: bool) {
    *HOLD.lock().expect("hold") = held;
    RELEASED.notify_all();
}

/// A statement that runs long enough for another thread to call meanwhile.
const LONG: &str = "UNWIND range(1, 3000000) AS i RETURN count(i)";

#[test]
fn the_c_abi_registers_all_four_things() {
    assert_eq!(CAbi::NAME, "capi");
    // Panics, naming every missing category, if any of the four is empty.
    let registration = register::<CAbi>();
    assert!(registration.missing().is_empty());
    assert!(!registration.crash_points().is_empty());
    assert!(registration.gates().len() >= 6, "{}", registration.gates().len());
    // Every canary names an entry of the executed canary registry, whose
    // change `cargo xtask canaries` makes, runs the tests it names against,
    // requires to fail, and reverts. A canary that is only a sentence has
    // never made its gate fail.
    let registry = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(std::path::Path::parent)
        .expect("the crate is two levels into the workspace")
        .join("xtask")
        .join("canaries");
    let entries: String = std::fs::read_dir(&registry)
        .unwrap_or_else(|e| panic!("the canary registry, {}, cannot be read: {e}", registry.display()))
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "toml"))
        .map(|p| std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display())))
        .collect();
    let mut applied = 0;
    for gate in registration.gates() {
        assert!(!gate.canaries().is_empty(), "the gate `{}` has no canary", gate.name());
        for canary in gate.canaries() {
            assert!(
                entries.contains(&format!("name = \"{}\"", canary.name())),
                "the canary `{}` of `{}` names no entry in xtask/canaries: the violation is described and never \
                 applied",
                canary.name(),
                gate.name()
            );
            applied += 1;
        }
    }
    assert!(applied >= 9, "{applied} canaries are applied");
    let declared_events: BTreeSet<&str> = registration.sometimes_events().iter().map(|e| e.0).collect();
    let declared_counters: BTreeSet<&str> = registration.counters().iter().map(|c| c.0).collect();
    for counter in [
        "capi.panics caught",
        "capi.stale handles refused",
        "capi.busy refusals",
        "capi.log lines dropped",
    ] {
        assert!(declared_counters.contains(counter), "`{counter}` is not registered");
    }

    // Provoke every state the registration names, under this thread's trace.
    let db = open_memory();
    let s = session(db).expect("a session");
    let undone = session(db).expect("a second session");
    let node = {
        let result = run(s, "CREATE (n:P) RETURN n").expect("a node");
        assert!(next_row(result).expect("a row"));
        let mut error = 0u64;
        // SAFETY: the out-pointers are `bytes_of`'s locals and `error`.
        let raw = bytes_of(|at, len| unsafe { engram_read_raw(result, at, len, &mut error) }).expect("its bytes");
        free_result(result);
        raw
    };
    let mut params = vec![0xA1, 0x81, b'n'];
    params.extend_from_slice(&node);
    // A date of every day 64 bits hold: well formed, and past the years a
    // date has (ledger L-2271).
    let far_date = {
        let w = Writer::new();
        w.map(1).string("d");
        // SAFETY: it takes no pointer but the error's.
        checked(|e| unsafe { engram_write_date(w.0, i64::MAX, e) }).expect("the writer writes what it is given");
        w.finish()
    };

    let ((), trace) = with_trace(|| {
        // A stale handle, and one of another kind.
        let freed = run(s, "RETURN 1").expect("a result");
        free_result(freed);
        assert!(fetch(freed, 0, 0).is_err());
        assert!(fetch(s, 0, 0).is_err());
        // An entity in the parameters.
        assert!(run_with(s, "RETURN $n", &params, 0).is_err());
        // A temporal out of its bounds in the parameters.
        assert!(run_with(s, "RETURN $d", &far_date, 0).is_err());
        // A result read the other way.
        let result = run(s, "RETURN 1").expect("a result");
        fetch(result, 0, 0).expect("by chunk");
        assert!(next_row(result).is_err());
        free_result(result);
        // A value nested past the limit.
        let deep = run(s, "RETURN reduce(acc = [], i IN range(1, 100) | [acc]) AS deep").expect("a deep value");
        assert!(fetch(deep, 0, 0).is_err());
        free_result(deep);
        // A session closed with its transaction open.
        // SAFETY: a null bookmark of length 0 is what "no bookmark" is.
        checked(|e| unsafe { engram_session_begin(undone, 0, ptr::null(), 0, e) }).expect("a transaction");
        exec(undone, "CREATE (:Undone)").expect("a write in it");
        assert_eq!(close_session(undone), 0);
        // A log line dropped: the callback is held inside a call, and more
        // lines are written than the queue behind it holds. They are written
        // as the database writes its own (`engram_observe::log`), and on
        // this thread, where a line the queue refuses is destroyed and
        // counted.
        hold_the_log(true);
        // SAFETY: `held_log` may be called from any thread, and takes no
        // `user`.
        checked(|e| unsafe { engram_log_set_callback(Some(held_log), ptr::null_mut(), ENGRAM_LOG_DEBUG, e) })
            .expect("the callback is installed");
        for i in 0..4096 {
            line(Level::Error, format_args!("the floor's line {i}"));
        }
        hold_the_log(false);
        // SAFETY: a null callback and a null `user` are what removal takes.
        checked(|e| unsafe { engram_log_set_callback(None, ptr::null_mut(), ENGRAM_LOG_DEBUG, e) })
            .expect("the callback is removed");
        // A busy object: a call on the session while another thread's call
        // holds it. That thread's statement runs a while, and this thread
        // calls until it is refused. The other may find this one inside
        // first, and calls again; a round in which the two calls never met
        // is run again.
        let refused = (0..20).any(|_| {
            let done = AtomicBool::new(false);
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    loop {
                        match run(s, LONG) {
                            Ok(result) => break free_result(result),
                            Err(e) => assert_eq!(e.code, code(ErrorCode::Busy), "{e:?}"),
                        }
                    }
                    done.store(true, Ordering::SeqCst);
                });
                while !done.load(Ordering::SeqCst) {
                    match run(s, "RETURN 1") {
                        Ok(result) => free_result(result),
                        Err(e) => {
                            assert_eq!(e.code, code(ErrorCode::Busy), "{e:?}");
                            return true;
                        }
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                false
            })
        });
        assert!(refused, "twenty rounds of a call beside another thread's long one, and none was refused");
    });
    // The transaction was rolled back: its write is not there.
    assert_eq!(count(s, "MATCH (n:Undone) RETURN count(n)"), 0, "a closed session's transaction outlived it");

    let fired = trace.sometimes_hit();
    // Every event the registration declares fired, but one, which no shipped
    // build can fire: a panic caught at the boundary. The export that panics
    // is built only for this crate's unit tests, and
    // a_panic_inside_a_call_returns_a_code_and_breaks_only_its_object, in
    // src/ffi, holds that event to firing.
    assert!(declared_events.contains(PANIC_CAUGHT), "`{PANIC_CAUGHT}` is not registered");
    let coverage =
        engram_observe::coverage(registration.sometimes_events().iter().filter(|e| e.0 != PANIC_CAUGHT), [&trace]);
    assert!(
        coverage.never_fired.is_empty(),
        "declared C ABI events that never fired: {:?}. A state never reached is a claim never tested.",
        coverage.never_fired
    );
    // Nothing fires under a name the registration does not know.
    for event in &fired {
        if event.starts_with("capi.") {
            assert!(declared_events.contains(event), "`{event}` is fired and not registered");
        }
    }
    for (counter, count) in trace.counters() {
        if counter.starts_with("capi.") {
            assert!(declared_counters.contains(counter.as_str()), "`{counter}` is counted and not registered");
            assert!(*count > 0);
        }
    }
    assert!(trace.counters().get("capi.stale handles refused").is_some_and(|n| *n >= 2));
    assert!(trace.counters().contains_key("capi.busy refusals"));
    assert!(trace.counters().contains_key("capi.log lines dropped"));
    assert!(trace.counters().contains_key("capi.handles issued"));
    assert!(trace.counters().contains_key("capi.rows encoded"));

    // The process-wide counters, where a host reads them: a number that
    // names none is refused.
    let mut value = 0u64;
    // SAFETY: `value` is a local.
    unsafe {
        assert_eq!(engram_library_counter(99, &mut value), code(ErrorCode::InvalidArgument));
        assert_eq!(engram_library_counter(ENGRAM_COUNTER_STALE_HANDLES, ptr::null_mut()), code(ErrorCode::NullPointer));
    }
    assert!(counter(ENGRAM_COUNTER_STALE_HANDLES) >= 2);

    assert_eq!(close_session(s), 0);
    close(db).expect("the database closes");
    assert_eq!(live_handles(), 0);
}
