#![allow(clippy::disallowed_methods)] // The embedder waits, as one that hangs does.
//! A STATEMENT DOES NOT WAIT FOR A FUNCTION LONGER THAN IT MAY RUN, AND A CLOSE
//! DOES NOT SAY IT IS DONE WHILE THE FUNCTION STILL RUNS.
//!
//! An embedding function that never returns costs its statement the
//! statement's own time limit, and the session goes on. What it answers
//! later is nobody's. A close while the call stands says so and keeps the
//! database's directory; once it has returned, the close finishes, and the
//! function is let go of.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use engram::{Database, ErrorCode, Options};

/// Counts itself down as the function that holds it is let go of.
struct Held(Arc<AtomicUsize>);

impl Drop for Held {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[test]
fn a_call_that_never_returns_ends_with_its_statement_and_a_close_names_it() {
    let go = Arc::new(AtomicBool::new(false));
    let functions = Arc::new(AtomicUsize::new(1));
    let own = {
        let (go, held) = (Arc::clone(&go), Held(Arc::clone(&functions)));
        move |texts: &[String]| {
            let _held = &held;
            // It gives up in the end, so that a statement that waits for it
            // fails this test and does not hang it.
            let began = Instant::now();
            while texts[0] == "wait" && !go.load(Ordering::SeqCst) && began.elapsed() < Duration::from_secs(40) {
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok(vec![vec![1.0]; texts.len()])
        }
    };
    let db = Database::open(
        Options::in_memory()
            .workers(1)
            .set("standby_workers", "0")
            .expect("a setting")
            .set("statement_timeout", "300")
            .expect("a setting")
            .embedder_fn("slow", "s@1", own)
            .expect("a name"),
    )
    .expect("a database opens");
    let mut s = db.session().expect("a session");

    let asked = Instant::now();
    let e = s
        .run("CREATE (n:Left) SET n.v = ai.text.embed('wait', 'slow')", ())
        .expect_err("it ran past its time");
    assert_eq!(e.code(), ErrorCode::StatementTimedOut, "{e}");
    // Far from exact: what matters is that it did not wait for the function.
    assert!(asked.elapsed() < Duration::from_secs(20), "the statement waited for the function");

    // The one worker there is runs the next statement, which asks it again.
    let next = s
        .run("RETURN ai.text.embed('go on', 'slow')", ())
        .expect("the session goes on");
    drop(next);
    let left = s.run("MATCH (n:Left) RETURN count(n)", ()).expect("a count").single();
    assert_eq!(left.and_then(|n| n.as_int()), Some(0), "a statement that timed out left what it wrote");
    drop(s);

    let e = db.close_within(Duration::from_millis(100)).expect_err("the function still runs");
    assert_eq!(e.code(), ErrorCode::CloseIncomplete, "{e}");
    assert!(e.message().contains("embed-slow"), "the close does not name what runs: {e}");

    go.store(true, Ordering::SeqCst);
    db.close_within(Duration::from_secs(60)).expect("the close finishes once it has returned");
    drop(db);
    assert_eq!(functions.load(Ordering::SeqCst), 0, "the function outlived its database");
}
