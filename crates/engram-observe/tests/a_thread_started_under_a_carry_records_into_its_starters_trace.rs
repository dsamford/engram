#![allow(clippy::disallowed_methods)]
//! A thread a traced thread starts records into its starter's trace when it
//! runs under a carry the starter took (ledger L-1774), and nothing changes for
//! a thread started outside a trace or under `with_counters`.
//!
//! A trace is thread-local, and a server refuses on the threads it starts, so
//! a test that traced the thread starting a server saw none of its refusals:
//! the server's floor test, every_server_event_is_declared_and_fires, reads
//! them through this.

use engram_observe::{carry, counted, sometimes, tracing, with_counters, with_trace};

#[test]
fn a_thread_started_under_a_carry_records_into_its_starters_trace() {
    let ((), trace) = with_trace(|| {
        sometimes!("fixture.the starter's own");
        let c = carry();
        let child = std::thread::spawn(move || {
            c.run(|| {
                // Fired a thousand times, missed as often: kept once.
                for _ in 0..1000 {
                    sometimes!("fixture.the started thread's");
                    sometimes!("fixture.missed by the started thread", false);
                }
                counted!("fixture.a counter the started thread moved", 2);
                // A thread it starts in turn reaches the same trace.
                let again = carry();
                std::thread::spawn(move || {
                    again.run(|| {
                        sometimes!("fixture.a thread the started thread started");
                    })
                })
                .join()
                .expect("the grandchild");
            })
        });
        child.join().expect("the child");
        counted!("fixture.a counter the started thread moved", 1);
    });
    let hit = trace.sometimes_hit();
    for e in [
        "fixture.the starter's own",
        "fixture.the started thread's",
        "fixture.a thread the started thread started",
    ] {
        assert!(hit.contains(e), "{e} is not in the starter's trace: {hit:?}");
    }
    // What fired, once a name: no miss, and no counter of the started
    // thread's, whose increments a server's threads would make by the
    // hundred million.
    let named = |name: &str| trace.events().iter().filter(|e| e.name == name).count();
    assert_eq!(named("fixture.the started thread's"), 1, "{:?}", trace.events());
    assert_eq!(named("fixture.missed by the started thread"), 0, "{:?}", trace.events());
    assert_eq!(
        trace.counters().get("fixture.a counter the started thread moved"),
        Some(&1),
        "the started thread's increment reached the starter's counters"
    );
    // The starter's own events first, and every event's place is its own.
    assert_eq!(trace.events().first().map(|e| e.name.as_str()), Some("fixture.the starter's own"));
    assert!(trace.events().windows(2).all(|w| w[0].seq < w[1].seq), "{:?}", trace.events());
    assert!(!tracing(), "the starter is left tracing after its trace was returned");
}

#[test]
fn a_carry_taken_outside_a_trace_or_counting_alone_holds_nothing() {
    // Outside a trace the started thread runs its work alone, recording
    // nowhere.
    let c = carry();
    let traced = std::thread::spawn(move || {
        c.run(|| {
            sometimes!("fixture.recorded nowhere");
            tracing()
        })
    })
    .join()
    .expect("ran");
    assert!(!traced, "a thread started outside any trace was tracing");

    // Under with_counters the counters are the statement's own thread's: a
    // thread it starts adds nothing to them.
    let (traced, counters) = with_counters(|| {
        let c = carry();
        std::thread::spawn(move || {
            c.run(|| {
                counted!("fixture.counted on another thread");
                tracing()
            })
        })
        .join()
        .expect("ran")
    });
    assert!(!traced, "a thread started under with_counters was tracing");
    assert!(counters.is_empty(), "another thread's counter reached a statement's: {counters:?}");
}

#[test]
fn a_started_thread_that_panics_still_hands_over_what_it_recorded() {
    let ((), trace) = with_trace(|| {
        let c = carry();
        let ended = std::thread::spawn(move || {
            c.run(|| {
                sometimes!("fixture.before the panic");
                panics();
            })
        })
        .join();
        assert!(ended.is_err(), "the fixture: the started thread did not panic");
    });
    assert!(
        trace.sometimes_hit().contains("fixture.before the panic"),
        "a started thread that panicked lost what it recorded: {:?}",
        trace.events()
    );
}

/// A statement's counters kept on a started thread (`PROFILE` on a server's
/// worker, under a test's trace) are the statement's, whole.
#[test]
fn a_statements_counters_on_a_started_thread_are_its_own() {
    let ((), _) = with_trace(|| {
        let c = carry();
        let kept = std::thread::spawn(move || {
            c.run(|| with_counters(|| counted!("fixture.a statement's counter", 3)).1)
        })
        .join()
        .expect("ran");
        assert_eq!(kept.get("fixture.a statement's counter"), Some(&3), "{kept:?}");
    });
}

/// The started thread's panic, as the test means it.
fn panics() {
    panic!("the started thread's panic, as the test means it");
}

#[test]
fn a_thread_that_ends_after_its_starters_trace_was_returned_is_not_in_it() {
    let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
    let (handle, trace) = with_trace(|| {
        let c = carry();
        std::thread::spawn(move || {
            c.run(|| {
                gate_rx.recv().expect("the gate");
                sometimes!("fixture.after the starter's trace was returned");
            })
        })
    });
    gate_tx.send(()).expect("the gate");
    handle.join().expect("the late thread");
    assert!(
        !trace.sometimes_hit().contains("fixture.after the starter's trace was returned"),
        "a trace changed after it was returned"
    );
}
