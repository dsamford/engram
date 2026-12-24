//! `with_counters` (ledger L-2195): what `PROFILE` reads of a statement's
//! run. It keeps the counters the run moves and records no event, so a run
//! making millions of probes holds one entry per counter, never one per
//! increment. And it is nesting-safe: a trace installed around it is put back
//! as it was, however the run ends.

use engram_observe::{counted, sometimes, tracing, with_counters, with_trace};

#[test]
fn counting_alone_keeps_the_totals_and_records_no_event() {
    let ((), outer) = with_trace(|| {
        counted!("test.outer before");
        let (out, counters) = with_counters(|| {
            assert!(tracing(), "nothing is tracing inside with_counters");
            for _ in 0..100_000 {
                counted!("test.probe");
                sometimes!("test.a sometimes inside", true);
            }
            counted!("test.batch", 40);
            7u32
        });
        assert_eq!(out, 7);
        assert_eq!(counters.get("test.probe").copied(), Some(100_000));
        assert_eq!(counters.get("test.batch").copied(), Some(40));
        assert_eq!(counters.len(), 2, "an event's name was kept as a counter: {counters:?}");
        assert!(tracing(), "the outer trace's flag was not put back");
        counted!("test.outer after");
    });
    // The outer trace holds its own counts and none of the inner run's:
    // a run's counters land in one recorder only.
    assert_eq!(outer.counters().get("test.outer before").copied(), Some(1));
    assert_eq!(outer.counters().get("test.outer after").copied(), Some(1));
    assert!(outer.counters().get("test.probe").is_none(), "the inner run's counts reached the outer trace");
    assert_eq!(outer.events().len(), 2, "the inner run recorded events into the outer trace");
    assert!(!tracing());
}

#[test]
fn counting_alone_puts_back_what_it_set_aside_when_the_run_panics() {
    let caught = std::panic::catch_unwind(|| {
        with_counters(|| {
            counted!("test.before the panic");
            panic!("the run panicked");
        })
    });
    assert!(caught.is_err());
    assert!(!tracing(), "a panicking run left the counters installed");
    // And the next trace is a fresh one, recording events again.
    let ((), t) = with_trace(|| counted!("test.after"));
    assert_eq!(t.counters().get("test.after").copied(), Some(1));
    assert_eq!(t.events().len(), 1, "counts-only mode survived the panic");
}
