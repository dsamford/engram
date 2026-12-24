//! The growth report reads the process's resident set as often as its
//! setting says and no more: not at all when it is off, hardly ever around
//! short statements when it is gated — the default — and twice a statement
//! when it is exact.
//!
//! # What this guards
//!
//! The server used to read `/proc/self/statm` before and after every
//! statement, so that one which grows the heap by tens of megabytes names
//! itself in the log. Behind a socket that looked free. In-process it was
//! most of what a small statement cost on Linux, and at eight clients it
//! took a third off the server's own throughput.
//!
//! So the report is gated by default: a statement starts from a recent
//! sample and is asked afterwards only if it ran a millisecond or more. The
//! old form is a setting (`statement_growth_exact`), and the report can be
//! turned off (`statement_growth_report`). Three positions, and a setting
//! that silently did not reach the session would look the same from the
//! outside in every one of them — so the reads are counted in each. One
//! test, in a process of its own, because the counter is the process's.
//! (That a gated report still FIRES is the test beside this one.)
//!
//! What is read is the figure the memory governor reads, through the reader
//! the server's boot registers (`engram_bolt::set_resident_probe`): the
//! resident set on Linux, the private commit on Windows, the physical
//! footprint on macOS. So the counts hold on all three. The report read
//! `/proc/self/statm` itself, and so read nothing on Windows or macOS.

use std::sync::atomic::Ordering;

use engram::{Database, Error, Options};
use engram_bolt::counters::GROWTH_PROBES;

const STATEMENTS: u64 = 400;

fn run(db: &Database) -> Result<(), Error> {
    let mut s = db.session()?;
    for i in 0..STATEMENTS as i64 {
        let v = s.run("RETURN $i + 1", [("i", i)])?.single();
        assert_eq!(v.and_then(|v| v.as_int()), Some(i + 1));
    }
    Ok(())
}

fn setting(db: &Database, name: &str) -> String {
    db.admin()
        .settings()
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, value)| value.clone())
        .unwrap_or_else(|| panic!("`{name}` is a setting"))
}

/// Run the statements on a database opened with `options`, and return how
/// many times the resident set was read while it was open.
fn reads(options: Options) -> Result<u64, Error> {
    let before = GROWTH_PROBES.load(Ordering::Relaxed);
    let db = Database::open(options)?;
    run(&db)?;
    db.close()?;
    Ok(GROWTH_PROBES.load(Ordering::Relaxed) - before)
}

#[test]
fn off_reads_nothing_gated_reads_rarely_and_exact_reads_twice_a_statement() -> Result<(), Error> {
    // What a database opened with no word about it runs with: the report
    // on, and gated.
    let default = Database::open(Options::in_memory())?;
    assert_eq!(setting(&default, "statement_growth_report"), "true");
    assert_eq!(setting(&default, "statement_growth_exact"), "false");
    default.close()?;

    let off = reads(Options::in_memory().set("statement_growth_report", "false")?)?;
    let gated = reads(Options::in_memory())?;
    let exact = reads(Options::in_memory().set("statement_growth_exact", "true")?)?;

    // OFF: not one read, on any platform.
    assert_eq!(off, 0, "the growth report is off and the resident set was read");

    // Wherever the server can read the process's memory the report reads
    // it, and Linux, Windows and macOS each have a reader.
    let reads_here = engram_server::memory_ceiling_enforceable();
    assert!(
        reads_here || !cfg!(any(target_os = "linux", windows, target_os = "macos")),
        "Linux, Windows and macOS each have a reader of the process's memory, and this one read nothing"
    );
    if reads_here {
        // EXACT: before and after every statement.
        assert!(
            exact >= 2 * STATEMENTS,
            "the report is exact and only {exact} read(s) were taken around {STATEMENTS} statements"
        );
        // GATED: a baseline, and one read after any statement that took a
        // millisecond — which on a loaded machine a few of these may. Never
        // the two a statement that exact takes, and never none.
        assert!(gated >= 1, "the report is on and the resident set was never sampled");
        assert!(
            gated <= STATEMENTS + STATEMENTS / 4,
            "the report is gated and {gated} read(s) were taken around {STATEMENTS} statements: that is \
             the exact form's cost"
        );
        assert!(gated < exact, "gated ({gated}) read as often as exact ({exact})");
    } else {
        // A platform with no reader registers none, so nothing is read in
        // any position, and nothing may be tried: a failed open of a path
        // that does not exist was itself tens of microseconds a statement.
        assert_eq!((gated, exact), (0, 0), "a platform with nothing to read was read");
    }
    Ok(())
}
