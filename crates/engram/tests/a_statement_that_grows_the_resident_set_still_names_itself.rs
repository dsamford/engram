//! With the growth report gated — the default — a statement that grows the
//! process's resident set by tens of megabytes still names itself in the
//! log, by its shape; with the report exact it does too; and with the
//! report off, it does not.
//!
//! # What this guards
//!
//! The report exists because a deployment was killed for memory and nobody
//! could say which of several hundred statements had done it. It used to be
//! taken around every statement. It is now taken only after a statement
//! that ran long enough to have grown anything, from a sample of the
//! resident set a little older than the statement's start.
//!
//! That is a cheaper instrument, and the way a cheaper instrument fails is
//! by going quiet: a gate that never opens costs nothing and reports
//! nothing, and every counter of reads would look excellent. So the report
//! is made to fire. A statement that returns a list of millions of values
//! — still held when the statement ends, which is when the resident set is
//! read — must appear in the log, named by its shape and not its literals.
//! The exact form is run on the same statement as the control: if neither
//! fired, the statement would be at fault and not the gate.
//!
//! The report reads the figure the memory governor reads: the resident set
//! on Linux, the private commit on Windows, the physical footprint on macOS.
//! Each has a reader, so the report must fire on all three. A platform with
//! none says nothing, and this checks that it does not pretend to.

use std::sync::{Arc, Mutex};

use engram::{Database, Error, LogLevel, LogSink, Options};

struct Keep(Mutex<Vec<String>>);

impl LogSink for Keep {
    fn log(&self, _level: LogLevel, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

impl Keep {
    fn growth_lines(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|l| l.contains("statement grew rss by"))
            .cloned()
            .collect()
    }

    fn clear(&self) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

/// Whether the server can read this process's memory, which is what the
/// report reads: Linux, Windows and macOS each have a reader.
fn reads_here() -> bool {
    let reads = engram_server::memory_ceiling_enforceable();
    assert!(
        reads || !cfg!(any(target_os = "linux", windows, target_os = "macos")),
        "Linux, Windows and macOS each have a reader of the process's memory, and this one read nothing"
    );
    reads
}

/// A statement that returns one list of `n` values: tens of megabytes, and
/// still held — in its result — when the statement ends.
fn grows(n: usize) -> String {
    format!("UNWIND range(1, {n}) AS i RETURN collect(i) AS held")
}

/// Run growing statements on `db` until one is reported or four have run,
/// and return the growth lines the sink was handed.
///
/// Each statement is bigger than the last: an allocator may hand a
/// statement the memory the one before it gave back, which grows nothing,
/// and a bigger one cannot be served that way.
fn provoke(db: &Database, sink: &Keep) -> Result<Vec<String>, Error> {
    let mut s = db.session()?;
    // Small statements first, so the big one starts from the shared sample
    // and not from one it took itself — as it would on a busy server.
    for i in 0..50 {
        s.run("RETURN $i", [("i", i)])?;
    }
    for round in 1..=4usize {
        let n = round * 2_000_000;
        let set = s.run(&grows(n), ())?.into_result_set();
        let held = set.single().and_then(|v| v.as_list()).map(|l| l.len());
        assert_eq!(held, Some(n), "the statement returns the list it built");
        drop(set);
        // Where nothing can be reported, once is enough.
        if !sink.growth_lines().is_empty() || !reads_here() {
            break;
        }
    }
    Ok(sink.growth_lines())
}

#[test]
fn a_gated_report_names_the_statement_that_grew_and_an_off_one_says_nothing() -> Result<(), Error> {
    let sink = Arc::new(Keep(Mutex::new(Vec::new())));

    // OFF: the same statements, and no line.
    let off = Database::open(
        Options::in_memory()
            .row_budget(None)
            .log_sink(sink.clone())
            .set("statement_growth_report", "false")?,
    )?;
    let said = provoke(&off, &sink)?;
    off.close()?;
    assert_eq!(said, Vec::<String>::new(), "the growth report is off and a statement was reported");

    // EXACT, the control: the form the report always had.
    sink.clear();
    let exact = Database::open(
        Options::in_memory()
            .row_budget(None)
            .log_sink(sink.clone())
            .set("statement_growth_exact", "true")?,
    )?;
    let by_exact = provoke(&exact, &sink)?;
    exact.close()?;

    // GATED, the default.
    sink.clear();
    let gated = Database::open(Options::in_memory().row_budget(None).log_sink(sink.clone()))?;
    let by_gated = provoke(&gated, &sink)?;
    gated.close()?;

    if reads_here() {
        assert!(
            !by_exact.is_empty(),
            "the control did not fire: even reading around every statement, none of these was seen to grow \
             the resident set, so this test's statements are at fault and it proves nothing about the gate"
        );
        assert!(
            !by_gated.is_empty(),
            "a statement that returned a list of millions of values grew the resident set and the gated \
             report did not name it: the gate never opened"
        );
        let line = &by_gated[0];
        assert!(line.contains("UNWIND range("), "the line names the statement: {line}");
        assert!(
            !line.contains("000000"),
            "by its shape, never its literals: {line}"
        );
    } else {
        assert_eq!(
            (by_exact, by_gated),
            (Vec::<String>::new(), Vec::<String>::new()),
            "a platform that cannot read its process's memory reported a growth"
        );
    }
    Ok(())
}
