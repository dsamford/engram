#![allow(clippy::disallowed_methods)]
//! A statement the statement memory bound refuses is named on the log line
//! that says so, by the connection it ran on and its digest, and after the
//! first five refusals the lines are paced at one a minute (ledger L-2410).
//!
//! On a loaded server nine statements were refused in the first two hours after a
//! boot. A line was written for the first five refusals and then for every
//! thousandth, and named none of them: which statement each was could be
//! told only where a slow-statement line of the same moment paired with it,
//! and four were on no line at all. The lines after the first five name the
//! statements refused since the line before by digest, which this test,
//! within a minute of its fifth line, does not reach: the meter's unit test
//! pins them.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};

use engram_cypher::parse_any;
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR, StatementName, with_statement_name};
use engram_graph::{Graph, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_observe::log::{Level, LogSink};
use engram_store::Store;

const MIB: u64 = 1024 * 1024;

/// The lines written while it is the process's sink.
struct Lines(Mutex<Vec<String>>);

impl LogSink for Lines {
    fn log(&self, _level: Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

/// A REFUSED STATEMENT IS NAMED ON ITS LINE, AND AFTER FIVE LINES THE REST
/// WAIT A MINUTE. Seven statements, each named by its own connection and
/// digest as the adapter names a statement, each collect three hundred
/// thousand integers against a share of one MiB and are refused: the first
/// five are each on a line naming their connection and digest, and the
/// sixth and seventh, within a minute of the fifth's line, are on none.
#[test]
fn a_refused_statement_is_named_on_its_line_and_after_five_lines_the_rest_wait_a_minute() {
    let lines = Arc::new(Lines(Mutex::new(Vec::new())));
    let sink: Arc<dyn LogSink> = lines.clone();
    let was_sink = engram_observe::log::set_sink(Some(sink));
    let was = (
        MEMORY_MAX_MB.swap(1000, Relaxed),
        STATEMENT_POOL.swap(MIB, Relaxed),
        STATEMENT_SHARE_FLOOR.swap(MIB, Relaxed),
    );
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let stmt = parse_any("UNWIND range(1, 300000) AS i RETURN size(collect(i)) AS n").expect("parse");
    let mut answers = Vec::new();
    for i in 1..=7u8 {
        let name = StatementName {
            conn: 1000 + u64::from(i),
            text: Arc::from("UNWIND range(1, 300000) AS i RETURN size(collect(i)) AS n"),
            began_ms: 0,
            digest: [0xd0, 0xd1, 0xd2, 0xd3, 0, 0, 0, i],
        };
        answers.push(with_statement_name(Some(Arc::new(name)), || run_stmt(&g, &stmt, BTreeMap::new())));
    }
    MEMORY_MAX_MB.store(was.0, Relaxed);
    STATEMENT_POOL.store(was.1, Relaxed);
    STATEMENT_SHARE_FLOOR.store(was.2, Relaxed);
    engram_observe::log::set_sink(was_sink);
    for (i, answer) in answers.iter().enumerate() {
        assert!(matches!(answer, Err(RunError::StatementMemory { .. })), "statement {}: {answer:?}", i + 1);
    }
    let written: Vec<String> = lines
        .0
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|l| l.contains("statement memory bound refused a statement"))
        .cloned()
        .collect();
    assert_eq!(written.len(), 5, "the first five refusals each on a line, and no more: {written:#?}");
    for (line, i) in written.iter().zip(1..=5u8) {
        let named = format!("(#{i}) in realm 1 on conn {} (digest d0d1d2d3000000{i:02x}): it held", 1000 + u64::from(i));
        assert!(line.contains(&named), "refusal {i} not named as `{named}`: {line}");
    }
}
