#![allow(clippy::disallowed_methods)]
//! A statement's seek answered by a scan because its index's build was
//! declined is counted, by index kind, and said at most once a minute an
//! index with the statement's digest (ledger L-2157).
//!
//! A loaded server's serial follower fell to about 0.1 writes a second once its
//! lookups' indexes were let go of and their rebuilds declined (ledger
//! L-2156), and nothing said its seeks had become scans: it was found by
//! reading the reclaim step's list of indexes let go of and the paged miss
//! rate. Now each such seek is counted — a label's range index, a
//! partition-wide one, a composite, and of those one the reclaim let go of
//! — and a line names the index, how many seeks scanned since its last line,
//! and the digest and connection of the statement that sought it last.
//!
//! The ceiling and the sampled memory are the process's, so the test sets
//! them under one lock and puts them back.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::counters::SEEKS_SCANNED_FOR_A_LABEL_RANGE_INDEX;
use engram_graph::interp::{MEMORY_CACHE_ROOM_MB, MEMORY_MAX_MB, MEMORY_PUBLISHED_SINCE_SAMPLE, MEMORY_RSS_MB};
use engram_graph::stmt_memory::{StatementName, with_statement_name};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_observe::log::{Level, LogSink};
use engram_store::Store;

/// Rows of the label: its index's build reserves about 2.6 MiB, more than a
/// small build's under the test's ceiling.
const ROWS: i64 = 18_000;

/// The process's ceiling and sampled memory, held by one test at a time.
static CEILING: Mutex<()> = Mutex::new(());

/// Every line the log is handed while it is installed.
struct Lines(Mutex<Vec<String>>);

impl LogSink for Lines {
    fn log(&self, _level: Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

/// Run `src` as the statement `name` names, on `g`: as a statement, its
/// meter installed while a ceiling is governed, as a session's is.
fn named(g: &Graph, src: &str, began_ms: u64) -> Vec<Vec<Value>> {
    let name = Arc::new(StatementName {
        conn: 42,
        text: Arc::from(src),
        began_ms,
        digest: [1, 2, 3, 4, 5, 6, 7, 8],
    });
    let q = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    with_statement_name(Some(name), || run_stmt(g, &q, BTreeMap::new()))
        .unwrap_or_else(|e| panic!("run `{src}`: {e}"))
        .rows
}

/// A SEEK SCANNED FOR A DECLINED INDEX IS COUNTED AND SAID. Past the
/// low-water mark of a 1,000 MiB ceiling, a declared label-scoped index's
/// build is declined at each seek: three seeks, the second a second after
/// the first and the third a minute after it, are each counted as a scan for
/// a label's range index, and said twice — at the first, and at the third
/// with the two seeks since — each line naming the index and the
/// statement's digest and connection. The answers are the scan's.
#[test]
fn seeks_answered_by_a_scan_for_a_declined_index_are_counted_and_said_once_a_minute() {
    let _held = CEILING.lock().unwrap_or_else(|e| e.into_inner());
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let q = parse_statement(&format!("UNWIND range(1, {ROWS}) AS i CREATE (:C {{k: i}})")).expect("parse");
    run_query(&g, &q, BTreeMap::new()).expect("the rows");
    let ddl = engram_cypher::parse_any("CREATE INDEX c_k FOR (n:C) ON (n.k)").expect("parse");
    engram_graph::run_stmt(&g, &ddl, BTreeMap::new()).expect("declare the index");

    let was = (
        MEMORY_MAX_MB.swap(1000, Relaxed),
        MEMORY_RSS_MB.swap(850, Relaxed),
        MEMORY_CACHE_ROOM_MB.swap(0, Relaxed),
        MEMORY_PUBLISHED_SINCE_SAMPLE.swap(0, Relaxed),
    );
    let lines = Arc::new(Lines(Mutex::new(Vec::new())));
    let sink = engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn LogSink>));
    let before = SEEKS_SCANNED_FOR_A_LABEL_RANGE_INDEX.load(Relaxed);
    // A writer's seek, as the follower's was: a node found by its key in the
    // pattern's map, which a seek takes to the key's declared index.
    let seek = "MATCH (n:C {k: 5}) SET n.seen = true RETURN n.k";
    let (answers, trace) = engram_observe::with_trace(|| {
        [1_000u64, 2_000, 62_000].iter().map(|&at| named(&g, seek, at)).collect::<Vec<_>>()
    });
    let scanned = SEEKS_SCANNED_FOR_A_LABEL_RANGE_INDEX.load(Relaxed) - before;
    engram_observe::log::set_sink(sink);
    MEMORY_MAX_MB.store(was.0, Relaxed);
    MEMORY_RSS_MB.store(was.1, Relaxed);
    MEMORY_CACHE_ROOM_MB.store(was.2, Relaxed);
    MEMORY_PUBLISHED_SINCE_SAMPLE.store(was.3, Relaxed);

    let said: Vec<String> = std::mem::take(&mut *lines.0.lock().unwrap_or_else(|e| e.into_inner()))
        .into_iter()
        .filter(|l| l.contains("answered by a scan since its last line"))
        .collect();
    for a in &answers {
        assert_eq!(a, &vec![vec![Value::Int(5)]], "a seek's answer is the scan's");
    }
    assert_eq!(
        scanned,
        3,
        "three seeks scanned for the declined index, and {scanned} were counted: {:?}",
        trace.counters()
    );
    assert_eq!(said.len(), 2, "the scans were said {} time(s), not at the first and a minute later: {said:?}", said.len());
    assert!(
        said[0].contains("1 seek(s)") && said[0].contains("digest 0102030405060708") && said[0].contains("conn 42"),
        "the first line does not name its seek, the statement's digest and its connection: {}",
        said[0]
    );
    assert!(said[1].contains("2 seek(s)"), "the line a minute later does not count the two seeks since: {}", said[1]);
}

