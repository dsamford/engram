//! The parsed statements the workers keep and the imported identities are the process's and no graph's: they
//! are in the memory report the server makes, on its memory line by name, and in the sum of what it names, so
//! that none of it is called unattributed.

use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::StatementCache;
use engram_graph::{BuildsInFlight, IDENTITY_CACHE_BYTES, IDENTITY_CACHE_ENTRIES, MemoryReport};
use engram_server::{memory_line, note_the_processs_caches};

const MB: usize = 1024 * 1024;

/// What the line calls unattributed, in MB.
fn unattributed(line: &str) -> usize {
    let (_, said) = line.rsplit_once("unattributed ").expect("the line's last term");
    said.trim_end_matches(" MB").parse().expect("a figure")
}

/// The one test of this file: the identities' figures are the process's.
#[test]
fn the_lines_sum_moves_by_what_the_process_keeps() {
    let caches: Vec<Arc<StatementCache>> =
        StatementCache::new(4_096, 64 * MB).within(1 << 30).sharing(3).into_iter().map(Arc::new).collect();
    let line = || {
        let mut report = MemoryReport::default();
        note_the_processs_caches(&mut report, &caches);
        (report, memory_line(&report, (0, 0), BuildsInFlight::default(), 1_000 * MB))
    };
    let (report, before) = line();
    assert_eq!((report.cached_statements, report.cached_statement_bytes), (0, 0));
    assert_eq!(unattributed(&before), 1_000);
    assert!(!before.contains("statement caches") && !before.contains("identities kept"), "{before}");

    // Statements of some 40 KB of text each, in every worker's cache.
    let long = "x".repeat(40_000);
    for i in 0..90 {
        caches[i % 3].parse((1, 1), &format!("RETURN '{i} {long}' AS s")).expect("parsed");
    }
    let (report, with) = line();
    let kept = report.cached_statement_bytes;
    assert_eq!(report.cached_statements, 90, "the report has one worker's statements and not all");
    assert!(kept >= 90 * 40_000, "{kept}");
    assert!(with.contains(&format!("statement caches {} MB in 90", kept / MB)), "{with}");
    assert_eq!(unattributed(&with), (1_000 * MB - kept) / MB, "what the line names is unattributed still: {with}");

    let was = (IDENTITY_CACHE_ENTRIES.swap(1_234, Relaxed), IDENTITY_CACHE_BYTES.swap(100 * MB as u64, Relaxed));
    let (_, both) = line();
    IDENTITY_CACHE_ENTRIES.store(was.0, Relaxed);
    IDENTITY_CACHE_BYTES.store(was.1, Relaxed);
    assert!(both.contains("identities kept 100 MB in 1234"), "{both}");
    assert_eq!(unattributed(&both), (900 * MB - kept) / MB, "{both}");

    // Let go of, they are on the line no longer.
    caches[0].give_back(usize::MAX);
    let (report, after) = line();
    assert_eq!((report.cached_statements, unattributed(&after)), (0, 1_000), "{after}");
}
