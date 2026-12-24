#![allow(clippy::disallowed_methods)]
//! A small build is small for the ceiling it is judged under (ledger L-2164).
//!
//! A build estimated at the small-build gate or less is admitted past the
//! low-water mark, under 97% of the ceiling, outside the marks and other
//! builds' reservations: it reads what the scan it replaces reads and holds
//! little more. The gate was a fixed mebibyte, so on a loaded server's 28 GiB
//! ceiling an index of a megabyte and a half — the `Gorse`
//! composite its poller polled at about 1,200 seeks a second — was
//! judged as a gigabyte build is, declined behind a compaction's
//! reservation, and every seek scanned its label. The gate is now a share of
//! the ceiling, never under a mebibyte, and the small builds in flight are
//! held to a cap scaled alike.
//!
//! A line a caller sets below the low-water mark holds a small build as it
//! holds any other: the restore held under the reclaim's target (ledger
//! L-2109) restores no index of a 28 GiB ceiling's small size that would
//! take the process back to the line the reclaim starts at (the review of
//! ledger L-2164).
//!
//! The ceiling and the sampled memory are the process's, so the tests set
//! them under one lock and put them back.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_statement};
use engram_graph::build_budget::SMALL_BUILDS_PAST_LOW_WATER;
use engram_graph::interp::{MEMORY_CACHE_ROOM_MB, MEMORY_MAX_MB, MEMORY_PUBLISHED_SINCE_SAMPLE, MEMORY_RSS_MB};
use engram_graph::{Graph, RECLAIM_HOT_EPOCHS, RECLAIM_SMALL_FLOOR, ReclaimRung, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// Rows of the label: a build over it reserves about a megabyte and a half,
/// more than a mebibyte and far less than a 28 GiB ceiling's small build.
const ROWS: i64 = 14_000;

static CEILING: Mutex<()> = Mutex::new(());

/// The process's ceiling, `ceiling_mb`, its memory sampled at 85% of it —
/// past the low-water mark and under the 97% a small build is still made
/// at — for one run, and put back when it ends.
fn under_ceiling<R>(ceiling_mb: u64, f: impl FnOnce() -> R) -> R {
    let _held = CEILING.lock().unwrap_or_else(|e| e.into_inner());
    let was = (
        MEMORY_MAX_MB.load(Relaxed),
        MEMORY_RSS_MB.load(Relaxed),
        MEMORY_CACHE_ROOM_MB.load(Relaxed),
        MEMORY_PUBLISHED_SINCE_SAMPLE.load(Relaxed),
    );
    MEMORY_MAX_MB.store(ceiling_mb, Relaxed);
    MEMORY_RSS_MB.store(ceiling_mb * 85 / 100, Relaxed);
    MEMORY_CACHE_ROOM_MB.store(0, Relaxed);
    MEMORY_PUBLISHED_SINCE_SAMPLE.store(0, Relaxed);
    let out = f();
    MEMORY_MAX_MB.store(was.0, Relaxed);
    MEMORY_RSS_MB.store(was.1, Relaxed);
    MEMORY_CACHE_ROOM_MB.store(was.2, Relaxed);
    MEMORY_PUBLISHED_SINCE_SAMPLE.store(was.3, Relaxed);
    out
}

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

/// `ROWS` nodes of `:C`, each with an integer `k`, and the declared index
/// over them, not built yet.
fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(&g, &format!("UNWIND range(1, {ROWS}) AS i CREATE (:C {{k: i}})"));
    let ddl = engram_cypher::parse_any("CREATE INDEX c_k FOR (n:C) ON (n.k)").expect("parse");
    engram_graph::run_stmt(&g, &ddl, BTreeMap::new()).expect("declare the index");
    g
}

/// A SMALL BUILD IS SMALL FOR ITS CEILING. Past the low-water mark, a build of
/// a megabyte and a half is admitted under a 28 GiB ceiling, as the small
/// builds are — its seek answered from the index and counted as a small
/// build past the mark — and declined under a ceiling of a gigabyte, where it
/// is no small build, its seek scanning.
#[test]
fn a_build_of_a_megabyte_and_a_half_is_small_under_a_large_ceiling_and_not_under_a_small_one() {
    let large = corpus();
    let small = corpus();
    let (past_before, at_large) = under_ceiling(28 * 1024, || {
        let before = SMALL_BUILDS_PAST_LOW_WATER.load(Relaxed);
        (before, large.index_probe_eq_scoped("k", &Value::Int(5), None, Some("C")).expect("a seek"))
    });
    let past = SMALL_BUILDS_PAST_LOW_WATER.load(Relaxed) - past_before;
    let at_small =
        under_ceiling(1024, || small.index_probe_eq_scoped("k", &Value::Int(5), None, Some("C")).expect("a seek"));
    assert!(
        at_large.is_some(),
        "under a 28 GiB ceiling at 85%, the build of a declared index of {ROWS} rows, about a megabyte and a half, \
         was declined: the small-build gate did not scale with the ceiling"
    );
    assert!(past >= 1, "the small build past the low-water mark was not counted as one");
    assert!(
        at_small.is_none(),
        "under a 1 GiB ceiling at 85%, the same build was admitted past the low-water mark: a megabyte and a half is \
         no small build there"
    );
    // The answer is the same either way: the index's and the scan's.
    assert_eq!(rows(&large, "MATCH (n:C {k: 5}) RETURN count(n)"), rows(&small, "MATCH (n:C {k: 5}) RETURN count(n)"));
}

/// A RESTORE HELD UNDER THE RECLAIM'S TARGET HOLDS A SMALL BUILD THERE AT
/// EITHER CEILING (the review of ledger L-2164). The server restores the
/// declared indexes its reclaim let go of while memory settles between the
/// restore line (70%) and the reclaim's target (75%), their builds held
/// under that target. The same declared index of a megabyte and a half, let
/// go of, is restored at 72% of a 28 GiB ceiling, where it is a small build,
/// and of a 4 GiB one, where it is not; a mebibyte under 75% it is declined
/// at both. (A restore declined is tried again once room may have appeared:
/// the sample's fall from 75% to 72% crosses one of its 64 MiB steps at
/// both ceilings.) Held to the small builds' 97% alone, the scaled gate restored it at
/// the large ceiling past the target.
#[test]
fn a_restore_held_under_the_reclaim_target_holds_a_small_build_there_at_either_ceiling() {
    let target = engram_graph::interp::MEMORY_RECLAIM_TARGET_PCT;
    let mut seen = Vec::new();
    for ceiling_mb in [28 * 1024, 4 * 1024] {
        let g = corpus();
        // Warmed at the process's own ceiling, under the lock that holds the
        // other test's: warmed while it held a gigabyte's at 85%, the build
        // this fixture lets go of was declined, never held, and the reclaim
        // let go of nothing.
        {
            let _held = CEILING.lock().unwrap_or_else(|e| e.into_inner());
            let _ = g.warm();
        }
        let restored = under_ceiling(ceiling_mb, || {
            let (floor, hot) = (RECLAIM_SMALL_FLOOR.swap(0, Relaxed), RECLAIM_HOT_EPOCHS.swap(0, Relaxed));
            MEMORY_RSS_MB.store(0, Relaxed);
            let went = g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX).structures;
            // A mebibyte under the target: the index's megabyte and a half
            // would pass it.
            MEMORY_RSS_MB.store(ceiling_mb * target / 100 - 1, Relaxed);
            let past = engram_graph::build_budget::with_build_line(target, || g.restore_declared_let_go());
            MEMORY_RSS_MB.store(ceiling_mb * 72 / 100, Relaxed);
            let under = engram_graph::build_budget::with_build_line(target, || g.restore_declared_let_go());
            RECLAIM_SMALL_FLOOR.store(floor, Relaxed);
            RECLAIM_HOT_EPOCHS.store(hot, Relaxed);
            (went, past, under)
        });
        seen.push((ceiling_mb, restored));
        assert_eq!(rows(&g, "MATCH (n:C {k: 5}) RETURN count(n)"), vec![vec![Value::Int(1)]], "the index's answer");
    }
    for (ceiling_mb, (went, past, under)) in seen {
        assert_eq!(went, 1, "the fixture: the declared index went under a {ceiling_mb} MiB ceiling");
        assert_eq!(
            past, 0,
            "a restore held under the reclaim's target rebuilt an index of a megabyte and a half a mebibyte under \
             75% of a {ceiling_mb} MiB ceiling, past the target"
        );
        assert_eq!(under, 1, "a restore held under the reclaim's target did not rebuild at 72% of a {ceiling_mb} MiB ceiling");
    }
}
