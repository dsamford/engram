//! A column the warm gathers is given up past the build line (ledger L-2657).
//! The warm of the property working set gathers a column a part at a time,
//! and was held to the column cache's budget alone: past the memory ceiling's
//! low-water mark, a column of gigabytes was read whole for the reclaim to take
//! back. It looks at the line before each part and gives the column up there.
//!
//! The ceiling and the sampled memory are the process's: the one test here sets
//! them and puts them back.

#[path = "support/governor_sample.rs"]
mod governor_sample;

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::parse_any;
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const GIVEN_UP: &str = "graph.the warm gave up a column past the build line";

/// PAST THE LINE THE WARM KEEPS NO COLUMN; UNDER IT, IT KEEPS IT: a ceiling of
/// 100 MB with 99 MB sampled is past the line, and the warm of `Item.p` gives
/// it up before its first part, counted. With no ceiling governed, the same
/// warm keeps it.
#[test]
fn a_warmed_column_is_given_up_past_the_build_line_and_kept_under_it() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_columnar_scans(true);
    let s = parse_any("UNWIND range(1, 500) AS i CREATE (:Item {p: i})").expect("parse");
    run_stmt(&g, &s, BTreeMap::new()).expect("write");
    let taken = governor_sample::Taken::now();
    let was = MEMORY_MAX_MB.swap(100, Relaxed);
    governor_sample::sample(99, 0);
    let past = engram_graph::build_budget::past_the_build_line();
    let (kept, c) = engram_observe::with_counters(|| g.warm_prop_column("Item", "p", false));
    MEMORY_MAX_MB.store(was, Relaxed);
    drop(taken);
    assert!(past, "the fixture: 99 MB sampled under a ceiling of 100 MB is not past the build line");
    assert!(kept.is_none(), "past the build line, the warm kept a column of {kept:?} bytes");
    assert!(c.get(GIVEN_UP).copied().unwrap_or(0) >= 1, "the column given up was not counted: {c:?}");
    assert!(!engram_graph::build_budget::past_the_build_line(), "the fixture: the figures were not put back");
    assert!(g.warm_prop_column("Item", "p", false).is_some(), "under the line, the warm kept no column");
}
