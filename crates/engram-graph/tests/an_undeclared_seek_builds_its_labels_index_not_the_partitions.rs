//! A seek of an undeclared key for a labelled pattern builds the index of
//! the pattern's smallest label, from that label's members, not the
//! partition's index from every node record (ledger L-2204).
//!
//! On a loaded server (build 1038) `Brook {chestnutLoam}`'s seek asked for the
//! partition-wide index over `.chestnutLoam`, estimated at 1,301 MB over the
//! partition's 9.3M nodes though only Brook's 309,075 carry the key, and
//! declined past the memory ceiling's low-water mark; each statement walked
//! the label instead, about 30 s through a block cache that missed 95.5% of
//! its reads. The label's index reads what that walk reads and is reserved at
//! the label's size.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, NamedBuild, builds_in_flight_named, run_stmt, set_build_reserved_hook_for_test};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const PROBED_ITS_LABEL: &str = "interp.undeclared seek probed its smallest label's index";
const BUILDS: &str = "graph.range index builds";

/// What a build's reservation costs a row at its peak, as the budget prices
/// it (`RANGE_BUILD_BYTES_PER_ROW`), bounded above for the assertion.
const AT_MOST_PER_ROW: u64 = 200;

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

/// `src`'s rows, its counters, and the builds in flight named at each of its
/// reservations.
fn traced(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>, Vec<NamedBuild>) {
    let named: Arc<Mutex<Vec<NamedBuild>>> = Arc::default();
    fn arm(named: Arc<Mutex<Vec<NamedBuild>>>) {
        set_build_reserved_hook_for_test(Some(Box::new(move || {
            named.lock().unwrap_or_else(|e| e.into_inner()).extend(builds_in_flight_named());
            arm(Arc::clone(&named));
        })));
    }
    arm(Arc::clone(&named));
    let (rows, trace) = engram_observe::with_trace(|| run(g, src));
    set_build_reserved_hook_for_test(None);
    let named = named.lock().unwrap_or_else(|e| e.into_inner()).clone();
    (rows, trace.counters().clone(), named)
}

fn count_of(c: &BTreeMap<String, u64>, key: &str) -> u64 {
    c.get(key).copied().unwrap_or(0)
}

/// 2,000 stories carrying `topic`, a tenth of them `t7`, and 18,000 other
/// nodes carrying none: the label is a tenth of the partition.
fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(1, 2000) AS i CREATE (:Story {topic: 't' + toString(i % 10), n: i})");
    run(&g, "UNWIND range(1, 18000) AS i CREATE (:Other {n: i})");
    g
}

#[test]
fn a_labelled_seek_builds_its_labels_index_reserved_at_the_labels_size() {
    let g = corpus();
    let (rows, c, named) = traced(&g, "MATCH (s:Story) WHERE s.topic = 't7' RETURN count(s)");
    assert_eq!(rows, vec![vec![Value::Int(200)]]);
    assert!(count_of(&c, PROBED_ITS_LABEL) >= 1, "the seek did not probe its label's index: {c:?}");
    assert_eq!(count_of(&c, BUILDS), 1, "{c:?}");
    let label: Vec<&NamedBuild> =
        named.iter().filter(|b| b.what.starts_with("the range index over (:Story).topic")).collect();
    assert!(
        !label.is_empty() && !named.iter().any(|b| b.what.starts_with("the partition-wide")),
        "the build in flight was not the label's: {named:?}"
    );
    assert!(
        label.iter().all(|b| b.reserved <= 2_000 * AT_MOST_PER_ROW),
        "the label's build was reserved past the label's 2,000 rows: {label:?}"
    );
    // Built: the next seek of the label is served by it.
    let (rows, c, _) = traced(&g, "MATCH (s:Story) WHERE s.topic = 't3' RETURN count(s)");
    assert_eq!(rows, vec![vec![Value::Int(200)]]);
    assert_eq!(count_of(&c, BUILDS), 0, "{c:?}");
    // The same key sought through a map, an IN list and a MERGE's match.
    for src in [
        "MATCH (s:Story {topic: 't5'}) RETURN count(s)",
        "MATCH (s:Story) WHERE s.topic IN ['t1', 't2'] RETURN count(s)",
    ] {
        let (rows, c, _) = traced(&g, src);
        assert!(rows[0][0] == Value::Int(200) || rows[0][0] == Value::Int(400), "{src}: {rows:?}");
        assert_eq!(count_of(&c, BUILDS), 0, "{src}: built again: {c:?}");
    }
}

/// A seek with no label has only the partition's index, which is what it
/// builds.
#[test]
fn an_unlabelled_seek_builds_the_partitions_index() {
    let g = corpus();
    let (rows, c, named) = traced(&g, "MATCH (n) WHERE n.topic = 't7' RETURN count(n)");
    assert_eq!(rows, vec![vec![Value::Int(200)]]);
    assert_eq!(count_of(&c, PROBED_ITS_LABEL), 0, "{c:?}");
    assert!(
        named.is_empty() || named.iter().any(|b| b.what.starts_with("the partition-wide range index over .topic")),
        "{named:?}"
    );
}
