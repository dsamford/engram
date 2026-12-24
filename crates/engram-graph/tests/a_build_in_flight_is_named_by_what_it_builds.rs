//! A build in flight is named by what it builds and for whom, on the memory
//! line and on every decline line that says what the builds reserve
//! (ledger L-2204).
//!
//! On a loaded server (build 1038) a build held 4,547 to 4,611 MB for minutes
//! while every undeclared index past the memory ceiling's low-water mark was
//! declined beside it, and all the log said of it was `building 4599 MB in
//! 1 build(s)`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, NamedBuild, builds_in_flight_named, run_stmt, set_build_reserved_hook_for_test};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

/// What a reservation's look saw: the builds in flight by name, and what the
/// largest's line said, at each reservation.
type Seen = Arc<Mutex<(Vec<Vec<NamedBuild>>, Vec<String>)>>;

/// What the builds in flight were, by name, at each reservation `src` made,
/// and what the largest's line said.
fn seen_by(g: &Graph, src: &str) -> (Vec<Vec<NamedBuild>>, Vec<String>) {
    let seen: Seen = Arc::default();
    fn arm(seen: Seen) {
        set_build_reserved_hook_for_test(Some(Box::new(move || {
            {
                let mut s = seen.lock().unwrap_or_else(|e| e.into_inner());
                s.0.push(builds_in_flight_named());
                s.1.push(engram_graph::build_budget_largest_in_flight());
            }
            arm(Arc::clone(&seen));
        })));
    }
    arm(Arc::clone(&seen));
    run(g, src);
    set_build_reserved_hook_for_test(None);
    let s = seen.lock().unwrap_or_else(|e| e.into_inner());
    (s.0.clone(), s.1.clone())
}

#[test]
fn a_range_index_build_is_named_while_it_runs_and_gone_after() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(1, 3000) AS i CREATE (:Story {topic: 't' + toString(i % 30), n: i})");
    run(&g, "CREATE INDEX story_topic FOR (s:Story) ON (s.topic)");
    let (named, lines) = seen_by(&g, "MATCH (s:Story) WHERE s.topic = 't7' RETURN count(s)");
    let at_build: Vec<&NamedBuild> = named.iter().flatten().filter(|b| b.what.contains("(:Story).topic")).collect();
    assert!(!at_build.is_empty(), "no build in flight was named for the index it builds: {named:?}");
    let b = at_build[0];
    // A graph's statement here runs with no statement meter, on this test's
    // thread; a server's runs metered, on an engine or standby worker.
    assert_eq!(
        b.what,
        "the range index over (:Story).topic, on a_range_index_build_is_named_while_it_runs_and_gone_after",
        "{b:?}"
    );
    assert!(b.reserved > 0, "{b:?}");
    assert!(
        lines.iter().any(|l| l.starts_with("; the largest, the range index over (:Story).topic, on ")
            && l.contains(" MB reserved (")),
        "the largest build's line: {lines:?}"
    );
    assert!(builds_in_flight_named().is_empty(), "a build stayed named after it ended: {:?}", builds_in_flight_named());
    assert_eq!(engram_graph::build_budget_largest_in_flight(), "", "a line named a build after it ended");
}
