//! A composite index derived to replace the composite its slot still holds
//! reserves its whole peak (the review of ledger L-2166).
//!
//! A composite a write of its own label left stale, of more nodes than a
//! catch-up carries or its logs' bound reads (fewer are carried into it,
//! ledger L-2183), is derived again from its
//! components, and the one it replaces stays in its slot, and in the hands of
//! the readers holding it, until the new one is published; the new one is
//! allocated whole before that. L-2166 reserved such a derivation at the
//! difference between the two, so several in flight together passed the
//! ceiling's lines by the composites they replaced, the guard the build
//! budget exists to keep. It is now reserved at its whole peak, as the first
//! derivation is, and judged against the high-water mark rather than the
//! low, so it is still made while the one it replaces serves.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, builds_in_flight, run_stmt, set_build_reserved_hook_for_test};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

/// Keep in `seen` the most the builds in flight reserved at any build's
/// reservation on this thread, from now until the hook is set again.
fn arm(seen: Arc<AtomicU64>) {
    set_build_reserved_hook_for_test(Some(Box::new(move || {
        seen.fetch_max(builds_in_flight().bytes, Relaxed);
        arm(seen);
    })));
}

/// The most the builds `src` runs reserved at once, and its answer.
fn reserved_by(g: &Graph, src: &str) -> (u64, Vec<Vec<Value>>) {
    let seen = Arc::new(AtomicU64::new(0));
    arm(Arc::clone(&seen));
    let rows = run(g, src);
    set_build_reserved_hook_for_test(None);
    (seen.load(Relaxed), rows)
}

/// A COMPOSITE DERIVED AGAIN TO REPLACE THE ONE IT SERVES RESERVES ITS WHOLE
/// PEAK. Its components built first by their own seeks, a composite over
/// 2,000 nodes is derived by its first seek; 2,100 nodes of its label
/// written with both its properties, 4,200 entries in its components' logs
/// past their bound of 4,096, leave it stale, and the next seek derives it
/// again, the one it replaces still in its slot. That derivation reserves
/// what the first did, and the nodes' more: reserved at the difference
/// between the two, it reserved the new nodes' worth.
#[test]
fn a_composite_derived_to_replace_the_one_it_serves_reserves_its_whole_peak() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(1, 2000) AS i CREATE (:L {a: 'a' + toString(i % 50), b: 'b' + toString(i)})");
    for ddl in [
        "CREATE INDEX l_a FOR (n:L) ON (n.a)",
        "CREATE INDEX l_b FOR (n:L) ON (n.b)",
        "CREATE INDEX l_ab FOR (n:L) ON (n.a, n.b)",
    ] {
        run(&g, ddl);
    }
    // The components, each built by a seek of its own, so the composite's
    // derivation below is the one build its seek reserves.
    assert_eq!(run(&g, "MATCH (n:L) WHERE n.a = 'a7' RETURN count(n)"), vec![vec![Value::Int(40)]]);
    assert_eq!(run(&g, "MATCH (n:L) WHERE n.b = 'b7' RETURN count(n)"), vec![vec![Value::Int(1)]]);
    let (first, found) = reserved_by(&g, "MATCH (n:L {a: 'a7', b: 'b7'}) RETURN count(n)");
    assert_eq!(found, vec![vec![Value::Int(1)]], "the first derivation's answer");
    run(&g, "UNWIND range(1, 2100) AS i CREATE (:L {a: 'a7', b: 'b-new' + toString(i)})");
    let (again, found) = reserved_by(&g, "MATCH (n:L {a: 'a7', b: 'b-new2100'}) RETURN count(n)");
    assert_eq!(found, vec![vec![Value::Int(1)]], "the second derivation's answer");
    assert!(first > 0, "the fixture: the composite's first derivation reserved nothing");
    assert!(
        again >= first,
        "the composite derived again to replace the one its slot holds reserved {again} bytes, against {first} for \
         its first derivation: the one it replaces is held beside it until it is published"
    );
}
