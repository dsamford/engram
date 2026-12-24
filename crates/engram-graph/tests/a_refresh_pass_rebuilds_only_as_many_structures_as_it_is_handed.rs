//! A maintenance refresh rebuilds as many structures as its caller hands it,
//! and defers the rest (remediation plan L9).
//!
//! A rebuild is the refresh's expensive work: a walk of a whole label or
//! span, priced by the structure's size and not by the rows a pass may
//! re-read. A pass does one. That one was each graph's own, so a server that
//! refreshes every graph it holds in one pass did one for every namespace a
//! tenant had open, on the one thread every realm's refresh waits for. The
//! allowance is the caller's now: a server hands each realm one a pass, and
//! each of the realm's graphs what is left of it.

use std::collections::BTreeMap;

use engram_cypher::parse_any;
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// Entries past the label log's cap (65,536): a membership snapshot this
/// many changes behind cannot be caught up from its log, only rebuilt.
const PAST_THE_LOG: usize = 66_000;

/// A graph whose `:L` and `:M` membership snapshots are both published and
/// both further behind than their logs reach.
fn two_labels_needing_a_rebuild() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let run = |q: &str| run_stmt(&g, &parse_any(q).expect("parse"), BTreeMap::new()).expect("run");
    run("CREATE (:L {k: 0}), (:M {k: 0})");
    for label in ["L", "M"] {
        assert_eq!(g.members(Some(label)).expect("members").len(), 1, "the snapshot to go stale");
    }
    run(&format!("UNWIND range(1, {PAST_THE_LOG}) AS i CREATE (:L {{k: i}}), (:M {{k: i}})"));
    g
}

#[test]
fn a_refresh_pass_rebuilds_only_as_many_structures_as_it_is_handed() {
    let g = two_labels_needing_a_rebuild();

    // Handed none, it rebuilds none: what needs one is deferred, not dropped.
    let none = g.refresh_stale_derived_within(0, 0, &|| 0);
    assert_eq!(none.members_rebuilt + none.adjacency_rebuilt, 0, "a pass handed no rebuild did one: {none:?}");
    assert!(none.members_deferred >= 2, "what needed a rebuild was not reported deferred: {none:?}");

    // Handed one, it does one — the pass a graph runs for itself.
    let one = g.refresh_stale_derived();
    assert_eq!(one.members_rebuilt, 1, "a pass's one rebuild was not taken: {one:?}");

    // Handed more, it takes what is left to do.
    let rest = g.refresh_stale_derived_within(0, 8, &|| 0);
    assert!(rest.members_rebuilt >= 1, "the label left stale was not rebuilt: {rest:?}");
    let settled = g.refresh_stale_derived_within(0, 8, &|| 0);
    assert_eq!(settled.members_rebuilt + settled.members_deferred, 0, "{settled:?}");
    for label in ["L", "M"] {
        assert_eq!(g.members(Some(label)).expect("members").len(), PAST_THE_LOG + 1);
    }
}
