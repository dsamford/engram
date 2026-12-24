//! A declared index is never let go of by a slot map's bound (ledger L-1959).
//!
//! The range-index and composite-index caches were bounded by COUNT (256 and
//! 64 slots) and cleared WHOLESALE when an insert found them at the bound. The
//! production port declares 651 single-property and 152 composite range
//! indexes: on a loaded server the warm ended holding an arbitrary subset (243 built
//! indexes, 1,050 MB, dropped to 8 at once), the 257th distinct seek under the
//! shadow cleared every built index, and each statement rebuilt the one it
//! needed on its own thread — several gigabytes each, beside the cleared
//! copies still held by the statements using them, until the pod was killed.
//!
//! Now only UNDECLARED (ad-hoc) slots count against a map's bound, and past
//! it the least recently used of them goes, one at a time, with a line in the
//! log naming it. A declared index stays held however many there are.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// Declared single-property indexes over `:Wide`, more than the range
/// cache's old bound of 256.
const SINGLE: usize = 300;
/// Declared composite indexes, one per label `:Pair{i}` over `(a, b)`, more
/// than the composite cache's old bound of 64. Each also declares its two
/// components as label-scoped range indexes.
const COMPOSITE: usize = 70;
/// Undeclared properties of `:Wide` seeked once each, more than the 256
/// ad-hoc slots the range cache keeps.
const AD_HOC: usize = 300;
/// The ad-hoc slots a range cache keeps.
const AD_HOC_KEPT: usize = 256;

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).expect("parse"), BTreeMap::new()).unwrap_or_else(|e| panic!("`{src}`: {e:?}"));
}

/// The schema and a few rows under it: `:Wide` carrying every declared and
/// every undeclared property, and one `:Pair{i}` per composite.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for i in 0..SINGLE {
        ddl(&g, &format!("CREATE INDEX wide_{i} FOR (n:Wide) ON (n.p{i})"));
    }
    for i in 0..COMPOSITE {
        ddl(&g, &format!("CREATE INDEX pair_{i} FOR (n:Pair{i}) ON (n.a, n.b)"));
    }
    for row in 0..4i64 {
        let mut props = BTreeMap::new();
        for i in 0..SINGLE {
            props.insert(format!("p{i}"), Value::Int(row * 1_000 + i as i64));
        }
        for i in 0..AD_HOC {
            props.insert(format!("u{i}"), Value::Int(row));
        }
        g.create_node(&["Wide".into()], &props).expect("a wide row");
    }
    for i in 0..COMPOSITE {
        let mut props = BTreeMap::new();
        props.insert("a".to_string(), Value::Str(format!("a{i}")));
        props.insert("b".to_string(), Value::Str(format!("b{i}")));
        g.create_node(&[format!("Pair{i}")], &props).expect("a pair row");
    }
    g
}

/// What `trace` counted under `name`.
fn count(trace: &engram_observe::Trace, name: &str) -> u64 {
    trace.counters().get(name).copied().unwrap_or(0)
}

/// The range and composite indexes the graph holds a snapshot of.
fn held(g: &Graph) -> usize {
    g.memory_report().range_indexes
}

#[test]
fn more_declared_range_and_composite_indexes_than_a_caches_count_are_all_held_after_the_warm_and_ad_hoc_seeks() {
    let g = graph();
    // Every declared single-property index, every composite's two scoped
    // components, and every composite.
    let declared = SINGLE + 2 * COMPOSITE + COMPOSITE;
    let _ = g.warm();
    assert_eq!(
        held(&g),
        declared,
        "the warm built {declared} declared indexes ({SINGLE} single-property, {} composite components, \
         {COMPOSITE} composite) and holds {} of them: a slot map's count bound let go of what was declared",
        2 * COMPOSITE,
        held(&g)
    );
    // A statement over an undeclared (label, property) builds an ad-hoc
    // index: every declared one stays.
    let one = g
        .index_probe_eq_scoped("u0", &Value::Int(1), None, Some("Wide"))
        .expect("an ad-hoc seek")
        .expect("an ad-hoc index serves it");
    assert_eq!(one.len(), 1, "the ad-hoc index answers its seek");
    assert_eq!(held(&g), declared + 1, "an ad-hoc seek let go of a declared index");
    // Past the ad-hoc bound only ad-hoc slots go, the least recently used
    // first, and never a declared one.
    let (_, trace) = engram_observe::with_trace(|| {
        for i in 1..AD_HOC {
            g.index_probe_eq_scoped(&format!("u{i}"), &Value::Int(1), None, Some("Wide"))
                .expect("an ad-hoc seek")
                .expect("an ad-hoc index serves it");
        }
    });
    let evicted = count(&trace, "derived.slot let go of at its map's bound");
    assert_eq!(
        held(&g),
        declared + AD_HOC_KEPT,
        "{AD_HOC} ad-hoc seeks past {declared} declared indexes left {} held, {evicted} evicted",
        held(&g)
    );
    assert_eq!(evicted, (AD_HOC - AD_HOC_KEPT) as u64, "one ad-hoc slot is evicted for each past the bound");
    // The most recent ad-hoc index is still held, and the first is not.
    let (_, trace) = engram_observe::with_trace(|| {
        g.index_probe_eq_scoped(&format!("u{}", AD_HOC - 1), &Value::Int(1), None, Some("Wide"))
            .expect("a seek")
            .expect("served");
    });
    assert_eq!(count(&trace, "graph.range index builds"), 0, "the most recently used ad-hoc index was evicted");
    // And every declared index answers without a build.
    let (_, trace) = engram_observe::with_trace(|| {
        for i in 0..SINGLE {
            let ids = g
                .index_probe_eq_scoped(&format!("p{i}"), &Value::Int(i as i64), None, Some("Wide"))
                .expect("a declared seek")
                .expect("its declared index serves it");
            assert_eq!(ids.len(), 1, "p{i}'s index answers its seek");
        }
        for i in 0..COMPOSITE {
            let ids = g
                .index_probe_composite(
                    &format!("Pair{i}"),
                    &["a".to_string(), "b".to_string()],
                    &[Value::Str(format!("a{i}")), Value::Str(format!("b{i}"))],
                    None,
                )
                .expect("a composite seek")
                .expect("its composite index serves it");
            assert_eq!(ids.len(), 1, "Pair{i}'s composite answers its seek");
        }
    });
    assert_eq!(
        count(&trace, "graph.range index builds"),
        0,
        "a declared index was rebuilt after ad-hoc seeks: it had been let go of"
    );
    assert_eq!(count(&trace, "graph.composite index derived"), 0, "a declared composite was derived again");
}

/// A catalogue read that fails names no declaration, and the bound lets go
/// of none for it. Every `CREATE` or `DROP INDEX` empties the catalogue's
/// cache, and a statement whose key view refuses the read that fills it again
/// had the declared keys read as none at all: the slot map's bound then
/// counted every declared index against the 256 it keeps for undeclared ones
/// and let go of the least recently used of them in one insert, which is the
/// wholesale eviction of declared indexes this file is about. The keys last
/// read stand in for a read that fails.
#[test]
fn a_catalogue_read_refused_after_index_ddl_lets_go_of_no_declared_index() {
    let g = graph();
    let declared = SINGLE + 2 * COMPOSITE + COMPOSITE;
    let _ = g.warm();
    assert_eq!(held(&g), declared, "the premise: the warm holds every declared index");
    // Index DDL empties the catalogue's cache.
    ddl(&g, "CREATE INDEX other_x FOR (n:Other) ON (n.x)");
    // A seek over an undeclared property under a view that refuses this
    // graph's rows: its catalogue read fails.
    let refusing = engram_store::KeyView::statement((Realm(9), Namespace(9)), &[]);
    let _ = engram_store::with_key_view(refusing, || {
        g.index_probe_eq_scoped("u0", &Value::Int(1), None, Some("Wide"))
    });
    assert!(
        held(&g) >= declared,
        "a seek whose catalogue read was refused let go of declared indexes: {} of {declared} held",
        held(&g)
    );
    // And every declared index answers without a build.
    let (_, trace) = engram_observe::with_trace(|| {
        for i in 0..SINGLE {
            g.index_probe_eq_scoped(&format!("p{i}"), &Value::Int(i as i64), None, Some("Wide"))
                .expect("a declared seek")
                .expect("its declared index serves it");
        }
    });
    assert_eq!(count(&trace, "graph.range index builds"), 0, "a declared index was let go of and rebuilt");
}
