#![allow(non_snake_case)]
//! Track S: `Graph::warm` reports what its adjacency tables HOLD and what they
//! ALLOCATED, so the served process's memory can be attributed from the log
//! instead of inferred from `SlimAdj` arithmetic. The two are different
//! numbers by construction (both builders grow by `push`), and the difference
//! was measured to be virtual — 2,767 MB of capacity on served SF3 cost 0 B
//! of RSS, so a shrink at publish was built, measured and removed. What
//! remains is the report, and this is its contract.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, WarmDirection, WarmReport, WarmWalk, WarmWalkEnd, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// One adjacency row as the table stores it: `SlimAdj { rel: u64, type_token:
/// u32, peer: u64 }` — 24 bytes with the padding the compiler adds.
const ENTRY_BYTES: usize = 24;

/// `edges` KNOWS edges over a chain of persons plus `edges / 3` LIKES edges:
/// two types, so the warm publishes an untyped and two typed tables per
/// direction, and every edge is held FOUR times (untyped + typed, out + in).
fn warmed(edges: usize) -> WarmReport {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let e = BTreeMap::new();
    let persons: Vec<u64> = (0..=edges as i64)
        .map(|i| {
            let mut p = BTreeMap::new();
            p.insert("id".to_string(), Value::Int(i));
            g.create_node(&["Person".into()], &p).expect("node")
        })
        .collect();
    for w in persons.windows(2) {
        g.create_rel(w[0], "KNOWS", w[1], &e).expect("knows");
    }
    for i in 0..edges / 3 {
        g.create_rel(
            persons[i],
            "LIKES",
            persons[(i * 7 + 3) % persons.len()],
            &e,
        )
        .expect("likes");
    }
    g.warm()
}

#[test]
fn held_bytes_count_every_edge_four_times_plus_the_offsets() {
    let w = warmed(1000);
    assert!(
        w.tables >= 6,
        "untyped + 2 typed per direction expected, got {}",
        w.tables
    );
    let edges = w.out_edges;
    assert_eq!(
        w.in_edges, edges,
        "the two directions hold different edge counts"
    );
    // Entries: untyped + typed copies, both directions. Offsets: at least one
    // u32 per table (the closing offset), at most one per node id per table.
    let entries = 4 * edges * ENTRY_BYTES;
    assert!(
        w.table_bytes >= entries && w.table_bytes <= entries + w.tables * (w.nodes + 2) * 4,
        "held {} B is not {} B of entries plus offsets for {} tables over {} nodes",
        w.table_bytes,
        entries,
        w.tables,
        w.nodes
    );
}

#[test]
fn allocated_is_at_least_held_and_below_twice_it() {
    // Push growth: capacity in [len, 2·len). Not asserted equal — the
    // difference is real and reported; it is simply not resident.
    let w = warmed(1000);
    assert!(
        w.table_capacity_bytes >= w.table_bytes,
        "allocated {} < held {}",
        w.table_capacity_bytes,
        w.table_bytes
    );
    assert!(
        w.table_capacity_bytes < 2 * w.table_bytes,
        "allocated {} B is not below twice the {} B held — that is not push growth",
        w.table_capacity_bytes,
        w.table_bytes
    );
}

#[test]
fn the_report_grows_with_the_corpus_so_it_is_read_not_fixed() {
    let small = warmed(300);
    let large = warmed(3000);
    assert!(
        large.table_bytes > 5 * small.table_bytes,
        "{} vs {}",
        large.table_bytes,
        small.table_bytes
    );
    assert!(large.table_capacity_bytes > large.table_bytes / 2);
}

fn run(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).expect("parse"), BTreeMap::new()).unwrap_or_else(|e| panic!("`{src}`: {e:?}"));
}

/// THE WARM'S TIME BY PHASE, AND WHAT EACH PHASE DID (ledger L-2225): each
/// phase is timed by the clock the warm's caller gives it, so a clock that
/// moves one millisecond at each read gives every phase one. A first warm
/// builds the three range indexes two declarations name — a composite's
/// properties are each warmed alone, and the composite beside them — and
/// both adjacency directions, an untyped and a typed table each, by a walk
/// each for want of an untyped table (ledger L-2523); a second keeps every
/// one of them with no walk, and builds nothing.
#[test]
fn a_warm_says_what_each_phase_did_and_how_long_it_took() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(0, 999) AS i CREATE (:Pallet {weight: i})-[:HOLDS]->(:Crate {code: i % 500, weight: i * 2})");
    run(&g, "CREATE INDEX pallet_weight FOR (p:Pallet) ON (p.weight)");
    run(&g, "CREATE INDEX crate_code_weight FOR (c:Crate) ON (c.code, c.weight)");
    let ticks = std::cell::Cell::new(0u64);
    let clock = || {
        ticks.set(ticks.get() + 1);
        ticks.get()
    };

    let first = g.warm_timed(&clock).phases;
    assert_eq!(first.memberships, 2, "{first:?}");
    assert_eq!((first.range_adopted, first.range_adopted_older, first.range_built), (0, 0, 3), "{first:?}");
    assert_eq!(first.composite, 1, "{first:?}");
    let built = WarmDirection {
        rebuilt: 2,
        ms: 1,
        walk: Some((WarmWalk::UntypedMissing, WarmWalkEnd::Built)),
        ..WarmDirection::default()
    };
    assert_eq!((first.adjacency_out, first.adjacency_in), (built, built), "{first:?}");
    let each = [
        first.memberships_ms,
        first.counts_ms,
        first.range_ms,
        first.composite_ms,
        first.trigram_ms,
        first.fulltext_ms,
        first.vector_ms,
        first.sparse_ms,
    ];
    assert_eq!(each, [1; 8], "a phase not timed by its caller's clock, or timed twice: {first:?}");
    assert_eq!((first.columns, first.columns_wanted, first.columns_ms), (0, 0, 0), "the working set is the server's step");
    let said = first.to_string();
    assert!(said.contains("range 0 adopted (0 over an older set, caught up) and 3 built in 1 ms"), "{said}");
    assert!(
        said.contains(
            "adjacency out 0 kept, 0 repaired, 0 retracted and 2 rebuilt in 1 ms (walked: no untyped table), \
             adjacency in 0 kept, 0 repaired, 0 retracted and 2 rebuilt in 1 ms (walked: no untyped table)"
        ),
        "{said}"
    );
    assert!(!said.contains('\n'), "the phases are said on one line: {said}");

    let second = g.warm_timed(&clock).phases;
    assert_eq!((second.range_adopted, second.range_built), (0, 0), "{second:?}");
    let kept = WarmDirection { kept: 2, ms: 1, ..WarmDirection::default() };
    assert_eq!((second.adjacency_out, second.adjacency_in), (kept, kept), "{second:?}");
    let said = second.to_string();
    assert!(
        said.contains(
            "adjacency out 2 kept, 0 repaired, 0 retracted and 0 rebuilt in 1 ms, \
             adjacency in 2 kept, 0 repaired, 0 retracted and 0 rebuilt in 1 ms, property"
        ),
        "a direction kept with no walk says no walk: {said}"
    );

    // Untimed, every phase takes 0 ms by its clock.
    let untimed = g.warm().phases;
    assert_eq!((untimed.range_ms, untimed.adjacency_out.ms, untimed.memberships_ms), (0, 0, 0), "{untimed:?}");
}
