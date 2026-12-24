#![allow(clippy::disallowed_methods)]
//! A constraint's creation over its existing population, the marker rebuild
//! after a bulk load and the markers' check read their population a record at
//! a time and end at their stop (ledger L-2112).
//!
//! Each of the three read every member of the constraint's label, or every
//! relationship of its type, with all its properties into one list, with no
//! reservation and no stop read, where each needs only a member's tuple: for
//! a dominant relationship type or a large label, the partition's records in
//! memory at once. The creation whose duplicate check walked its population
//! so is a constraint's declaration inside a transaction, which the boot's
//! upgrade of a walk-enforced constraint to its marker family runs
//! (`Graph::upgrade_constraint_markers`); a `CREATE CONSTRAINT` statement
//! builds online, in batches of its own.
//!
//! Ten thousand nodes and ten thousand relationships of about 2 KB each,
//! under a node constraint and a relationship constraint. With a stop asked
//! once a walk is under way, each of the three ends `Cancelled` having read
//! only its first part of the population: read whole first, every one of the
//! ten thousand records was read before anything could look at the stop, and
//! nothing did. With none asked, each completes.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::Release;

use engram_cypher::{Value, parse_any};
use engram_graph::schema::set_population_walk_hook_for_test;
use engram_graph::{Graph, GraphError, run_stmt};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{Store, StoredValue};

/// Members of each population.
const MEMBERS: u64 = 10_000;

/// The bytes of each member's wide property.
const WIDE: usize = 2_000;

/// Store reads a walk makes before it first looks at its statement's stop:
/// a few a member for its first 1,024 members, and a margin for the reads
/// around the walk; far under the ten thousand records of the population.
const FIRST_PART: u64 = 4 * 1_024 + 256;

fn run(g: &Graph, src: &str) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let mut params = BTreeMap::new();
    params.insert("pad".to_string(), Value::Str("w".repeat(WIDE)));
    run_stmt(g, &stmt, params).unwrap_or_else(|e| panic!("run `{src}`: {e}"));
}

/// `MEMBERS` nodes of `:Wide` and as many relationships of `:LINK` in
/// `store`, each with a key and a 2,000-character property.
fn population(store: &Store) -> Graph {
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    run(
        &g,
        &format!("UNWIND range(1, {MEMBERS}) AS i CREATE (:Wide {{k: i, pad: $pad}})-[:LINK {{k: i, pad: $pad}}]->(:End)"),
    );
    g
}

/// The store reads `f` makes, and what it answered.
fn reads<R>(f: impl FnOnce() -> R) -> (R, u64) {
    let (out, trace) = engram_observe::with_trace(f);
    (out, trace.counters().get("store.gets").copied().unwrap_or(0))
}

/// `f` with a stop asked once the first population walk it runs is under way:
/// the flag a statement's stop sets, set by the walk's hook once its ids are
/// listed and before its first record is read. A stop asked before the walk
/// is met by the listing of the ids, which looks at it as it walks, before
/// any record is read, whether the records are then read whole or not.
fn stopped<R>(f: impl FnOnce() -> R) -> R {
    let flag = Arc::new(AtomicBool::new(false));
    let _installed = engram_cypher::cancel::install(Some(Arc::clone(&flag)));
    set_population_walk_hook_for_test(Some(Box::new(move |_: &Graph| flag.store(true, Release))));
    let out = f();
    set_population_walk_hook_for_test(None);
    out
}

/// A CONSTRAINT'S CREATION OVER ITS POPULATION ENDS AT ITS STOP, HAVING READ
/// ITS FIRST PART. Two walk-enforced constraints, as an older server wrote
/// them, one over the label and one over the relationship type: the boot's
/// upgrade declares each again in a transaction, whose duplicate check walks
/// the population. With a stop asked, it ends `Cancelled` having read only
/// the members before its first look, and upgrades nothing.
#[test]
fn a_constraints_creation_over_its_population_ends_at_its_stop_having_read_its_first_part() {
    let store = Store::new();
    let _g = population(&store);
    let kv = KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::KV,
        partition: Partition(0),
    };
    for (row, def) in [
        (&b"con:wide_k"[..], &br#"{"kind":"unique","label":"Wide","props":["k"]}"#[..]),
        (&b"con:link_k"[..], &br#"{"kind":"unique","label":"LINK","props":["k"],"on_rel":true}"#[..]),
    ] {
        store.put(&kv, row, StoredValue::Plain(def.to_vec())).expect("a walk-enforced constraint's row");
    }
    // A fresh graph over the store sees the walk-enforced constraints.
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let (upgraded, read) = reads(|| stopped(|| g.upgrade_constraint_markers()));
    assert!(
        matches!(upgraded, Err(GraphError::Cancelled)),
        "a constraint's creation over its population did not end at its stop: {upgraded:?}"
    );
    assert!(
        read <= FIRST_PART,
        "a constraint's creation read {read} records of a population of {MEMBERS} before it ended at its stop: its \
         population was read whole"
    );
    assert!(read >= 1_000, "the fixture: the creation ended at its stop before its walk began ({read} reads)");
}

/// THE MARKER REBUILD AFTER A BULK LOAD AND THE MARKERS' CHECK END AT THEIR
/// STOP, HAVING READ THEIR FIRST PART. Each walked its population whole
/// before anything could look at the stop: with a stop asked, each now ends
/// `Cancelled` having read no more than the members before its first look.
/// With none asked, each completes, and the check finds every marker.
#[test]
fn the_marker_rebuild_and_the_markers_check_end_at_their_stop_having_read_their_first_part() {
    let g = population(&Store::new());
    run(&g, "CREATE CONSTRAINT wide_k FOR (n:Wide) REQUIRE n.k IS UNIQUE");
    run(&g, "CREATE CONSTRAINT link_k FOR ()-[r:LINK]-() REQUIRE r.k IS UNIQUE");
    g.set_bulk_ingest(true).expect("bulk on");
    let (rebuilt, rebuild_reads) = reads(|| stopped(|| g.set_bulk_ingest(false)));
    assert!(rebuild_reads >= 1_000, "the fixture: the rebuild ended at its stop before its walk began ({rebuild_reads} reads)");
    assert!(
        matches!(rebuilt, Err(GraphError::Cancelled)),
        "the marker rebuild after a bulk load did not end at its stop: {rebuilt:?}"
    );
    assert!(
        rebuild_reads <= FIRST_PART,
        "the marker rebuild read {rebuild_reads} records before it ended at its stop: its population was read whole"
    );
    g.set_bulk_ingest(true).expect("bulk on again");
    g.set_bulk_ingest(false).expect("the marker rebuild with no stop asked");
    let (checked, check_reads) = reads(|| stopped(|| g.verify_constraint_markers()));
    assert!(check_reads >= 1_000, "the fixture: the check ended at its stop before its walk began ({check_reads} reads)");
    assert!(
        matches!(checked, Err(GraphError::Cancelled)),
        "the markers' check did not end at its stop: {checked:?}"
    );
    assert!(
        check_reads <= FIRST_PART,
        "the markers' check read {check_reads} records before it ended at its stop: its population was read whole"
    );
    let problems = g.verify_constraint_markers().expect("the markers' check with no stop asked");
    assert!(problems.is_empty(), "the markers' check found problems: {problems:?}");
}

/// A walk-enforced uniqueness constraint over `label`'s `k`, as an older
/// server wrote its row, in `store`: what the boot's upgrade declares again.
fn walk_enforced(store: &Store, name: &str, label: &str) {
    let kv = KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::KV,
        partition: Partition(0),
    };
    let row = format!("con:{name}");
    let def = format!(r#"{{"kind":"unique","label":"{label}","props":["k"]}}"#);
    store.put(&kv, row.as_bytes(), StoredValue::Plain(def.into_bytes())).expect("a walk-enforced constraint's row");
}

/// Members of the population a creation's duplicate check is timed over.
const COMPARED: u64 = 50_000;

/// A CONSTRAINT'S CREATION OVER ITS POPULATION FINDS ITS DUPLICATES BY THEIR
/// TUPLES' KEYS, NOT BY COMPARING EACH WITH EVERY ONE BEFORE IT (the
/// re-review of ledger L-2112). The duplicate check of a declaration inside a
/// transaction — the boot's upgrade of a walk-enforced constraint — compared
/// each member's tuple against every tuple seen before it: over fifty
/// thousand members, about 1.25 billion comparisons inside the boot's
/// transaction, and over a label of a million, about 5e11. Fifty thousand
/// members are upgraded within fifteen seconds; a population holding `5`
/// and `5.0`, equal as Cypher compares them, is still found to hold a
/// duplicate, and stays walk-enforced.
#[test]
fn a_constraints_creation_finds_its_duplicates_without_comparing_each_member_with_every_one_before_it() {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    run(&g, &format!("UNWIND range(1, {COMPARED}) AS i CREATE (:Compared {{k: i}})"));
    walk_enforced(&store, "compared_k", "Compared");
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let began = std::time::Instant::now();
    let upgraded = g.upgrade_constraint_markers().expect("the upgrade");
    let took = began.elapsed();
    assert_eq!(upgraded, (1, Vec::new()), "the fixture: the walk-enforced constraint was not upgraded");
    assert!(
        took < std::time::Duration::from_secs(15),
        "a constraint's creation over {COMPARED} members took {took:?}: its duplicate check compared each member's \
         tuple with every one before it"
    );

    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(1, 1000) AS i CREATE (:Doubled {k: i})");
    run(&g, "CREATE (:Doubled {k: 5.0})");
    walk_enforced(&store, "doubled_k", "Doubled");
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let (upgraded, skipped) = g.upgrade_constraint_markers().expect("the upgrade");
    assert_eq!(upgraded, 0, "a population holding 5 and 5.0 was certified unique");
    assert!(
        skipped.iter().any(|s| s.contains("doubled_k") && s.contains("duplicate")),
        "a population holding 5 and 5.0 was not reported as holding a duplicate: {skipped:?}"
    );
}
