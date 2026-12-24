#![allow(non_snake_case)]
//! A READER does not fold a range index; the maintenance pass does, in
//! bounded steps.
//!
//! A fold collapses an index's overlay into a new base, and it is O(base)
//! whatever the overlay holds. Done inside a reader's catch-up it was a point
//! seek's cost, paid by every reader that found the index stale at once: the
//! SNB `is7-replies` seek, p95 under a millisecond alone, took 2 to 3.5 s at
//! SF10 under writes, with up to 300 folds of the same `Message.id` base in a
//! 30 s level.
//!
//! What this file pins:
//!   1. A reader's catch-up past the fold threshold publishes the overlay
//!      unfolded, and answers exactly what a fold would.
//!   2. The maintenance pass folds it, in steps, with the property log pinned
//!      at the folded snapshot for as long as the fold is in flight — even
//!      while readers publish past that snapshot and prune behind themselves —
//!      and releases the pin when the fold is published.
//!   3. A fold whose slot moved to another base meanwhile is abandoned, not
//!      published over it, and releases its pin.
//!   4. Past the backpressure cap a reader does fold, once.
//!   5. Readers, a writer and the maintenance pass running at once leave the
//!      index answering every id exactly.
//!   6. A graph whose caches are forgotten — its realm shredded, its
//!      namespace dropped — drops its fold in flight with them, and its pin.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{parse_any, parse_statement};
use engram_graph::{Graph, QueryResult, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, src: &str) -> QueryResult {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}
fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).expect("parse"), BTreeMap::new()).expect("ddl");
}
fn count(t: &engram_observe::Trace, name: &str) -> u64 {
    t.counters().get(name).copied().unwrap_or(0)
}

const FOLDS: &str = "index.overlay folds";
/// Small, so the tests cross it with a few hundred writes.
const FOLD_AT: usize = 64;

/// A declared, built `Message.id` index, then `n` more Messages — past the
/// fold threshold on the next catch-up.
///
/// The label holds 500 rows before the first seek: over a label of one row
/// the planner scans rather than probes, and the statement's plan is kept.
fn stale_index(n: i64) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_range_fold_at(FOLD_AT);
    // No property columns and no columnar scans: the seek is answered by the
    // index or not at all, as a seek over a label too large to scan is.
    g.set_prop_column_budget(0);
    g.set_columnar_scans(false);
    ddl(&g, "CREATE INDEX m_id FOR (n:Message) ON (n.id)");
    run(&g, "CREATE (:Message {id: 1})-[:HAS]->(:X)");
    run(&g, "UNWIND range(500000, 500498) AS i CREATE (:Message {id: i})-[:HAS]->(:X)");
    // The first seek builds the index. After that, every write leaves it
    // stale and every seek catches it up — the shape under test.
    assert_eq!(finds(&g, 1), 1, "the seek builds the index");
    assert_eq!(overlay(&g), 0, "and the seek went through it");
    for i in 0..n {
        create(&g, 1_000 + i);
    }
    g
}

/// How many Messages carry `id`, through the anchored one-hop seek — the
/// shape that probes the range index, as `is7-replies` does. Every Message
/// carries one `HAS` edge, so a found Message is one row. (A bare
/// `RETURN m.id` or `count(*)` over the label is served by a property column
/// instead and never touches the index.)
fn finds(g: &Graph, id: i64) -> usize {
    run(g, &format!("MATCH (m:Message {{id: {id}}})-[:HAS]->(x) RETURN x"))
        .rows
        .len()
}

fn create(g: &Graph, id: i64) {
    run(g, &format!("CREATE (:Message {{id: {id}}})-[:HAS]->(:X)"));
}

fn overlay(g: &Graph) -> usize {
    g.range_index_overlay_for_test("id", Some("Message"))
        .expect("the index is published")
}

/// Run maintenance passes until a fold is published or abandoned; returns
/// (folded, abandoned, passes).
fn fold_to_the_end(g: &Graph) -> (usize, usize, usize) {
    for pass in 1..=10_000 {
        let r = g.refresh_stale_derived();
        if r.range_folds + r.range_folds_abandoned > 0 {
            return (r.range_folds, r.range_folds_abandoned, pass);
        }
        assert!(r.range_fold_pending || pass == 1, "a fold in flight says so until it ends");
    }
    panic!("a fold must end");
}

#[test]
fn a_reader_publishes_the_overlay_unfolded() {
    let g = stale_index(300);
    let (_, t) = engram_observe::with_trace(|| {
        assert_eq!(finds(&g, 1), 1, "the seek finds its row");
    });
    assert_eq!(count(&t, FOLDS), 0, "a reader folded the base on its own thread: {:?}", t.counters());
    assert!(overlay(&g) > FOLD_AT, "the overlay is published unfolded: {}", overlay(&g));
    for id in [1i64, 1_000, 1_150, 1_299] {
        assert_eq!(finds(&g, id), 1, "id {id} is findable through the overlay");
    }
    assert_eq!(finds(&g, 999_999), 0, "and an absent id is absent");
}

#[test]
fn the_maintenance_pass_folds_it_in_steps_and_releases_the_pin() {
    let g = stale_index(300);
    let _ = finds(&g, 1); // a reader catches up, unfolded
    let before = overlay(&g);
    assert!(before > FOLD_AT);
    g.cut_range_fold_steps_for_test(16);

    // The first pass starts the fold, takes one step and pins the log.
    let r = g.refresh_stale_derived();
    assert_eq!(r.range_fold_steps, 1);
    assert!(r.range_fold_pending, "a 300-entry fold is not done in 16");
    let (_, pinned_at) = g.range_fold_pin_for_test().expect("the log is pinned while the fold runs");

    // Readers keep publishing past the folded snapshot and prune behind
    // themselves; the pin keeps what the fold needs.
    for i in 0..20 {
        create(&g, 5_000 + i);
        assert_eq!(finds(&g, 5_000 + i), 1);
    }
    assert_eq!(
        g.range_fold_pin_for_test().map(|(_, at)| at),
        Some(pinned_at),
        "the pin stands at the folded snapshot while readers move on"
    );

    let (folded, abandoned, passes) = fold_to_the_end(&g);
    assert_eq!((folded, abandoned), (1, 0), "the fold is published, not abandoned");
    assert!(passes > 1, "and took more than one step");
    assert_eq!(g.range_fold_pin_for_test(), None, "the pin is released with the fold");
    assert!(
        overlay(&g) < before,
        "the published index carries less overlay than before the fold: {} vs {before}",
        overlay(&g)
    );
    for id in [1i64, 1_000, 1_299, 5_000, 5_019] {
        assert_eq!(finds(&g, id), 1, "id {id} survives the fold");
    }
    assert_eq!(finds(&g, 999_999), 0);
}

#[test]
fn a_fold_whose_slot_moved_to_another_base_is_abandoned() {
    let g = stale_index(300);
    let _ = finds(&g, 1);
    g.cut_range_fold_steps_for_test(16);
    let r = g.refresh_stale_derived();
    assert!(r.range_fold_pending);
    assert!(g.range_fold_pin_for_test().is_some());

    // Meanwhile the overlay grows past the backpressure cap and a reader
    // folds it: the slot now stands on a base the maintenance fold did not
    // take.
    for i in 0..(FOLD_AT as i64 * 16) {
        create(&g, 20_000 + i);
    }
    let (_, t) = engram_observe::with_trace(|| assert_eq!(finds(&g, 20_000), 1));
    assert_eq!(count(&t, FOLDS), 1, "past the cap, the reader folds once");

    let (folded, abandoned, _) = fold_to_the_end(&g);
    assert_eq!((folded, abandoned), (0, 1), "the stale fold is abandoned, not published over the new base");
    assert_eq!(g.range_fold_pin_for_test(), None, "and its pin is released");
    for id in [1i64, 1_299, 20_000, 20_000 + FOLD_AT as i64 * 16 - 1] {
        assert_eq!(finds(&g, id), 1, "id {id} is findable");
    }
}

/// A FOLD IN FLIGHT GOES WITH THE CACHES IT FOLDS. A shred or a `DROP
/// NAMESPACE` forgets what the graph caches (`Graph::forget_all_cached`),
/// because the realm's values must not stay in memory once its key is gone.
/// The fold job holds the index it took, values and all, and the partly
/// merged base: left in place it stayed until the graph was let go of, and
/// the property log stayed pinned for it. And the property log itself goes:
/// each entry carries the value a node's property had before and after a
/// write, and nothing pruned it once the indexes it fed were gone.
#[test]
fn a_forgotten_graph_drops_its_fold_in_flight_and_its_pin() {
    let g = stale_index(300);
    let _ = finds(&g, 1);
    g.cut_range_fold_steps_for_test(16);
    let r = g.refresh_stale_derived();
    assert!(r.range_fold_pending, "the premise: a fold is in flight");
    assert!(g.range_fold_pin_for_test().is_some(), "and pins the log");
    // Writes after the folded snapshot stay in the log the fold pins.
    for i in 0..20 {
        create(&g, 7_000 + i);
    }
    let (_, keyed) = g.prop_log_entries_for_test("id").expect("the premise: the property has a log");
    assert!(keyed > 0, "the premise: the log carries the values written");

    g.forget_all_cached();
    assert_eq!(g.range_fold_pin_for_test(), None, "the forgotten graph's fold still pins its log");
    assert_eq!(
        g.prop_log_entries_for_test("id"),
        None,
        "the forgotten graph's property log still holds the values written"
    );
    let r = g.refresh_stale_derived();
    assert_eq!(
        (r.range_fold_steps, r.range_folds, r.range_folds_abandoned),
        (0, 0, 0),
        "the forgotten graph's fold went on after its caches were dropped: {r:?}"
    );
}

/// The same for ONE property, at its `ENCRYPT`. An index over a property is
/// never built once it is encrypted, so whatever was built of it before goes
/// at the install (`forget_property`): the fold in flight over it, which holds
/// its values in sorted order and pins its log, and the log, whose entries
/// written before the install carry its values in the clear. Nothing else
/// would drop either: the fold went on to its last step before it found no
/// slot, and the log was pruned only when an index over it published again,
/// which no index over an encrypted property does. The index here was never
/// declared — a probe builds one over any property — since `ENCRYPT` refuses
/// a property a declared index covers.
#[test]
fn an_encrypted_propertys_fold_in_flight_and_its_log_are_dropped() {
    use engram_crypto::column::Mode;
    use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
    use engram_cypher::Value;
    use engram_graph::{ColumnCatalog, ColumnDef, ColumnPhase};
    use engram_store::AtRest;

    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [5; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let g = Graph::new(Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1))), Realm(1), Namespace(1));
    g.set_range_fold_at(FOLD_AT);
    g.set_prop_column_budget(0);
    g.set_columnar_scans(false);
    let probe = |id: i64| {
        g.index_probe_eq_scoped("id", &Value::Int(id), None, Some("Message"))
            .expect("probe")
            .expect("the probe is served by the range index")
            .len()
    };
    run(&g, "UNWIND range(500000, 500499) AS i CREATE (:Message {id: i})");
    assert_eq!(probe(500_000), 1, "the probe builds the index");
    for i in 0..300 {
        run(&g, &format!("CREATE (:Message {{id: {}}})", 1_000 + i));
    }
    assert_eq!(probe(1_000), 1, "a reader catches the index up, unfolded");
    assert!(overlay(&g) > FOLD_AT, "the fixture leaves the overlay past the threshold");
    g.cut_range_fold_steps_for_test(16);
    assert!(g.refresh_stale_derived().range_fold_pending, "the premise: a fold is in flight");
    assert!(g.range_fold_pin_for_test().is_some(), "and pins the log");
    for i in 0..20 {
        run(&g, &format!("CREATE (:Message {{id: {}}})", 7_000 + i));
    }
    let (_, keyed) = g.prop_log_entries_for_test("id").expect("the premise: the property has a log");
    assert!(keyed > 0, "the premise: the log carries the values written");

    ring.provision(Realm(1), 1).expect("tenant key");
    let key = ring.create_column_key(Realm(1), 1).expect("column key");
    let mut cat = ColumnCatalog::default();
    cat.columns.insert(
        "id".to_string(),
        ColumnDef {
            mode: Mode::Randomized,
            keys: vec![key],
            audit_reads: false,
            state: ColumnPhase::Active,
        },
    );
    g.set_columns(cat).expect("encrypt `id`");

    assert_eq!(g.range_fold_pin_for_test(), None, "the encrypted property's fold still pins its log");
    assert_eq!(
        g.prop_log_entries_for_test("id").map(|(_, keyed)| keyed).unwrap_or(0),
        0,
        "the encrypted property's log still holds values written in the clear"
    );
    let r = g.refresh_stale_derived();
    assert_eq!(
        (r.range_fold_steps, r.range_folds, r.range_folds_abandoned),
        (0, 0, 0),
        "the fold over the encrypted property went on after the install: {r:?}"
    );
    // And a write after the install logs no key, wherever it is logged.
    run(&g, "CREATE (:Message {id: 9000})");
    assert_eq!(g.prop_log_entries_for_test("id").map(|(_, keyed)| keyed).unwrap_or(0), 0);
}

#[test]
fn deletes_and_moves_fold_to_what_a_rebuild_answers() {
    let g = stale_index(200);
    for i in 0..100i64 {
        if i % 2 == 0 {
            run(&g, &format!("MATCH (m:Message {{id: {}}}) DETACH DELETE m", 1_000 + i));
        } else {
            run(&g, &format!("MATCH (m:Message {{id: {}}}) SET m.id = {}", 1_000 + i, 70_000 + i));
        }
    }
    let _ = finds(&g, 1);
    let (folded, _, _) = fold_to_the_end(&g);
    assert_eq!(folded, 1);
    for i in 0..100i64 {
        let (gone, moved_to) = (1_000 + i, 70_000 + i);
        assert_eq!(finds(&g, gone), 0, "id {gone} was deleted or moved away");
        assert_eq!(finds(&g, moved_to), usize::from(i % 2 == 1), "id {moved_to}");
    }
    for i in 100..200i64 {
        assert_eq!(finds(&g, 1_000 + i), 1, "untouched id {} survives", 1_000 + i);
    }
}

#[test]
fn a_scoped_fold_admits_no_other_labels_rows() {
    let g = stale_index(200);
    // Same property, another label: the Message index must never hold these.
    for i in 0..200i64 {
        run(&g, &format!("CREATE (:Person {{id: {}}})-[:HAS]->(:X)", 1_000 + i));
    }
    let _ = finds(&g, 1);
    let (folded, _, _) = fold_to_the_end(&g);
    assert_eq!(folded, 1);
    for id in [1_000i64, 1_100, 1_199] {
        assert_eq!(finds(&g, id), 1, "Message {id} once, not twice");
    }
}

#[test]
// Real threads: the race between a reader's publish, a writer and the pass's
// fold is what is under test.
#[allow(clippy::disallowed_methods)]
fn readers_a_writer_and_the_pass_at_once_leave_every_id_findable() {
    let g = Arc::new(stale_index(100));
    g.cut_range_fold_steps_for_test(32);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer = {
        let g = Arc::clone(&g);
        std::thread::spawn(move || {
            for i in 0..1_500i64 {
                create(&g, 100_000 + i);
            }
        })
    };
    let readers: Vec<_> = (0..3)
        .map(|r| {
            let g = Arc::clone(&g);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let mut n = 0i64;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let id = 1_000 + (n * 7 + r) % 100;
                    assert_eq!(finds(&g, id), 1, "reader {r}: id {id}");
                    n += 1;
                }
            })
        })
        .collect();
    let pass = {
        let g = Arc::clone(&g);
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut folds = 0;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                folds += g.refresh_stale_derived().range_folds;
            }
            folds
        })
    };
    writer.join().expect("writer");
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for r in readers {
        r.join().expect("reader");
    }
    let folds = pass.join().expect("pass");
    assert!(folds > 0, "the pass folded at least once under load");
    // Drain whatever the pass left in flight, then check every id.
    while g.refresh_stale_derived().range_fold_pending {}
    assert_eq!(g.range_fold_pin_for_test(), None, "no pin outlives the folds");
    for i in 0..1_500i64 {
        assert_eq!(finds(&g, 100_000 + i), 1, "written id {}", 100_000 + i);
    }
    for i in 0..100i64 {
        assert_eq!(finds(&g, 1_000 + i), 1, "loaded id {}", 1_000 + i);
    }
}

#[test]
fn switching_the_arm_off_mid_fold_releases_the_pin_and_readers_fold_again() {
    let g = stale_index(300);
    let _ = finds(&g, 1);
    g.cut_range_fold_steps_for_test(16);
    assert!(g.refresh_stale_derived().range_fold_pending);
    assert!(g.range_fold_pin_for_test().is_some());

    g.set_deferred_range_fold(false);
    let r = g.refresh_stale_derived();
    assert!(!r.range_fold_pending, "the off arm folds nothing on the pass");
    assert_eq!(g.range_fold_pin_for_test(), None, "and drops the fold in flight with its pin");

    for i in 0..(FOLD_AT as i64) {
        create(&g, 30_000 + i);
    }
    let (_, t) = engram_observe::with_trace(|| assert_eq!(finds(&g, 30_000), 1));
    assert_eq!(count(&t, FOLDS), 1, "on the off arm the reader folds at the threshold, as it did");
}

/// On a thread of its own (`fold_range_indexes`) a fold's steps follow one
/// another: one call folds the index to the end, however many steps it takes,
/// and releases the pin. The maintenance pass then takes no fold step.
#[test]
fn a_fold_on_its_own_thread_runs_its_steps_back_to_back() {
    let g = stale_index(300);
    g.cut_range_fold_steps_for_test(32);
    let _ = finds(&g, 1);
    assert!(overlay(&g) > FOLD_AT, "the fixture leaves the overlay past the threshold");
    g.set_range_fold_on_thread(true);
    let pass = g.refresh_stale_derived();
    assert_eq!(pass.range_fold_steps, 0, "with the fold on its thread, the pass takes no step");
    let r = g.fold_range_indexes(&|| false, &|| 0);
    assert_eq!((r.range_folds, r.range_folds_abandoned), (1, 0), "{r:?}");
    assert!(r.range_fold_steps > 2, "several steps, in one call: {}", r.range_fold_steps);
    assert!(!r.range_fold_pending);
    assert_eq!(overlay(&g), 0, "folded");
    assert_eq!(g.range_fold_pin_for_test(), None, "no pin outlives the fold");
    for i in 0..300i64 {
        assert_eq!(finds(&g, 1_000 + i), 1, "id {}", 1_000 + i);
    }
    // Nothing past the threshold: the next call takes no step.
    assert_eq!(g.fold_range_indexes(&|| false, &|| 0).range_fold_steps, 0);
}

/// A stop between steps drops the fold in flight, releases its pin and
/// publishes nothing: the index answers from its overlay, as before.
#[test]
fn a_stop_drops_the_fold_in_flight_and_its_pin() {
    let g = stale_index(300);
    g.cut_range_fold_steps_for_test(32);
    let _ = finds(&g, 1);
    let before = overlay(&g);
    let asked = std::cell::Cell::new(0);
    // No stop before the first step; a stop at the second ask.
    let r = g.fold_range_indexes(
        &|| {
            asked.set(asked.get() + 1);
            asked.get() > 1
        },
        &|| 0,
    );
    assert_eq!((r.range_folds, r.range_folds_abandoned, r.range_fold_steps), (0, 1, 1), "{r:?}");
    assert_eq!(g.range_fold_pin_for_test(), None, "the dropped fold's pin is released");
    assert_eq!(overlay(&g), before, "nothing half-folded is published");
    assert_eq!(finds(&g, 1_150), 1);
}

/// A call folds each index past the threshold as it begins, once, and
/// returns, however fast the writes come. Under a sustained write stream an
/// index is past the threshold again by the time its fold publishes; a call
/// that folded until none was did not return while the writes lasted, and the
/// range-fold thread's other graphs waited for their turn all that time.
#[test]
fn a_call_folds_each_index_once_however_fast_the_writes_come() {
    let g = stale_index(300);
    g.cut_range_fold_steps_for_test(32);
    let _ = finds(&g, 1);
    assert!(overlay(&g) > FOLD_AT, "the fixture leaves the overlay past the threshold");
    g.set_range_fold_on_thread(true);
    // The writes: between two steps, whenever the last fold has left the
    // overlay empty, 200 more Messages and a seek publish it past the
    // threshold again. Five times at most, so a call without the bound ends
    // too, with six folds.
    let next = std::cell::Cell::new(10_000i64);
    let again = std::cell::Cell::new(0);
    let r = g.fold_range_indexes(
        &|| {
            if again.get() < 5 && overlay(&g) == 0 {
                let from = next.get();
                run(
                    &g,
                    &format!("UNWIND range({from}, {}) AS i CREATE (:Message {{id: i}})-[:HAS]->(:X)", from + 199),
                );
                assert_eq!(finds(&g, from), 1);
                next.set(from + 200);
                again.set(again.get() + 1);
            }
            false
        },
        &|| 0,
    );
    assert_eq!((r.range_folds, r.range_folds_abandoned), (1, 0), "one fold, then the call returns: {r:?}");
    assert_eq!(again.get(), 1, "the writes came once the fold had published");
    assert!(overlay(&g) > FOLD_AT, "the index past the threshold again waits for the next call");
    assert_eq!(g.range_fold_pin_for_test(), None, "no pin outlives the call");
    // The next call folds it, and every id is found.
    let r = g.fold_range_indexes(&|| false, &|| 0);
    assert_eq!((r.range_folds, r.range_folds_abandoned), (1, 0), "{r:?}");
    assert_eq!(overlay(&g), 0, "folded");
    for id in [1, 1_000, 1_299, 10_000, 10_199, 500_000] {
        assert_eq!(finds(&g, id), 1, "id {id}");
    }
}

fn finds_person(g: &Graph, id: i64) -> usize {
    run(g, &format!("MATCH (p:Person {{id: {id}}})-[:HAS]->(x) RETURN x")).rows.len()
}

fn person_overlay(g: &Graph) -> usize {
    g.range_index_overlay_for_test("id", Some("Person"))
        .expect("the Person index is published")
}

/// A hot index regrown past half the readers' cap during a visit is folded
/// before it reaches the cap: between two due folds the visit takes one
/// urgent fold, the hottest index, rather than leaving it to grow while the
/// next due index folds. Without the rule the visit works in due order and
/// a reader folds the hot index at the cap.
#[test]
fn a_hot_index_past_half_the_cap_is_folded_before_a_reader_must() {
    // Two indexes past the threshold: Message.id (300 behind) and
    // Person.id (100 behind), each over a base the fold takes several steps
    // to merge.
    let g = stale_index(300);
    ddl(&g, "CREATE INDEX p_id FOR (n:Person) ON (n.id)");
    run(&g, "UNWIND range(500000, 500499) AS i CREATE (:Person {id: i})-[:HAS]->(:X)");
    assert_eq!(finds_person(&g, 500_001), 1, "the seek builds the Person index");
    run(&g, "UNWIND range(1000, 1099) AS i CREATE (:Person {id: i})-[:HAS]->(:X)");
    assert_eq!(finds_person(&g, 1_000), 1);
    let _ = finds(&g, 1);
    assert!(overlay(&g) > person_overlay(&g) && person_overlay(&g) > FOLD_AT, "both due, Message first");
    g.cut_range_fold_steps_for_test(32);
    g.set_range_fold_on_thread(true);
    let cap = FOLD_AT * 16;
    // The writes, between steps. A new row is one overlay entry (an add; a
    // create withdraws nothing), so 600 rows are an overlay of 600: past half
    // the cap (512) and short of it (1,024). Once Message's fold has
    // published, 600 more Messages; then, as soon as a second fold has
    // published (Message's again, or Person's), 600 more: under the cap only
    // if Message was folded in between.
    let phase = std::cell::Cell::new(0);
    let reader_folds = std::cell::Cell::new(0u64);
    let r = g.fold_range_indexes(
        &|| {
            match phase.get() {
                0 if overlay(&g) == 0 => {
                    run(&g, "UNWIND range(20000, 20599) AS i CREATE (:Message {id: i})-[:HAS]->(:X)");
                    assert_eq!(finds(&g, 20_000), 1);
                    assert!(overlay(&g) > cap / 2 && overlay(&g) < cap, "regrown past half the cap: {}", overlay(&g));
                    phase.set(1);
                }
                1 if overlay(&g) == 0 || person_overlay(&g) == 0 => {
                    run(&g, "UNWIND range(30000, 30599) AS i CREATE (:Message {id: i})-[:HAS]->(:X)");
                    let (_, t) = engram_observe::with_trace(|| assert_eq!(finds(&g, 30_000), 1));
                    reader_folds.set(count(&t, FOLDS));
                    phase.set(2);
                }
                _ => {}
            }
            false
        },
        &|| 0,
    );
    assert_eq!(phase.get(), 2, "both write batches came while the call ran");
    assert_eq!(reader_folds.get(), 0, "the hot index was folded before a reader had to: {r:?}");
    assert_eq!(
        (r.range_folds, r.range_folds_abandoned),
        (3, 0),
        "Message due, Message urgent, Person due, then the visit ends: {r:?}"
    );
    assert_eq!(person_overlay(&g), 0, "the due set was folded");
    assert!(overlay(&g) > FOLD_AT, "the last batch waits for the next visit");
    assert_eq!(g.range_fold_pin_for_test(), None);
    for id in [1, 1_299, 20_000, 20_299, 30_000, 30_299] {
        assert_eq!(finds(&g, id), 1, "Message {id}");
    }
    for id in [1_000, 1_099, 500_000] {
        assert_eq!(finds_person(&g, id), 1, "Person {id}");
    }
}

