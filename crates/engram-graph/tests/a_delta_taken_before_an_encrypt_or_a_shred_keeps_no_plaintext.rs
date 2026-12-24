//! A range-index catch-up takes its change-log delta under the property log's
//! lock and reads it after releasing the lock (`ChangeLog::delta_since`): a
//! handle to each sealed chunk of entries, and a copy of the newest ones. An
//! `ENCRYPT` of the property (`Graph::forget_property`) and a shred
//! (`Graph::forget_all_cached`) remove the property's log, whose entries carry
//! each logged write's value before and after it, in the clear, and drop every
//! cache built over it. A catch-up that took its delta before the removal
//! reads it after, so the chunks it holds outlive the log until it is done.
//!
//! What this file pins, for a catch-up paused between its taking and its
//! reading (`Graph::set_range_catch_up_hook_for_test`) while the `ENCRYPT` or
//! the shred lands on another thread:
//!   1. The `ENCRYPT` or the shred does not wait for the reading.
//!   2. The statement in flight is answered from the delta it took: the index
//!      it is served holds what a build at its clock holds.
//!   3. Nothing the catch-up made is kept after it: no range index over the
//!      property is cached, and the property has no log.
//!
//! That a delta's chunks are freed once the log and the delta are both gone is
//! pinned beside `LogDelta` (`derived.rs`).

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_statement};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnPhase, Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

fn run(g: &Graph, src: &str) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"));
}

/// How long the paused catch-up waits for the `ENCRYPT` or the shred. Either
/// takes milliseconds; one held behind the pause takes all of it.
const PAUSE: Duration = Duration::from_secs(20);

/// Values of `id` the property's log holds: entries carrying the value before
/// or after a write.
fn keyed(g: &Graph) -> usize {
    g.prop_log_entries_for_test("id").map_or(0, |(_, keyed)| keyed)
}

/// A built `Message.id` index, then a backlog it has not read: a thousand
/// entries, several sealed chunks of the property's log, each carrying the
/// value before and after its write.
fn backlog(g: &Graph) {
    run(g, "UNWIND range(0, 999) AS i CREATE (:Message {id: i})");
    assert_eq!(g.range_index_len_for_test("id", Some("Message")), Some(1_000), "the index is built");
    run(g, "MATCH (n:Message) SET n.id = n.id + 1000");
    assert!(keyed(g) >= 1_000, "the premise: the log carries the values written ({})", keyed(g));
}

/// Arm the next range-index catch-up of `g`: once it has taken its delta and
/// released the log's lock, it starts `land` on another thread and waits for
/// it. The cell is `Some(true)` once `land` finished inside the pause.
fn pause_the_catch_up_for(g: &Arc<Graph>, land: impl Fn(&Graph) + Send + Sync + 'static) -> Arc<Mutex<Option<bool>>> {
    let (landed, wait) = mpsc::channel::<()>();
    let wait = Mutex::new(wait);
    let verdict: Arc<Mutex<Option<bool>>> = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&verdict);
    let other = Arc::clone(g);
    let land = Arc::new(land);
    g.set_range_catch_up_hook_for_test(Some(Arc::new(move |_: &Graph| {
        let g = Arc::clone(&other);
        let landed = landed.clone();
        let land = Arc::clone(&land);
        std::thread::spawn(move || {
            land(&g);
            let _ = landed.send(());
        });
        let in_time = wait.lock().expect("the receiver").recv_timeout(PAUSE).is_ok();
        *seen.lock().expect("the verdict") = Some(in_time);
    })));
    verdict
}

#[test]
fn a_catch_up_reading_its_delta_across_an_encrypt_keeps_nothing_of_the_property() {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [5; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let g = Arc::new(Graph::new(
        Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1))),
        Realm(1),
        Namespace(1),
    ));
    // The index is never declared: a probe builds one over any property, and
    // `ENCRYPT` refuses a property a declared index covers.
    backlog(&g);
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
    let verdict = pause_the_catch_up_for(&g, move |g| g.set_columns(cat.clone()).expect("encrypt `id`"));

    // The read that catches the index up, in flight across the ENCRYPT.
    let (rows, built) = g
        .range_index_rows_and_a_build_for_test("id", Some("Message"))
        .expect("the statement in flight is served its index");
    assert_eq!(
        *verdict.lock().expect("the verdict"),
        Some(true),
        "the ENCRYPT did not land while the catch-up read its delta: it waited on the reading \
         (None: the hook never ran)"
    );
    assert_eq!(rows.len(), 1_000);
    assert_eq!(rows, built, "the delta read after the log went is not the backlog it was taken with");

    assert_eq!(
        g.range_index_overlay_for_test("id", Some("Message")),
        None,
        "the catch-up across the ENCRYPT left a range index over the encrypted property cached"
    );
    // No log at all, not an emptied one: the catch-up's publish into the slot
    // it holds prunes the log behind it, and with no sibling cached that
    // prunes every entry, so a log the ENCRYPT kept would read as holding no
    // value. The oracle above is built without a log.
    assert_eq!(
        g.prop_log_entries_for_test("id"),
        None,
        "the encrypted property's log outlived the ENCRYPT, holding the values written in the clear until a \
         catch-up pruned them"
    );
    // And no index serves the property since.
    assert_eq!(
        g.index_probe_eq_scoped("id", &Value::Int(1_500), None, Some("Message")).expect("probe"),
        None,
        "an index answered a probe of the encrypted property"
    );
    assert_eq!(g.range_index_overlay_for_test("id", Some("Message")), None);
    assert_eq!(keyed(&g), 0);
}

#[test]
fn a_catch_up_reading_its_delta_across_a_shred_keeps_nothing_of_the_graph() {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    backlog(&g);
    let verdict = pause_the_catch_up_for(&g, Graph::forget_all_cached);

    // The read that catches the index up, in flight across the shred.
    let (rows, built) = g
        .range_index_rows_and_a_build_for_test("id", Some("Message"))
        .expect("the statement in flight is served its index");
    assert_eq!(
        *verdict.lock().expect("the verdict"),
        Some(true),
        "the shred did not land while the catch-up read its delta: it waited on the reading \
         (None: the hook never ran)"
    );
    assert_eq!(rows.len(), 1_000);
    assert_eq!(rows, built, "the delta read after the log went is not the backlog it was taken with");

    assert_eq!(
        g.range_index_overlay_for_test("id", Some("Message")),
        None,
        "the catch-up across the shred left the graph's range index cached"
    );
    assert_eq!(
        g.prop_log_entries_for_test("id"),
        None,
        "the shredded graph's property log is back, holding the values written"
    );
}
