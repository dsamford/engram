//! A label's copy of a persisted partition-wide range index keeps its
//! reservation until the copy is published and noted in what its graph holds
//! (ledger L-1993).
//!
//! A seek of a label whose property's index was persisted for the whole
//! partition copies the label's entries out of it, and reserves the copy's
//! bytes as a build's peak. The reservation was given back as soon as the
//! copy was made: before the slot published it and before it was added to
//! the graph's held figure. In that window the copy was in neither figure,
//! so a build of the same graph, or of one of its views, judged then could
//! pass the share by the copy's size. A build's arm notes first and gives
//! back after; the restriction now does too.
//!
//! This binary holds the one test: the builds in flight are the process's.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use engram_cypher::Value;
use engram_graph::{BuildsInFlight, Graph, builds_in_flight};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const RESTRICTED: &str = "graph.range index served from disk, restricted to the label";

/// 2,000 `Big` nodes, every one `pending`, and 600 `Small` ones, a third of
/// them `pending`; the store sealed, so the index persisted next covers it.
fn corpus() -> (Store, usize, Realm, Namespace) {
    let (realm, ns) = (Realm(1), Namespace(1));
    let g = Graph::new(Store::new(), realm, ns);
    for i in 0..2_000i64 {
        let mut m = BTreeMap::new();
        m.insert("n".to_string(), Value::Int(i));
        m.insert("status".to_string(), Value::Str("pending".to_string()));
        g.create_node(&["Big".into()], &m).expect("big");
    }
    let mut small_pending = 0;
    for i in 0..600i64 {
        let mut m = BTreeMap::new();
        m.insert("n".to_string(), Value::Int(i));
        let status = if i % 3 == 0 { "pending" } else { "done" };
        m.insert("status".to_string(), Value::Str(status.to_string()));
        g.create_node(&["Small".into()], &m).expect("small");
        if status == "pending" {
            small_pending += 1;
        }
    }
    g.shared_store().seal();
    (g.shared_store(), small_pending, realm, ns)
}

#[test]
fn a_restricted_copy_is_still_reserved_when_it_is_about_to_be_published() {
    let (store, small_pending, realm, ns) = corpus();
    let dir = std::env::temp_dir().join(format!("engram_restricted_copy_reserved-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let _ = store.into_paged(&dir, 1024 * 1024).expect("into_paged");
    let g = Graph::new(store.clone(), realm, ns);
    assert_eq!(g.persist_indexes(&dir, &["status"]).expect("persist"), 1);
    drop(g);
    drop(store);

    let (reopened, _cache) = Store::open_paged_dir(&dir, 8 * 1024).expect("open_paged_dir");
    let g = Graph::new(reopened, realm, ns);
    assert_eq!(builds_in_flight().builds, 0, "the premise: nothing builds before the seek");

    // The look's second seam is the one in the window: the store has handed
    // the persisted index over, the label's copy is made, and the slot has
    // not published it. The first seam's step arms it.
    let seen: Arc<Mutex<Option<BuildsInFlight>>> = Arc::new(Mutex::new(None));
    let at_the_window = Arc::clone(&seen);
    engram_graph::set_index_build_race_hook_for_test(Some(Box::new(move |_: &Graph| {
        engram_graph::set_index_build_race_hook_for_test(Some(Box::new(move |_: &Graph| {
            *at_the_window.lock().expect("lock") = Some(builds_in_flight());
        })));
    })));
    let pending = Value::Str("pending".to_string());
    let (ids, trace) = engram_observe::with_trace(|| {
        g.index_probe_eq_scoped("status", &pending, None, Some("Small"))
            .expect("probe")
            .expect("servable")
    });
    engram_graph::set_index_build_race_hook_for_test(None);
    assert_eq!(ids.len(), small_pending, "the label's pending nodes");
    assert_eq!(trace.counters().get(RESTRICTED).copied().unwrap_or(0), 1, "the premise: the copy was made");

    let seen = (*seen.lock().expect("lock")).expect("the look reached the window between the copy and its publish");
    assert_eq!(seen.builds, 1, "in the window the copy's reservation was not held: {seen:?}");
    // The copy's peak: its rows at an entry twice and its body, at the least.
    assert!(seen.bytes >= 600 * 100, "the reservation held in the window is not the copy's: {seen:?}");
    // Published and noted, the reservation is given back.
    let after = builds_in_flight();
    assert_eq!((after.builds, after.bytes), (0, 0), "the reservation was not given back: {after:?}");

    let _ = std::fs::remove_dir_all(&dir);
}
