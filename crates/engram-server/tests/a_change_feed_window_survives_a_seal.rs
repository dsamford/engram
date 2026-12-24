//! `--cdc-retain N` — the change feed's resume window (the remediation plan's
//! A5 retention).
//!
//! The server releases the in-memory commit log at a seal once its history is
//! durable elsewhere, and the change feed reads that log: before this, every
//! seal moved `db.cdc.earliest()` to the head, so a consumer that paused across
//! one could not resume at all. With `--cdc-retain N` the release stops `N`
//! entries short of the head.
//!
//! What is held: the release point is the head less the window (never below
//! zero); after a release the feed's earliest position is the first change
//! still held, a consumer resuming inside the window sees each later change
//! once, one resuming before it is refused by name, and the feed carries on
//! from the head.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_server::log_release_point;
use engram_store::Store;

fn run(g: &Graph, src: &str) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"));
}

#[test]
fn the_release_point_stops_the_window_short_of_the_head() {
    assert_eq!(log_release_point(1_000, 0), 1_000, "0 releases everything durable");
    assert_eq!(log_release_point(1_000, 250), 750);
    assert_eq!(log_release_point(100, 250), 0, "a window wider than the log keeps it all");
}

#[test]
fn a_consumer_resumes_inside_the_window_after_a_release() {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let start = g.cdc_current().expect("current");
    for i in 0..40 {
        run(&g, &format!("CREATE (:Item {{i: {i}}})"));
    }
    // A consumer's position partway through: after the 28th of 40 changes.
    let all = g.cdc_query(&start, &[], false, 1_000).expect("the whole feed");
    assert_eq!(all.len(), 40);
    let mid = all[27].id.clone();
    let at_mid = g.cdc_query(&mid, &[], false, 1_000).expect("query before the release");
    assert_eq!(at_mid.len(), 12);
    // A seal releases all but the last 30 entries.
    let upto = log_release_point(store.log_len(), 30);
    store.truncate_log_below(upto);
    // The earliest position is just before the first change still held: the
    // feed from it is the tail of the whole one (a create is more than one
    // record, so the window of 30 records holds fewer changes).
    let held = g.cdc_query(&g.cdc_earliest().expect("earliest"), &[], false, 1_000).expect("held");
    assert!(!held.is_empty() && held.len() < all.len(), "{}", held.len());
    // The same changes — only where a before-image comes from moves: the
    // log released the earlier versions, so the store answers (`'store'`).
    let same = |v: &[engram_graph::ChangeEvent]| {
        v.iter().map(|e| (e.id.clone(), e.tx_id.clone(), e.seq, e.event.clone())).collect::<Vec<_>>()
    };
    assert_eq!(same(&held), same(&all[all.len() - held.len()..]), "the window is a suffix of the feed");
    assert!(held.len() >= 12, "the consumer's position is inside the window");
    // Inside the window: the same changes as before the release, each once.
    let after = g.cdc_query(&mid, &[], false, 1_000).expect("query inside the window");
    let ids = |v: &[engram_graph::ChangeEvent]| v.iter().map(|e| e.id.clone()).collect::<Vec<_>>();
    assert_eq!(ids(&after), ids(&at_mid));
    assert!(!after.is_empty());
    // Before the window: refused, by name.
    let e = g
        .cdc_query(&start, &[], false, 1_000)
        .expect_err("before the window")
        .to_string();
    assert!(e.contains("before the earliest change still held"), "{e}");
    // The feed carries on from the head.
    let head = g.cdc_current().expect("current");
    run(&g, "CREATE (:Item {i: 99})");
    let next = g.cdc_query(&head, &[], false, 1_000).expect("query from the head");
    assert_eq!(next.len(), 1);
    let Value::Map(ev) = &next[0].event else { panic!("{:?}", next[0].event) };
    assert_eq!(ev.get("operation"), Some(&Value::Str("c".into())));
}
