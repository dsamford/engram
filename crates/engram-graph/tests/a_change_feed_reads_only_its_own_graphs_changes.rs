#![allow(clippy::disallowed_methods)]
//! A change feed's cost follows its own graph (the rev 275 review's minors 16
//! and 17). A query walked every entry of the shared commit log after its
//! position, so its latency followed every other tenant's commits; and each
//! forward chunk holding a new key sent a scan from the start down to the
//! log's earliest entry, so its work grew with its window times the log
//! below it. The feed now reads its own entries alone, and the log below its
//! start once.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{ChangeEvent, Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, q: &str) {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    run_query(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e}"));
}

fn counter(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

const AFTER: &str = "graph.cdc log entries read after the position";
/// Counted inside the log's own range read: the work, not the answer.
const VISITED: &str = "log.entries visited for one tenant's range";
const BEFORE: &str = "graph.cdc log entries read before the position";

/// A query of one graph, traced: its events, and the log entries it read.
fn traced(g: &Graph, from: &str) -> (Vec<ChangeEvent>, u64, u64) {
    let (events, _, after, before) = traced_all(g, from);
    (events, after, before)
}

/// [`traced`], with the entries the log visited for it.
fn traced_all(g: &Graph, from: &str) -> (Vec<ChangeEvent>, u64, u64, u64) {
    let (events, t) = engram_observe::with_trace(|| g.cdc_query(from, &[], false, 100_000).expect("query"));
    let c = t.counters();
    (events, counter(c, VISITED), counter(c, AFTER), counter(c, BEFORE))
}

fn before_image(e: &ChangeEvent) -> Value {
    match &e.metadata {
        Value::Map(m) => m["beforeImage"].clone(),
        other => panic!("{other:?}"),
    }
}

/// Realm 7's feed, with realm 8 committing `noise` nodes between each of
/// realm 7's writes.
fn feed_beside(noise: usize) -> (Vec<Value>, u64, u64) {
    let store = Store::new();
    let mine = Graph::new(store.clone(), Realm(7), Namespace(1));
    let theirs = Graph::new(store.clone(), Realm(8), Namespace(1));
    for i in 0..20 {
        run(&mine, &format!("CREATE (:P {{i: {i}}})"));
    }
    let from = mine.cdc_current().expect("current");
    for i in 0..5 {
        if noise > 0 {
            run(&theirs, &format!("UNWIND range(1, {noise}) AS x CREATE (:Other {{x: x}})"));
        }
        run(&mine, &format!("MATCH (p:P {{i: {i}}}) SET p.seen = true"));
    }
    let (events, visited, after, before) = traced_all(&mine, &from);
    (events.into_iter().map(|e| e.event).collect(), visited, after + before)
}

#[test]
fn a_feeds_work_does_not_follow_another_tenants_commits() {
    let (quiet, visited_q, read_q) = feed_beside(0);
    let (busy, visited_b, read_b) = feed_beside(5_000);
    assert_eq!(quiet.len(), 5);
    assert_eq!(busy, quiet, "the same changes, however busy the other tenant");
    assert_eq!(read_b, read_q, "the entries the feed read followed another tenant's 25,000 commits");
    // The log's own count of what it visited: a range read that filtered the
    // whole shared log would return the same entries and visit 25,000 more.
    assert_eq!(visited_b, visited_q, "the entries the log visited followed another tenant's commits");
    assert!(visited_q > 0 && read_q > 0, "the counters were read: {visited_q} {read_q}");
}

#[test]
fn the_log_below_a_queries_start_is_read_once() {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(7), Namespace(1));
    for i in 0..200 {
        run(&g, &format!("CREATE (:Old {{i: {i}}})"));
    }
    let from = g.cdc_current().expect("current");
    let below = store.log_len();
    // Four chunks and more of keys first written after the start: each is a
    // key the log below the start never wrote, and was once sought down to
    // its earliest entry, chunk after chunk.
    for c in 0..4 {
        run(&g, &format!("UNWIND range(1, 4500) AS x CREATE (:New {{c: {c}, x: x}})"));
    }
    run(&g, "MATCH (o:Old {i: 3}) SET o.touched = true");
    let (events, after, before) = traced(&g, &from);
    assert_eq!(events.len(), 4 * 4500 + 1);
    assert!(after > 4 * 4_096, "the window spans chunks: {after}");
    assert!(before <= below, "the log below the start ({below} entries) was read more than once: {before}");
    // And exactly: a log never released, read whole.
    assert!(events.iter().all(|e| before_image(e) == Value::Str("log".into())));
    let last = events.last().expect("the update");
    match &last.event {
        Value::Map(m) => {
            assert_eq!(m["operation"], Value::Str("u".into()));
            assert_eq!(m["changed"], Value::List(vec![Value::Str("touched".into())].into()));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_before_image_past_the_window_is_the_stores_and_still_right() {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(7), Namespace(1));
    run(&g, "CREATE (:Far {name: 'far', n: 1})");
    run(&g, &format!("UNWIND range(1, {}) AS x CREATE (:Fill {{x: x}})", engram_graph::CDC_PRIOR_SCAN + 1_000));
    let from = g.cdc_current().expect("current");
    run(&g, "MATCH (f:Far) SET f.n = 2");
    run(&g, "CREATE (:Near {name: 'near'})");
    let (events, _, before) = traced(&g, &from);
    assert!(before as usize <= engram_graph::CDC_PRIOR_SCAN, "the look back is bounded: {before}");
    assert_eq!(events.len(), 2);
    let ops: Vec<(Value, Value, Value)> = events
        .iter()
        .map(|e| match &e.event {
            Value::Map(m) => (m["operation"].clone(), m["changed"].clone(), before_image(e)),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        ops,
        vec![
            (Value::Str("u".into()), Value::List(vec![Value::Str("n".into())].into()), Value::Str("store".into())),
            (
                Value::Str("c".into()),
                Value::List(vec![Value::Str("name".into())].into()),
                Value::Str("store".into())
            ),
        ],
        "an update past the window still names what changed; its before-image says where it came from"
    );
}

/// The feed reports only what its store has published (the review of #28): a
/// commit whose records are in the log and not yet visible — one in flight, or
/// one a failed log write stopped — is no change. A point-in-time view's store
/// is frozen at its point and shares the log, so its feed stops there.
#[test]
fn a_feed_reports_nothing_its_store_has_not_published() {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    run(&g, "CREATE (:P {i: 1})");
    let from = g.cdc_current().expect("current");
    run(&g, "CREATE (:P {i: 2})");
    let point = g.commit_point();
    run(&g, "CREATE (:P {i: 3})");
    assert_eq!(g.cdc_query(&from, &[], false, 100).expect("live").len(), 2);
    let view = g.view_at_point(point).expect("view");
    let seen = view.cdc_query(&from, &[], false, 100).expect("view");
    assert_eq!(seen.len(), 1, "the view's feed reported a commit after its point");
}
