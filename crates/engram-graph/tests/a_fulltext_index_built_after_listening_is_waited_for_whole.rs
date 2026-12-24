#![allow(clippy::disallowed_methods)]
//! A fulltext index built after the server listens (ledger L-2664).
//!
//! A start's warm built every declared fulltext index before the server
//! answered, one after another on its own thread. The warm leaves them now,
//! and the working set's thread builds them once the server serves
//! (`Graph::warm_fulltext_after_listening`), each as a query builds one,
//! under its slot's single flight. Held here, on the graph:
//!
//! - a write during the build, to a member's text, a member deleted, a member
//!   joining, is in the index it keeps: the build reads its rows at its stamp
//!   and the covered properties' and labels' logs, made before the stamp,
//!   name what followed, which the next reader catches up over; the hits are
//!   a fresh build's;
//! - a query of the index in its build waits for that build and is answered
//!   from the whole index, building nothing beside it;
//! - a query stopped while it waits is answered as stopped, by its stop, and
//!   reads nothing by a scan;
//! - the term cache, full, keeps the slot of a build in flight, so a query
//!   of that index waits for it rather than building it beside it;
//! - an index the build after listening does not build is counted by why.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, RunError, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The search, its hits by `k`.
const QUERY: &str = "CALL db.index.fulltext.queryNodes($index, $q) YIELD node, score \
                     RETURN node.k AS k, score ORDER BY k";

/// Long enough for a query on another thread to reach the build's single
/// flight and wait there.
const TO_REACH_THE_WAIT: Duration = Duration::from_millis(500);

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("`{src}`: {e:?}"));
}

fn params(index: &str, q: &str) -> BTreeMap<String, Value> {
    let mut p = BTreeMap::new();
    p.insert("index".to_string(), Value::Str(index.into()));
    p.insert("q".to_string(), Value::Str(q.into()));
    p
}

/// The hits of `q` in `index`.
fn hits(g: &Graph, index: &str, q: &str) -> Vec<Vec<Value>> {
    run_query(g, &parse_statement(QUERY).expect("parses"), params(index, q)).expect("the search").rows
}

/// A search as a statement, `flag` its stop: what it answered, its error
/// by its debug form, and what it counted on its thread.
type Searched = (Result<Vec<Vec<Value>>, String>, BTreeMap<String, u64>);

/// How a statement's error reads where it was stopped.
const STOPPED: &str = "Cancelled";

fn searched(g: &Graph, index: &str, q: &str, flag: Option<Arc<AtomicBool>>) -> Searched {
    let stmt = parse_any(QUERY).expect("parses");
    let (answer, counted) = engram_observe::with_counters(|| {
        engram_graph::with_cancel(flag, || run_stmt(g, &stmt, params(index, q)).map(|r| r.rows))
    });
    (answer.map_err(|e: RunError| format!("{e:?}")), counted)
}

/// Twenty `:Doc`s and thirty `:Note`s, each with a `k` and a text, and a
/// fulltext index over each label's texts; no index built yet. The build
/// after listening takes the index of the fewest members first: `docs`.
fn world() -> (Store, Arc<Graph>) {
    let store = Store::new();
    let g = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
    ddl(&g, "CREATE FULLTEXT INDEX docs FOR (d:Doc) ON EACH [d.text]");
    ddl(&g, "CREATE FULLTEXT INDEX notes FOR (n:Note) ON EACH [n.text]");
    ddl(&g, "UNWIND range(1, 20) AS k CREATE (:Doc {k: k, text: 'lantern ' + toString(k)})");
    ddl(&g, "UNWIND range(1, 30) AS k CREATE (:Note {k: k, text: 'lantern note ' + toString(k)})");
    assert!(g.fulltext_index_stats("docs").is_none(), "the premise: no query has built the index");
    (store, g)
}

/// A query on its own thread, asked from inside the build; joined after it.
type Asked = Arc<Mutex<Option<JoinHandle<Searched>>>>;

/// A WRITE DURING THE BUILD IS IN THE INDEX IT KEEPS. A member's text
/// written before the build began; then, once the build has read its
/// label's members and before it reads a document, a member's text written,
/// a member deleted, a member's text emptied of the term, and a member
/// joining. The hits of each term are a fresh build's over the same store.
#[test]
fn a_write_during_the_build_is_in_the_index_it_keeps() {
    let (store, g) = world();
    ddl(&g, "MATCH (d:Doc {k: 1}) SET d.text = 'zebra before'");
    let writer = Arc::clone(&g);
    engram_graph::set_build_members_read_hook_for_test(Some(Box::new(move |_: &Graph| {
        std::thread::scope(|s| {
            s.spawn(|| {
                ddl(&writer, "MATCH (d:Doc {k: 2}) SET d.text = 'zebra during'");
                ddl(&writer, "MATCH (d:Doc {k: 3}) DETACH DELETE d");
                ddl(&writer, "MATCH (d:Doc {k: 4}) SET d.text = 'quiet'");
                ddl(&writer, "CREATE (:Doc {k: 100, text: 'zebra joined'})");
            })
            .join()
            .expect("the writer");
        });
    })));
    let done = g.warm_fulltext_after_listening();
    engram_graph::set_build_members_read_hook_for_test(None);
    assert_eq!((done.built, done.declared), (2, 2), "the builds after listening: {done:?}");
    let fresh = Graph::new(store, Realm(1), Namespace(1));
    for q in ["zebra", "lantern", "quiet"] {
        assert_eq!(hits(&g, "docs", q), hits(&fresh, "docs", q), "`{q}`: the index kept is not a fresh build's");
    }
    let ks = |rows: Vec<Vec<Value>>| rows.into_iter().map(|r| r[0].clone()).collect::<Vec<_>>();
    assert_eq!(
        ks(hits(&g, "docs", "zebra")),
        vec![Value::Int(1), Value::Int(2), Value::Int(100)],
        "the writes before and during the build are not each in the index once"
    );
    assert!(
        !ks(hits(&g, "docs", "lantern")).iter().any(|k| *k == Value::Int(3) || *k == Value::Int(4)),
        "a member deleted, or whose text was written, during the build is still found by its old text"
    );
}

/// A QUERY OF THE INDEX IN ITS BUILD WAITS FOR IT, AND BUILDS NOTHING BESIDE
/// IT. Asked on its own thread once the build has read its label's members,
/// it reaches the slot's single flight while the build holds it, and is
/// answered from the whole index once it is published.
#[test]
fn a_query_during_the_build_waits_for_it_and_builds_nothing_beside_it() {
    let (store, g) = world();
    let asked: Asked = Arc::default();
    let (reader, handed) = (Arc::clone(&g), Arc::clone(&asked));
    engram_graph::set_build_members_read_hook_for_test(Some(Box::new(move |_: &Graph| {
        *handed.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(std::thread::spawn(move || searched(&reader, "docs", "lantern", None)));
        std::thread::sleep(TO_REACH_THE_WAIT);
    })));
    let done = g.warm_fulltext_after_listening();
    engram_graph::set_build_members_read_hook_for_test(None);
    let (answer, counted) = asked
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .expect("the query was asked")
        .join()
        .expect("the query's thread");
    let answer = answer.unwrap_or_else(|e| panic!("the query during the build was answered {e:?}: {counted:?}"));
    assert!(done.built >= 1, "the premise: the build after listening built the index: {done:?}");
    assert_eq!(
        counted.get("graph.term index built").copied().unwrap_or(0),
        0,
        "the query built the index beside the build in flight: {counted:?}"
    );
    assert_eq!(
        counted.get("graph.fulltext fell back to a scan").copied().unwrap_or(0),
        0,
        "the query was answered by a scan, not from the index: {counted:?}"
    );
    let fresh = Graph::new(store, Realm(1), Namespace(1));
    assert_eq!(answer, hits(&fresh, "docs", "lantern"), "the query during the build answered from part of the index");
}

/// A QUERY STOPPED WHILE IT WAITS FOR THE BUILD IS ANSWERED AS STOPPED. Its
/// stop, its time limit among them, is read each time the build wakes its
/// waiters, every 1,024 documents and at its end; stopped, it is answered as
/// stopped and reads nothing by a scan. The build goes on and publishes.
#[test]
fn a_query_stopped_while_it_waits_for_the_build_is_answered_as_stopped() {
    let (_store, g) = world();
    let flag = Arc::new(AtomicBool::new(false));
    let asked: Asked = Arc::default();
    let (reader, handed, stop) = (Arc::clone(&g), Arc::clone(&asked), Arc::clone(&flag));
    engram_graph::set_build_members_read_hook_for_test(Some(Box::new(move |_: &Graph| {
        let its = Arc::clone(&stop);
        *handed.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(std::thread::spawn(move || searched(&reader, "docs", "lantern", Some(its))));
        std::thread::sleep(TO_REACH_THE_WAIT);
        stop.store(true, Ordering::SeqCst);
    })));
    let done = g.warm_fulltext_after_listening();
    engram_graph::set_build_members_read_hook_for_test(None);
    let (answer, counted) = asked
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .expect("the query was asked")
        .join()
        .expect("the query's thread");
    assert_eq!(
        answer,
        Err(STOPPED.to_string()),
        "a query stopped while it waited for the build was answered otherwise than as stopped: {counted:?}"
    );
    assert_eq!(
        counted.get("graph.fulltext fell back to a scan").copied().unwrap_or(0),
        0,
        "a query stopped while it waited read its label by a scan: {counted:?}"
    );
    assert!(done.built >= 1, "the build did not go on past the stopped query: {done:?}");
    assert!(g.fulltext_index_stats("docs").is_some(), "the build stopped with the query that waited for it");
}

/// THE TERM CACHE, FULL, KEEPS THE SLOT OF A BUILD IN FLIGHT. With room for
/// one index, a query of another while the first is in its build makes room
/// for its own: the slot of the build in flight is kept, so a query of the
/// first then waits for that build, and builds nothing beside it.
#[test]
fn a_full_term_cache_keeps_the_slot_of_a_build_in_flight() {
    let (_store, g) = world();
    g.set_term_cache_max(1);
    let asked: Asked = Arc::default();
    let (reader, handed) = (Arc::clone(&g), Arc::clone(&asked));
    engram_graph::set_build_members_read_hook_for_test(Some(Box::new(move |_: &Graph| {
        // The other index, built whole by a query on its own thread, while
        // the first is in its build.
        let other = Arc::clone(&reader);
        let (built_other, _) = std::thread::spawn(move || searched(&other, "notes", "lantern", None))
            .join()
            .expect("the other query's thread");
        built_other.expect("the other index's query");
        *handed.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(std::thread::spawn(move || searched(&reader, "docs", "lantern", None)));
        std::thread::sleep(TO_REACH_THE_WAIT);
    })));
    // The build after listening builds as many as the cache holds: one, the
    // index of the fewest members first.
    let done = g.warm_fulltext_after_listening();
    engram_graph::set_build_members_read_hook_for_test(None);
    let (answer, counted) = asked
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .expect("the query was asked")
        .join()
        .expect("the query's thread");
    assert!(answer.is_ok(), "the query of the index in its build failed: {answer:?}");
    assert_eq!(done.built, 1, "the build after listening built more than the cache holds: {done:?}");
    assert_eq!(
        counted.get("graph.term index built").copied().unwrap_or(0),
        0,
        "the cache let go of the slot of the build in flight, and the query built the index beside it: {counted:?}"
    );
}

/// AN INDEX NOT BUILT IS COUNTED BY WHY. Beside the two, one over a property
/// no document has ever carried, which no build can cover and the scan
/// answers: the line says two of three were built, and the third is over a
/// property never written. With a term cache of one, the rest past the first
/// are past its bound.
#[test]
fn an_index_the_build_after_listening_leaves_is_counted_by_why() {
    let (_store, g) = world();
    ddl(&g, "CREATE FULLTEXT INDEX ghosts FOR (d:Doc) ON EACH [d.never]");
    let done = g.warm_fulltext_after_listening();
    assert_eq!((done.built, done.declared), (2, 3), "the builds after listening: {done}");
    assert_eq!(done.not_built[engram_graph::FulltextWarm::UNWRITTEN], 1, "{done}");
    assert_eq!(
        done.to_string(),
        "2 of 3 built; not built: 1 over a property never written",
        "the line does not name the index not built and why"
    );
    let (_store, g) = world();
    g.set_term_cache_max(1);
    let done = g.warm_fulltext_after_listening();
    assert_eq!(
        done.to_string(),
        "1 of 2 built; not built: 1 past the term cache's bound",
        "the line does not name the index past the cache's bound"
    );
}
