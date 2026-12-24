#![allow(clippy::disallowed_methods)]
//! The count store's rebuild reads the store a window at a time and ends at
//! its statement's stop, and a label's statistics read the label's id span,
//! not the node partition (ledger L-2087).
//!
//! The first count after a graph is opened over data it did not write —
//! reached by almost every statement's plan — rebuilt the count store by
//! gathering every membership row's and every outgoing adjacency row's body
//! into one vector before it counted them, and read on to the end past its
//! statement's stop. A property's statistics for a label read the property's
//! column over every node of the partition and kept the label's members: a
//! small label of a property every node carries read millions of rows to
//! sketch a few.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::atomic::{AtomicBool, AtomicU64};

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, RunError, run_query, with_cancel};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// A directory removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let p = std::env::temp_dir().join(format!("engram-count-store-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("a scratch directory");
        Scratch(p)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn ok(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run_query(g, &parse_statement(q).expect("parses"), BTreeMap::new())
        .unwrap_or_else(|e| panic!("{q}: {e}"))
        .rows
}

/// THE COUNT STORE'S REBUILD ENDS AT ITS STATEMENT'S STOP. A graph opened
/// over a paged store of twenty thousand nodes and their relationships keeps
/// no count of them; the first count rebuilds the count store. Its statement
/// stopped at the rebuild's first window edge, the rebuild reads no window
/// past the one its next look falls in, keeps nothing, and the statement is
/// answered as stopped; not stopped, the count is right.
#[test]
fn the_count_stores_rebuild_ends_at_its_statements_stop() {
    let dir = Scratch::new("stop");
    let store = Store::new();
    let first = Graph::new(store.clone(), Realm(1), Namespace(1));
    ok(&first, "UNWIND range(1, 20000) AS i CREATE (:A {i: i})-[:R]->(:B {i: i})");
    let _cache = store.into_paged(&dir.0, 1 << 20).expect("the store paged");
    // Versions in the tail, as a server's once it takes writes: the walks
    // are read a window at a time.
    ok(&first, "CREATE (:C {i: 0})");
    drop(first);
    assert!(store.tail_versions() > 0, "the premise: the tail holds versions");
    store.set_span_window_blocks(8);
    // A graph opened over the store: no count of its nodes kept.
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let flag = Arc::new(AtomicBool::new(false));
    let edges = Arc::new(AtomicU64::new(0));
    let (f, e) = (Arc::clone(&flag), Arc::clone(&edges));
    store.set_span_window_hook(Some(Arc::new(move || {
        if e.fetch_add(1, SeqCst) == 0 {
            f.store(true, SeqCst);
        }
    })));
    let stopped = with_cancel(Some(Arc::clone(&flag)), || {
        run_query(&g, &parse_statement("MATCH (n:A) RETURN count(n) AS n").expect("parses"), BTreeMap::new())
    });
    store.set_span_window_hook(None);
    let crossed = edges.load(SeqCst);
    assert!(flag.load(SeqCst), "the premise: the statement was stopped while the count store was rebuilt");
    assert!(
        crossed <= 2,
        "the count store's rebuild read {crossed} window edge(s) past its statement's stop: it read the store to its \
         end"
    );
    assert!(
        matches!(stopped, Err(RunError::Cancelled)),
        "a statement whose count store's rebuild was cut short by its stop was answered: {stopped:?}"
    );
    // Not stopped, the rebuild counts the store, and keeps what it counted.
    assert_eq!(ok(&g, "MATCH (n:A) RETURN count(n) AS n"), vec![vec![Value::Int(20_000)]]);
    assert_eq!(ok(&g, "MATCH ()-[r:R]->() RETURN count(r) AS n"), vec![vec![Value::Int(20_000)]]);
}

/// A SMALL LABEL'S STATISTICS READ NO MORE ROWS THAN THE LABEL'S SPAN. Ten
/// thousand nodes of one label carry an `id`, and twenty of another, made
/// after them; the twenty's statistics of `id` read the column over their
/// own id span — some twenty rows — where they read every node's.
#[test]
fn a_small_labels_statistics_read_no_more_rows_than_the_labels_span() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ok(&g, "UNWIND range(1, 10000) AS i CREATE (:Big {id: i})");
    ok(&g, "UNWIND range(1, 20) AS i CREATE (:Small {id: i * 7})");
    let (stats, trace) = engram_observe::with_trace(|| g.property_stats("Small", "id"));
    let stats = stats.expect("the statistics").expect("a sketch of Small.id");
    assert!((stats.null_fraction() - 0.0).abs() < 1e-9, "every Small carries an id");
    let read = trace.counters().get("graph.property statistics rows read").copied().unwrap_or(0);
    assert!(
        read <= 40,
        "a label of 20 nodes read {read} rows of the property's column to sketch it: the whole partition, not its \
         span"
    );
    assert!(read >= 20, "the premise: the label's rows were read, {read}");
}

/// A SCATTERED SMALL LABEL'S STATISTICS READ ABOUT ITS MEMBERS, NOT THE
/// PARTITION (the review of L-2087). A label given to nodes made over time
/// on a live graph has members spread across the whole id space: its id span
/// is nearly the partition, and the read over the span read nearly every
/// node's value to sketch twenty. Past four rows a member, the values are
/// gathered by member, in id order, and the sketch is the one the span's
/// read gives.
#[test]
fn a_scattered_small_labels_statistics_read_about_its_members_not_the_partition() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    // Ten thousand nodes carry an id; every five hundredth is also `:Few`.
    ok(&g, "UNWIND range(1, 10000) AS i CREATE (n:Big {id: i, tag: 'b'})");
    ok(&g, "MATCH (n:Big) WHERE n.id % 500 = 0 SET n:Few");
    let (stats, trace) = engram_observe::with_trace(|| g.property_stats("Few", "id"));
    let stats = stats.expect("the statistics").expect("a sketch of Few.id");
    assert_eq!((stats.rows, stats.non_null), (20, 20), "every one of the twenty carries an id");
    assert!((stats.distinct - 20.0).abs() < 2.0, "twenty distinct ids, estimated {}", stats.distinct);
    let read = trace.counters().get("graph.property statistics rows read").copied().unwrap_or(0);
    assert!(
        read <= 80,
        "a label of 20 nodes spread across 10,000 read {read} rows of the property's column to sketch it: its span \
         is nearly the partition"
    );
    assert!(read >= 20, "the premise: the label's rows were read, {read}");
    // The same sketch, built over a label whose span is its own.
    ok(&g, "UNWIND range(1, 20) AS i CREATE (:Near {id: i * 500})");
    let near = g.property_stats("Near", "id").expect("the statistics").expect("a sketch of Near.id");
    assert_eq!(
        (stats.most_common.clone(), stats.histogram.clone()),
        (near.most_common.clone(), near.histogram.clone()),
        "the gathered sketch is not the one a read over the span gives for the same values"
    );
}

/// The bytes of each node's body in [`the_count_stores_rebuild_holds_a_window_of_large_records`].
const BODY: usize = 2_000;

/// THE COUNT STORE'S REBUILD OVER LARGE RECORDS HOLDS A WINDOW (ledger
/// L-2087). The rebuild gathered every membership row's and every outgoing
/// adjacency row's body into one vector, and its count of the nodes held
/// every node record of the partition: over twenty thousand nodes of two
/// kilobytes, forty megabytes for a count. It gathers no body (the review of
/// L-2087: the store's windows alone could not tell a rebuild that gathered
/// the bodies from one that counts them, as the gather walks the same
/// windows); what its walks hold at once is the rows of one window, whatever
/// the partition holds; and the counts are right.
#[test]
fn the_count_stores_rebuild_holds_a_window_of_large_records() {
    let dir = Scratch::new("large");
    let store = Store::new();
    let first = Graph::new(store.clone(), Realm(1), Namespace(1));
    let mut params = BTreeMap::new();
    params.insert("b".to_string(), Value::Str("x".repeat(BODY)));
    run_query(
        &first,
        &parse_statement("UNWIND range(1, 20000) AS i CREATE (:A {i: i, b: $b})-[:R]->(:B {i: i})").expect("parses"),
        params,
    )
    .expect("the nodes");
    let _cache = store.into_paged(&dir.0, 1 << 20).expect("the store paged");
    ok(&first, "CREATE (:C {i: 0})");
    drop(first);
    assert!(store.tail_versions() > 0, "the premise: the tail holds versions");
    store.set_span_window_blocks(4);
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let _ = engram_store::take_span_window_rows_peak();
    let (counted, trace) = engram_observe::with_trace(|| ok(&g, "MATCH (n:A) RETURN count(n) AS n"));
    assert_eq!(counted, vec![vec![Value::Int(20_000)]]);
    assert_eq!(trace.counters().get("graph.stats rebuilt").copied().unwrap_or(0), 1, "the premise: the count rebuilt");
    let gathered = trace.counters().get("store.bodies gathered whole from a span").copied().unwrap_or(0);
    assert_eq!(
        gathered, 0,
        "the count store's rebuild gathered {gathered} membership and adjacency row bodies into memory at once, \
         where it counts them as they pass"
    );
    let peak = engram_store::take_span_window_rows_peak();
    assert!(peak > 0, "the premise: the rebuild's walks read the paged segment a window at a time");
    assert!(
        peak <= 5_000,
        "the count store's rebuild over 40,001 nodes, half of them {BODY} bytes, held {peak} rows at once: more than \
         a window's"
    );
    assert_eq!(ok(&g, "MATCH ()-[r:R]->() RETURN count(r) AS n"), vec![vec![Value::Int(20_000)]]);
}
