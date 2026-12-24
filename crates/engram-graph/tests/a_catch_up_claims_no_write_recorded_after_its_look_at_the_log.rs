//! A derived index's catch-up is stamped with what its looks at the change
//! logs saw, never with more (ledger L-1520).
//!
//! A catch-up takes each log's delta under that log's lock and publishes at a
//! stamp below every writer still in flight (`Graph::fenced`), so a writer
//! whose rows are visible and whose entry is not yet recorded is caught up by
//! the next reader. The fence holds only when it is read in the same section
//! as the entries. The term, trigram, vector, relationship-vector and sparse
//! catch-ups read it after releasing the lock: a writer committed below the
//! log's epoch that recorded and left the fence in between was in no delta
//! and below the stamp, so the snapshot was judged current without its
//! change for good. A catch-up over several logs also took the newest epoch
//! of all its looks, so a write recorded to an earlier log after its look,
//! below a later log's epoch, was claimed too.
//!
//! The windows are stood deterministically: the commit-record hook holds a
//! writer between its rows becoming visible and its record, and the
//! catch-up section hook runs a step after the catch-up's first look.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use engram_cypher::{SparseValue, Value, parse_any};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// How long a step waits for the other side. Each takes milliseconds.
const PAUSE: Duration = Duration::from_secs(20);

/// Run `src` as one transaction and commit it.
fn txn(g: &Graph, src: &str) {
    let q = engram_cypher::parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let open = g.open_txn();
    let (open, answered) = g.with_txn(open, || run_query(g, &q, BTreeMap::new()));
    answered.unwrap_or_else(|e| panic!("run `{src}`: {e}"));
    g.commit_owned(open).expect("commit");
}

fn rows(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn ddl(g: &Graph, src: &str) {
    rows(g, src, BTreeMap::new());
}

/// Stand writer `w` in the window: committed, its rows visible and its entry
/// not yet recorded, while `w2` commits and records above it; then let `w`
/// record and leave the fence after the catch-up `read` runs has taken its
/// first look at the log, and before it stamps what it publishes.
fn stand_a_writer_after_the_look(g: &Arc<Graph>, w: &str, w2: &str, read: &dyn Fn(&Graph)) {
    let (paused, wait_paused) = mpsc::channel::<()>();
    let (go, wait_go) = mpsc::channel::<()>();
    let wait_go = Mutex::new(wait_go);
    g.set_commit_record_hook_for_test(Some(Arc::new(move |_: &Graph| {
        let _ = paused.send(());
        let _ = wait_go.lock().expect("the receiver").recv_timeout(PAUSE);
    })));
    let (recorded, wait_recorded) = mpsc::channel::<()>();
    let writer = {
        let (g, w) = (Arc::clone(g), w.to_string());
        std::thread::spawn(move || {
            txn(&g, &w);
            let _ = recorded.send(());
        })
    };
    wait_paused.recv_timeout(PAUSE).expect("the writer reached its record");
    txn(g, w2);
    let ran = Arc::new(AtomicBool::new(false));
    let (ran_in, go_in) = (Arc::clone(&ran), go.clone());
    let wait_recorded = Mutex::new(wait_recorded);
    g.set_catch_up_section_hook_for_test(Some(Arc::new(move |_: &Graph| {
        let _ = go_in.send(());
        let done = wait_recorded.lock().expect("the receiver").recv_timeout(PAUSE).is_ok();
        ran_in.store(done, Ordering::Relaxed);
    })));
    read(g);
    g.set_catch_up_section_hook_for_test(None);
    // Whatever the read did, the writer is let go.
    let _ = go.send(());
    writer.join().expect("the writer");
    assert!(ran.load(Ordering::Relaxed), "the fixture: the read ran no catch-up, or the writer did not record in it");
}

/// Commit `stale`, so the next read catches the index up; then commit `w`
/// and `later` after that catch-up, run by `read`, has taken its first look
/// — `w` to the log that look read, `later` to one it looks at after — each
/// on a thread of its own and to the end of its commit.
fn commit_between_the_looks(g: &Arc<Graph>, stale: &str, w: &str, later: &str, read: &dyn Fn(&Graph)) {
    txn(g, stale);
    let ran = Arc::new(AtomicBool::new(false));
    let ran_in = Arc::clone(&ran);
    let (w, later) = (w.to_string(), later.to_string());
    g.set_catch_up_section_hook_for_test(Some(Arc::new(move |g: &Graph| {
        std::thread::scope(|s| {
            s.spawn(|| {
                txn(g, &w);
                txn(g, &later);
            })
            .join()
            .expect("the writers");
        });
        ran_in.store(true, Ordering::Relaxed);
    })));
    read(g);
    g.set_catch_up_section_hook_for_test(None);
    assert!(ran.load(Ordering::Relaxed), "the fixture: the read ran no catch-up");
}

fn graph() -> Arc<Graph> {
    Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)))
}

fn count(g: &Graph, src: &str) -> i64 {
    match rows(g, src, BTreeMap::new()).first().and_then(|r| r.first()) {
        Some(Value::Int(n)) => *n,
        other => panic!("`{src}` counted {other:?}"),
    }
}

// ─── Trigram ────────────────────────────────────────────────────────────────

fn trigram_corpus() -> Arc<Graph> {
    let g = graph();
    for i in 0..600 {
        let props = BTreeMap::from([
            ("id".to_string(), Value::Int(i)),
            ("path".to_string(), Value::Str(format!("src/ordinary{i}.rs"))),
        ]);
        g.create_node(&["File".to_string()], &props).expect("a node");
    }
    ddl(&g, "CREATE TRIGRAM INDEX file_path FOR (f:File) ON (f.path)");
    assert_eq!(count(&g, "MATCH (f:File) WHERE f.path CONTAINS 'ordinary7.' RETURN count(f)"), 1, "the index is built");
    g
}

fn trigram_finds(g: &Graph, text: &str) -> i64 {
    count(g, &format!("MATCH (f:File) WHERE f.path CONTAINS '{text}' RETURN count(f)"))
}

#[test]
fn a_trigram_index_misses_no_write_recorded_between_its_catch_ups_look_and_its_stamp() {
    let g = trigram_corpus();
    stand_a_writer_after_the_look(
        &g,
        "MATCH (f:File {id: 7}) SET f.path = 'src/zqxwriter.rs'",
        "MATCH (f:File {id: 8}) SET f.path = 'src/zqxlater.rs'",
        &|g| {
            trigram_finds(g, "zqx");
        },
    );
    assert_eq!(trigram_finds(&g, "zqxlater"), 1, "the write above it");
    assert_eq!(
        trigram_finds(&g, "zqxwriter"),
        1,
        "the trigram index was judged current without a write recorded between its catch-up's look and its stamp"
    );
}

// ─── Term (fulltext) ────────────────────────────────────────────────────────

fn term_corpus() -> Arc<Graph> {
    let g = graph();
    for i in 0..50 {
        let props = BTreeMap::from([
            ("i".to_string(), Value::Int(i)),
            ("title".to_string(), Value::Str(format!("ordinary title {i}"))),
        ]);
        g.create_node(&["Doc".to_string()], &props).expect("a node");
    }
    ddl(&g, "CREATE FULLTEXT INDEX docs FOR (d:Doc) ON EACH [d.title]");
    assert_eq!(term_finds(&g, "ordinary"), 50, "the index is built");
    g
}

fn term_finds(g: &Graph, word: &str) -> i64 {
    count(
        g,
        &format!("CALL db.index.fulltext.queryNodes('docs', '{word}') YIELD node RETURN count(node)"),
    )
}

#[test]
fn a_term_index_misses_no_write_recorded_between_its_catch_ups_look_and_its_stamp() {
    let g = term_corpus();
    stand_a_writer_after_the_look(
        &g,
        "MATCH (d:Doc {i: 7}) SET d.title = 'quasarwriter'",
        "MATCH (d:Doc {i: 8}) SET d.title = 'quasarlater'",
        &|g| {
            term_finds(g, "ordinary");
        },
    );
    assert_eq!(term_finds(&g, "quasarlater"), 1, "the write above it");
    assert_eq!(
        term_finds(&g, "quasarwriter"),
        1,
        "the term index was judged current without a write recorded between its catch-up's look and its stamp"
    );
}

#[test]
fn a_term_index_claims_no_write_recorded_to_a_log_after_its_look_and_below_a_later_logs() {
    let g = term_corpus();
    commit_between_the_looks(
        &g,
        "MATCH (d:Doc {i: 1}) SET d.title = 'ordinary title again'",
        "MATCH (d:Doc {i: 9}) SET d.title = 'pulsarbetween'",
        "CREATE (:Doc {i: 100, title: 'pulsarnewer'})",
        &|g| {
            term_finds(g, "ordinary");
        },
    );
    assert_eq!(term_finds(&g, "pulsarnewer"), 1, "the label's change after it");
    assert_eq!(
        term_finds(&g, "pulsarbetween"),
        1,
        "the term index claimed a write to its property's log after its look there, below its label log's epoch"
    );
}

// ─── Vector ─────────────────────────────────────────────────────────────────

fn list(v: &[f64]) -> Value {
    Value::List(v.iter().map(|x| Value::Float(*x)).collect::<Vec<_>>().into())
}

fn vector_corpus() -> Arc<Graph> {
    let g = graph();
    for i in 0..40i64 {
        let x = i as f64;
        let props = BTreeMap::from([
            ("i".to_string(), Value::Int(i)),
            ("e".to_string(), list(&[1.0 + x, 2.0 + (x * 7.0) % 5.0, 3.0 + (x * 3.0) % 7.0])),
        ]);
        g.create_node(&["Doc".to_string()], &props).expect("a node");
    }
    ddl(&g, "CREATE VECTOR INDEX v FOR (d:Doc) ON d.e");
    assert!(vector_nearest(&g, &[1.0, 2.0, 3.0]).is_some(), "the index is built");
    g
}

/// The `i` of the node nearest `q`.
fn vector_nearest(g: &Graph, q: &[f64]) -> Option<i64> {
    let params = BTreeMap::from([("q".to_string(), list(q))]);
    let r = rows(g, "CALL db.index.vector.queryNodes('v', 1, $q) YIELD node RETURN node.i", params);
    match r.first().and_then(|r| r.first()) {
        Some(Value::Int(i)) => Some(*i),
        _ => None,
    }
}

#[test]
fn a_vector_index_misses_no_write_recorded_between_its_catch_ups_look_and_its_stamp() {
    let g = vector_corpus();
    stand_a_writer_after_the_look(
        &g,
        "MATCH (d:Doc {i: 7}) SET d.e = [-1.0, -1.0, -1.0]",
        "MATCH (d:Doc {i: 8}) SET d.e = [-1.0, 1.0, -1.0]",
        &|g| {
            vector_nearest(g, &[1.0, 2.0, 3.0]);
        },
    );
    assert_eq!(vector_nearest(&g, &[-1.0, 1.0, -1.0]), Some(8), "the write above it");
    assert_eq!(
        vector_nearest(&g, &[-1.0, -1.0, -1.0]),
        Some(7),
        "the vector index was judged current without a write recorded between its catch-up's look and its stamp"
    );
}

#[test]
fn a_vector_index_claims_no_write_recorded_to_a_log_after_its_look_and_below_a_later_logs() {
    let g = vector_corpus();
    commit_between_the_looks(
        &g,
        "MATCH (d:Doc {i: 1}) SET d.e = [1.0, 2.5, 3.5]",
        "MATCH (d:Doc {i: 9}) SET d.e = [-1.0, -1.0, -1.0]",
        "CREATE (:Doc {i: 100, e: [-1.0, 1.0, -1.0]})",
        &|g| {
            vector_nearest(g, &[1.0, 2.0, 3.0]);
        },
    );
    assert_eq!(vector_nearest(&g, &[-1.0, 1.0, -1.0]), Some(100), "the label's change after it");
    assert_eq!(
        vector_nearest(&g, &[-1.0, -1.0, -1.0]),
        Some(9),
        "the vector index claimed a write to its property's log after its look there, below its label log's epoch"
    );
}

// ─── Relationship vector ────────────────────────────────────────────────────

#[test]
fn a_relationship_vector_index_misses_no_write_recorded_between_its_catch_ups_look_and_its_stamp() {
    let g = graph();
    let mut ids = Vec::new();
    for i in 0..10i64 {
        ids.push(g.create_node(&["Item".to_string()], &BTreeMap::from([("i".to_string(), Value::Int(i))])).expect("a node"));
    }
    for k in 0..30i64 {
        let x = k as f64;
        let props = BTreeMap::from([
            ("k".to_string(), Value::Int(k)),
            ("e".to_string(), list(&[1.0 + x, 2.0 + (x * 7.0) % 5.0, 3.0 + (x * 3.0) % 7.0])),
        ]);
        g.create_rel(ids[(k % 10) as usize], "SIM", ids[((k + 3) % 10) as usize], &props).expect("a relationship");
    }
    ddl(&g, "CREATE VECTOR INDEX rv FOR ()-[r:SIM]-() ON r.e");
    let nearest = |g: &Graph, q: &[f64]| -> Option<i64> {
        let params = BTreeMap::from([("q".to_string(), list(q))]);
        let r = rows(
            g,
            "CALL db.index.vector.queryRelationships('rv', 1, $q) YIELD relationship RETURN relationship.k",
            params,
        );
        match r.first().and_then(|r| r.first()) {
            Some(Value::Int(k)) => Some(*k),
            _ => None,
        }
    };
    assert!(nearest(&g, &[1.0, 2.0, 3.0]).is_some(), "the index is built");
    stand_a_writer_after_the_look(
        &g,
        "MATCH ()-[r:SIM {k: 7}]->() SET r.e = [-1.0, -1.0, -1.0]",
        "MATCH ()-[r:SIM {k: 8}]->() SET r.e = [-1.0, 1.0, -1.0]",
        &|g| {
            nearest(g, &[1.0, 2.0, 3.0]);
        },
    );
    assert_eq!(nearest(&g, &[-1.0, 1.0, -1.0]), Some(8), "the write above it");
    assert_eq!(
        nearest(&g, &[-1.0, -1.0, -1.0]),
        Some(7),
        "the relationship vector index was judged current without a write recorded between its catch-up's look and its \
         stamp"
    );
}

// ─── Sparse ─────────────────────────────────────────────────────────────────

fn sparse(pairs: &[(u32, f64)]) -> Value {
    Value::Sparse(Arc::new(SparseValue::from_pairs(pairs.to_vec()).expect("a sparse value")))
}

fn sparse_corpus() -> Arc<Graph> {
    let g = graph();
    ddl(&g, "CREATE SPARSE INDEX lex FOR (d:Doc) ON (d.s)");
    for i in 0..40u32 {
        let props = BTreeMap::from([
            ("i".to_string(), Value::Int(i64::from(i))),
            ("s".to_string(), sparse(&[(i % 7, 1.0), (10 + i % 5, 0.5)])),
        ]);
        g.create_node(&["Doc".to_string()], &props).expect("a node");
    }
    assert!(sparse_nearest(&g, 1).is_some(), "the index is built");
    g
}

/// The `i` of the best-scoring document holding `term`.
fn sparse_nearest(g: &Graph, term: u32) -> Option<i64> {
    let q = SparseValue::from_pairs(vec![(term, 1.0)]).expect("a query");
    let found = g.sparse_search("lex", &q, 1, false).expect("search");
    match found.first() {
        Some((Value::Node { props, .. }, _)) => match props.get("i") {
            Some(Value::Int(i)) => Some(*i),
            _ => None,
        },
        _ => None,
    }
}

#[test]
fn a_sparse_index_misses_no_write_recorded_between_its_catch_ups_look_and_its_stamp() {
    let g = sparse_corpus();
    stand_a_writer_after_the_look(
        &g,
        "MATCH (d:Doc {i: 7}) SET d.s = engram.sparse({`900`: 5.0})",
        "MATCH (d:Doc {i: 8}) SET d.s = engram.sparse({`901`: 5.0})",
        &|g| {
            sparse_nearest(g, 1);
        },
    );
    assert_eq!(sparse_nearest(&g, 901), Some(8), "the write above it");
    assert_eq!(
        sparse_nearest(&g, 900),
        Some(7),
        "the sparse index was judged current without a write recorded between its catch-up's look and its stamp"
    );
}

#[test]
fn a_sparse_index_claims_no_write_recorded_to_a_log_after_its_look_and_below_a_later_logs() {
    let g = sparse_corpus();
    commit_between_the_looks(
        &g,
        "MATCH (d:Doc {i: 1}) SET d.s = engram.sparse({`1`: 2.0})",
        "MATCH (d:Doc {i: 9}) SET d.s = engram.sparse({`902`: 5.0})",
        "CREATE (:Doc {i: 100, s: engram.sparse({`903`: 5.0})})",
        &|g| {
            sparse_nearest(g, 1);
        },
    );
    assert_eq!(sparse_nearest(&g, 903), Some(100), "the label's change after it");
    assert_eq!(
        sparse_nearest(&g, 902),
        Some(9),
        "the sparse index claimed a write to its property's log after its look there, below its label log's epoch"
    );
}
