#![allow(non_snake_case)]
//! Relationship vector indexes (the remediation plan's D4):
//! `CREATE VECTOR INDEX name FOR ()-[r:T]-() ON r.prop` and
//! `db.index.vector.queryRelationships(name, k, query) YIELD relationship,
//! score`, as Neo4j defines them.
//!
//! What the engine is held to:
//!
//! * the answer is exactly what scoring every relationship of the index's
//!   types by hand gives, on Neo4j's scale — relationships of another type,
//!   and nodes carrying the same property, are not in it;
//! * the index is CAUGHT UP from relationship property writes — a new
//!   vector, a removed one, a created relationship, a deleted one, a node
//!   detached with its relationships — rather than rebuilt;
//! * a transaction's writes reach it at commit, and not before;
//! * past the crossover the HNSW answers with high recall, only indexed
//!   relationships;
//! * `FOR ()-[r:A|B]-()` covers either type; the definition survives a
//!   reopen and is listed as a RELATIONSHIP index; the startup warm builds it;
//! * the node surfaces refuse it by name, and it refuses a node index;
//! * a write the write scope refuses leaves it nothing to catch up from: it
//!   stays current, neither caught up nor rebuilt;
//! * another graph's commits on the same store leave it current, and its
//!   sidecar is written at its own graph's commit point, never the store's
//!   clock.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, IndexDef, QueryResult, RunError, Visibility, WriteScope, run_stmt, with_write_scope};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const DIM: usize = 8;

fn run_with(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> QueryResult {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn run(g: &Graph, src: &str) -> QueryResult {
    run_with(g, src, BTreeMap::new())
}

fn try_run(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> Result<QueryResult, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params)
}

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn coords(seed: u64) -> Vec<f64> {
    (0..DIM)
        .map(|j| {
            let x = splitmix(seed.wrapping_mul(1_000_003).wrapping_add(j as u64));
            ((x >> 11) as f64 / (1u64 << 53) as f64) * 2.0 - 1.0
        })
        .collect()
}

fn list(v: &[f64]) -> Value {
    Value::List(v.iter().map(|x| Value::Float(*x)).collect::<Vec<_>>().into())
}

fn qp(q: &[f64]) -> BTreeMap<String, Value> {
    BTreeMap::from([("q".to_string(), list(q))])
}

/// 80 `:Item` nodes (each with its own `e`, which no relationship index may
/// answer), `n` `:SIMILAR` relationships with `e`, and `n / 4` `:OTHER`
/// relationships with `e`. Returns the node ids.
fn graph(n: u64) -> (Graph, Vec<u64>) {
    graph_in(&Store::new(), Realm(1), n)
}

/// [`graph`] as realm `realm` of `store`.
fn graph_in(store: &Store, realm: Realm, n: u64) -> (Graph, Vec<u64>) {
    let g = Graph::new(store.clone(), realm, Namespace(1));
    run(&g, "CREATE VECTOR INDEX rv FOR ()-[r:SIMILAR]-() ON r.e");
    let mut ids = Vec::new();
    for i in 0..80u64 {
        let p = BTreeMap::from([
            ("i".to_string(), Value::Int(i as i64)),
            ("e".to_string(), list(&coords(900 + i))),
        ]);
        ids.push(g.create_node(&["Item".to_string()], &p).expect("node"));
    }
    add(&g, &ids, 0, n, "SIMILAR");
    add(&g, &ids, 50_000, n / 4, "OTHER");
    (g, ids)
}

fn add(g: &Graph, ids: &[u64], from: u64, n: u64, ty: &str) {
    for k in from..from + n {
        let a = ids[(splitmix(k) % ids.len() as u64) as usize];
        let b = ids[(splitmix(k ^ 0xAB) % ids.len() as u64) as usize];
        let p = BTreeMap::from([
            ("k".to_string(), Value::Int(k as i64)),
            ("e".to_string(), list(&coords(k))),
        ]);
        g.create_rel(a, ty, b, &p).expect("rel");
    }
}

/// `(k, score bits)` of the index's answer.
fn query(g: &Graph, index: &str, n: usize, q: &[f64]) -> Vec<(i64, u64)> {
    run_with(
        g,
        &format!(
            "CALL db.index.vector.queryRelationships('{index}', {n}, $q) YIELD relationship, score \
             RETURN relationship.k AS k, score"
        ),
        qp(q),
    )
    .rows
    .iter()
    .map(|r| match (&r[0], &r[1]) {
        (Value::Int(k), Value::Float(s)) => (*k, s.to_bits()),
        other => panic!("{other:?}"),
    })
    .collect()
}

/// The same by hand over the relationships of `types` with a vector of the
/// index's dimension, by the index's cosine formula, ties by relationship id.
fn by_hand(g: &Graph, types: &[&str], n: usize, q: &[f64]) -> Vec<(i64, u64)> {
    let qnorm = q.iter().map(|x| x * x).sum::<f64>().sqrt();
    let rows = run(g, "MATCH ()-[r]->() WHERE r.e IS NOT NULL RETURN id(r), type(r), r.k, r.e").rows;
    let mut scored: Vec<(i64, i64, f64)> = rows
        .iter()
        .filter_map(|r| {
            let (Value::Int(id), Value::Str(t), Value::Int(k), Value::List(e)) = (&r[0], &r[1], &r[2], &r[3]) else {
                return None;
            };
            if !types.contains(&t.as_str()) {
                return None;
            }
            let v: Vec<f64> = e
                .iter()
                .map(|x| match x {
                    Value::Float(f) => *f,
                    other => panic!("{other:?}"),
                })
                .collect();
            if v.len() != DIM {
                return None;
            }
            let dot: f64 = v.iter().zip(q).map(|(a, b)| a * b).sum();
            let cos = dot / (v.iter().map(|x| x * x).sum::<f64>().sqrt() * qnorm);
            Some((*id, *k, ((1.0 + cos) / 2.0).max(0.0)))
        })
        .collect();
    scored.sort_by(|a, b| b.2.total_cmp(&a.2).then(a.0.cmp(&b.0)));
    scored.into_iter().take(n).map(|(_, k, s)| (k, s.to_bits())).collect()
}

#[test]
fn it_answers_exactly_the_relationships_of_its_type() {
    let (g, _) = graph(300);
    for s in 0..8u64 {
        let q = coords(70_000 + s);
        assert_eq!(query(&g, "rv", 10, &q), by_hand(&g, &["SIMILAR"], 10, &q), "query {s}");
    }
    // A query as close as can be to one :OTHER relationship does not find it.
    let other = coords(50_003);
    assert!(!query(&g, "rv", 300, &other).iter().any(|(k, _)| *k == 50_003));
}

#[test]
fn writes_reach_it_as_catch_up_not_a_rebuild() {
    let (g, ids) = graph(300);
    let q = coords(12_345);
    let _ = query(&g, "rv", 5, &q);
    let built = g.vector_index_stats("rv");
    assert_eq!(built.len(), 1);
    assert_eq!(built[0].pending, 0);
    // A new vector near the query; one removed; one relationship deleted;
    // new relationships by the API and by Cypher; a node detached, taking its
    // relationships with it.
    let near: Vec<f64> = q.iter().map(|x| x * 1.01).collect();
    run_with(&g, "MATCH ()-[r:SIMILAR {k: 7}]->() SET r.e = $q", qp(&near));
    run(&g, "MATCH ()-[r:SIMILAR {k: 8}]->() SET r.e = null");
    run(&g, "MATCH ()-[r:SIMILAR {k: 9}]->() DELETE r");
    add(&g, &ids, 1_000, 20, "SIMILAR");
    run_with(
        &g,
        "MATCH (a:Item {i: 1}), (b:Item {i: 2}) CREATE (a)-[:SIMILAR {k: 5000, e: $q}]->(b)",
        qp(&coords(5_000)),
    );
    run(&g, "MATCH (n:Item {i: 3}) DETACH DELETE n");
    for s in 0..5u64 {
        let q = if s == 0 { q.clone() } else { coords(80_000 + s) };
        assert_eq!(query(&g, "rv", 12, &q), by_hand(&g, &["SIMILAR"], 12, &q), "query {s}");
    }
    assert_eq!(query(&g, "rv", 1, &q)[0].0, 7, "the moved vector leads");
    let after = g.vector_index_stats("rv");
    assert!(after[0].pending > 0, "caught up over the base, not rebuilt: {after:?}");
    // It holds exactly the relationships it should: a deleted or detached
    // one, or one whose vector was removed, is not merely filtered out of
    // answers but gone from the index.
    let indexed = run(&g, "MATCH ()-[r:SIMILAR]->() WHERE r.e IS NOT NULL RETURN count(r)").rows[0][0].clone();
    assert_eq!(Value::Int(after[0].live as i64), indexed);
}

#[test]
fn a_transactions_writes_reach_it_at_commit() {
    let (g, ids) = graph(100);
    let q = coords(4_242);
    let before = query(&g, "rv", 5, &q);
    let near: Vec<f64> = q.iter().map(|x| x * 0.99).collect();
    let txn = g.open_txn();
    let (txn, ()) = g.with_txn(txn, || {
        g.create_rel(ids[0], "SIMILAR", ids[1], &BTreeMap::from([
            ("k".to_string(), Value::Int(777_777)),
            ("e".to_string(), list(&near)),
        ]))
        .expect("rel");
        // Not before commit: the index answers from committed state.
        assert_eq!(query(&g, "rv", 5, &q), before);
    });
    g.commit_owned(txn).expect("commit");
    let after = query(&g, "rv", 5, &q);
    assert_eq!(after[0].0, 777_777, "the committed relationship leads");
    assert_eq!(after, by_hand(&g, &["SIMILAR"], 5, &q));
}

#[test]
fn past_the_crossover_the_hnsw_answers_with_high_recall() {
    let (g, _) = graph(1_200);
    g.set_vector_exact_max(100);
    let mut found = 0;
    for s in 0..10u64 {
        let q = coords(90_000 + s);
        let got = query(&g, "rv", 10, &q);
        let want = by_hand(&g, &["SIMILAR"], 10, &q);
        assert_eq!(got.len(), 10);
        assert!(got.iter().all(|(k, _)| *k < 50_000), "only :SIMILAR");
        found += got.iter().filter(|h| want.contains(h)).count();
    }
    assert!(found >= 95, "recall@10 over 10 queries: {found}/100");
    assert!(g.vector_index_stats("rv")[0].has_ann);
}

#[test]
fn its_definition_is_kept_listed_warmed_and_refused_where_it_does_not_belong() {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    run(&g, "CREATE VECTOR INDEX both FOR ()-[r:A|B]-() ON r.e OPTIONS {indexConfig: {`vector.dimensions`: 8}}");
    run(&g, "CREATE VECTOR INDEX nodes FOR (n:Item) ON n.e");
    let a = g.create_node(&["Item".to_string()], &BTreeMap::new()).expect("node");
    for (k, ty) in [(1, "A"), (2, "B"), (3, "C")] {
        g.create_rel(a, ty, a, &BTreeMap::from([
            ("k".to_string(), Value::Int(k)),
            ("e".to_string(), list(&coords(k as u64))),
        ]))
        .expect("rel");
    }
    let got: Vec<i64> = query(&g, "both", 10, &coords(1)).into_iter().map(|h| h.0).collect();
    let mut sorted = got.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, vec![1, 2], "A or B, never C");
    // Kept across a reopen, as a relationship index.
    let reopened = Graph::new(store, Realm(1), Namespace(1));
    let Some(IndexDef::Vector { labels, config, .. }) = reopened.index_def("both").expect("reads") else {
        panic!("a vector index");
    };
    assert!(config.on_relationships);
    assert_eq!(labels, vec!["A".to_string(), "B".to_string()]);
    let r = run(&reopened, "SHOW VECTOR INDEXES YIELD name, entityType, labelsOrTypes WHERE name = 'both' RETURN entityType, labelsOrTypes");
    assert_eq!(r.rows[0][0], Value::Str("RELATIONSHIP".into()));
    // The warm builds it.
    assert!(reopened.vector_index_stats("both").is_empty());
    let _ = reopened.warm();
    assert_eq!(reopened.vector_index_stats("both").len(), 1);
    // Each surface queries the entity it names.
    let q = qp(&coords(1));
    for (src, says) in [
        ("CALL db.index.vector.queryNodes('both', 3, $q) YIELD node RETURN node", "relationship vector index"),
        ("CALL engram.vector.search('both', 3, $q) YIELD node RETURN node", "relationship vector index"),
        ("CALL db.index.vector.queryRelationships('nodes', 3, $q) YIELD relationship RETURN relationship", "node vector index"),
    ] {
        let e = try_run(&g, src, q.clone()).expect_err("refused").to_string();
        assert!(e.contains(says), "{src}: {e}");
    }
    let e = try_run(&g, "CREATE VECTOR INDEX bad FOR ()-[r:A]-() ON r.e WITH [r.x]", BTreeMap::new())
        .expect_err("refused")
        .to_string();
    assert!(e.contains("takes no WITH properties"), "{e}");
}

const CURRENT: &str = "graph.relationship vector index still current";
const CAUGHT_UP: &str = "graph.relationship vector index incrementally maintained";
const BUILT: &str = "graph.relationship vector index built";

/// `rv`'s answer to `q`, and how the query reached its snapshot: how often it
/// was found current, caught up, and built.
fn traced(g: &Graph, q: &[f64]) -> (Vec<(i64, u64)>, [u64; 3]) {
    let (hits, t) = engram_observe::with_trace(|| query(g, "rv", 10, q));
    let c = |k: &str| t.counters().get(k).copied().unwrap_or(0);
    (hits, [c(CURRENT), c(CAUGHT_UP), c(BUILT)])
}

/// A write the write scope refuses leaves nothing for a relationship vector
/// index to catch up from: each relationship primitive notes its change in
/// the property's log after the write choke point, so a refused CREATE, SET,
/// REMOVE, DELETE or DETACH DELETE — refused for its type or for the indexed
/// property, directly or inside a transaction that then commits — leaves the
/// index current, neither caught up nor rebuilt. A change noted before the
/// refusal would move the log's epoch past the snapshot, or poison the log
/// below it. Every refusal runs before anything is asserted, so a failure
/// names each write that moved the index.
#[test]
fn a_refused_relationship_write_leaves_no_change_for_its_vector_index() {
    let (g, _) = graph(120);
    let q = coords(31_337);
    let want = query(&g, "rv", 10, &q);
    // The control: with nothing written since, the index is current.
    let (_, quiet) = traced(&g, &q);
    assert!(quiet[0] > 0 && quiet[1..] == [0, 0], "nothing was written, yet the index was not current: {quiet:?}");
    let type_denied = Arc::new(WriteScope {
        types: Visibility { only: None, hidden: BTreeSet::from(["SIMILAR".to_string()]) },
        ..WriteScope::default()
    });
    let prop_denied = Arc::new(WriteScope { denied_props: BTreeSet::from(["e".to_string()]), ..WriteScope::default() });
    let near: Vec<f64> = q.iter().map(|x| x * 1.01).collect();
    let mut moved: Vec<String> = Vec::new();
    for in_txn in [false, true] {
        for (scope, src, named) in [
            (&type_denied, "MATCH (a:Item {i: 1}), (b:Item {i: 2}) CREATE (a)-[:SIMILAR {k: 9000, e: $q}]->(b)", "`SIMILAR`"),
            (&type_denied, "MATCH ()-[r:SIMILAR {k: 7}]->() SET r.e = $q", "`SIMILAR`"),
            (&type_denied, "MATCH ()-[r:SIMILAR {k: 8}]->() REMOVE r.e", "`SIMILAR`"),
            (&type_denied, "MATCH ()-[r:SIMILAR {k: 9}]->() DELETE r", "`SIMILAR`"),
            (&type_denied, "MATCH (n)-[:SIMILAR {k: 10}]->() DETACH DELETE n", "`SIMILAR`"),
            (&prop_denied, "MATCH (a:Item {i: 1}), (b:Item {i: 2}) CREATE (a)-[:SIMILAR {k: 9001, e: $q}]->(b)", "`e`"),
            (&prop_denied, "MATCH ()-[r:SIMILAR {k: 7}]->() SET r.e = $q", "`e`"),
            (&prop_denied, "MATCH ()-[r:SIMILAR {k: 8}]->() REMOVE r.e", "`e`"),
            // Another type's relationship: the log is the property's, whatever
            // the type.
            (&prop_denied, "MATCH (a:Item {i: 1}), (b:Item {i: 2}) CREATE (a)-[:OTHER {k: 9002, e: $q}]->(b)", "`e`"),
        ] {
            let attempt = || with_write_scope(Some(Arc::clone(scope)), || try_run(&g, src, qp(&near)));
            let outcome = if in_txn {
                let (txn, outcome) = g.with_txn(g.open_txn(), attempt);
                g.commit_owned(txn).expect("the transaction commits what it holds: nothing");
                outcome
            } else {
                attempt()
            };
            match outcome {
                Err(RunError::Forbidden(m)) => assert!(m.contains(named), "{src}: the refusal names {named}: {m}"),
                other => panic!("{src}: not refused as Forbidden: {other:?}"),
            }
            let (got, [current, caught_up, built]) = traced(&g, &q);
            if [current, caught_up, built] != quiet || got != want {
                moved.push(format!(
                    "{} `{src}`: still current {current}, caught up {caught_up}, built {built}, same answer {}",
                    if in_txn { "in a transaction" } else { "directly" },
                    got == want
                ));
            }
        }
    }
    assert!(moved.is_empty(), "a refused write moved the relationship index:\n{}", moved.join("\n"));
    let indexed = run(&g, "MATCH ()-[r:SIMILAR]->() WHERE r.e IS NOT NULL RETURN count(r)").rows[0][0].clone();
    assert_eq!(Value::Int(g.vector_index_stats("rv")[0].live as i64), indexed, "the index holds what the store holds");
}

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A directory of a test's own for sidecars, removed with it.
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-rvec-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Dir(d)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A relationship index stays current, and its persisted base keeps its own
/// graph's vintage, however much another graph on the same store commits
/// (remediation plan M39): the change log it catches up from is a field of
/// its graph, which only that graph's writes move, and its sidecar is written
/// at the graph's commit point, never at the store's clock, which every
/// graph's commits move. The neighbour holds the same index, over the same
/// type and property, and writes it on every commit.
#[test]
fn a_relationship_index_stays_current_and_keeps_its_vintage_however_busy_its_neighbour() {
    let dir = Dir::new("neighbour");
    let store = Store::new();
    let (mine, _) = graph_in(&store, Realm(1), 120);
    let (theirs, their_ids) = graph_in(&store, Realm(2), 120);
    mine.set_retrieval_dir(Some(dir.0.clone()));
    theirs.set_retrieval_dir(Some(dir.0.clone()));
    let q = coords(27_182);
    let want = query(&mine, "rv", 10, &q);
    let point = mine.commit_point();
    // Their commits: new relationships, moved vectors and deletions, each
    // caught up by their own index.
    for i in 0..40u64 {
        add(&theirs, &their_ids, 60_000 + i, 1, "SIMILAR");
        run_with(&theirs, &format!("MATCH ()-[r:SIMILAR {{k: {i}}}]->() SET r.e = $q"), qp(&coords(61_000 + i)));
        run(&theirs, &format!("MATCH ()-[r:SIMILAR {{k: {}}}]->() DELETE r", 80 + i));
        let _ = query(&theirs, "rv", 3, &q);
    }
    assert_eq!(mine.commit_point(), point, "their commits are not this graph's");
    assert!(mine.now_ts() > point, "the store's clock moved with their commits");
    let (got, [current, caught_up, built]) = traced(&mine, &q);
    assert_eq!(got, want);
    assert!(
        current > 0 && (caught_up, built) == (0, 0),
        "another graph's commits moved this graph's index: still current {current}, caught up {caught_up}, built {built}"
    );
    // Written after all their commits, at this graph's commit point.
    assert_eq!(mine.persist_retrieval_indexes().expect("persist"), 1);
    let ours: Vec<PathBuf> = std::fs::read_dir(&dir.0)
        .expect("read")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("rvec-0000000100000001-")))
        .collect();
    assert_eq!(ours.len(), 1, "this graph's relationship sidecar: {ours:?}");
    let bytes = std::fs::read(&ours[0]).expect("read sidecar");
    // The footer: `count u64 ‖ vintage u64 ‖ format u32 ‖ kind u8 ‖ "EGRX"`.
    let footer = &bytes[bytes.len() - 25..];
    assert_eq!(&footer[21..], b"EGRX");
    let vintage = u64::from_le_bytes(footer[8..16].try_into().expect("8 bytes"));
    assert_eq!(
        vintage,
        mine.commit_point(),
        "the sidecar's vintage is this graph's commit point, not the store's clock ({})",
        mine.now_ts()
    );
}
