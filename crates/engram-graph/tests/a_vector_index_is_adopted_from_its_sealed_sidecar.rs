#![allow(non_snake_case)]
//! A vector index persisted beside the store and adopted at the next start
//! (the remediation plan's D3 and D4, under the security plan's NEW-6).
//!
//! What is held:
//!
//! - a start ADOPTS the persisted base instead of building its graph, and
//!   answers exactly as the index answered before;
//! - a sidecar is held to the store as it stands, not trusted: writes made
//!   after it was written — re-embedded, deleted, relabelled, new rows, moved
//!   filter values — are all answered as a fresh build answers them;
//! - an unchanged base is not written twice;
//! - a sidecar moved to another namespace, tampered with, or cut short is
//!   refused, and the index is built instead, the reason recorded;
//! - in a store that seals at rest the file holds no value in the clear, and
//!   a record in the clear is refused; a shredded realm's sidecars are removed;
//! - a relationship index is persisted and adopted the same way;
//! - another realm's commits before a restart refuse none of this graph's
//!   sidecars: adoption is by verification, never by the store's clock.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, QueryResult, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const DIM: usize = 8;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-vsidecar-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Dir(d)
    }

    fn files(&self) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = std::fs::read_dir(&self.0)
            .expect("read")
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "egrx"))
            .collect();
        v.sort();
        v
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_p(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> QueryResult {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn run(g: &Graph, src: &str) -> QueryResult {
    run_p(g, src, BTreeMap::new())
}

fn vector(seed: u64) -> Vec<f64> {
    let mut z = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD1B5_4A32_D192_ED03;
    (0..DIM)
        .map(|_| {
            z ^= z << 13;
            z ^= z >> 7;
            z ^= z << 17;
            ((z % 2_000) as f64 / 1_000.0) - 1.0
        })
        .collect()
}

fn literal(v: &[f64]) -> String {
    format!("[{}]", v.iter().map(|x| format!("{x:.3}")).collect::<Vec<_>>().join(", "))
}

fn q(v: &[f64]) -> BTreeMap<String, Value> {
    let mut p = BTreeMap::new();
    p.insert("q".to_string(), Value::List(v.iter().map(|x| Value::Float(*x)).collect::<Vec<_>>().into()));
    p
}

/// `n` documents, each with an embedding and a tag, under a vector index
/// with the tag as a filter column.
fn populate(g: &Graph, n: u64) {
    run(g, "CREATE VECTOR INDEX emb FOR (d:Doc) ON d.v WITH [d.tag]");
    for i in 0..n {
        run(g, &format!("CREATE (:Doc {{i: {i}, v: {}, tag: {}}})", literal(&vector(i)), i % 3));
    }
}

/// The answers the index gives: plain and filtered searches for several
/// query vectors.
fn answers(g: &Graph) -> Vec<Vec<Vec<Value>>> {
    let mut out = Vec::new();
    for s in [1_000u64, 1_001, 1_002, 1_003] {
        let v = vector(s);
        out.push(
            run_p(
                g,
                "CALL db.index.vector.queryNodes('emb', 10, $q) YIELD node, score RETURN node.i AS i, score",
                q(&v),
            )
            .rows,
        );
        out.push(
            run_p(
                g,
                "CALL engram.vector.search('emb', 10, $q, {filter: {tag: 1}}) YIELD node, score \
                 RETURN node.i AS i, score",
                q(&v),
            )
            .rows,
        );
    }
    out
}

fn with_dir(store: &Store, dir: &Dir, exact_max: usize) -> Graph {
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    g.set_vector_exact_max(exact_max);
    g.set_retrieval_dir(Some(dir.0.clone()));
    g
}

fn counter(trace: &engram_observe::Trace, name: &str) -> u64 {
    trace.counters().get(name).copied().unwrap_or(0)
}

/// With an HNSW (a population past the exact threshold): the next start
/// adopts the graph instead of building it, and answers exactly as before.
#[test]
fn a_persisted_index_is_adopted_not_rebuilt_and_answers_as_before() {
    let dir = Dir::new("adopt");
    let store = Store::new();
    let first = with_dir(&store, &dir, 50);
    populate(&first, 300);
    let want = answers(&first);
    assert_eq!(first.persist_retrieval_indexes().expect("persist"), 1);
    assert_eq!(first.persist_retrieval_indexes().expect("again"), 0, "an unchanged base is not written twice");
    assert_eq!(dir.files().len(), 1);

    let (got, trace) = engram_observe::with_trace(|| answers(&with_dir(&store, &dir, 50)));
    assert_eq!(counter(&trace, "graph.vector index adopted from its sidecar"), 1);
    assert_eq!(counter(&trace, "graph.vector ann index builds"), 0, "no graph was built");
    assert_eq!(got, want);
}

/// A sidecar is held to the store as it stands: every kind of write made
/// after it was written is answered exactly as a fresh build answers it
/// (the exact arm here, so the comparison is exact).
#[test]
fn writes_after_the_sidecar_are_answered_as_a_fresh_build_answers_them() {
    let dir = Dir::new("held");
    let store = Store::new();
    let first = with_dir(&store, &dir, 10_000);
    populate(&first, 200);
    answers(&first); // built by its first query, as a server's warm would
    assert_eq!(first.persist_retrieval_indexes().expect("persist"), 1);
    // After the sidecar: re-embedded, deleted, relabelled, moved filter
    // values, new rows, and a vector of the wrong dimension.
    run(&first, &format!("MATCH (d:Doc) WHERE d.i % 17 = 0 SET d.v = {}", literal(&vector(9_999))));
    run(&first, "MATCH (d:Doc) WHERE d.i % 23 = 1 DETACH DELETE d");
    run(&first, "MATCH (d:Doc) WHERE d.i % 29 = 2 REMOVE d:Doc");
    run(&first, "MATCH (d:Doc) WHERE d.i % 13 = 3 SET d.tag = 1");
    for i in 500..520 {
        run(&first, &format!("CREATE (:Doc {{i: {i}, v: {}, tag: 1}})", literal(&vector(i))));
    }
    run(&first, "MATCH (d:Doc {i: 7}) SET d.v = [1.0, 2.0]");

    let fresh = Graph::new(store.clone(), Realm(1), Namespace(1));
    let want = answers(&fresh);
    let (got, trace) = engram_observe::with_trace(|| answers(&with_dir(&store, &dir, 10_000)));
    assert_eq!(counter(&trace, "graph.vector index adopted from its sidecar"), 1);
    assert_eq!(got, want, "the adopted index answers as a build over the store as it stands");
}

/// A sidecar moved to another namespace, tampered with, or cut short is
/// refused, the index is built instead, and the reason is recorded.
#[test]
fn a_moved_tampered_or_truncated_sidecar_is_refused_and_the_index_built() {
    let dir = Dir::new("refuse");
    let store = Store::new();
    let first = with_dir(&store, &dir, 50);
    populate(&first, 120);
    answers(&first);
    assert_eq!(first.persist_retrieval_indexes().expect("persist"), 1);
    let file = dir.files().remove(0);
    let bytes = std::fs::read(&file).expect("read");

    // Moved: the same index in namespace 2, over the same data.
    let name = file.file_name().expect("name").to_str().expect("utf-8").to_string();
    let moved = name.replace("0000000100000001", "0000000100000002");
    assert_ne!(moved, name);
    std::fs::write(dir.0.join(&moved), &bytes).expect("copy");
    let other = Graph::new(store.clone(), Realm(1), Namespace(2));
    other.set_vector_exact_max(50);
    other.set_retrieval_dir(Some(dir.0.clone()));
    populate(&other, 120);
    let (_, trace) = engram_observe::with_trace(|| answers(&other));
    assert_eq!(counter(&trace, "graph.vector index adopted from its sidecar"), 0, "another graph's records do not open");
    let (index, why) = other.retrieval_sidecar_refusal().expect("a reason");
    assert_eq!(index, "emb");
    assert!(why.contains("did not open"), "{why}");

    for (what, damaged) in [
        ("tampered", {
            let mut b = bytes.clone();
            let mid = b.len() / 2;
            b[mid] ^= 0x40;
            b
        }),
        ("cut short", bytes[..bytes.len() - 7].to_vec()),
        ("a record dropped", {
            let first_len = u64::from_le_bytes(bytes[..8].try_into().expect("8")) as usize;
            bytes[8 + first_len..].to_vec()
        }),
    ] {
        std::fs::write(&file, &damaged).expect("damage");
        let g = with_dir(&store, &dir, 50);
        let (got, trace) = engram_observe::with_trace(|| answers(&g));
        assert_eq!(counter(&trace, "graph.vector index adopted from its sidecar"), 0, "{what}");
        assert!(g.retrieval_sidecar_refusal().is_some(), "{what}: the reason is recorded");
        assert_eq!(got, answers(&Graph::new(store.clone(), Realm(1), Namespace(1))), "{what}: built instead");
    }
}

fn ring() -> Arc<engram_crypto::KeyRing> {
    use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
    let rng = Arc::new(SystemKeyRng::new());
    Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [5; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ))
}

/// In a store that seals at rest: the sidecar holds no value in the clear, it
/// is adopted, a record in the clear is refused, and a shred removes it.
#[test]
fn in_a_sealing_store_the_sidecar_is_sealed_a_clear_one_refused_and_a_shred_removes_it() {
    use engram_store::AtRest;
    let dir = Dir::new("sealed");
    let ar = AtRest::new(ring(), Arc::new(|| 1));
    let store = Store::with_at_rest(Arc::clone(&ar));
    let g = with_dir(&store, &dir, 10_000);
    run(&g, "CREATE VECTOR INDEX emb FOR (d:Doc) ON d.v WITH [d.tag]");
    for i in 0..60u64 {
        run(&g, &format!("CREATE (:Doc {{i: {i}, v: {}, tag: 'classified-{}'}})", literal(&vector(i)), i % 3));
    }
    let probe = vector(1_000);
    let search = "CALL db.index.vector.queryNodes('emb', 5, $q) YIELD node RETURN node.i AS i";
    let want = run_p(&g, search, q(&probe)).rows;
    g.persist_retrieval_indexes().expect("persist");
    let file = dir.files().remove(0);
    let bytes = std::fs::read(&file).expect("read");
    assert!(!bytes.windows(10).any(|w| w == b"classified"), "a filter value in the clear");
    let (got, trace) = engram_observe::with_trace(|| run_p(&with_dir(&store, &dir, 10_000), search, q(&probe)).rows);
    assert_eq!(counter(&trace, "graph.vector index adopted from its sidecar"), 1);
    assert_eq!(got, want);

    // A clear sidecar of the same index, written by a store that does not
    // seal, put in its place: refused, never read as plaintext.
    let clear_dir = Dir::new("clear");
    let clear = Graph::new(Store::new(), Realm(1), Namespace(1));
    clear.set_retrieval_dir(Some(clear_dir.0.clone()));
    run(&clear, "CREATE VECTOR INDEX emb FOR (d:Doc) ON d.v WITH [d.tag]");
    run(&clear, &format!("CREATE (:Doc {{i: 0, v: {}, tag: 'x'}})", literal(&vector(0))));
    run_p(&clear, search, q(&probe));
    clear.persist_retrieval_indexes().expect("persist clear");
    std::fs::copy(clear_dir.files().remove(0), &file).expect("swap in");
    let sealed = with_dir(&store, &dir, 10_000);
    let (_, trace) = engram_observe::with_trace(|| run_p(&sealed, search, q(&probe)).rows);
    assert_eq!(counter(&trace, "graph.vector index adopted from its sidecar"), 0);
    assert!(sealed.retrieval_sidecar_refusal().is_some_and(|(_, why)| why.contains("did not open")));

    // A shred: the realm's sidecars go with its keys.
    g.persist_retrieval_indexes().expect("persist again");
    assert_eq!(dir.files().len(), 1);
    ar.shred(Realm(1)).expect("shred");
    assert_eq!(engram_graph::remove_retrieval_sidecars(&dir.0, Realm(2)), 0, "another realm's are its own");
    assert_eq!(engram_graph::remove_retrieval_sidecars(&dir.0, Realm(1)), 1);
    assert!(dir.files().is_empty());
}

/// A relationship vector index is persisted and adopted the same way.
#[test]
fn a_relationship_index_is_persisted_and_adopted_too() {
    let dir = Dir::new("rel");
    let store = Store::new();
    let g = with_dir(&store, &dir, 20);
    run(&g, "CREATE VECTOR INDEX rv FOR ()-[r:SIMILAR]-() ON r.e");
    for i in 0..80u64 {
        run(&g, &format!("CREATE (:N {{i: {i}}})-[:SIMILAR {{i: {i}, e: {}}}]->(:N)", literal(&vector(i))));
    }
    let probe = vector(2_000);
    let search = "CALL db.index.vector.queryRelationships('rv', 7, $q) YIELD relationship, score \
                  RETURN relationship.i AS i, score";
    let want = run_p(&g, search, q(&probe)).rows;
    assert_eq!(g.persist_retrieval_indexes().expect("persist"), 1);
    assert!(dir.files()[0].file_name().expect("name").to_str().expect("utf-8").starts_with("rvec-"));
    let (got, trace) = engram_observe::with_trace(|| run_p(&with_dir(&store, &dir, 20), search, q(&probe)).rows);
    assert_eq!(counter(&trace, "graph.vector index adopted from its sidecar"), 1);
    assert_eq!(counter(&trace, "graph.relationship vector index built"), 0, "the relationship index was built");
    assert_eq!(counter(&trace, "graph.relationship vector index folded"), 0, "no graph was built");
    assert_eq!(got, want);
}

/// `n` `:SIMILAR` relationships with an embedding `e`, each between two `:N`,
/// under a relationship vector index `rv`.
fn populate_rels(g: &Graph, n: u64) {
    run(g, "CREATE VECTOR INDEX rv FOR ()-[r:SIMILAR]-() ON r.e");
    for i in 0..n {
        run(g, &format!("CREATE (:N {{i: {i}}})-[:SIMILAR {{i: {i}, e: {}}}]->(:N)", literal(&vector(3_000 + i))));
    }
}

/// The answers the relationship index gives, for several query vectors.
fn rel_answers(g: &Graph) -> Vec<Vec<Vec<Value>>> {
    [2_000u64, 2_001, 2_002]
        .iter()
        .map(|s| {
            run_p(
                g,
                "CALL db.index.vector.queryRelationships('rv', 7, $q) YIELD relationship, score \
                 RETURN relationship.i AS i, score",
                q(&vector(*s)),
            )
            .rows
        })
        .collect()
}

/// Another realm's commits, made after this graph's sidecars were written and
/// before a restart, refuse none of them (remediation plan M39, for the
/// retrieval sidecars): a sidecar is adopted by verification against the
/// store as it stands, never by the store's clock, which every realm's
/// commits move. The neighbour holds indexes of the same names over the same
/// properties, with sidecars of its own in the same directory, and the
/// restart opens the store from its files.
#[test]
fn another_realms_commit_before_a_restart_leaves_this_graphs_vector_sidecar_adopted() {
    let dir = Dir::new("neighbour");
    let data = Dir::new("neighbour-store");
    let store = Store::new();
    let mine = with_dir(&store, &dir, 50);
    populate(&mine, 300);
    populate_rels(&mine, 80);
    let want = (answers(&mine), rel_answers(&mine));
    assert_eq!(mine.persist_retrieval_indexes().expect("persist"), 2);
    let point = mine.commit_point();

    let theirs = Graph::new(store.clone(), Realm(2), Namespace(1));
    theirs.set_vector_exact_max(50);
    theirs.set_retrieval_dir(Some(dir.0.clone()));
    populate(&theirs, 120);
    populate_rels(&theirs, 60);
    answers(&theirs);
    rel_answers(&theirs);
    assert_eq!(theirs.persist_retrieval_indexes().expect("persist theirs"), 2);
    // They go on committing after every sidecar is written: new rows,
    // re-embedded ones, moved filter values, deletions.
    for i in 0..30u64 {
        run(&theirs, &format!("CREATE (:Doc {{i: {}, v: {}, tag: 1}})", 1_000 + i, literal(&vector(5_000 + i))));
        run(&theirs, &format!("MATCH (d:Doc {{i: {i}}}) SET d.v = {}, d.tag = 2", literal(&vector(6_000 + i))));
        run(&theirs, &format!("MATCH ()-[r:SIMILAR {{i: {i}}}]->() SET r.e = {}", literal(&vector(7_000 + i))));
    }
    run(&theirs, "MATCH (d:Doc) WHERE d.i % 7 = 0 DETACH DELETE d");
    assert_eq!(mine.commit_point(), point, "their commits are not this graph's");
    assert!(store.now_ts() > point, "the store's clock moved with their commits");
    assert_eq!(dir.files().len(), 4, "two sidecars of each realm's");

    // The restart: the store paged out to its files and opened from them.
    drop((mine, theirs));
    store.seal();
    let _ = store.into_paged(&data.0, 1 << 20).expect("into_paged");
    drop(store);
    let store = Store::open_paged_dir(&data.0, 1 << 20).expect("reopen").0;
    let g = with_dir(&store, &dir, 50);
    let (got, trace) = engram_observe::with_trace(|| answers(&g));
    assert_eq!(counter(&trace, "graph.vector index adopted from its sidecar"), 1, "the node index's sidecar was refused");
    assert_eq!(counter(&trace, "graph.vector ann index builds"), 0, "no graph was built");
    assert_eq!(got, want.0);
    let (got, trace) = engram_observe::with_trace(|| rel_answers(&g));
    assert_eq!(counter(&trace, "graph.vector index adopted from its sidecar"), 1, "the relationship index's sidecar was refused");
    // The relationship path counts its own builds: 80 relationships over an
    // exact_max of 50 want a graph, and a base adopted without one would be
    // folded into one here, answering the same.
    assert_eq!(counter(&trace, "graph.relationship vector index built"), 0, "the relationship index was built");
    assert_eq!(counter(&trace, "graph.relationship vector index folded"), 0, "no graph was built");
    assert_eq!(got, want.1);
    assert!(g.retrieval_sidecar_refusal().is_none(), "{:?}", g.retrieval_sidecar_refusal());
}
