#![allow(clippy::disallowed_methods)]
//! What a graph keeps beside its segments goes when what it was built from
//! goes (remediation plan L10, and the #28 review's major 4 and minor 6).
//!
//! A range index's sidecar (`idx-<realm><ns>-<token>.idx`) is its property's
//! values in sorted order, loaded into memory at every open; a derived
//! sidecar (`derived-…`) is the graph's topology; a retrieval sidecar
//! (`vec-…`) its embeddings. Each must leave the disk, and the memory, when:
//!
//! - its realm is shredded — the shred's completion, run at the shred and at
//!   every start;
//! - its index is dropped (`DROP INDEX`);
//! - its property is encrypted, or its column shredded;
//! - a crash came between the catalogue's change and the unlink — the sweep
//!   at the graph's open.
//!
//! Every case has its control: the neighbour's files, and the files of an
//! index that is still declared, stay.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::parse_any;
use engram_graph::{ColumnCatalog, ColumnDef, ColumnPhase, Dir, Graph, QueryResult, RangeSidecarRace, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const SHRED: (Realm, Namespace) = (Realm(1), Namespace(1));
const KEEP: (Realm, Namespace) = (Realm(2), Namespace(1));

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "engram-sidecar-goes-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        TmpDir(d)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn ring() -> Arc<KeyRing> {
    let rng = Arc::new(SystemKeyRng::new());
    Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [8; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ))
}

fn run(g: &Graph, src: &str) -> QueryResult {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn vector(seed: u64) -> String {
    let mut z = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD1B5_4A32_D192_ED03;
    let v: Vec<String> = (0..4)
        .map(|_| {
            z ^= z << 13;
            z ^= z >> 7;
            z ^= z << 17;
            format!("{:.3}", ((z % 2_000) as f64 / 1_000.0) - 1.0)
        })
        .collect();
    format!("[{}]", v.join(", "))
}

/// Every file in `dir` that names `realm`'s coordinate — a range-index,
/// derived or retrieval sidecar, or a temporary of one.
fn files_of(dir: &Path, realm: Realm) -> Vec<String> {
    let hex = format!("{:08x}", realm.0);
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .expect("read dir")
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .filter(|n| {
            ["idx-", "derived-", "vec-", "rvec-"]
                .iter()
                .any(|k| n.strip_prefix(k).is_some_and(|rest| rest.starts_with(&hex)))
        })
        .collect();
    v.sort();
    v
}

fn kinds(files: &[String]) -> Vec<&'static str> {
    ["idx-", "derived-", "vec-"]
        .into_iter()
        .filter(|k| files.iter().any(|f| f.starts_with(k)))
        .collect()
}

fn grow(g: &Graph, ids: std::ops::Range<i64>) {
    g.set_degree_table_after(0);
    for i in ids.clone() {
        run(g, &format!("CREATE (:P {{id: {i}, age: {}}})", i * 3));
    }
    for i in ids.filter(|i| *i > 0) {
        run(g, &format!("MATCH (a:P {{id: {}}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)", i - 1));
    }
}

fn warm(g: &Graph) {
    g.set_degree_table_after(0);
    let _ = g.members(Some("P")).expect("members");
    for i in 0..32u64 {
        let _ = g.adjacent_slim(i, Dir::Out, &None);
        let _ = g.adjacent_slim(i, Dir::In, &None);
    }
}

/// Two graphs of two realms on one paged store sealed at rest, each with
/// every kind of sidecar on disk: its range index's, its derived structure's
/// (written by a compaction) and its vector index's.
fn two_realms(dir: &Path) -> (Store, Arc<AtRest>, Arc<Graph>, Arc<Graph>) {
    let ar = AtRest::new(ring(), Arc::new(|| 1));
    let store = Store::with_at_rest(Arc::clone(&ar));
    let graphs: Vec<Arc<Graph>> = [SHRED, KEEP]
        .into_iter()
        .map(|(r, n)| {
            let g = Arc::new(Graph::new(store.clone(), r, n));
            g.set_retrieval_dir(Some(dir.to_path_buf()));
            run(&g, "CREATE INDEX ages FOR (n:P) ON (n.age)");
            run(&g, "CREATE VECTOR INDEX emb FOR (d:Doc) ON d.v");
            for i in 0..12u64 {
                run(&g, &format!("CREATE (:Doc {{i: {i}, v: {}}})", vector(i)));
            }
            grow(&g, 0..16);
            g
        })
        .collect();
    store.seal();
    for g in &graphs {
        warm(g);
    }
    for g in &graphs {
        let n = 16;
        for i in n..24 {
            run(g, &format!("CREATE (:P {{id: {i}, age: {}}})", i * 3));
            run(g, &format!("MATCH (a:P {{id: {}}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)", i - 1));
        }
    }
    store.seal();
    let cache = store.into_paged(dir, 8 << 20).expect("into paged");
    engram_graph::compact_paged_emitting(&graphs, &store, dir, &cache).expect("compaction");
    for g in &graphs {
        let _ = run(
            g,
            &format!("CALL db.index.vector.queryNodes('emb', 3, {}) YIELD node RETURN node.i", vector(99)),
        );
        let _ = run(g, "MATCH (n:P) WHERE n.age > 10 RETURN count(n)");
        assert_eq!(g.persist_indexes(dir, &["age"]).expect("persist the range index"), 1);
        g.persist_retrieval_indexes().expect("persist the vector index");
    }
    for r in [SHRED.0, KEEP.0] {
        assert_eq!(
            kinds(&files_of(dir, r)),
            vec!["idx-", "derived-", "vec-"],
            "the premise: realm {} has every kind of sidecar on disk: {:?}",
            r.0,
            files_of(dir, r)
        );
    }
    let mut graphs = graphs.into_iter();
    let (a, b) = (graphs.next().expect("one"), graphs.next().expect("two"));
    (store, ar, a, b)
}

/// The store reopened from its directory with its WAL, as a server's
/// restart opens it: the range indexes persisted beside it are loaded into
/// memory, and what was written since is replayed.
fn reopen(dir: &Path, ar: &Arc<AtRest>) -> Store {
    Store::open_paged_dir_with_wal_with(dir, 8 << 20, &dir.join("engram.wal"), Some(Arc::clone(ar)))
        .expect("reopen")
        .0
}

fn graph(store: &Store, at: (Realm, Namespace), dir: &Path) -> Graph {
    let g = Graph::new(store.clone(), at.0, at.1);
    g.set_retrieval_dir(Some(dir.to_path_buf()));
    g
}

fn persisted(store: &Store, g: &Graph, at: (Realm, Namespace)) -> bool {
    let t = g.prop_token_peek("age").expect("age is minted");
    store.persisted_index(at.0, at.1, t).is_some()
}

#[test]
fn a_shredded_realm_leaves_no_sidecar_on_disk() {
    let dir = TmpDir::new("shred");
    let (store, ar, shredded, _kept) = two_realms(dir.path());
    ar.shred(SHRED.0).expect("shred");
    let done = engram_graph::complete_realm_shred(&store, Some(dir.path()), SHRED.0, &[Arc::clone(&shredded)]);
    assert_eq!(
        files_of(dir.path(), SHRED.0),
        Vec::<String>::new(),
        "a file of the shredded realm is still on disk"
    );
    assert!(done.files_removed >= 3, "{done:?}");
    assert_eq!(kinds(&files_of(dir.path(), KEEP.0)), vec!["idx-", "derived-", "vec-"], "the neighbour's files stay");
    assert!(store.realms_dropped().contains(&SHRED.0), "its rows are queued for compaction to drop");
}

/// A crash after the keys went and before the files did: the next start
/// removes them — the store's loader the range sidecar it can no longer open,
/// and the completion every other.
#[test]
fn a_shred_a_crash_cut_short_leaves_no_sidecar_after_restart() {
    let dir = TmpDir::new("shred-crash");
    let (store, ar, shredded, kept) = two_realms(dir.path());
    ar.shred(SHRED.0).expect("shred");
    drop((shredded, kept, store));
    let store = reopen(dir.path(), &ar);
    assert!(
        !files_of(dir.path(), SHRED.0).iter().any(|f| f.starts_with("idx-")),
        "the open removed the range sidecar it can no longer open: {:?}",
        files_of(dir.path(), SHRED.0)
    );
    engram_graph::complete_realm_shred(&store, Some(dir.path()), SHRED.0, &[]);
    assert_eq!(files_of(dir.path(), SHRED.0), Vec::<String>::new());
    assert_eq!(kinds(&files_of(dir.path(), KEEP.0)), vec!["idx-", "derived-", "vec-"]);
}

#[test]
fn a_shredded_realms_indexes_are_not_served_from_memory() {
    let dir = TmpDir::new("memory");
    let (store, ar, shredded, kept) = two_realms(dir.path());
    drop((shredded, kept, store));
    let store = reopen(dir.path(), &ar);
    let (g, other) = (graph(&store, SHRED, dir.path()), graph(&store, KEEP, dir.path()));
    assert!(persisted(&store, &g, SHRED), "the premise: the open loaded the realm's range index");
    let _ = run(&g, "MATCH (n:P) RETURN n.age ORDER BY n.age");
    // A weighted projection, kept between statements outside the graph (the
    // process-wide keep): its weights are values of the realm, opened.
    run(&g, "MATCH ()-[r:R]->() SET r.w = 2.5");
    const WEIGHTED: &str =
        "CALL engram.algo.pageRank.stream({relationshipWeightProperty: 'w'}) YIELD nodeId RETURN count(nodeId)";
    const KEPT: &str = "algo.graph reused across statements: nothing committed since its build";
    run(&g, WEIGHTED);
    let (_, t) = engram_observe::with_trace(|| run(&g, WEIGHTED));
    assert!(t.counters().get(KEPT).is_some(), "the premise: the weighted projection is kept: {:?}", t.counters());
    // The retrieval structures a query builds and keeps between statements:
    // the vector index's embeddings, and a full-text index's terms — the
    // realm's values, and their neighbourhoods. The neighbour builds its
    // vector index too.
    let nearest = format!("CALL db.index.vector.queryNodes('emb', 3, {}) YIELD node RETURN node.i", vector(99));
    run(&g, &nearest);
    run(&other, &nearest);
    run(&g, "CREATE (:Note {title: 'alpha beta gamma'})");
    run(&g, "CREATE FULLTEXT INDEX notes FOR (n:Note) ON EACH [n.title]");
    run(&g, "CALL db.index.fulltext.queryNodes('notes', 'alpha') YIELD node RETURN count(node)");
    assert!(!g.vector_index_stats("emb").is_empty(), "the premise: the realm's vector index is held in memory");
    assert!(g.fulltext_index_stats("notes").is_some(), "the premise: its full-text index is held in memory");
    assert!(!other.vector_index_stats("emb").is_empty(), "the premise: the neighbour's vector index is held");
    // Both graphs are handed to the completion, as a caller holding every
    // graph open may hand them: it lets go of the shredded realm's alone (the
    // lane review of NEW-8+L10).
    let (g, other) = (Arc::new(g), Arc::new(other));
    ar.shred(SHRED.0).expect("shred");
    engram_graph::complete_realm_shred(&store, Some(dir.path()), SHRED.0, &[Arc::clone(&g), Arc::clone(&other)]);
    assert!(!persisted(&store, &g, SHRED), "the shredded realm's range index is still held in memory");
    assert!(g.cached_prop_columns().is_empty(), "a graph a session still holds keeps its property columns");
    assert!(
        g.vector_index_stats("emb").is_empty(),
        "a graph a session still holds keeps the shredded realm's vector index in memory"
    );
    assert!(
        g.fulltext_index_stats("notes").is_none(),
        "a graph a session still holds keeps the shredded realm's full-text index in memory"
    );
    assert!(!other.vector_index_stats("emb").is_empty(), "the neighbour's vector index went with the shred");
    let (_, t) = engram_observe::with_trace(|| {
        let stmt = parse_any(WEIGHTED).expect("parse");
        run_stmt(&g, &stmt, BTreeMap::new())
    });
    assert!(
        t.counters().get(KEPT).is_none(),
        "a graph a session still holds served the shredded realm's weighted projection from memory"
    );
    assert!(persisted(&store, &other, KEEP), "the neighbour's index is untouched");
}

#[test]
fn a_dropped_range_index_leaves_no_sidecar() {
    let dir = TmpDir::new("drop");
    let (store, ar, shredded, kept) = two_realms(dir.path());
    drop((shredded, kept, store));
    let store = reopen(dir.path(), &ar);
    let g = graph(&store, SHRED, dir.path());
    // Another index over the same property keeps the file while it stands:
    // on another label, since a second range index over `:P(age)` is the same
    // rule, refused as Neo4j refuses it (ledger L-2376).
    run(&g, "CREATE INDEX ages_too FOR (n:Q) ON (n.age)");
    run(&g, "DROP INDEX ages");
    assert!(files_of(dir.path(), SHRED.0).iter().any(|f| f.starts_with("idx-")), "still covered: kept");
    assert!(persisted(&store, &g, SHRED));
    run(&g, "DROP INDEX ages_too");
    assert!(
        engram_store::index_sidecar_tokens(dir.path(), SHRED.0, SHRED.1).is_empty(),
        "a dropped range index's sidecar is still on disk: {:?}",
        files_of(dir.path(), SHRED.0)
    );
    assert!(!persisted(&store, &g, SHRED), "and in memory");
    let other = graph(&store, KEEP, dir.path());
    assert!(persisted(&store, &other, KEEP), "the neighbour's index is untouched");
    assert!(files_of(dir.path(), KEEP.0).iter().any(|f| f.starts_with("idx-")));
}

#[test]
fn a_range_index_sidecar_of_an_encrypted_property_is_removed() {
    let dir = TmpDir::new("encrypt");
    let (store, ar, shredded, kept) = two_realms(dir.path());
    drop((shredded, kept, store));
    let store = reopen(dir.path(), &ar);
    let g = graph(&store, SHRED, dir.path());
    let token = g.prop_token_peek("age").expect("minted");
    let file = dir.path().join(engram_store::index_sidecar_name(SHRED.0, SHRED.1, token));
    let saved = std::fs::read(&file).expect("the premise: the range sidecar is on disk");
    let key = ar.ring().create_column_key(SHRED.0, 2).expect("a column key");
    let column = |state| {
        let mut cat = ColumnCatalog::default();
        cat.columns.insert(
            "age".to_string(),
            ColumnDef {
                mode: Mode::Randomized,
                keys: vec![key],
                audit_reads: false,
                state,
            },
        );
        cat
    };
    // ALTER PROPERTY age ENCRYPT, as the graph is told of it.
    g.set_columns(column(ColumnPhase::Pending)).expect("encrypt");
    assert!(!file.exists(), "the encrypted property's values in sorted order are still on disk");
    assert!(!persisted(&store, &g, SHRED), "and in memory");

    // A file an earlier build left beside a column that is then shredded:
    // the shred removes it too.
    std::fs::write(&file, &saved).expect("put it back");
    g.set_columns(column(ColumnPhase::Shredded)).expect("shred the column");
    assert!(!file.exists(), "a shredded column's range sidecar is still on disk");
    let other = graph(&store, KEEP, dir.path());
    assert!(persisted(&store, &other, KEEP), "the neighbour's index is untouched");
}

/// A range index's persist that an ENCRYPT of its property lands in — after
/// the persist built the index, before its file is renamed into place — does
/// not leave the file behind (the R3 review of NEW-8+L10): the ENCRYPT
/// removed the file it knew of, before this one existed, and nothing would
/// name it again until the graph's next open.
#[test]
fn a_range_sidecar_written_across_an_encrypt_is_removed() {
    let dir = TmpDir::new("encrypt-race");
    let (store, ar, shredded, kept) = two_realms(dir.path());
    drop((shredded, kept, store));
    let store = reopen(dir.path(), &ar);
    let g = graph(&store, SHRED, dir.path());
    let token = g.prop_token_peek("age").expect("minted");
    let file = dir.path().join(engram_store::index_sidecar_name(SHRED.0, SHRED.1, token));
    assert!(file.exists(), "the premise: the range sidecar is on disk");
    let key = ar.ring().create_column_key(SHRED.0, 2).expect("a column key");
    // After the persist's checks of the graph's tail and set, immediately
    // before its write: where only the check after the rename can see it.
    engram_graph::set_range_sidecar_race_hook_for_test(
        RangeSidecarRace::BeforeItsWrite,
        Some(Box::new(move |g: &Graph| {
            let mut cat = ColumnCatalog::default();
            cat.columns.insert(
                "age".to_string(),
                ColumnDef {
                    mode: Mode::Randomized,
                    keys: vec![key],
                    audit_reads: false,
                    state: ColumnPhase::Pending,
                },
            );
            // ALTER PROPERTY age ENCRYPT, as the graph is told of it.
            g.set_columns(cat).expect("encrypt");
        })),
    );
    let (written, t) = engram_observe::with_trace(|| g.persist_indexes(dir.path(), &["age"]).expect("persist"));
    assert_eq!(written, 0, "a range sidecar of an encrypted property was counted written");
    assert!(
        engram_store::index_sidecar_tokens(dir.path(), SHRED.0, SHRED.1).is_empty(),
        "the encrypted property's values in sorted order are on disk again: {:?}",
        files_of(dir.path(), SHRED.0)
    );
    assert!(!persisted(&store, &g, SHRED), "nor held in memory");
    assert!(
        t.counters()
            .get("graph.range index sidecar removed: its index was dropped, its property encrypted or its graph shredded while it was written")
            .is_some(),
        "{:?}",
        t.counters()
    );
    let other = graph(&store, KEEP, dir.path());
    assert!(persisted(&store, &other, KEEP), "the neighbour's index is untouched");
}

/// The same race with a DROP INDEX: the drop removed the file it knew of,
/// and the persist's file, renamed into place after it, goes too.
#[test]
fn a_range_sidecar_written_across_a_drop_index_is_removed() {
    let dir = TmpDir::new("drop-race");
    let (store, ar, shredded, kept) = two_realms(dir.path());
    drop((shredded, kept, store));
    let store = reopen(dir.path(), &ar);
    let g = graph(&store, SHRED, dir.path());
    // After the persist's checks, as above: the DROP INDEX's catalogue
    // tombstone is a row of this graph's in the tail, so one landing before
    // them defers the file and never reaches the check after the rename.
    engram_graph::set_range_sidecar_race_hook_for_test(
        RangeSidecarRace::BeforeItsWrite,
        Some(Box::new(|g: &Graph| {
            run(g, "DROP INDEX ages");
        })),
    );
    let (written, t) = engram_observe::with_trace(|| g.persist_indexes(dir.path(), &["age"]).expect("persist"));
    assert_eq!(written, 0, "a range sidecar of a dropped index was counted written");
    assert!(
        engram_store::index_sidecar_tokens(dir.path(), SHRED.0, SHRED.1).is_empty(),
        "a dropped range index's sidecar is on disk again: {:?}",
        files_of(dir.path(), SHRED.0)
    );
    assert!(
        t.counters()
            .get("graph.range index sidecar removed: its index was dropped, its property encrypted or its graph shredded while it was written")
            .is_some(),
        "the file was not written and then removed: {:?}",
        t.counters()
    );
    assert!(files_of(dir.path(), KEEP.0).iter().any(|f| f.starts_with("idx-")), "the neighbour's file stays");
}

#[test]
fn a_crash_between_drop_index_and_unlink_leaves_no_sidecar_after_restart() {
    let dir = TmpDir::new("crash");
    let (store, ar, shredded, kept) = two_realms(dir.path());
    drop((shredded, kept, store));
    let store = reopen(dir.path(), &ar);
    let g = graph(&store, SHRED, dir.path());
    let crashed = engram_observe::with_crash_at("graph.between_drop_index_and_unlink", || run(&g, "DROP INDEX ages"));
    assert!(crashed.is_err(), "the crash point fired");
    assert!(
        files_of(dir.path(), SHRED.0).iter().any(|f| f.starts_with("idx-")),
        "the premise: the crash left the dropped index's sidecar"
    );
    // The vector index's sidecar, as a crash before its own unlink leaves it.
    let vec_file = dir
        .path()
        .join(files_of(dir.path(), SHRED.0).into_iter().find(|f| f.starts_with("vec-")).expect("a vector sidecar"));
    let saved = std::fs::read(&vec_file).expect("read");
    run(&g, "DROP INDEX emb");
    std::fs::write(&vec_file, saved).expect("as the crash left it");
    drop((g, store));

    // The restart: `Graph::new` sweeps nothing. The server's build of a graph
    // runs the sweep, at every start for each graph a file names, before it
    // serves a statement; it is called here as the server calls it, and the
    // server's own boot is tested in engram-server's
    // administration_over_the_wire (a_restart_removes_the_sidecars_a_crash_left_of_a_dropped_index).
    let store = reopen(dir.path(), &ar);
    let g = graph(&store, SHRED, dir.path());
    assert!(g.sweep_orphan_sidecars() >= 2);
    assert_eq!(
        kinds(&files_of(dir.path(), SHRED.0)),
        vec!["derived-"],
        "an orphan sidecar survived the restart: {:?}",
        files_of(dir.path(), SHRED.0)
    );
    assert!(!persisted(&store, &g, SHRED), "nor is it held in memory");
    assert_eq!(g.sweep_orphan_sidecars(), 0, "a second sweep finds nothing");
    let other = graph(&store, KEEP, dir.path());
    assert_eq!(other.sweep_orphan_sidecars(), 0, "a graph whose indexes are all declared keeps every file");
    assert_eq!(kinds(&files_of(dir.path(), KEEP.0)), vec!["idx-", "derived-", "vec-"]);
}

/// The label-scoped files the server writes (`Graph::persist_indexes_behind`,
/// ledger L-1958) of `realm`'s graph, by `(label, property)` token.
fn scoped_of(dir: &Path, at: (Realm, Namespace)) -> Vec<(u32, u32)> {
    engram_store::scoped_index_sidecars(dir, at.0, at.1)
}

/// Whether the store holds `g`'s label-scoped `(:P).age` index in memory.
fn scoped_held(store: &Store, g: &Graph, at: (Realm, Namespace)) -> bool {
    let (Some(label), Some(prop)) = (g.label_token_peek("P"), g.prop_token_peek("age")) else {
        return false;
    };
    store.persisted_scoped_index_with_set(at.0, at.1, label, prop).is_some()
}

const REMOVED_MID_WRITE: &str =
    "graph.range index sidecar removed: its index was dropped, its property encrypted or its graph shredded while it was written";

/// [`a_range_sidecar_written_across_an_encrypt_is_removed`] on the path a
/// server persists by: the label-scoped file of a declared index, written
/// on a settled or quiescent tick. The partition-wide writer, which the races
/// above drive, is one the server no longer calls.
#[test]
fn a_scoped_range_sidecar_written_across_an_encrypt_is_removed() {
    let dir = TmpDir::new("scoped-encrypt-race");
    let (store, ar, shredded, kept) = two_realms(dir.path());
    drop((shredded, kept, store));
    let store = reopen(dir.path(), &ar);
    let g = graph(&store, SHRED, dir.path());
    let key = ar.ring().create_column_key(SHRED.0, 2).expect("a column key");
    engram_graph::set_range_sidecar_race_hook_for_test(
        RangeSidecarRace::BeforeItsWrite,
        Some(Box::new(move |g: &Graph| {
            let mut cat = ColumnCatalog::default();
            cat.columns.insert(
                "age".to_string(),
                ColumnDef {
                    mode: Mode::Randomized,
                    keys: vec![key],
                    audit_reads: false,
                    state: ColumnPhase::Pending,
                },
            );
            // ALTER PROPERTY age ENCRYPT, as the graph is told of it.
            g.set_columns(cat).expect("encrypt");
        })),
    );
    let (written, t) = engram_observe::with_trace(|| g.persist_indexes_behind(dir.path()).expect("persist"));
    assert_eq!(written, 0, "a label-scoped range sidecar of an encrypted property was counted written");
    assert_eq!(
        scoped_of(dir.path(), SHRED),
        Vec::new(),
        "the encrypted property's values in sorted order, a label's, are on disk: {:?}",
        files_of(dir.path(), SHRED.0)
    );
    assert!(!scoped_held(&store, &g, SHRED), "nor held in memory");
    assert!(t.counters().get(REMOVED_MID_WRITE).is_some(), "the file was not written and then removed: {:?}", t.counters());
}

/// [`a_range_sidecar_written_across_a_drop_index_is_removed`] on the path a
/// server persists by.
#[test]
fn a_scoped_range_sidecar_written_across_a_drop_index_is_removed() {
    let dir = TmpDir::new("scoped-drop-race");
    let (store, ar, shredded, kept) = two_realms(dir.path());
    drop((shredded, kept, store));
    let store = reopen(dir.path(), &ar);
    let g = graph(&store, SHRED, dir.path());
    engram_graph::set_range_sidecar_race_hook_for_test(
        RangeSidecarRace::BeforeItsWrite,
        Some(Box::new(|g: &Graph| {
            run(g, "DROP INDEX ages");
        })),
    );
    let (written, t) = engram_observe::with_trace(|| g.persist_indexes_behind(dir.path()).expect("persist"));
    assert_eq!(written, 0, "a label-scoped range sidecar of a dropped index was counted written");
    assert_eq!(
        scoped_of(dir.path(), SHRED),
        Vec::new(),
        "a dropped index's label-scoped sidecar is on disk: {:?}",
        files_of(dir.path(), SHRED.0)
    );
    assert!(!scoped_held(&store, &g, SHRED), "nor held in memory");
    assert!(t.counters().get(REMOVED_MID_WRITE).is_some(), "the file was not written and then removed: {:?}", t.counters());
    // The neighbour's declared index is untouched, and its file is written.
    let other = graph(&store, KEEP, dir.path());
    assert_eq!(other.persist_indexes_behind(dir.path()).expect("persist"), 1, "the neighbour's file");
    assert_eq!(scoped_of(dir.path(), KEEP).len(), 1);
}

/// And with a shred of the graph's realm: no file of the shredded realm's is
/// left on disk, whether its write was refused for the realm's keys or
/// written and removed by the check after it.
#[test]
fn a_scoped_range_sidecar_written_across_a_shred_is_not_left_on_disk() {
    let dir = TmpDir::new("scoped-shred-race");
    let (store, ar, shredded, kept) = two_realms(dir.path());
    drop((shredded, kept, store));
    let store = reopen(dir.path(), &ar);
    let g = graph(&store, SHRED, dir.path());
    let shredder = Arc::clone(&ar);
    engram_graph::set_range_sidecar_race_hook_for_test(
        RangeSidecarRace::BeforeItsWrite,
        Some(Box::new(move |_: &Graph| {
            shredder.shred(SHRED.0).expect("shred");
        })),
    );
    let persisted = g.persist_indexes_behind(dir.path());
    assert!(
        !matches!(persisted, Ok(n) if n > 0),
        "a label-scoped range sidecar of a shredded realm was counted written: {persisted:?}"
    );
    assert_eq!(
        scoped_of(dir.path(), SHRED),
        Vec::new(),
        "a shredded realm's label-scoped sidecar is on disk: {:?}",
        files_of(dir.path(), SHRED.0)
    );
    assert!(!scoped_held(&store, &g, SHRED), "nor held in memory");
}

/// A SHRED THAT LANDS ONCE THE FILE IS IN PLACE (ledger L-1989). The race
/// above lands its shred before the write, where the file's seal under the
/// realm's key fails and the persist ends there: the check made once the
/// file is in place was never reached by a shred, and taking the retired
/// coordinate out of it left every test passing. Here the realm is shredded
/// between the rename and the check: the file is written, found to be a
/// shredded realm's, and removed.
#[test]
fn a_scoped_range_sidecar_whose_realm_is_shredded_once_it_is_in_place_is_removed() {
    let dir = TmpDir::new("scoped-shred-after-write");
    let (store, ar, shredded, kept) = two_realms(dir.path());
    drop((shredded, kept, store));
    let store = reopen(dir.path(), &ar);
    let g = graph(&store, SHRED, dir.path());
    let shredder = Arc::clone(&ar);
    // What the directory held of the realm's label-scoped files when the
    // shred landed: the one just written.
    let in_place = Arc::new(std::sync::Mutex::new(None));
    let (seen, at) = (Arc::clone(&in_place), dir.path().to_path_buf());
    engram_graph::set_range_sidecar_race_hook_for_test(
        RangeSidecarRace::AfterItsWrite,
        Some(Box::new(move |_: &Graph| {
            *seen.lock().expect("lock") = Some(scoped_of(&at, SHRED).len());
            shredder.shred(SHRED.0).expect("shred");
        })),
    );
    let (persisted, t) = engram_observe::with_trace(|| g.persist_indexes_behind(dir.path()));
    assert_eq!(
        *in_place.lock().expect("lock"),
        Some(1),
        "the premise: the shred landed with the realm's file in place: {persisted:?}"
    );
    assert!(
        !matches!(persisted, Ok(n) if n > 0),
        "a label-scoped range sidecar of a shredded realm was counted written: {persisted:?}"
    );
    assert!(
        t.counters().get(REMOVED_MID_WRITE).is_some(),
        "the file in place was not removed by the check made of it there: {:?}",
        t.counters()
    );
    assert_eq!(
        scoped_of(dir.path(), SHRED),
        Vec::new(),
        "a shredded realm's label-scoped sidecar is on disk: {:?}",
        files_of(dir.path(), SHRED.0)
    );
    assert!(!scoped_held(&store, &g, SHRED), "nor held in memory");
}

/// A NAMESPACE DROPPED ONCE THE FILE IS IN PLACE (ledger L-1989). A shred
/// takes the realm's keys, so the check's read of the catalogue is refused
/// and the file goes as an index no longer declared. A dropped namespace
/// keeps its realm's keys: its catalogue still answers, its index is still
/// declared, and only the key table says the coordinate is retired. That
/// clause alone removes the file here, and without it the dropped graph's
/// values in sorted order stay on disk.
#[test]
fn a_scoped_range_sidecar_whose_namespace_is_dropped_once_it_is_in_place_is_removed() {
    let dir = TmpDir::new("scoped-drop-namespace-after-write");
    let (store, ar, shredded, kept) = two_realms(dir.path());
    drop((shredded, kept, store));
    let store = reopen(dir.path(), &ar);
    let g = graph(&store, SHRED, dir.path());
    let dropper = Arc::clone(&ar);
    let in_place = Arc::new(std::sync::Mutex::new(None));
    let (seen, at) = (Arc::clone(&in_place), dir.path().to_path_buf());
    engram_graph::set_range_sidecar_race_hook_for_test(
        RangeSidecarRace::AfterItsWrite,
        Some(Box::new(move |_: &Graph| {
            *seen.lock().expect("lock") = Some(scoped_of(&at, SHRED).len());
            dropper.drop_namespace(SHRED.0, SHRED.1, &[]).expect("the namespace's mark");
        })),
    );
    let (persisted, t) = engram_observe::with_trace(|| g.persist_indexes_behind(dir.path()));
    assert_eq!(
        *in_place.lock().expect("lock"),
        Some(1),
        "the premise: the drop landed with the graph's file in place: {persisted:?}"
    );
    assert!(
        !matches!(persisted, Ok(n) if n > 0),
        "a label-scoped range sidecar of a dropped namespace was counted written: {persisted:?}"
    );
    assert!(
        t.counters().get(REMOVED_MID_WRITE).is_some(),
        "the file in place was not removed by the check made of it there: {:?}",
        t.counters()
    );
    assert_eq!(
        scoped_of(dir.path(), SHRED),
        Vec::new(),
        "a dropped namespace's label-scoped sidecar is on disk: {:?}",
        files_of(dir.path(), SHRED.0)
    );
}
