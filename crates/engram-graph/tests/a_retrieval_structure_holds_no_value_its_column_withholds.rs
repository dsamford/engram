#![allow(clippy::disallowed_methods)]
//! Retrieval and statistics structures hold no value a column withholds (the
//! rev 275 review's majors 2, 7, 8, 9 and 12).
//!
//! - A property sketch of an encrypted property is its counts alone: a sample
//!   opened through one statement's column reader and kept in a cache every
//!   later statement is answered from would hand plaintext to sessions that
//!   opened nothing, and so left no audit record.
//! - A DROP INDEX removes the index's sidecars: a property it covered may be
//!   shredded later, and nothing else would remove them.
//! - Encrypting a property drops what every index covering it holds — its
//!   snapshots and its sidecars — and nothing of an index that does not.
//! - An index left over an encrypted property (an ENCRYPT racing its CREATE)
//!   is neither built nor served: refused by name to a session without
//!   DECRYPT, and refused to one with it rather than built.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, RunError, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-withheld-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Dir(d)
    }

    /// The sidecars in it, temporaries included.
    fn sidecars(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(&self.0)
            .expect("read")
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(str::to_string))
            .filter(|n| n.contains(".egrx"))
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

struct Rig {
    g: Graph,
    ring: Arc<KeyRing>,
}

fn rig(dir: Option<&Dir>) -> Rig {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let g = Graph::new(Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1))), Realm(7), Namespace(1));
    ring.provision(Realm(7), 1).expect("tenant key");
    g.set_columns(ColumnCatalog::default()).expect("no columns yet");
    g.set_vector_exact_max(0);
    if let Some(d) = dir {
        g.set_retrieval_dir(Some(d.0.clone()));
    }
    Rig { g, ring }
}

impl Rig {
    fn encrypt(&self, prop: &str) {
        let mut cat = self.g.column_catalog();
        let k = self.ring.create_column_key(Realm(7), 1).expect("column key");
        cat.columns.insert(
            prop.into(),
            ColumnDef { mode: Mode::Randomized, keys: vec![k], audit_reads: false, state: ColumnPhase::Active },
        );
        self.g.set_columns(cat).expect("encrypt");
    }

    fn ddl(&self, q: &str) {
        let stmt = parse_any(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        run_stmt(&self.g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e}"));
    }

    fn as_(&self, decrypt: &[&str], q: &str) -> Result<Vec<Vec<Value>>, RunError> {
        let gr = ColumnGrants { decrypt: decrypt.iter().map(|s| s.to_string()).collect(), search: Default::default() };
        let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        self.g.with_columns(&gr, || run_query(&self.g, &stmt, BTreeMap::new())).expect("keys").0.map(|r| r.rows)
    }

    fn ok(&self, q: &str) -> Vec<Vec<Value>> {
        self.as_(&[], q).unwrap_or_else(|e| panic!("{q}: {e}"))
    }
}

fn emb(i: u64) -> String {
    format!("[{}, {}, {}]", 1.0 + (i % 5) as f64, (i % 7) as f64 / 3.0, (i % 3) as f64 - 1.0)
}

fn load_docs(r: &Rig, n: u64) {
    for i in 0..n {
        r.ok(&format!(
            "CREATE (:Doc {{i: {i}, v: {}, tag: {}, note: 'note {i}', s: engram.sparse([1, 2], [1.0, {}.0])}})",
            emb(i),
            i % 3,
            i % 4 + 1
        ));
    }
}

#[test]
fn a_sketch_of_an_encrypted_property_holds_its_counts_alone() {
    let r = rig(None);
    r.ok("UNWIND range(1, 50) AS i CREATE (:Emp {grade: i % 3})");
    let q = "CALL engram.stats.property('Emp', 'grade') YIELD rows, nonNull, mostCommon, histogram \
             RETURN rows, nonNull, size(mostCommon) AS common, size(histogram) AS bounds";
    // Plain, the sketch samples the values.
    let plain = r.ok(q);
    assert!(matches!(plain[0][2], Value::Int(n) if n > 0), "a plain property's sketch has common values: {plain:?}");
    r.encrypt("grade");
    // Encrypted, a DECRYPT holder's sketch is the counts: the plain sketch
    // was dropped with the encryption, and none samples values again.
    assert_eq!(
        r.as_(&["grade"], q).expect("decrypt"),
        vec![vec![Value::Int(50), Value::Int(50), Value::Int(0), Value::Int(0)]]
    );
}

#[test]
fn drop_index_removes_its_sidecars() {
    let dir = Dir::new("drop");
    let r = rig(Some(&dir));
    r.ddl("CREATE VECTOR INDEX emb FOR (d:Doc) ON d.v WITH [d.tag]");
    load_docs(&r, 40);
    r.ok(&format!("CALL db.index.vector.queryNodes('emb', 5, {}) YIELD node RETURN count(node)", emb(1)));
    assert!(r.g.persist_retrieval_indexes().expect("persist") > 0, "the index was written");
    assert!(!dir.sidecars().is_empty(), "a sidecar is on disk");
    r.ddl("DROP INDEX emb");
    assert_eq!(dir.sidecars(), Vec::<String>::new(), "DROP INDEX left its sidecar behind");
}

#[test]
fn encrypting_a_property_drops_what_every_index_covering_it_holds_and_nothing_else() {
    let dir = Dir::new("encrypt");
    let r = rig(Some(&dir));
    r.ddl("CREATE VECTOR INDEX tagged FOR (d:Doc) ON d.v WITH [d.tag]");
    r.ddl("CREATE VECTOR INDEX plain FOR (d:Doc) ON d.v");
    load_docs(&r, 40);
    for index in ["tagged", "plain"] {
        r.ok(&format!("CALL db.index.vector.queryNodes('{index}', 5, {}) YIELD node RETURN count(node)", emb(1)));
    }
    assert_eq!(r.g.persist_retrieval_indexes().expect("persist"), 2);
    assert_eq!(dir.sidecars().len(), 2);
    // `tag` is a filter column of `tagged` only.
    r.encrypt("tag");
    assert_eq!(dir.sidecars().len(), 1, "the covering index's sidecar went, and only it: {:?}", dir.sidecars());
    let plain = format!("CALL db.index.vector.queryNodes('plain', 5, {}) YIELD node RETURN count(node)", emb(2));
    assert_eq!(r.ok(&plain), vec![vec![Value::Int(5)]], "the other index still answers");
    assert_eq!(r.g.persist_retrieval_indexes().expect("persist"), 0, "its persisted base is kept, not rewritten");
}

#[test]
fn an_index_left_over_an_encrypted_property_is_neither_built_nor_served() {
    let r = rig(None);
    r.ddl("CREATE VECTOR INDEX tagged FOR (d:Doc) ON d.v WITH [d.tag]");
    r.ddl("CREATE FULLTEXT INDEX notes FOR (d:Doc) ON EACH [d.note]");
    r.ddl("CREATE SPARSE INDEX lex FOR (d:Doc) ON (d.s) WITH [d.tag]");
    load_docs(&r, 12);
    // What an ENCRYPT racing each CREATE leaves: the index, over a property
    // now encrypted.
    r.encrypt("tag");
    r.encrypt("note");
    let calls = [
        ("tag", format!("CALL db.index.vector.queryNodes('tagged', 3, {}) YIELD node RETURN count(node)", emb(1))),
        ("tag", format!("CALL engram.vector.search('tagged', 3, {}) YIELD id RETURN count(id)", emb(1))),
        ("note", "CALL db.index.fulltext.queryNodes('notes', 'note') YIELD node RETURN count(node)".to_string()),
        ("tag", "CALL engram.sparse.search('lex', {`1`: 1.0}, 3) YIELD node RETURN count(node)".to_string()),
    ];
    // THE CONTROL: the same three over properties that are not encrypted.
    let plain = rig(None);
    plain.ddl("CREATE VECTOR INDEX tagged FOR (d:Doc) ON d.v WITH [d.tag]");
    plain.ddl("CREATE FULLTEXT INDEX notes FOR (d:Doc) ON EACH [d.note]");
    plain.ddl("CREATE SPARSE INDEX lex FOR (d:Doc) ON (d.s) WITH [d.tag]");
    load_docs(&plain, 12);
    for (prop, q) in &calls {
        plain.ok(q);
        // Without DECRYPT: refused by name before anything is read.
        match r.as_(&[], q) {
            Err(RunError::Forbidden(m)) => {
                assert!(m.contains(&format!("`{prop}`")) && m.contains("DECRYPT"), "{q}: {m}")
            }
            other => panic!("{q}: answered or refused otherwise without DECRYPT: {other:?}"),
        }
        // With it: the index is not built over the encrypted property.
        match r.as_(&["tag", "note"], q) {
            Err(e) => assert!(e.to_string().contains("covers the encrypted property"), "{q}: {e}"),
            Ok(rows) => panic!("{q}: an index over an encrypted property answered: {rows:?}"),
        }
    }
}

/// A relationship vector index left over an encrypted property (an ENCRYPT
/// racing its CREATE) is held as a node index is: refused by name, before
/// anything is read, to a session without DECRYPT on it, and not built for
/// one with it. An index over the same relationships' plain vector answers.
#[test]
fn a_relationship_index_left_over_an_encrypted_property_is_neither_built_nor_served() {
    let r = rig(None);
    r.ddl("CREATE VECTOR INDEX links FOR ()-[e:SIM]-() ON (e.link)");
    r.ddl("CREATE VECTOR INDEX plain_links FOR ()-[e:SIM]-() ON (e.v)");
    load_docs(&r, 12);
    r.ok(&format!("MATCH (a:Doc), (b:Doc) WHERE a.i = b.i + 1 CREATE (a)-[:SIM {{v: {}, link: {}}}]->(b)", emb(3), emb(3)));
    r.encrypt("link");
    let query = |index: &str| {
        format!(
            "CALL db.index.vector.queryRelationships('{index}', 3, {}) YIELD relationship RETURN count(relationship)",
            emb(1)
        )
    };
    // Without DECRYPT: refused by name before anything is read.
    match r.as_(&[], &query("links")) {
        Err(RunError::Forbidden(m)) => assert!(m.contains("`link`") && m.contains("DECRYPT"), "{m}"),
        other => panic!("answered or refused otherwise without DECRYPT: {other:?}"),
    }
    // With it: the index is not built over the encrypted property.
    match r.as_(&["link"], &query("links")) {
        Err(e) => assert!(e.to_string().contains("covers the encrypted property"), "{e}"),
        Ok(rows) => panic!("an index over an encrypted property answered: {rows:?}"),
    }
    // The control.
    assert_eq!(r.ok(&query("plain_links")), vec![vec![Value::Int(3)]]);
}

/// A sketch built across an ENCRYPT is not kept (the review of #28): its
/// sample was read under the catalogue before, and the cache would hand it to
/// a later DECRYPT holder with no read on the record.
#[test]
fn a_sketch_built_across_an_encrypt_is_not_kept() {
    let r = rig(None);
    r.ok("UNWIND range(1, 50) AS i CREATE (:Emp {grade: i % 3})");
    let ring = Arc::clone(&r.ring);
    engram_graph::set_stats_built_hook_for_test(Some(Box::new(move |g: &Graph| {
        let mut cat = g.column_catalog();
        let k = ring.create_column_key(Realm(7), 1).expect("column key");
        cat.columns.insert(
            "grade".into(),
            ColumnDef { mode: Mode::Randomized, keys: vec![k], audit_reads: false, state: ColumnPhase::Active },
        );
        g.set_columns(cat).expect("encrypt");
    })));
    let (built, t) = engram_observe::with_trace(|| r.g.property_stats("Emp", "grade").expect("sketch"));
    assert!(built.is_some(), "the statement keeps its answer");
    assert_eq!(
        t.counters().get("graph.property statistics not kept: the property was encrypted while they were built").copied(),
        Some(1),
        "the sketch built across the ENCRYPT was kept"
    );
    let gr = ColumnGrants { decrypt: ["grade".to_string()].into_iter().collect(), search: Default::default() };
    let later = r.g.with_columns(&gr, || r.g.property_stats("Emp", "grade")).expect("keys").0.expect("sketch").expect("a sketch");
    assert!(later.most_common.is_empty() && later.histogram.is_empty(), "a later sketch holds values");
}

/// A sketch of counts alone built across an ENCRYPT is not kept either (the
/// release-candidate sync's review). The build made the property's change
/// log before it scanned, and the ENCRYPT removed it: kept, the sketch had no
/// log to be judged stale by, so however the property was written after, it
/// was served with the counts it was built with until the label's own row
/// count moved.
#[test]
fn a_stats_build_raced_by_an_encrypt_is_not_kept() {
    let r = rig(None);
    // A hundred members, ten of them holding distinct values: too few for a
    // common value or a histogram, so the sketch is its counts alone, and the
    // values-held check that keeps a sampled sketch out does not apply.
    r.ok("UNWIND range(1, 100) AS i CREATE (:Emp {i: i})");
    r.ok("MATCH (e:Emp) WHERE e.i <= 10 SET e.code = e.i");
    let ring = Arc::clone(&r.ring);
    engram_graph::set_stats_built_hook_for_test(Some(Box::new(move |g: &Graph| {
        let mut cat = g.column_catalog();
        let k = ring.create_column_key(Realm(7), 1).expect("column key");
        cat.columns.insert(
            "code".into(),
            ColumnDef { mode: Mode::Randomized, keys: vec![k], audit_reads: false, state: ColumnPhase::Active },
        );
        g.set_columns(cat).expect("encrypt");
    })));
    let built = r.g.property_stats("Emp", "code").expect("sketch").expect("a sketch");
    assert_eq!((built.rows, built.non_null), (100, 10), "the statement keeps its answer");
    assert!(built.most_common.is_empty() && built.histogram.is_empty(), "the sketch is its counts alone");
    // Ninety members written since, past a fifth of the label's rows, and
    // none joined or left it.
    r.ok("MATCH (e:Emp) WHERE e.i > 10 SET e.code = e.i");
    let gr = ColumnGrants { decrypt: ["code".to_string()].into_iter().collect(), search: Default::default() };
    let later = r.g.with_columns(&gr, || r.g.property_stats("Emp", "code")).expect("keys").0.expect("sketch").expect("a sketch");
    assert_eq!(
        later.non_null, 100,
        "the sketch built across the ENCRYPT was kept, and ninety writes since did not make it stale"
    );
}

/// DROP INDEX removes a relationship index's `rvec-` sidecar and a write's
/// `.egrxtmp` temporary too, and nothing of another index's or another
/// file's (the review of #28).
#[test]
fn drop_index_removes_temporaries_and_relationship_sidecars_and_nothing_else() {
    let dir = Dir::new("rvec");
    let r = rig(Some(&dir));
    r.ddl("CREATE VECTOR INDEX rv FOR ()-[e:SIM]-() ON e.v");
    r.ddl("CREATE VECTOR INDEX keep FOR (d:Doc) ON d.v");
    load_docs(&r, 40);
    r.ok(&format!("MATCH (a:Doc), (b:Doc) WHERE a.i = b.i + 1 CREATE (a)-[:SIM {{v: {}}}]->(b)", emb(3)));
    r.ok(&format!("CALL db.index.vector.queryRelationships('rv', 3, {}) YIELD relationship RETURN count(relationship)", emb(3)));
    r.ok(&format!("CALL db.index.vector.queryNodes('keep', 3, {}) YIELD node RETURN count(node)", emb(1)));
    assert!(r.g.persist_retrieval_indexes().expect("persist") >= 2, "both indexes were written");
    let files = dir.sidecars();
    let rvec: Vec<&String> = files.iter().filter(|f| f.starts_with("rvec-")).collect();
    let kept: Vec<String> = files.iter().filter(|f| f.starts_with("vec-")).cloned().collect();
    assert_eq!(rvec.len(), 1, "a relationship index's sidecar: {files:?}");
    // A temporary a crashed write of `rv` left, and a file of nobody's.
    let tmp = rvec[0].replace(".egrx", ".egrxtmp4242-7");
    std::fs::write(dir.0.join(&tmp), b"left by a crash").expect("temporary");
    std::fs::write(dir.0.join("notes.txt"), b"not a sidecar").expect("other file");
    r.ddl("DROP INDEX rv");
    assert_eq!(dir.sidecars(), kept, "DROP INDEX left rv's sidecar or its temporary, or took another index's");
    assert!(dir.0.join("notes.txt").exists(), "DROP INDEX removed a file that is no sidecar");
}

/// The warm-up builds no term index over an encrypted property (the review of
/// #28): a query is refused before it reaches the build, and the warm-up was
/// not — it built one at start from values a backfill had not yet rewritten.
#[test]
fn the_warm_up_builds_no_term_index_over_an_encrypted_property() {
    let r = rig(None);
    r.ddl("CREATE FULLTEXT INDEX notes FOR (d:Doc) ON EACH [d.note]");
    load_docs(&r, 12);
    r.encrypt("note");
    let (_, t) = engram_observe::with_trace(|| r.g.warm());
    assert!(
        t.counters().get("graph.term index over an encrypted property not built").copied().unwrap_or(0) > 0,
        "the warm-up did not refuse the term index: {:?}",
        t.counters()
    );
    assert!(r.g.fulltext_index_stats("notes").is_none(), "the warm-up built a term index over `note`");
}

/// A sidecar a persist wrote across a DROP INDEX is removed (the review of
/// #28): the DROP removed the files it knew of, before this one existed, and
/// nothing would name it again.
#[test]
fn a_sidecar_written_across_a_drop_index_is_removed() {
    let dir = Dir::new("race");
    let r = rig(Some(&dir));
    r.ddl("CREATE VECTOR INDEX emb FOR (d:Doc) ON d.v WITH [d.tag]");
    load_docs(&r, 40);
    r.ok(&format!("CALL db.index.vector.queryNodes('emb', 5, {}) YIELD node RETURN count(node)", emb(1)));
    engram_graph::set_persist_race_hook_for_test(Some(Box::new(|g: &Graph| {
        let stmt = parse_any("DROP INDEX emb").expect("parse");
        run_stmt(g, &stmt, BTreeMap::new()).expect("drop");
    })));
    let (written, t) = engram_observe::with_trace(|| r.g.persist_retrieval_indexes().expect("persist"));
    assert_eq!(written, 0, "a sidecar of a dropped index was counted written");
    assert_eq!(dir.sidecars(), Vec::<String>::new(), "a sidecar written across the DROP INDEX outlived it");
    assert_eq!(
        t.counters()
            .get("graph.retrieval sidecar removed: its index was dropped or its property encrypted while it was written")
            .copied(),
        Some(1)
    );
}

/// A relationship vector index over an encrypted property is neither declared
/// nor served, as a node index is not: declared after the ENCRYPT, it is
/// refused by name and left undeclared; one an ENCRYPT racing its CREATE
/// left — built and cached before the ENCRYPT — is refused by name to a
/// session without DECRYPT, and is neither built nor served from its cache
/// to a session with it.
#[test]
fn a_relationship_vector_index_over_an_encrypted_property_is_neither_declared_nor_served() {
    let r = rig(None);
    load_docs(&r, 12);
    r.ok(&format!("MATCH (a:Doc), (b:Doc) WHERE a.i = b.i + 1 CREATE (a)-[:SIM {{v: {}, w: {}}}]->(b)", emb(3), emb(4)));
    r.ddl("CREATE VECTOR INDEX rv FOR ()-[e:SIM]-() ON e.v");
    let q = format!("CALL db.index.vector.queryRelationships('rv', 3, {}) YIELD relationship RETURN count(relationship)", emb(3));
    assert_eq!(r.ok(&q), vec![vec![Value::Int(3)]], "built and answering before the ENCRYPT");
    // Declared after the ENCRYPT: refused, naming the property.
    r.encrypt("w");
    let late = parse_any("CREATE VECTOR INDEX late FOR ()-[e:SIM]-() ON e.w").expect("parse");
    let e = run_stmt(&r.g, &late, BTreeMap::new()).expect_err("an index declared over an encrypted property").to_string();
    assert!(e.contains("`w` is encrypted"), "{e}");
    // And left undeclared: a refusal after the definition was written would
    // name the property just the same.
    assert!(r.g.index_def("late").expect("catalogue").is_none(), "a refused declaration left its index declared");
    let late_q =
        format!("CALL db.index.vector.queryRelationships('late', 3, {}) YIELD relationship RETURN count(relationship)", emb(3));
    match r.as_(&["w"], &late_q) {
        Err(e) => assert!(e.to_string().contains("no such index `late`"), "{e}"),
        Ok(rows) => panic!("a refused declaration answered: {rows:?}"),
    }
    // What an ENCRYPT racing the CREATE leaves: the index, over a property
    // now encrypted.
    r.encrypt("v");
    // Without DECRYPT: refused by name before anything is read.
    match r.as_(&[], &q) {
        Err(RunError::Forbidden(m)) => assert!(m.contains("`v`") && m.contains("DECRYPT"), "{m}"),
        other => panic!("answered or refused otherwise without DECRYPT: {other:?}"),
    }
    // With it: neither built over the encrypted property nor served from
    // the snapshot built before the ENCRYPT.
    match r.as_(&["v"], &q) {
        Err(e) => assert!(e.to_string().contains("covers the encrypted property `v`"), "{e}"),
        Ok(rows) => panic!("a relationship index over an encrypted property answered: {rows:?}"),
    }
}
