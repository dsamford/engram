#![allow(clippy::disallowed_methods)]
//! What a statement read across a refused read is never kept for the
//! statements after it (remediation plan M26, NEW-1's residue).
//!
//! A read the key view refused answers none: the value's key could not be
//! produced, so the statement fails — but whatever it gathered meanwhile
//! holds that value as absent. Kept, a memo of it answered the next
//! statement after the key came back with the value missing, and nothing
//! retired it until the property next changed: a wrong answer, unrefused,
//! for as long as the data stood still. So every cache the graph keeps
//! between statements asks one question before it keeps anything — did the
//! work's key view refuse a read? — and keeps nothing if it did.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use engram_crypto::{
    Custodian, KeyError, KeyId, KeyMaterial, KeyRing, KeyRingConfig, KeyTable, LocalCustodian, MemoryKeyTable,
    SystemKeyRng, WrappedKey,
};
use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, GraphError, RunError, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

fn ddl(g: &Graph, q: &str) {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{q}`: {e}"));
}

/// A statement's rows, or why it was refused.
type Rows = Result<Vec<Vec<Value>>, RunError>;

fn run(g: &Graph, q: &str) -> Rows {
    let s = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_query(g, &s, BTreeMap::new()).map(|r| r.rows)
}

fn traced(g: &Graph, q: &str) -> (Rows, BTreeMap<String, u64>) {
    let (r, t) = engram_observe::with_trace(|| run(g, q));
    (r, t.counters().iter().map(|(k, v)| (k.clone(), *v)).collect())
}

fn counter(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// A refusal of a read whose key could not be produced, as a statement sees it.
fn refused_for_its_key(e: &RunError) -> bool {
    matches!(
        e,
        RunError::Graph(GraphError::Store(engram_store::StoreError::ReadRefused(
            engram_store::AtRestError::Unavailable(_)
        )))
    )
}

/// The keystore's custodian, answering until `left` unwraps have been made
/// and `Unavailable` after — a key manager whose outage begins partway
/// through a piece of work.
struct FailsAfter {
    inner: LocalCustodian,
    left: AtomicUsize,
}

impl FailsAfter {
    fn new() -> Arc<FailsAfter> {
        Arc::new(FailsAfter {
            inner: LocalCustodian::new(vec![(1, [5; 32])], Arc::new(SystemKeyRng::new())),
            left: AtomicUsize::new(usize::MAX),
        })
    }

    /// Answer `n` more unwraps, then none.
    fn fail_after(&self, n: usize) {
        self.left.store(n, Ordering::SeqCst);
    }
}

impl Custodian for FailsAfter {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn root_epoch(&self) -> u32 {
        self.inner.root_epoch()
    }
    fn wrap(&self, id: KeyId, material: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        self.inner.wrap(id, material)
    }
    fn unwrap(&self, id: KeyId, wrapped: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        let took = self.left.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
        if took.is_err() {
            return Err(KeyError::Unavailable {
                detail: "the key manager stopped answering".into(),
            });
        }
        self.inner.unwrap(id, wrapped)
    }
}

/// A store sealed at rest under `custodian`, its values in segment files.
struct Rig {
    ring: Arc<KeyRing>,
    table: Arc<MemoryKeyTable>,
    store: Store,
    dir: std::path::PathBuf,
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Rig {
    fn new(name: &str, custodian: Arc<dyn Custodian>) -> Rig {
        let table = Arc::new(MemoryKeyTable::new());
        let ring = Arc::new(KeyRing::new(
            custodian,
            Arc::clone(&table) as Arc<dyn KeyTable>,
            Arc::new(SystemKeyRng::new()),
            KeyRingConfig::default(),
        ));
        let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
        let dir = std::env::temp_dir().join(format!("engram-m26-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        Rig { ring, table, store, dir }
    }

    /// A graph over the store, fresh: nothing of the values is held above it.
    fn graph(&self) -> Graph {
        Graph::new(self.store.clone(), Realm(1), Namespace(1))
    }

    /// Every value to disk, sealed at rest behind a small block cache.
    fn to_disk(&self) -> Arc<engram_store::paged::BlockCache> {
        self.store.into_paged(&self.dir, 64 << 10).expect("into paged")
    }

    /// The realm's keys out of the ring, and its key table unreadable: no
    /// key of the realm can be produced until [`Rig::key_returns`].
    fn outage(&self) {
        self.ring.evict(Realm(1));
        self.table.set_offline(true);
    }

    fn key_returns(&self) {
        self.table.set_offline(false);
    }
}

/// Six forums, 120 people; person i is a member of forum (i % 6) with
/// `joinDate = i % 20`.
fn memberships(g: &Graph) {
    ddl(g, "UNWIND range(0, 5) AS f CREATE (:Forum {id: f})");
    ddl(g, "UNWIND range(0, 119) AS i CREATE (:Person {id: i})");
    ddl(
        g,
        "MATCH (f:Forum), (p:Person) WHERE f.id = p.id % 6 CREATE (f)-[:HAS_MEMBER {joinDate: p.id % 20}]->(p)",
    );
}

const MEMBERS: &str = "MATCH (f:Forum)-[m:HAS_MEMBER]->(p:Person) WHERE m.joinDate > 12 \
                       RETURN count(p) AS c";

/// The relationship property values a statement reads are kept for the next
/// one (`Graph::rel_props_aligned`). A statement that met a key outage reads
/// every value as absent; kept, those absences answered the statement after
/// the key came back — no membership passes `m.joinDate > 12` — from memory,
/// with no read and no error.
#[test]
fn a_cache_built_across_a_refused_read_is_not_served_after_the_key_returns() {
    const KEPT: &str = "graph.relationship property values kept for the next statement";
    const SERVED: &str = "graph.relationship property served from values already read";
    let rig = Rig::new("relprops", Arc::new(LocalCustodian::new(vec![(1, [6; 32])], Arc::new(SystemKeyRng::new()))));
    memberships(&rig.graph());
    rig.to_disk();
    let truth = run(&rig.graph(), MEMBERS).expect("the answer, from a graph of its own");
    assert_eq!(truth, vec![vec![Value::Int(42)]], "the fixture: 7 of every 20 dates are past 12");
    let g = rig.graph();
    // While the key is there: its structure, and the names the statement
    // reads, through the interpreter's path, which keeps no values — so a
    // statement in the outage reaches the relationships' values through what
    // is already resident, and the outage meets it there.
    let _ = g.warm();
    g.set_columnar_scans(false);
    assert_eq!(run(&g, MEMBERS).expect("the names, resolved"), truth);
    g.set_columnar_scans(true);

    rig.outage();
    let (refused, _) = traced(&g, MEMBERS);
    let e = refused.expect_err("a statement whose values' key is unavailable was answered");
    assert!(refused_for_its_key(&e), "refused for its key, transiently: {e}");

    rig.key_returns();
    let (after, c) = traced(&g, MEMBERS);
    assert_eq!(
        after.expect("the key is back"),
        truth,
        "a statement after the key returned was answered from what the refused one kept (served {})",
        counter(&c, SERVED)
    );
    assert!(counter(&c, KEPT) > 0, "the values were read afresh, and kept now: {c:?}");
}

const DOCS: u32 = 60;

/// `DOCS` documents, `v` from 0 to `DOCS - 1`, `tag` one of five, and one
/// citer of each.
fn documents(g: &Graph, from: u32, to: u32) {
    ddl(
        g,
        &format!(
            "UNWIND range({from}, {to}) AS i CREATE (:Doc {{v: i, tag: 't' + toString(i % 5)}})<-[:MIGRATES_TO]-(:Citer {{i: i}})"
        ),
    );
}

/// A key outage that begins partway through an index's build: the build
/// opened what it could, the rest was refused, and the statement failed.
/// What it built — the range index over `tag` and the set of documents a
/// constant hop end resolves to — is the build's own, never kept: after the
/// key returns, the next statement answers in full.
#[test]
fn a_key_outage_during_an_index_build_keeps_nothing_the_build_made() {
    let custodian = FailsAfter::new();
    let rig = Rig::new("build", Arc::clone(&custodian) as Arc<dyn Custodian>);
    let writer = rig.graph();
    ddl(&writer, "CREATE INDEX FOR (d:Doc) ON (d.tag)");
    // Two halves, each to disk under a generation of its own, so the build
    // needs two keys and the outage can begin between them.
    documents(&writer, 0, DOCS / 2 - 1);
    let cache = rig.to_disk();
    rig.store.at_rest().expect("sealed").rotate(Realm(1)).expect("rotate");
    documents(&writer, DOCS / 2, DOCS - 1);
    rig.store.seal();
    rig.store.spill_sealed_into(&rig.dir, &cache).expect("spill");
    // The range index over `tag`: as a seek, as the seed of a hop, and as
    // what resolves a hop's constant end into the set of documents it names
    // (`Graph::constant_end_ids`), which is kept for the next statement.
    for (q, columnar) in [
        ("MATCH (d:Doc) WHERE d.tag = 't3' RETURN count(d) AS c", true),
        ("MATCH (c:Citer)-[:MIGRATES_TO]->(d:Doc {tag: 't3'}) RETURN count(c) AS c", false),
        ("MATCH (c:Citer) OPTIONAL MATCH (c)-[r:MIGRATES_TO]->(:Doc {tag: 't3'}) RETURN count(r) AS c", true),
    ] {
        let truth = run(&rig.graph(), q).expect("the answer, from a graph of its own");
        assert_eq!(truth, vec![vec![Value::Int(i64::from(DOCS / 5))]], "the fixture: `{q}`");
        let g = rig.graph();
        g.set_columnar_scans(columnar);
        // While the key is there: the graph's counts, its labels' members and
        // its relationships, which read no `tag` — so the outage meets the
        // statement in the index's build.
        for warm in [
            "MATCH (d:Doc) RETURN count(d) AS c",
            "MATCH (c:Citer)-[:MIGRATES_TO]->(d:Doc) RETURN count(c) AS c",
        ] {
            assert_eq!(run(&g, warm).expect("warm"), vec![vec![Value::Int(i64::from(DOCS))]]);
        }
        // The namespace's key and the first generation open; the second does
        // not: the outage begins inside the build.
        rig.ring.evict(Realm(1));
        custodian.fail_after(2);
        let e = run(&g, q).expect_err("a build that met a key outage was answered");
        assert!(refused_for_its_key(&e), "refused for its key, transiently: {e}");
        custodian.fail_after(usize::MAX);
        assert_eq!(run(&g, q).expect("the key is back"), truth, "after the outage, `{q}`");
    }
}

/// An index over relationships' property is made of two reads, the property's and which relationships
/// are of the type; and a point index of one. An outage that begins as one is made leaves nothing of it.
#[test]
fn a_key_outage_as_an_index_over_relationships_or_points_is_made_keeps_nothing_of_it() {
    const LINKS: i64 = 1_200;
    let custodian = FailsAfter::new();
    let rig = Rig::new("relindex", Arc::clone(&custodian) as Arc<dyn Custodian>);
    let writer = rig.graph();
    ddl(&writer, "CREATE INDEX FOR ()-[r:LINK]-() ON (r.day)");
    ddl(&writer, "CREATE POINT INDEX FOR (p:Place) ON (p.at)");
    let half = |from: i64, to: i64| {
        ddl(
            &writer,
            &format!("UNWIND range({from}, {to}) AS i CREATE (:Place {{at: point({{x: i % 100, y: i % 7}})}})-[:LINK {{day: i % 100}}]->(:End)"),
        );
    };
    // Two halves under a key each, so that the outage can begin between them.
    half(0, LINKS / 2 - 1);
    let cache = rig.to_disk();
    rig.store.at_rest().expect("sealed").rotate(Realm(1)).expect("rotate");
    half(LINKS / 2, LINKS - 1);
    rig.store.seal();
    rig.store.spill_sealed_into(&rig.dir, &cache).expect("spill");
    for (q, by) in [
        ("MATCH ()-[r:LINK {day: 7}]->() RETURN count(r) AS c", "interp.relationships sought by a declared index"),
        ("MATCH (p:Place) WHERE point.withinBBox(p.at, point({x: 7, y: 0}), point({x: 7, y: 6})) RETURN count(p) AS c", "interp.nodes sought by a point index"),
    ] {
        let truth = run(&rig.graph(), q).expect("the answer, from a graph of its own");
        let g = rig.graph();
        // While the key is there: the counts and the names, which read neither property.
        for warm in ["MATCH (p:Place) RETURN count(p) AS c", "MATCH ()-[r:LINK]->() RETURN count(r) AS c"] {
            assert_eq!(run(&g, warm).expect("warm"), vec![vec![Value::Int(LINKS)]]);
        }
        rig.ring.evict(Realm(1));
        custodian.fail_after(2);
        let e = run(&g, q).expect_err("a build that met a key outage was answered");
        assert!(refused_for_its_key(&e), "refused for its key, transiently: {e}");
        custodian.fail_after(usize::MAX);
        let (after, c) = traced(&g, q);
        assert_eq!(after.expect("the key is back"), truth, "after the outage, `{q}`");
        assert!(counter(&c, by) > 0, "the premise: by the index: `{q}`: {c:?}");
    }
}
