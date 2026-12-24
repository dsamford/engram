//! A start that requires no label but carries an inline map, whose WHERE
//! implies the node carries one of several labels, is found from each label's
//! declared seek of its map and never from every node (ledger L-2372).
//!
//! An application writes a revision of a document of any kind: `MATCH (d {id:
//! $surfaceId}) WHERE d:Document OR d:Glacier OR d:Granite OR
//! d:Hemlock CREATE (r:Briar ...)`. The writing matcher found a
//! start with no label from the labels its WHERE implies (ledger L-2216) only
//! when the pattern held no map, so this one walked every node of the
//! partition: 168.7 s of execute on a loaded server on 2026-11-29, behind which the
//! application's in-process follower passed its backlog bound and dropped 1,612
//! writes. Neo4j answers it by a seek of each label's index. Now the map's
//! entries are offered to each label's declared seek, as a WHERE equality's
//! are, on the writing matcher, the general read lane and the columnar lane.
//!
//! Two things the walk of every node gave for free are kept (the security
//! session's review):
//! - under precision locking, a node another transaction makes match the
//!   start meanwhile, in any of the implied labels, refuses this commit: each
//!   label's predicate is registered;
//! - under a scope that hides one of the labels, that label's seek finds
//!   nothing the session may not see, its index declared and holding the
//!   node.
//!
//! Every answer is also checked against a twin graph that declares no index.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{AccessScope, Graph, GraphTxn, Visibility, run_query, run_stmt, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const EVERY_NODE: &str = "interp.seed walked every node";
const SOUGHT: &str = "interp.seed sought the labels its WHERE implies by their declared indexes";
const COLUMNAR_SOUGHT: &str = "interp.columnar scan sought the labels its WHERE implies, a label at a time";

/// Past the floor a label is sought at (512 nodes), 2,000 each; `Hemlock`
/// holds three, under it; `Archive` holds none.
const KINDS: [&str; 3] = ["Document", "Glacier", "Granite"];

fn run(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> Result<Vec<Vec<Value>>, String> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, p.clone()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn ok(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    run(g, src, p).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

/// The corpus on `store`, through `g`: each kind, `Hemlock` and `Archive`
/// declaring an index on `id` when `indexed`.
fn corpus_on(g: &Graph, indexed: bool) {
    let none = BTreeMap::new();
    if indexed {
        for label in KINDS.iter().chain(&["Hemlock", "Archive"]) {
            let ddl = format!("CREATE INDEX {}_id FOR (n:{label}) ON (n.id)", label.to_lowercase());
            run_stmt(g, &parse_any(&ddl).expect("parse"), BTreeMap::new()).expect("ddl");
        }
    }
    for label in KINDS {
        ok(g, &format!("UNWIND range(1, 2000) AS i CREATE (:{label} {{id: '{label}-' + toString(i)}})"), &none);
    }
    ok(g, "UNWIND range(1, 3) AS i CREATE (:Hemlock {id: 'Hemlock-' + toString(i)})", &none);
    ok(g, "UNWIND range(1, 30000) AS i CREATE (:Other {id: 'Other-' + toString(i)})", &none);
    // A node of a label no branch names, with a kind's id: never matched.
    ok(g, "CREATE (:Other {id: 'Glacier-77', twin: true})", &none);
    ok(g, "MATCH (d:Glacier {id: 'Glacier-77'}) CREATE (d)-[:FORAGES_IN]->(:Aster {id: 'p-1'})", &none);
    if indexed {
        // The declared indexes built once, by a seek of each.
        for label in KINDS {
            ok(g, &format!("MATCH (n:{label} {{id: '{label}-1'}}) RETURN count(n)"), &none);
        }
    }
}

fn corpus(indexed: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    corpus_on(&g, indexed);
    g
}

fn id(v: &str) -> BTreeMap<String, Value> {
    BTreeMap::from([("id".to_string(), Value::Str(v.to_string()))])
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

const KIND_TEST: &str = "d:Document OR d:Glacier OR d:Granite OR d:Hemlock OR d:Archive";

/// An application's revision of a document of any kind, by its id in the map.
fn revise() -> String {
    format!("MATCH (d {{id: $id}}) WHERE {KIND_TEST} CREATE (r:Briar {{of: d.id}}) RETURN labels(d), r.of")
}

fn revisions(g: &Graph, of: &str) -> usize {
    ok(g, "MATCH (r:Briar {of: $id}) RETURN r", &id(of)).len()
}

/// THE APPLICATION'S REVISION FINDS ITS DOCUMENT FROM EACH KIND'S DECLARED INDEX
/// OF ITS MAP: no walk of every node, a handful of store reads, one revision
/// of the right node, and the answer and the write of the graph with no index.
#[test]
fn a_revision_of_a_document_of_any_kind_finds_it_from_each_kinds_declared_index() {
    let g = corpus(true);
    let twin = corpus(false);
    for (what, key) in [
        ("one of a kind past the floor", "Glacier-77"),
        ("one of the kind under the floor", "Hemlock-2"),
        ("none of any kind", "Other-5"),
    ] {
        let p = id(key);
        let want = ok(&twin, &revise(), &p);
        let (rows, trace) = engram_observe::with_trace(|| ok(&g, &revise(), &p));
        let c = trace.counters();
        assert_eq!(rows, want, "{what}: the revision answers otherwise than on the graph with no index");
        assert_eq!(count(c, EVERY_NODE), 0, "{what}: the writing statement walked every node: {c:#?}");
        assert_eq!(count(c, SOUGHT), 1, "{what}: the labels were not sought: {c:#?}");
        assert!(count(c, "store.gets") <= 60, "{what}: {} store gets: {c:#?}", count(c, "store.gets"));
        assert_eq!(revisions(&g, key), revisions(&twin, key), "{what}: the revisions written");
    }
    assert_eq!(revisions(&g, "Glacier-77"), 1, "one revision, of the Glacier and not of the Other that shares its id");
    assert_eq!(revisions(&g, "Other-5"), 0, "a node of no kind named was revised");
}

/// The same start on the READ lanes: the general one (a second clause) and
/// the columnar one (a single counting clause), each seeking each kind.
#[test]
fn a_read_by_the_map_seeks_each_kind_on_either_lane() {
    let g = corpus(true);
    let twin = corpus(false);
    let general = format!(
        "MATCH (d {{id: $id}}) WHERE {KIND_TEST} OPTIONAL MATCH (d)-[:FORAGES_IN]->(p:Aster) RETURN d.id, collect(p.id)"
    );
    let counting = format!("MATCH (d {{id: $id}}) WHERE {KIND_TEST} RETURN count(d)");
    for key in ["Glacier-77", "Hemlock-2", "Other-5"] {
        let p = id(key);
        for columnar in [true, false] {
            g.set_columnar_scans(columnar);
            let (rows, trace) = engram_observe::with_trace(|| ok(&g, &general, &p));
            let c = trace.counters();
            assert_eq!(rows, ok(&twin, &general, &p), "{key}, columnar {columnar}: the general read");
            assert_eq!(count(c, EVERY_NODE), 0, "{key}, columnar {columnar}: every node was walked: {c:#?}");
            assert_eq!(count(c, SOUGHT), 1, "{key}, columnar {columnar}: the labels were not sought: {c:#?}");
        }
        g.set_columnar_scans(true);
        let (rows, trace) = engram_observe::with_trace(|| ok(&g, &counting, &p));
        let c = trace.counters();
        assert_eq!(rows, ok(&twin, &counting, &p), "{key}: the count");
        assert_eq!(count(c, COLUMNAR_SOUGHT) + count(c, SOUGHT), 1, "{key}: the count's kinds were not sought: {c:#?}");
        assert!(count(c, "store.gets") <= 60, "{key}: {} store gets: {c:#?}", count(c, "store.gets"));
    }
}

/// Run a statement inside `txn`, leaving the transaction OPEN.
fn run_in(g: &Graph, txn: GraphTxn, src: &str, p: &BTreeMap<String, Value>) -> (GraphTxn, usize) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (txn, r) = g.with_txn(txn, || run_query(g, &q, p.clone()));
    (txn, r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows.len())
}

/// T1 runs `revision` (a revision of a document by an id no node has yet),
/// then writes; T2 commits a node of `label` with that id in between.
/// Whether T1 committed.
fn stage_phantom_of(revision: &str, label: &str, precision: bool) -> bool {
    let store = Store::new();
    let t1 = Graph::new(store.clone(), Realm(1), Namespace(1));
    let t2 = Graph::new(store.clone(), Realm(1), Namespace(1));
    corpus_on(&t1, true);
    t1.set_precision_locking(precision);
    t2.set_precision_locking(precision);
    let p = id("Made-Meanwhile");
    let txn = t1.open_txn();
    let (txn, found) = run_in(&t1, txn, revision, &p);
    assert_eq!(found, 0, "the premise: no node has the id yet");
    let made = t2.open_txn();
    let (made, _) = run_in(&t2, made, &format!("CREATE (:{label} {{id: 'Made-Meanwhile'}})"), &BTreeMap::new());
    t2.commit_owned(made).expect("T2 commits the node first");
    let (txn, _) = run_in(&t1, txn, "CREATE (:Audit {revised: 0})", &BTreeMap::new());
    t1.commit_owned(txn).is_ok()
}

fn stage_phantom(label: &str, precision: bool) -> bool {
    stage_phantom_of(&revise(), label, precision)
}

/// A NODE MADE MEANWHILE IN ANY IMPLIED LABEL REFUSES THE REVISION'S COMMIT
/// UNDER PRECISION LOCKING: a kind past the floor (sought by its index), the
/// kind under it (walked), and a label NO NODE HAS EVER CARRIED (`Archive`,
/// its index declared). Each label's predicate is registered, as `MATCH
/// (a:L {key: $v})` registers its own: `Archive`'s by its name, as it has no
/// token yet, and the node made in it meanwhile, its first, refuses the
/// commit as one in a label in use does (ledger L-2373). The single-label
/// form `MATCH (d:Archive {id: $id})` is refused alike.
#[test]
fn a_node_made_meanwhile_in_any_implied_label_refuses_the_revisions_commit() {
    for label in ["Glacier", "Hemlock", "Archive"] {
        assert!(
            !stage_phantom(label, true),
            "a {label} made meanwhile with the revision's id did not refuse its commit under precision locking"
        );
    }
    let single = "MATCH (d:Archive {id: $id}) CREATE (r:Briar {of: d.id}) RETURN labels(d), r.of";
    assert!(
        !stage_phantom_of(single, "Archive", true),
        "an Archive made meanwhile, the label's first, did not refuse the single-label form's commit"
    );
    // A node of a label no branch names is no phantom of this start.
    assert!(stage_phantom("Other", true), "an Other made meanwhile refused the revision's commit");
}

/// UNDER A SCOPE THAT HIDES A KIND, THAT KIND'S SEEK FINDS NOTHING: Granite
/// is past the floor and declares its index, so its seek holds the node; the
/// session may not see it, and no revision is written. The kinds it may see
/// are revised as before, from their seeks.
#[test]
fn under_a_scope_that_hides_a_kind_its_seek_finds_nothing() {
    let g = corpus(true);
    let hides = Arc::new(AccessScope {
        labels: Visibility {
            only: None,
            hidden: BTreeSet::from(["Granite".to_string()]),
        },
        ..AccessScope::default()
    });
    let (rows, trace) = engram_observe::with_trace(|| with_access(Some(hides.clone()), || ok(&g, &revise(), &id("Granite-5"))));
    let c = trace.counters();
    assert_eq!(rows, Vec::<Vec<Value>>::new(), "a Granite the session may not see was matched");
    assert_eq!(count(c, EVERY_NODE), 0, "every node was walked: {c:#?}");
    assert_eq!(revisions(&g, "Granite-5"), 0, "a revision was written against a hidden Granite");
    // The premise: unscoped, the Granite's seek finds it.
    assert_eq!(ok(&g, &revise(), &id("Granite-6")).len(), 1, "the premise: the Granite is found unscoped");
    // A kind the session may see, under the same scope.
    let seen = with_access(Some(hides), || ok(&g, &revise(), &id("Document-9")));
    assert_eq!(seen.len(), 1, "a Document the session may see was not revised");
}
