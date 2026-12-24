//! Listings written as WHERE equalities with no map seek the indexes their
//! label declares (ledger L-2170).
//!
//! On a loaded server at build 1034, `MATCH (p:Crocus) WHERE
//! p.userId = $userId AND p.chestnutBloom = $chestnutBloom RETURN ...` took
//! 2.7 to 6.5 s against Neo4j's 17 ms, and a listing behind
//! `($viewerOrgId IS NOT NULL AND f.orgId = $viewerOrgId) AND f.type = $type`
//! scanned. Each is answered here through its declared index: the WHERE form
//! is not the cause, so these hold it there while the replay's reading on a
//! current build says what was.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn rows(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, p.clone()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

/// The read's answer and its counters, traced on its second run (the first
/// builds what it reads).
fn traced(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    rows(g, src, p);
    let (got, trace) = engram_observe::with_trace(|| rows(g, src, p));
    (got, trace.counters().clone())
}

fn probed_a_declared_index(counters: &BTreeMap<String, u64>) -> bool {
    counters
        .iter()
        .any(|(k, v)| *v > 0 && k.contains("probed a declared scoped index"))
}

const CROCUS_RETURN: &str = "RETURN p.id AS id, p.userId AS userId, p.chestnutBloom AS chestnutBloom, \
    p.projectId AS projectId, p.title AS title, p.description AS description, p.status AS status, \
    p.cedarSap AS cedarSap, p.cinderSpan AS cinderSpan, p.workspaceId AS workspaceId, \
    p.acornGrain AS acornGrain, p.acornSpan AS acornSpan, p.depth AS depth, \
    p.createdAt AS createdAt, p.updatedAt AS updatedAt ORDER BY p.createdAt DESC";

/// A LISTING BY OWNER SEEKS ITS OWNER'S INDEX, whichever of its optional
/// filters it carries.
#[test]
fn a_listing_by_owner_seeks_the_index_on_its_owner() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for ddl in [
        "CREATE INDEX crocus_id IF NOT EXISTS FOR (p:Crocus) ON (p.id)",
        "CREATE INDEX crocus_status IF NOT EXISTS FOR (p:Crocus) ON (p.status)",
        "CREATE INDEX crocus_user IF NOT EXISTS FOR (p:Crocus) ON (p.userId)",
        "CREATE INDEX crocus_project IF NOT EXISTS FOR (p:Crocus) ON (p.projectId)",
    ] {
        rows(&g, ddl, &BTreeMap::new());
    }
    rows(
        &g,
        "UNWIND range(1, 20000) AS i CREATE (:Crocus {id: 'p' + toString(i), userId: 'u' + toString(i % 50), \
         chestnutBloom: 'c' + toString(i % 3000), projectId: 'pr' + toString(i % 20), title: 't', description: 'd', \
         status: ['draft', 'running', 'done'][i % 3], cedarSap: 'a', depth: 0, createdAt: toString(100000 + i), \
         updatedAt: toString(100000 + i)})",
        &BTreeMap::new(),
    );
    let mut p = BTreeMap::new();
    p.insert("userId".to_string(), Value::Str("u7".into()));
    p.insert("chestnutBloom".to_string(), Value::Str("c7".into()));
    p.insert("status".to_string(), Value::Str("running".into()));
    // The owner's 400 crocuses (i = 7 + 50k), 134 of them running (i % 3 = 1);
    // c7's 7 (i = 7 + 3000k), every one running.
    for (filter, want) in [
        ("p.userId = $userId", 400),
        ("p.userId = $userId AND p.chestnutBloom = $chestnutBloom", 7),
        ("p.userId = $userId AND p.status = $status", 134),
        ("p.userId = $userId AND p.status = $status AND p.chestnutBloom = $chestnutBloom", 7),
    ] {
        let src = format!("MATCH (p:Crocus) WHERE {filter} {CROCUS_RETURN}");
        let (got, counters) = traced(&g, &src, &p);
        assert_eq!(got.len(), want, "WHERE {filter}: the owner's crocuses");
        assert!(probed_a_declared_index(&counters), "WHERE {filter} read no declared index: {counters:?}");
    }
}

/// A COUNT AND A PAGE SEEK THE INDEX ON THEIR ORGANISATION. The
/// visibility guard `$viewerOrgId IS NOT NULL` folds before the read (fix
/// 69), and what is left seeks the declared index on orgId.
#[test]
fn a_count_and_a_page_seek_the_index_on_their_organisation() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for ddl in [
        "CREATE CONSTRAINT cairn_org_mark IF NOT EXISTS FOR (f:Cairn) REQUIRE (f.orgId, f.repositoryId, f.fingerprint) IS UNIQUE",
        "CREATE INDEX cairn_org IF NOT EXISTS FOR (f:Cairn) ON (f.orgId)",
        "CREATE INDEX cairn_org_repo IF NOT EXISTS FOR (f:Cairn) ON (f.orgId, f.repositoryId)",
        "CREATE INDEX cairn_lifecycle IF NOT EXISTS FOR (f:Cairn) ON (f.lifecycle)",
        "CREATE INDEX cairn_last IF NOT EXISTS FOR (f:Cairn) ON (f.acornHollow)",
        "CREATE INDEX cairn_branch IF NOT EXISTS FOR (f:Cairn) ON (f.branch)",
    ] {
        rows(&g, ddl, &BTreeMap::new());
    }
    rows(
        &g,
        "UNWIND range(1, 20000) AS i CREATE (:Cairn {id: 'f' + toString(i), orgId: 'o' + toString(i % 40), \
         repositoryId: 'r' + toString(i % 400), fingerprint: 'fp' + toString(i), type: 't' + toString(i % 7), \
         lifecycle: 'open', branch: 'main', createdAt: toString(100000 + i), acornHollow: toString(200000 + i)})",
        &BTreeMap::new(),
    );
    let mut p = BTreeMap::new();
    p.insert("viewerOrgId".to_string(), Value::Str("o3".into()));
    p.insert("type".to_string(), Value::Str("t2".into()));
    p.insert("offset".to_string(), Value::Int(0));
    p.insert("limit".to_string(), Value::Int(50));
    let w = "WHERE ($viewerOrgId IS NOT NULL AND f.orgId = $viewerOrgId) AND f.type = $type";

    // The organisation's 500 cairns (i = 3 + 40k), of each type a seventh:
    // i = 3 + 40k with i % 7 = 2, one in every seven of them.
    let (got, counters) = traced(&g, &format!("MATCH (f:Cairn) {w} RETURN count(f) AS total"), &p);
    assert_eq!(got, vec![vec![Value::Int(71)]], "the organisation's cairns of the type");
    assert!(probed_a_declared_index(&counters), "the count read no declared index: {counters:?}");

    let page = format!(
        "MATCH (f:Cairn) {w} WITH f ORDER BY coalesce(f.acornHollow, f.createdAt) DESC \
         SKIP toInteger($offset) LIMIT toInteger($limit) OPTIONAL MATCH (f)-[:DRIFTS_TO_GRAFTS_ONTO]->(c:Cowslip) \
         RETURN f {{ .*, chestnutDrift: coalesce(c.chestnutDrift, f.chestnutDrift) }} AS f"
    );
    let (got, counters) = traced(&g, &page, &p);
    assert_eq!(got.len(), 50, "a full page");
    assert!(probed_a_declared_index(&counters), "the page read no declared index: {counters:?}");
}
