#![allow(clippy::disallowed_methods)]
//! A property a statement tests only with `IS [NOT] NULL` is not read for its
//! value (ledger L-2178).
//!
//! The production constrained-retrieval count, `MATCH (node:Fennel)
//! WHERE node.embedding IS NOT NULL AND (<visibility, with an EXISTS>) RETURN
//! count(DISTINCT node)`, filtered its seed on the embedding's presence and
//! then bound every surviving article from the label's columns WITH its
//! 1,024-float embedding, to test again that it was there. On a loaded server
//! (2026-11-09) that held 1.1 to 1.9 GB of working memory a statement over
//! 27,520 articles, and statements were refused under memory pressure where
//! Neo4j answered. A start is now bound with such a property's presence alone.
//!
//! A statement that reads the value anywhere, or passes the node on, still
//! binds the value. A WITH that only carries the node (`WITH node WHERE ..`,
//! as an application's count is sent since it excludes quarantined rows) reads
//! nothing of it, and the presence test after it is still a presence test
//! (ledger L-2293).

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_observe::with_trace;
use engram_store::Store;

fn run(g: &Graph, src: &str, params: &BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    run_query(g, &parse_statement(src).expect("parses"), params.clone())
        .unwrap_or_else(|e| panic!("{src}: {e:?}"))
        .rows
}

/// The production count's shape: a presence test, then a visibility
/// disjunction with an EXISTS over the project the node belongs to.
const COUNT: &str = "MATCH (node:KA) WHERE node.embedding IS NOT NULL AND ((((coalesce(node.scope, '') IN ['organization'] \
     AND ($viewerOrgId IS NULL OR node.orgId = $viewerOrgId)) OR node.userId = $viewerId \
     OR EXISTS { MATCH (node)-[:FORAGES_IN]->(p:Pansy) WHERE p.ownerId = $viewerId })) \
     AND ($secretsGateEnforcing = false OR NOT (node:KA) OR node.chestnutStalk IN ['clean', 'accepted_risk'])) \
     RETURN count(DISTINCT node) AS n";

const DIM: i64 = 256;

/// 400 articles, every fifth without an embedding; every tenth belongs to
/// the viewer's project.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE (:Pansy {id: 1, ownerId: 'u1'})", &BTreeMap::new());
    let emb: Vec<Value> = (0..DIM).map(|i| Value::Float(i as f64 / DIM as f64 + 0.5)).collect();
    let mut p = BTreeMap::new();
    p.insert("emb".to_string(), Value::List(emb.into()));
    for i in 0..400i64 {
        p.insert("i".to_string(), Value::Int(i));
        run(
            &g,
            "CREATE (n:KA {id: $i, userId: 'u' + toString($i % 7), orgId: 'o1', scope: 'personal', chestnutStalk: 'clean'}) \
             SET n.embedding = CASE WHEN $i % 5 = 0 THEN null ELSE $emb END \
             WITH n WHERE $i % 10 = 1 MATCH (k:Pansy {id: 1}) CREATE (n)-[:FORAGES_IN]->(k)",
            &p,
        );
    }
    g
}

fn viewer() -> BTreeMap<String, Value> {
    let mut params = BTreeMap::new();
    params.insert("viewerId".to_string(), Value::Str("u1".into()));
    params.insert("viewerOrgId".to_string(), Value::Str("o2".into()));
    params.insert("secretsGateEnforcing".to_string(), Value::Bool(false));
    params
}

/// Both the column walk and the general path, which must agree.
fn both_modes(g: &Graph, src: &str, params: &BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    g.set_columnar_scans(false);
    let general = run(g, src, params);
    g.set_columnar_scans(true);
    let fast = run(g, src, params);
    assert_eq!(fast, general, "the column walk and the general path agree: {src}");
    fast
}

fn holds_the_embedding_column(g: &Graph) -> bool {
    g.cached_prop_columns().iter().any(|(l, p, presence)| l == "KA" && p == "embedding" && !presence)
}

#[test]
fn the_production_count_binds_the_embedding_by_presence_alone() {
    let g = graph();
    let params = viewer();
    // userId 'u1': ids 1, 8, 15, …; and the project's: ids 1, 11, 21, …
    // Less those without an embedding (every fifth: none of 1 mod 10, and
    // of the u1 ids those that are 0 mod 5).
    let rows = both_modes(&g, COUNT, &params);
    let expected = (0..400i64).filter(|i| i % 5 != 0 && (i % 7 == 1 || i % 10 == 1)).count() as i64;
    assert_eq!(rows, vec![vec![Value::Int(expected)]]);
    let (_, t) = with_trace(|| run(&g, COUNT, &params));
    let presence = ["interp.seed presence-only property bound from the label's presence column", "interp.seed presence-only property bound by a presence gather"]
        .iter()
        .map(|c| t.counters().get(*c).copied().unwrap_or(0))
        .sum::<u64>();
    assert!(presence >= 1, "the start's embedding was bound from its presence: {:?}", t.counters());
    assert!(!holds_the_embedding_column(&g), "no statement read the embedding's values, so none was kept");
}

#[test]
fn is_null_and_is_not_null_partition_the_label() {
    let g = graph();
    let p = BTreeMap::new();
    let present = both_modes(&g, "MATCH (n:KA) WHERE n.embedding IS NOT NULL AND n.orgId = 'o1' RETURN count(n) AS c", &p);
    let absent = both_modes(&g, "MATCH (n:KA) WHERE n.embedding IS NULL AND n.orgId = 'o1' RETURN count(n) AS c", &p);
    assert_eq!(present, vec![vec![Value::Int(320)]]);
    assert_eq!(absent, vec![vec![Value::Int(80)]]);
}

#[test]
fn a_statement_that_reads_the_value_still_binds_it() {
    let g = graph();
    let p = BTreeMap::new();
    // The exact arm's shape: a presence test, then the value through a WITH.
    let rows = both_modes(
        &g,
        "MATCH (node:KA) WHERE node.embedding IS NOT NULL AND node.userId = 'u1' WITH DISTINCT node \
         WHERE size(node.embedding) = 256 RETURN count(node) AS c, sum(size(node.embedding)) AS s",
        &p,
    );
    let n = (0..400i64).filter(|i| i % 5 != 0 && i % 7 == 1).count() as i64;
    assert_eq!(rows, vec![vec![Value::Int(n), Value::Int(n * DIM)]]);
    // In the same clause.
    let rows = both_modes(
        &g,
        "MATCH (node:KA) WHERE node.embedding IS NOT NULL AND size(node.embedding) > 0 AND node.userId = 'u1' RETURN count(node) AS c",
        &p,
    );
    assert_eq!(rows, vec![vec![Value::Int(n)]]);
    // Passed on whole, and read after.
    let rows = both_modes(
        &g,
        "MATCH (node:KA) WHERE node.embedding IS NOT NULL AND node.id = 3 WITH node RETURN node.embedding[0] AS first",
        &p,
    );
    assert_eq!(rows, vec![vec![Value::Float(0.5)]]);
    // Returned whole: the node carries its real embedding.
    let rows = run(&g, "MATCH (node:KA) WHERE node.embedding IS NOT NULL AND node.id = 3 RETURN node", &p);
    let [row] = rows.as_slice() else { panic!("one row: {rows:?}") };
    let Value::Node { props, .. } = &row[0] else { panic!("a node: {row:?}") };
    assert!(matches!(props.get("embedding"), Some(Value::List(l)) if l.len() == DIM as usize), "{props:?}");
}

#[test]
fn a_map_projection_or_properties_reads_the_value() {
    let g = graph();
    let p = BTreeMap::new();
    let rows = both_modes(
        &g,
        "MATCH (node:KA) WHERE node.embedding IS NOT NULL AND node.id = 3 RETURN size(node {.embedding}.embedding) AS s",
        &p,
    );
    assert_eq!(rows, vec![vec![Value::Int(DIM)]]);
    let rows = both_modes(
        &g,
        "MATCH (node:KA) WHERE node.embedding IS NOT NULL AND node.id = 3 RETURN size(properties(node).embedding) AS s",
        &p,
    );
    assert_eq!(rows, vec![vec![Value::Int(DIM)]]);
}

fn presence_bound(t: &engram_observe::Trace) -> u64 {
    [
        "interp.seed presence-only property bound from the label's presence column",
        "interp.seed presence-only property bound by a presence gather",
    ]
    .iter()
    .map(|c| t.counters().get(*c).copied().unwrap_or(0))
    .sum()
}

/// Every use that can see the node's properties beyond the test reads it
/// whole, and binds the real embedding: a collect, a computed key, keys(), a
/// map projection of everything, a function given the node, and a CALL
/// subquery the node is imported into. Each over all 320 embedded articles,
/// so the column-bound start is the path taken.
#[test]
fn every_use_that_can_see_the_properties_binds_the_value() {
    let g = graph();
    let mut p = BTreeMap::new();
    p.insert("k".to_string(), Value::Str("embedding".into()));
    let head = "MATCH (node:KA) WHERE node.embedding IS NOT NULL ";
    for (what, tail, want) in [
        ("collect", "WITH collect(node) AS ns RETURN size(ns) AS n, size(ns[0].embedding) AS s", Some(vec![Value::Int(320), Value::Int(DIM)])),
        ("a computed key", "RETURN count(*) AS n, min(size(node[$k])) AS s", Some(vec![Value::Int(320), Value::Int(DIM)])),
        ("keys()", "RETURN count(*) AS n, min(size(keys(node))) AS k", Some(vec![Value::Int(320), Value::Int(6)])),
        ("a map projection of everything", "RETURN count(*) AS n, min(size(node {.*}.embedding)) AS s", Some(vec![Value::Int(320), Value::Int(DIM)])),
        ("a function given the node", "RETURN count(*) AS n, max(size(apoc.convert.toJson(node))) AS l", None),
        ("a CALL subquery", "CALL { WITH node RETURN size(node.embedding) AS s } RETURN count(*) AS n, min(s) AS s", Some(vec![Value::Int(320), Value::Int(DIM)])),
    ] {
        let q = format!("{head}{tail}");
        let rows = both_modes(&g, &q, &p);
        if let Some(want) = want {
            assert_eq!(rows, vec![want], "{what}: {q}");
        }
        let (_, t) = with_trace(|| run(&g, &q, &p));
        assert_eq!(presence_bound(&t), 0, "{what} reads the node whole, not the embedding's presence: {q}");
    }
}

/// A node compared by identity, in an equality or an ORDER BY, needs no
/// property: these are deliberately identity uses, and answer the same on
/// both paths.
#[test]
fn identity_uses_answer_as_the_general_path_does() {
    let g = graph();
    let p = BTreeMap::new();
    let rows = both_modes(
        &g,
        "MATCH (node:KA), (other:KA) WHERE node.embedding IS NOT NULL AND other.id = 3 AND node = other RETURN count(*) AS c",
        &p,
    );
    assert_eq!(rows, vec![vec![Value::Int(1)]]);
    both_modes(&g, "MATCH (node:KA) WHERE node.embedding IS NOT NULL RETURN node.id AS id ORDER BY node LIMIT 5", &p);
    let rows = both_modes(&g, "MATCH (node:KA) WHERE node.embedding IS NOT NULL RETURN count(DISTINCT node) AS c", &p);
    assert_eq!(rows, vec![vec![Value::Int(320)]]);
}

/// THE COUNT AS THE APPLICATION SENDS IT NOW (ledger L-2293): the same count
/// with a `WITH node` between a first WHERE and the presence test, which
/// came with the search's exclusion of quarantined rows. A WITH that only
/// carries reads nothing of the node, so the embedding is still read only
/// for its presence. The walk of the stage stopped at a WITH in the prefix,
/// and every article the first WHERE keeps was bound with its embedding.
const COUNT_AFTER_A_CARRY: &str = "MATCH (node:KA) WHERE (node.cedarFrond IS NULL OR node.cedarFrond IN ['clean', 'approved']) \
     WITH node WHERE node.embedding IS NOT NULL AND ((((coalesce(node.scope, '') IN ['organization'] \
     AND ($viewerOrgId IS NULL OR node.orgId = $viewerOrgId)) OR node.userId = $viewerId \
     OR EXISTS { MATCH (node)-[:FORAGES_IN]->(p:Pansy) WHERE p.ownerId = $viewerId })) \
     AND ($secretsGateEnforcing = false OR NOT (node:KA) OR node.chestnutStalk IN ['clean', 'accepted_risk'])) \
     RETURN count(DISTINCT node) AS n";

#[test]
fn a_with_that_only_carries_the_node_leaves_the_embedding_bound_by_presence() {
    let g = graph();
    let params = viewer();
    let expected = (0..400i64).filter(|i| i % 5 != 0 && (i % 7 == 1 || i % 10 == 1)).count() as i64;
    let rows = both_modes(&g, COUNT_AFTER_A_CARRY, &params);
    assert_eq!(rows, vec![vec![Value::Int(expected)]]);
    assert_eq!(rows, both_modes(&g, COUNT, &params), "the carry changes no answer");
    let (_, t) = with_trace(|| run(&g, COUNT_AFTER_A_CARRY, &params));
    assert!(presence_bound(&t) >= 1, "the start's embedding was bound from its presence: {:?}", t.counters());
    assert!(!holds_the_embedding_column(&g), "no statement read the embedding's values, so none was kept");

    // Two carries, one after the other; and a carry of two names, which
    // answers the same whichever pattern its plan starts from.
    let p = BTreeMap::new();
    let n = (0..400i64).filter(|i| i % 5 != 0 && i % 7 == 1).count() as i64;
    let twice = "MATCH (node:KA) WHERE node.orgId = 'o1' WITH node WHERE node.embedding IS NOT NULL WITH node WHERE node.userId = 'u1' RETURN count(DISTINCT node) AS c";
    assert_eq!(both_modes(&g, twice, &p), vec![vec![Value::Int(n)]], "{twice}");
    let (_, t) = with_trace(|| run(&g, twice, &p));
    assert!(presence_bound(&t) >= 1, "{twice}: {:?}", t.counters());
    let two = "MATCH (node:KA), (k:Pansy) WHERE node.orgId = 'o1' WITH node, k WHERE node.embedding IS NOT NULL AND k.ownerId = 'u1' AND node.userId = 'u1' RETURN count(DISTINCT node) AS c";
    assert_eq!(both_modes(&g, two, &p), vec![vec![Value::Int(n)]], "{two}");
    assert!(!holds_the_embedding_column(&g), "no statement read the embedding's values, so none was kept");

    // CONTROL: a WITH that is more than a carry, or what follows a carry
    // reading the value, binds the value, and answers the same.
    for (what, q, want) in [
        (
            "the value read after the carry",
            "MATCH (node:KA) WHERE node.userId = 'u1' WITH node WHERE node.embedding IS NOT NULL RETURN count(node) AS c, sum(size(node.embedding)) AS s",
            vec![Value::Int(n), Value::Int(n * DIM)],
        ),
        (
            "carried under another name",
            "MATCH (node:KA) WHERE node.userId = 'u1' WITH node AS m WHERE m.embedding IS NOT NULL RETURN count(DISTINCT m) AS c, 1 AS s",
            vec![Value::Int(n), Value::Int(1)],
        ),
        (
            "a WITH that computes beside the carry",
            "MATCH (node:KA) WHERE node.userId = 'u1' WITH node, size(node.embedding) AS s WHERE node.embedding IS NOT NULL RETURN count(DISTINCT node) AS c, min(s) AS s",
            vec![Value::Int(n), Value::Int(DIM)],
        ),
        (
            "a WITH DISTINCT that passes the node on, read after",
            "MATCH (node:KA) WHERE node.userId = 'u1' WITH node WHERE node.embedding IS NOT NULL WITH DISTINCT node WHERE size(node.embedding) = 256 RETURN count(node) AS c, min(size(node.embedding)) AS s",
            vec![Value::Int(n), Value::Int(DIM)],
        ),
    ] {
        let rows = both_modes(&g, q, &p);
        assert_eq!(rows, vec![want], "{what}: {q}");
        let (_, t) = with_trace(|| run(&g, q, &p));
        assert_eq!(presence_bound(&t), 0, "{what} binds the value, not the embedding's presence: {q}");
    }
}
