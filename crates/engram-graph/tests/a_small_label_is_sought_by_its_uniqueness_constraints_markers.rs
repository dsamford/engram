//! A uniqueness constraint's full key finds its node by the constraint's
//! markers on a label under the seek's floor too (ledger L-2248).
//!
//! A read's seek is not tried over a label of fewer than 512 nodes: an
//! index's probe is not free, and such a label is walked from its columns
//! quickly. A uniqueness constraint's markers are not a probe: one point
//! read names the node that holds the tuple. The columnar lane asked them
//! only past the floor, so an application's repository lookup walked a loaded server's
//! 189 repositories:
//!
//! ```text
//! MATCH (r:Cinder:Elm {repoId: $repoId})
//! WHERE ($viewerOrgId IS NOT NULL AND r.orgId = $viewerOrgId) ...
//! ```
//!
//! under `(r:Cinder) REQUIRE (r.orgId, r.repoId) IS UNIQUE`.
//!
//! Held here on 189 repositories of three tenants: the lookup reads no
//! member of the label and names its node by the markers; its answers are
//! the general path's (the columnar scans off) and those of a graph with no
//! constraint, for a repository of the viewer's tenant, of another tenant,
//! one that does not exist, and a viewer with no tenant. CONTROL: one key of
//! the two, and no constraint, walk the label as before.
//!
//! EXPLAIN describes the seek the run takes (ledger L-2394): the markers for
//! the lookup, and a label walk for each control. It said a label walk for
//! the lookup under the floor, where the run had taken the markers.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::explain::{PlanOperator, describe};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_observe::with_trace;
use engram_store::Store;

const UNDER_THE_FLOOR: &str = "interp.columnar seek took a constraint's markers under the seek's label floor";
const COLUMNAR_MARKERS: &str = "interp.columnar seek sought a uniqueness constraint's markers";
const GENERAL_MARKERS: &str = "interp.seed sought a uniqueness constraint's markers";
const COLUMN_SCANS: &str = "store.column scans";
const WALKED: &str = "interp.seed walked its label";

const REPOS: i64 = 189;

/// The repository lookup as an application sends it.
const LOOKUP: &str = "MATCH (r:Cinder:Elm {repoId: $repoId}) \
     WHERE ($viewerOrgId IS NOT NULL AND r.orgId = $viewerOrgId) \
     RETURN r.repoId AS repoId, r.fullName AS fullName";

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).expect("parse"), BTreeMap::new()).expect("ddl");
}

/// 189 repositories of three tenants, each with a repoId unique in its
/// tenant (the same ids recur across tenants), a full name and a README of
/// two kilobytes nothing reads.
fn repos(constrained: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    if constrained {
        ddl(&g, "CREATE CONSTRAINT repo_tenant_identity FOR (r:Cinder) REQUIRE (r.orgId, r.repoId) IS UNIQUE");
    }
    let readme = "r".repeat(2_000);
    for i in 0..REPOS {
        let props = BTreeMap::from([
            ("orgId".to_string(), Value::Str(format!("org-{}", i % 3))),
            ("repoId".to_string(), Value::Str(format!("repo-{}", i / 3))),
            ("fullName".to_string(), Value::Str(format!("org-{}/repo-{}", i % 3, i / 3))),
            ("readme".to_string(), Value::Str(readme.clone())),
        ]);
        g.create_node(&["Cinder".to_string(), "Elm".to_string()], &props).expect("a repository");
    }
    g
}

fn params(repo: &str, org: Option<&str>) -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("repoId".to_string(), Value::Str(repo.into())),
        ("viewerOrgId".to_string(), org.map_or(Value::Null, |o| Value::Str(o.into()))),
    ])
}

fn ask(g: &Graph, src: &str, p: BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, t) = with_trace(|| run_query(g, &q, p));
    (r.unwrap_or_else(|e| panic!("{src}: {e}")).rows, t.counters().clone())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// The statement on the general path and on a graph with no constraint: both
/// must be `rows`.
fn held_to_the_oracles(g: &Graph, plain: &Graph, src: &str, p: &BTreeMap<String, Value>, rows: &[Vec<Value>]) {
    g.set_columnar_scans(false);
    let (general, _) = ask(g, src, p.clone());
    g.set_columnar_scans(true);
    assert_eq!(general, rows, "the general path: {src} {p:?}");
    let (unconstrained, _) = ask(plain, src, p.clone());
    assert_eq!(unconstrained, rows, "a graph with no constraint: {src} {p:?}");
}

#[test]
fn the_repository_lookup_names_its_node_by_the_markers() {
    let (g, plain) = (repos(true), repos(false));
    let (rows, c) = ask(&g, LOOKUP, params("repo-17", Some("org-2")));
    assert_eq!(rows, [vec![Value::Str("repo-17".into()), Value::Str("org-2/repo-17".into())]]);
    assert_eq!(
        count(&c, COLUMNAR_MARKERS) + count(&c, GENERAL_MARKERS),
        1,
        "the constraint's markers answered it: {c:#?}"
    );
    assert_eq!(count(&c, WALKED), 0, "{c:#?}");
    assert_eq!(count(&c, COLUMN_SCANS), 0, "a column of the label was read: {c:#?}");
    held_to_the_oracles(&g, &plain, LOOKUP, &params("repo-17", Some("org-2")), &rows);

    for (what, p) in [
        ("a repository of another tenant", params("repo-17", Some("org-9"))),
        ("a repository that does not exist", params("repo-999", Some("org-1"))),
        ("a viewer with no tenant", params("repo-17", None)),
    ] {
        let (rows, _) = ask(&g, LOOKUP, p.clone());
        assert!(rows.is_empty(), "{what}: {rows:?}");
        held_to_the_oracles(&g, &plain, LOOKUP, &p, &rows);
    }
}

#[test]
fn one_key_of_two_and_no_constraint_walk_the_label_as_before() {
    let (g, plain) = (repos(true), repos(false));
    let one_key = "MATCH (r:Cinder:Elm {repoId: $repoId}) RETURN r.fullName AS fullName ORDER BY fullName";
    let (rows, c) = ask(&g, one_key, params("repo-17", None));
    assert_eq!(rows.len(), 3, "one repository of the id in each tenant");
    assert_eq!(count(&c, UNDER_THE_FLOOR), 0, "{c:#?}");
    held_to_the_oracles(&g, &plain, one_key, &params("repo-17", None), &rows);

    let (rows, c) = ask(&plain, LOOKUP, params("repo-17", Some("org-2")));
    assert_eq!(rows.len(), 1);
    assert_eq!(count(&c, UNDER_THE_FLOOR), 0, "no constraint, no markers: {c:#?}");
}

/// Every operator of a described plan, with its details, root first.
fn described(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> Vec<String> {
    fn walk(op: &PlanOperator, out: &mut Vec<String>) {
        out.push(format!("{} {}", op.operator, op.details.as_deref().unwrap_or("")));
        for c in &op.children {
            walk(c, out);
        }
    }
    let plan = describe(g, &parse_any(src).expect("parse"), p).unwrap_or_else(|e| panic!("EXPLAIN {src}: {e:?}"));
    let mut out = Vec::new();
    walk(&plan.root, &mut out);
    out
}

#[test]
fn explain_names_the_markers_exactly_where_the_run_takes_them() {
    let (g, plain) = (repos(true), repos(false));
    let one_key = "MATCH (r:Cinder:Elm {repoId: $repoId}) RETURN r.fullName AS fullName";
    let in_map = "MATCH (r:Cinder:Elm {repoId: $repoId, orgId: $viewerOrgId}) RETURN r.fullName AS fullName";
    let markers = "by the markers of the constraint repo_tenant_identity";
    for (what, graph, src, p) in [
        ("the lookup", &g, LOOKUP, params("repo-17", Some("org-2"))),
        ("the lookup, both keys in the map", &g, in_map, params("repo-17", Some("org-2"))),
        ("one key of the two", &g, one_key, params("repo-17", None)),
        ("no constraint", &plain, LOOKUP, params("repo-17", Some("org-2"))),
    ] {
        let plan = described(graph, src, &p);
        let (_, c) = ask(graph, src, p.clone());
        let ran = count(&c, COLUMNAR_MARKERS) + count(&c, GENERAL_MARKERS);
        let said = plan.iter().any(|op| op.contains(markers));
        assert_eq!(said, ran > 0, "{what}: EXPLAIN {plan:#?} against the run's {c:#?}");
        if ran > 0 {
            assert_eq!(count(&c, WALKED), 0, "{what}: the markers answered it: {c:#?}");
        }
    }
    // The lookup is the case that disagreed: the run took the markers under
    // the floor, and EXPLAIN said a label walk.
    let (_, c) = ask(&g, LOOKUP, params("repo-17", Some("org-2")));
    assert_eq!(count(&c, UNDER_THE_FLOOR), 1, "{c:#?}");
}
