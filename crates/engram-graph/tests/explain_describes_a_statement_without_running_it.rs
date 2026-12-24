//! `EXPLAIN` and `PROFILE`'s plan (ledger L-2195): described from the
//! statement as parsed and the catalogue's metadata, with nothing run.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::explain::{Plan, PlanOperator, StatementKind, describe, profile};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    for q in [
        "CREATE (:Person {name: 'ann', age: 40})-[:KNOWS]->(:Person {name: 'bo', age: 31})",
        "CREATE (:Person {name: 'cy', age: 20})",
    ] {
        run_stmt(&g, &parse_any(q).expect("parses"), BTreeMap::new()).expect("runs");
    }
    g
}

fn plan(g: &Graph, src: &str, params: &[(&str, Value)]) -> Plan {
    let params: BTreeMap<String, Value> = params.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
    describe(g, &parse_any(src).expect("parses"), &params).unwrap_or_else(|e| panic!("describe `{src}`: {e}"))
}

/// The operators from the root down its first children: the plan's spine.
fn spine(op: &PlanOperator) -> Vec<String> {
    let mut out = vec![op.operator.clone()];
    let mut at = op;
    while let Some(child) = at.children.first() {
        out.push(child.operator.clone());
        at = child;
    }
    out
}

fn leaf(op: &PlanOperator) -> &PlanOperator {
    match op.children.first() {
        Some(child) => leaf(child),
        None => op,
    }
}

fn nodes(g: &Graph) -> Value {
    run_stmt(g, &parse_any("MATCH (n) RETURN count(n)").expect("parses"), BTreeMap::new())
        .expect("runs")
        .rows[0][0]
        .clone()
}

#[test]
fn a_read_is_described_with_its_columns_and_operators() {
    let g = graph();
    let p = plan(
        &g,
        "MATCH (a:Person {name: $n})-[:KNOWS]->(b) WHERE b.age > 30 \
         RETURN b.name AS friend, count(*) AS c ORDER BY c DESC LIMIT 5",
        &[("n", Value::Str("ann".into()))],
    );
    assert_eq!(p.columns, ["friend", "c"]);
    assert_eq!(p.kind, StatementKind::Read);
    assert_eq!(
        spine(&p.root),
        ["ProduceResults", "Top", "EagerAggregation", "Filter", "Expand(All)", "NodeIndexSeek"]
    );
    assert_eq!(p.root.identifiers, ["friend", "c"]);
    // The seed's own list (`anchor_attempts`): the undeclared key's index,
    // else the label's walk. A chain's estimate is its winner's, which
    // execution decides, so it carries none.
    let anchor = leaf(&p.root);
    assert_eq!(
        anchor.details.as_deref(),
        Some(concat!(
            "NodeIndexSeek(the index engram keeps for a:Person(name), its key undeclared, built on first use past the ",
            "512-node floor) else NodeByLabelScan(a:Person), the first that answers"
        ))
    );
    assert_eq!(anchor.estimated_rows, None);
    // A start with no key is its label's walk alone, with the label's count.
    let walk = plan(&g, "MATCH (a:Person) RETURN a.name", &[]);
    let anchor = leaf(&walk.root);
    assert_eq!((anchor.operator.as_str(), anchor.details.as_deref()), ("NodeByLabelScan", Some("a:Person")));
    assert_eq!(anchor.estimated_rows, Some(3.0));
    // The query's top operator: its own words, then the recogniser that may
    // claim the shape (`may_claim`).
    let top = &p.root.children[0];
    assert_eq!(
        top.details.as_deref(),
        Some("c DESC LIMIT 5; may be answered by the columnar pipeline, decided at execution")
    );
}

#[test]
fn a_write_is_described_and_not_run() {
    let g = graph();
    let before = nodes(&g);
    let p = plan(&g, "CREATE (:Person {name: 'dee'})", &[]);
    assert_eq!(p.kind, StatementKind::Write);
    assert!(p.columns.is_empty());
    assert_eq!(spine(&p.root), ["ProduceResults", "EmptyResult", "Create", "Argument"]);
    let p = plan(&g, "MATCH (n:Person {name: 'ann'}) SET n.age = 41 RETURN n.age", &[]);
    assert_eq!(p.kind, StatementKind::ReadWrite);
    assert_eq!(spine(&p.root), ["ProduceResults", "Projection", "SetProperty", "NodeIndexSeek"]);
    let p = plan(&g, "MATCH (n:Person) DETACH DELETE n", &[]);
    assert_eq!(spine(&p.root), ["ProduceResults", "EmptyResult", "DetachDelete", "NodeByLabelScan"]);
    assert_eq!(nodes(&g), before, "describing a write wrote");
    let ages = run_stmt(&g, &parse_any("MATCH (n:Person {name: 'ann'}) RETURN n.age").expect("parses"), BTreeMap::new())
        .expect("runs");
    assert_eq!(ages.rows, [[Value::Int(40)]]);
}

/// L-2194's rule, named: a null map entry matches nothing and reads no
/// label.
#[test]
fn a_null_map_entry_is_described_as_matching_nothing() {
    let g = graph();
    let p = plan(&g, "OPTIONAL MATCH (p:Person {id: $parent}) RETURN p", &[("parent", Value::Null)]);
    let anchor = leaf(&p.root);
    assert_eq!(anchor.operator, "EmptyRow");
    assert_eq!(anchor.estimated_rows, Some(0.0));
    assert_eq!(spine(&p.root), ["ProduceResults", "Projection", "Optional", "EmptyRow"]);
}

#[test]
fn unions_subqueries_and_schema_commands_are_described() {
    let g = graph();
    let p = plan(&g, "MATCH (n:Person) RETURN n.name AS x UNION MATCH (m) RETURN m.age AS x", &[]);
    assert_eq!(p.columns, ["x"]);
    assert_eq!(spine(&p.root)[..3], ["ProduceResults", "Distinct", "Union"]);
    let p = plan(&g, "MATCH (n:Person) CALL { WITH n MATCH (n)-[:KNOWS]->(m) RETURN count(m) AS k } RETURN n.name, k", &[]);
    assert_eq!(p.columns, ["n.name", "k"]);
    let apply = &p.root.children[0].children[0];
    assert_eq!(apply.operator, "Apply");
    assert_eq!(apply.children.len(), 2);
    let p = plan(&g, "UNWIND [1, 2] AS x RETURN *", &[]);
    assert_eq!(p.columns, ["x"]);
    let p = plan(&g, "CREATE INDEX person_name FOR (n:Person) ON (n.name)", &[]);
    assert_eq!(p.kind, StatementKind::Schema);
    assert_eq!(spine(&p.root), ["ProduceResults", "CreateIndex"]);
    let p = plan(&g, "SHOW INDEXES", &[]);
    assert_eq!(p.kind, StatementKind::Schema);
    let admin = parse_any("CREATE ROLE payroll IF NOT EXISTS FOR REALM 7").expect("parses");
    assert!(matches!(admin, engram_cypher::Stmt::Admin(_)));
    assert!(describe(&g, &admin, &BTreeMap::new()).is_err(), "an administrative statement was planned");
}

/// A shape a recogniser may claim is named, as "may": the cascade's own
/// shape tests (`may_claim`), in its order. The general path names none.
#[test]
fn a_shape_a_recogniser_may_claim_is_named() {
    let g = graph();
    let p = plan(&g, "MATCH (n:Person) RETURN count(n)", &[]);
    let body = &p.root.children[0];
    assert!(
        body.details.as_deref().is_some_and(|d| d
            .ends_with("may be answered by a count from the label's statistics, decided at execution")),
        "{:?}",
        body.details
    );
    let p = plan(&g, "UNWIND [1, 2] AS x RETURN x", &[]);
    assert!(
        !p.root.children[0].details.as_deref().unwrap_or_default().contains("may be answered"),
        "{:?}",
        p.root.children[0].details
    );
}

#[test]
fn a_profile_carries_what_ran_and_says_nothing_under_a_hiding_scope() {
    let g = graph();
    let p = plan(&g, "MATCH (n:Person) RETURN n.name", &[]);
    let counters: BTreeMap<String, u64> = [
        ("store.gets", 7u64),
        ("paged.block cache hit", 3),
        ("paged.block cache miss", 1),
        ("interp.seed answered by a declared index", 200),
        ("interp.seed walked its label", 3),
        ("interp.recogniser claimed: a columnar aggregate", 1),
        ("bolt.unrelated", 9),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    let profiled = profile(p.clone(), 3, 1_500_000, &counters, false);
    let ran = profiled.root.ran.as_ref().expect("the root ran");
    assert_eq!((ran.rows, ran.time_ns, ran.db_hits), (3, 1_500_000, 7));
    assert_eq!((ran.page_cache_hits, ran.page_cache_misses), (3, 1));
    assert_eq!(
        ran.decisions,
        [("interp.seed answered by a declared index".to_string(), 200), ("interp.seed walked its label".to_string(), 3)]
    );
    // A correlated seed runs per row: the anchor says how often each kind
    // answered.
    let anchor = leaf(&profiled.root).ran.as_ref().expect("every operator carries figures");
    assert_eq!(anchor.won, [("NodeIndexSeek".to_string(), 200), ("NodeByLabelScan".to_string(), 3)]);
    assert_eq!(ran.claimed, ["a columnar aggregate"]);
    let hidden = profile(p, 3, 1_500_000, &counters, true);
    let ran = hidden.root.ran.as_ref().expect("the root ran");
    assert_eq!((ran.rows, ran.time_ns, ran.db_hits, ran.page_cache_misses), (3, 1_500_000, 0, 0));
    assert!(ran.decisions.is_empty());
    assert!(ran.claimed.is_empty());
    assert!(leaf(&hidden.root).ran.as_ref().is_some_and(|r| r.won.is_empty()));
}

/// A write's described anchor is the one it takes: its WHERE's equality on a
/// declared key is described as the index's seek past the seek's 512-node
/// floor, and the write seeks it and walks no label (ledger L-2210); under
/// the floor both name the label's walk, and the write walks it. Before that
/// fix the description named the seek and the write walked the label.
#[test]
fn a_writes_described_seek_is_the_seek_it_takes() {
    let src = "MATCH (n:Person) WHERE n.name = $name SET n.age = 41";
    let params: BTreeMap<String, Value> = [("name".to_string(), Value::Str("ann".into()))].into_iter().collect();
    for (padding, operator, walked, sought) in [(600, "NodeIndexSeek", 0, 1), (0, "NodeByLabelScan", 3, 0)] {
        let g = graph();
        for q in [
            format!("UNWIND range(1, {padding}) AS i CREATE (:Person {{name: 'p' + toString(i)}})"),
            "CREATE INDEX person_name IF NOT EXISTS FOR (p:Person) ON (p.name)".to_string(),
            "MATCH (p:Person {name: 'zed'}) RETURN count(p)".to_string(),
        ] {
            run_stmt(&g, &parse_any(&q).expect("parses"), BTreeMap::new()).expect("runs");
        }
        let p = plan(&g, src, &[("name", Value::Str("ann".into()))]);
        assert_eq!(leaf(&p.root).operator, operator, "{padding} padding: {:#?}", p.root);
        let (_, trace) =
            engram_observe::with_trace(|| run_stmt(&g, &parse_any(src).expect("parses"), params.clone()).expect("runs"));
        let c = trace.counters();
        assert_eq!(c.get("graph.label member ids walked").copied().unwrap_or(0), walked, "{padding} padding: {c:#?}");
        assert_eq!(
            c.get("interp.seed answered by a declared index").copied().unwrap_or(0),
            sought,
            "{padding} padding: {c:#?}"
        );
        let profiled = profile(p, 0, 1, c, false);
        let anchor = leaf(&profiled.root).ran.as_ref().expect("every operator carries figures");
        assert_eq!(anchor.won, [(operator.to_string(), 1)], "{padding} padding");
        let ages = run_stmt(&g, &parse_any("MATCH (n:Person {name: 'ann'}) RETURN n.age").expect("parses"), BTreeMap::new())
            .expect("runs");
        assert_eq!(ages.rows, [[Value::Int(41)]]);
    }
}
