#![allow(non_snake_case)]
//! A vector index's `OPTIONS` are read, validated, stored, applied and
//! reported, and its scores are on Neo4j's scale.
//!
//! The OPTIONS map used to be parsed and thrown away: an index declared with
//! `vector.dimensions: 1024` answered a 3-dimensional query, a euclidean index
//! ranked by cosine, and a misspelled key was silently accepted. The scores
//! were raw cosines in [-1, 1], where Neo4j returns `(1 + cos) / 2` for cosine
//! and `1 / (1 + d²)` for euclidean, both in [0, 1]. An application that
//! merges an index query with `vector.similarity.cosine` (an exact arm beside
//! an approximate one) ranked two incomparable numbers.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{
    Graph, GraphError, IndexDef, QueryResult, RunError, Similarity, VectorArm, VectorConfig,
    run_stmt,
};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn run(g: &Graph, src: &str) -> QueryResult {
    try_run(g, src).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn try_run(g: &Graph, src: &str) -> Result<QueryResult, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new())
}

fn float(v: &Value) -> f64 {
    match v {
        Value::Float(f) => *f,
        other => panic!("expected a float, got {other:?}"),
    }
}

/// `(name, score)` rows of a queryNodes call.
fn hits(g: &Graph, index: &str, k: usize, q: &str) -> Vec<(String, f64)> {
    run(
        g,
        &format!(
            "CALL db.index.vector.queryNodes('{index}', {k}, {q}) YIELD node, score \
             RETURN node.name, score"
        ),
    )
    .rows
    .iter()
    .map(|r| {
        let Value::Str(n) = &r[0] else { panic!("{r:?}") };
        (n.clone(), float(&r[1]))
    })
    .collect()
}

fn schema_refusal(g: &Graph, src: &str) -> String {
    match try_run(g, src) {
        Err(RunError::Graph(GraphError::SchemaConflict(why))) => why,
        other => panic!("`{src}` must be refused, got {other:?}"),
    }
}

// ── The DDL ─────────────────────────────────────────────────────────────────

#[test]
fn neo4js_documented_ON_form_without_parentheses_is_accepted() {
    let g = graph();
    run(
        &g,
        "CREATE VECTOR INDEX bare FOR (d:Doc) ON d.embedding \
         OPTIONS {indexConfig: {`vector.dimensions`: 2}}",
    );
    run(&g, "CREATE VECTOR INDEX parens FOR (d:Doc) ON (d.embedding)");
    for name in ["bare", "parens"] {
        let Some(IndexDef::Vector { labels, prop, .. }) = g.index_def(name).expect("reads") else {
            panic!("{name} is a vector index");
        };
        assert_eq!((labels, prop.as_str()), (vec!["Doc".to_string()], "embedding"));
    }
}

#[test]
fn every_neo4j_setting_is_stored_and_survives_a_reopen() {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    run(
        &g,
        "CREATE VECTOR INDEX full FOR (d:Doc) ON d.e OPTIONS {\
           indexProvider: 'vector-2.0', \
           indexConfig: {`vector.dimensions`: 1024, `vector.similarity_function`: 'EUCLIDEAN', \
                         `vector.quantization.enabled`: true, `vector.hnsw.m`: 16, \
                         `vector.hnsw.ef_construction`: 100, `engram.space`: 'bgem3@1'}}",
    );
    let want = VectorConfig {
        dimensions: Some(1024),
        similarity: Similarity::Euclidean,
        quantization: Some(true),
        quantization_type: None,
        expansion_pct: None,
        hnsw_m: Some(16),
        hnsw_ef_construction: Some(100),
        space: Some("bgem3@1".into()),
        filter_props: Vec::new(),
        on_relationships: false,
    };
    let reopened = Graph::new(store, Realm(1), Namespace(1));
    for g in [&g, &reopened] {
        let Some(IndexDef::Vector { config, .. }) = g.index_def("full").expect("reads") else {
            panic!("a vector index");
        };
        assert_eq!(config, want);
    }
}

#[test]
fn an_index_without_OPTIONS_stores_the_defaults_and_nothing_else() {
    // The stored row writes only what was declared, so an index created
    // without OPTIONS is the row an older build wrote and an older build can
    // still read.
    let g = graph();
    run(&g, "CREATE VECTOR INDEX plain FOR (d:Doc) ON (d.e)");
    let Some(IndexDef::Vector { config, .. }) = g.index_def("plain").expect("reads") else {
        panic!("a vector index");
    };
    assert_eq!(config, VectorConfig::default());
}

#[test]
fn a_setting_neo4j_would_refuse_is_refused_by_name() {
    let g = graph();
    let cases = [
        ("{indexConfig: {`vector.dimensions`: 0}}", "vector.dimensions"),
        ("{indexConfig: {`vector.dimensions`: 4097}}", "vector.dimensions"),
        ("{indexConfig: {`vector.dimensions`: '1024'}}", "vector.dimensions"),
        // 'dot' is Engram's one extension here (see the dot-index test).
        ("{indexConfig: {`vector.similarity_function`: 'manhattan'}}", "vector.similarity_function"),
        ("{indexConfig: {`vector.hnsw.m`: 513}}", "vector.hnsw.m"),
        ("{indexConfig: {`vector.hnsw.ef_construction`: 0}}", "vector.hnsw.ef_construction"),
        ("{indexConfig: {`vector.quantization.enabled`: 'yes'}}", "vector.quantization.enabled"),
        // The misspelling that used to create an index answering any dimension.
        ("{indexConfig: {`vector.dimension`: 1024}}", "vector.dimension"),
        ("{indexConfig: {`engram.space`: ''}}", "engram.space"),
        ("{indexProvider: 'lucene+native-3.0'}", "indexProvider"),
        ("{indexConfiguration: {}}", "indexConfiguration"),
        ("{indexConfig: 1024}", "indexConfig"),
    ];
    for (i, (options, names)) in cases.iter().enumerate() {
        let why = schema_refusal(
            &g,
            &format!("CREATE VECTOR INDEX bad{i} FOR (d:Doc) ON d.e OPTIONS {options}"),
        );
        assert!(why.contains(names), "{options}: the refusal names `{names}`: {why}");
        assert!(g.index_def(&format!("bad{i}")).expect("reads").is_none(), "nothing was created");
    }
}

#[test]
fn OPTIONS_must_be_a_literal() {
    let g = graph();
    let why = schema_refusal(
        &g,
        "CREATE VECTOR INDEX p FOR (d:Doc) ON d.e OPTIONS {indexConfig: {`vector.dimensions`: 1 + 1}}",
    );
    assert!(why.contains("literal"), "{why}");
}

// ── Dimensions ──────────────────────────────────────────────────────────────

#[test]
fn a_declared_dimension_refuses_a_query_of_another_length() {
    let g = graph();
    run(
        &g,
        "CREATE VECTOR INDEX d3 FOR (d:Doc) ON d.e OPTIONS {indexConfig: {`vector.dimensions`: 3}}",
    );
    run(&g, "CREATE (:Doc {name: 'a', e: [1.0, 0.0, 0.0]})");
    match try_run(
        &g,
        "CALL db.index.vector.queryNodes('d3', 1, [1.0, 0.0]) YIELD node RETURN node",
    ) {
        Err(RunError::Graph(GraphError::BadPropertyValue(why))) => {
            assert!(why.contains("2 dimensions") && why.contains('3'), "{why}");
        }
        other => panic!("a 2-d query against a 3-d index must be refused, got {other:?}"),
    }
    assert_eq!(hits(&g, "d3", 1, "[1.0, 0.0, 0.0]")[0].0, "a");
}

#[test]
fn a_stored_vector_of_another_length_is_never_scored() {
    let g = graph();
    run(
        &g,
        "CREATE VECTOR INDEX d2 FOR (d:Doc) ON d.e OPTIONS {indexConfig: {`vector.dimensions`: 2}}",
    );
    run(
        &g,
        "CREATE (:Doc {name: 'ok', e: [1.0, 0.0]}), (:Doc {name: 'wide', e: [1.0, 0.0, 0.0]})",
    );
    let names: Vec<String> = hits(&g, "d2", 10, "[1.0, 0.0]").into_iter().map(|h| h.0).collect();
    assert_eq!(names, vec!["ok".to_string()]);
}

// ── Scores on Neo4j's scale ─────────────────────────────────────────────────

#[test]
fn a_cosine_index_scores_one_plus_cosine_over_two_on_both_arms() {
    let g = graph();
    run(&g, "CREATE VECTOR INDEX c FOR (d:Doc) ON d.e");
    run(
        &g,
        "CREATE (:Doc {name: 'same', e: [2.0, 0.0]}), (:Doc {name: 'right', e: [0.0, 1.0]}), \
                (:Doc {name: 'opposite', e: [-3.0, 0.0]}), (:Doc {name: 'diag', e: [1.0, 1.0]})",
    );
    let expected = [
        ("same", 1.0),
        ("diag", (1.0 + std::f64::consts::FRAC_1_SQRT_2) / 2.0),
        ("right", 0.5),
        ("opposite", 0.0),
    ];
    let exact = hits(&g, "c", 4, "[1.0, 0.0]");
    // The ANN arm, crossed by lowering the crossover: the scores are rescored
    // exactly, so they must be the same numbers.
    g.set_vector_exact_max(0);
    let ann = hits(&g, "c", 4, "[1.0, 0.0]");
    for got in [&exact, &ann] {
        assert_eq!(got.len(), 4, "{got:?}");
        for ((name, score), (want_name, want)) in got.iter().zip(expected) {
            assert_eq!(name, want_name, "{got:?}");
            assert!((score - want).abs() < 1e-12, "{name}: {score} vs {want}");
        }
    }
}

#[test]
fn the_index_score_and_the_similarity_function_agree() {
    // The two arms of a constrained search must rank on one scale:
    // `db.index.vector.queryNodes` and `vector.similarity.cosine` give the
    // same number for the same pair.
    let g = graph();
    run(&g, "CREATE VECTOR INDEX c FOR (d:Doc) ON d.e");
    run(&g, "CREATE (:Doc {name: 'x', e: [0.3, -0.7, 0.2]})");
    let from_index = hits(&g, "c", 1, "[0.5, 0.1, -0.4]")[0].1;
    let direct = float(
        &run(
            &g,
            "MATCH (d:Doc {name: 'x'}) RETURN vector.similarity.cosine(d.e, [0.5, 0.1, -0.4])",
        )
        .rows[0][0],
    );
    assert_eq!(from_index, direct, "the index and the function give one number");
}

#[test]
fn a_euclidean_index_ranks_by_distance_and_scores_one_over_one_plus_d_squared() {
    let g = graph();
    run(
        &g,
        "CREATE VECTOR INDEX l2 FOR (d:Doc) ON d.e \
         OPTIONS {indexConfig: {`vector.similarity_function`: 'euclidean'}}",
    );
    // Cosine would rank `far-aligned` first (same direction); euclidean ranks
    // by distance, so `near` wins.
    run(
        &g,
        "CREATE (:Doc {name: 'near', e: [1.0, 1.0]}), (:Doc {name: 'far-aligned', e: [10.0, 0.0]}), \
                (:Doc {name: 'origin', e: [0.0, 0.0]})",
    );
    let got = hits(&g, "l2", 3, "[1.0, 0.0]");
    let names: Vec<&str> = got.iter().map(|h| h.0.as_str()).collect();
    assert_eq!(names, ["near", "origin", "far-aligned"]);
    for ((_, score), d2) in got.iter().zip([1.0, 1.0, 81.0]) {
        assert!((score - 1.0 / (1.0 + d2)).abs() < 1e-12, "{got:?}");
    }
    // A zero vector has no direction but does have a position: euclidean
    // scores it (it is `origin` above), and a zero QUERY is fine too.
    let from_zero = hits(&g, "l2", 1, "[0.0, 0.0]");
    assert_eq!(from_zero[0], ("origin".to_string(), 1.0));
}

#[test]
fn a_euclidean_index_is_answered_exactly_above_the_crossover() {
    // The HNSW measures cosine only, so a euclidean index never takes the ANN
    // arm, and says so, rather than ranking by the wrong metric.
    let g = graph();
    run(
        &g,
        "CREATE VECTOR INDEX l2 FOR (d:Doc) ON d.e \
         OPTIONS {indexConfig: {`vector.similarity_function`: 'euclidean'}}",
    );
    for i in 0..20 {
        run(&g, &format!("CREATE (:Doc {{name: 'n{i}', e: [{i}.0, 1.0]}})"));
    }
    g.set_vector_exact_max(2);
    let (rows, plan) = g.vector_query("l2", 3, &[0.0, 1.0]).expect("query");
    assert_eq!(plan.arm, VectorArm::Exact);
    assert_eq!(rows.len(), 3);
}

#[test]
fn a_zero_query_is_refused_by_a_cosine_index() {
    let g = graph();
    run(&g, "CREATE VECTOR INDEX c FOR (d:Doc) ON d.e");
    run(&g, "CREATE (:Doc {name: 'x', e: [1.0, 0.0]})");
    assert!(matches!(
        try_run(&g, "CALL db.index.vector.queryNodes('c', 1, [0.0, 0.0]) YIELD node RETURN node"),
        Err(RunError::Graph(GraphError::BadPropertyValue(_)))
    ));
}

#[test]
fn a_zero_vector_written_after_the_first_query_is_not_scored() {
    // The incremental path used to admit what the cold path skips: a zero
    // vector, which a cosine index cannot score (it came back NaN).
    let g = graph();
    run(&g, "CREATE VECTOR INDEX c FOR (d:Doc) ON d.e");
    run(&g, "CREATE (:Doc {name: 'x', e: [1.0, 0.0]})");
    assert_eq!(hits(&g, "c", 5, "[1.0, 0.0]").len(), 1);
    run(&g, "CREATE (:Doc {name: 'zero', e: [0.0, 0.0]})");
    let got = hits(&g, "c", 5, "[1.0, 0.0]");
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(got.iter().all(|(_, s)| s.is_finite()));
}

// ── SHOW INDEXES ────────────────────────────────────────────────────────────

fn options_of(g: &Graph, name: &str) -> BTreeMap<String, Value> {
    let res = run(g, "SHOW INDEXES YIELD name, options");
    let at = res.columns.iter().position(|c| c == "options").expect("an options column");
    let row = res
        .rows
        .iter()
        .find(|r| r[0] == Value::Str(name.into()))
        .unwrap_or_else(|| panic!("{name} is listed"));
    match &row[at] {
        Value::Map(m) => m.clone(),
        other => panic!("options is a map: {other:?}"),
    }
}

fn config_of(options: &BTreeMap<String, Value>) -> BTreeMap<String, Value> {
    match options.get("indexConfig") {
        Some(Value::Map(m)) => m.clone(),
        other => panic!("indexConfig is a map: {other:?}"),
    }
}

#[test]
fn SHOW_INDEXES_reports_the_configuration_that_is_applied() {
    let g = graph();
    run(&g, "CREATE VECTOR INDEX plain FOR (d:Doc) ON d.e");
    run(
        &g,
        "CREATE VECTOR INDEX tuned FOR (d:Doc) ON d.f OPTIONS {indexConfig: {\
           `vector.dimensions`: 8, `vector.similarity_function`: 'euclidean', \
           `vector.quantization.enabled`: true, `vector.hnsw.m`: 16, \
           `vector.hnsw.ef_construction`: 100, `engram.space`: 'test@1'}}",
    );
    let plain = options_of(&g, "plain");
    assert_eq!(plain.get("indexProvider"), Some(&Value::Str("vector-2.0".into())));
    let cfg = config_of(&plain);
    assert_eq!(cfg.get("vector.dimensions"), Some(&Value::Null));
    assert_eq!(cfg.get("vector.similarity_function"), Some(&Value::Str("COSINE".into())));
    // The measured defaults, reported as what is applied.
    assert_eq!(cfg.get("vector.hnsw.m"), Some(&Value::Int(24)));
    assert_eq!(cfg.get("vector.hnsw.ef_construction"), Some(&Value::Int(200)));
    assert_eq!(cfg.get("vector.quantization.enabled"), Some(&Value::Bool(false)));

    let cfg = config_of(&options_of(&g, "tuned"));
    assert_eq!(cfg.get("vector.dimensions"), Some(&Value::Int(8)));
    assert_eq!(cfg.get("vector.similarity_function"), Some(&Value::Str("EUCLIDEAN".into())));
    assert_eq!(cfg.get("vector.hnsw.m"), Some(&Value::Int(16)));
    assert_eq!(cfg.get("vector.hnsw.ef_construction"), Some(&Value::Int(100)));
    assert_eq!(cfg.get("engram.space"), Some(&Value::Str("test@1".into())));
    // Quantization is applied as declared, and the listing says so.
    assert_eq!(cfg.get("vector.quantization.enabled"), Some(&Value::Bool(true)));
    assert_eq!(cfg.get("engram.quantization.declared"), None);
}

#[test]
fn every_index_kind_has_an_options_entry() {
    let g = graph();
    run(&g, "CREATE INDEX r FOR (n:P) ON (n.a)");
    run(&g, "CREATE FULLTEXT INDEX f FOR (n:P) ON EACH [n.b]");
    run(&g, "CREATE TRIGRAM INDEX t FOR (n:P) ON (n.c)");
    for (name, provider) in [("r", "range-1.0"), ("f", "fulltext-1.0"), ("t", "engram-trigram-1.0")] {
        assert_eq!(
            options_of(&g, name).get("indexProvider"),
            Some(&Value::Str(provider.into())),
            "{name}"
        );
    }
}
