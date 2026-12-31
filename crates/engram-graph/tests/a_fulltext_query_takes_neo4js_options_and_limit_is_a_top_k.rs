#![allow(non_snake_case)]
//! Full-text parity with Neo4j's surface: `CREATE FULLTEXT INDEX … OPTIONS`,
//! and `db.index.fulltext.queryNodes(index, query, {skip, limit})`.
//!
//! Before this, `OPTIONS` on a fulltext index was a parse error (a statement
//! written for Neo4j failed outright), and the procedure took no third
//! argument, so a caller wanting ten hits got every match, each one
//! materialised as a node, and cut the list itself.
//!
//! The window is applied to the ranking, and with a limit only the best
//! `skip + limit` are selected: every arm below (the BM25 index, the BM25
//! scan the index falls back to, and a term-frequency index) must return
//! exactly the corresponding slice of its own full ranking.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, QueryResult, RunError, run_stmt};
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

/// A corpus with a spread of scores for `rust engine`.
fn seed(g: &Graph, index_ddl: &str) {
    run(g, index_ddl);
    for i in 0..12 {
        let body = format!(
            "{} {} filler{i}",
            "rust ".repeat(i % 4 + 1),
            "engine ".repeat((i * 7) % 3)
        );
        run(g, &format!("CREATE (:Doc {{n: {i}, body: '{body}'}})"));
    }
}

/// `(n, score bits)` of each hit, in order.
fn ranked(g: &Graph, options: &str) -> Vec<(i64, u64)> {
    let args = if options.is_empty() {
        String::new()
    } else {
        format!(", {options}")
    };
    run(
        g,
        &format!(
            "CALL db.index.fulltext.queryNodes('ft', 'rust engine'{args}) YIELD node, score \
             RETURN node.n, score"
        ),
    )
    .rows
    .iter()
    .map(|r| match (&r[0], &r[1]) {
        (Value::Int(n), Value::Float(s)) => (*n, s.to_bits()),
        other => panic!("{other:?}"),
    })
    .collect()
}

fn every_window_is_a_slice_of_the_full_ranking(g: &Graph) {
    let full = ranked(g, "");
    assert!(full.len() >= 10, "the corpus matches: {full:?}");
    assert_eq!(ranked(g, "{}"), full, "an empty options map changes nothing");
    for skip in [0usize, 1, 3, full.len() - 1, full.len(), full.len() + 5] {
        for limit in [0usize, 1, 2, 5, full.len(), full.len() + 3] {
            let got = ranked(g, &format!("{{skip: {skip}, limit: {limit}}}"));
            let want: Vec<_> = full.iter().skip(skip).take(limit).copied().collect();
            assert_eq!(got, want, "skip {skip}, limit {limit}");
        }
        let got = ranked(g, &format!("{{skip: {skip}}}"));
        let want: Vec<_> = full.iter().skip(skip).copied().collect();
        assert_eq!(got, want, "skip {skip} alone");
    }
}

#[test]
fn a_bm25_index_windows_its_ranking() {
    let g = graph();
    seed(&g, "CREATE FULLTEXT INDEX ft FOR (d:Doc) ON EACH [d.body]");
    every_window_is_a_slice_of_the_full_ranking(&g);
}

#[test]
fn the_bm25_scan_fallback_windows_the_same_ranking() {
    let g = graph();
    seed(&g, "CREATE FULLTEXT INDEX ft FOR (d:Doc) ON EACH [d.body]");
    let from_index = ranked(&g, "{skip: 2, limit: 4}");
    g.set_bm25_scoring(false);
    assert_eq!(ranked(&g, "{skip: 2, limit: 4}"), from_index);
    every_window_is_a_slice_of_the_full_ranking(&g);
}

#[test]
fn a_term_frequency_index_windows_its_ranking() {
    let g = graph();
    g.set_bm25_by_default(false);
    seed(&g, "CREATE FULLTEXT INDEX ft FOR (d:Doc) ON EACH [d.body]");
    every_window_is_a_slice_of_the_full_ranking(&g);
}

#[test]
fn a_limit_selects_the_top_k_instead_of_sorting_every_match() {
    let g = graph();
    seed(&g, "CREATE FULLTEXT INDEX ft FOR (d:Doc) ON EACH [d.body]");
    let _ = ranked(&g, ""); // build the index
    let (_, t) = engram_observe::with_trace(|| ranked(&g, "{limit: 3}"));
    assert_eq!(
        t.counters().get("store.term index top-k queries"),
        Some(&1),
        "{:?}",
        t.counters()
    );
    let (_, t) = engram_observe::with_trace(|| ranked(&g, ""));
    assert_eq!(t.counters().get("store.term index top-k queries"), None);
}

#[test]
fn an_option_the_query_cannot_honour_is_refused_by_name() {
    let g = graph();
    seed(&g, "CREATE FULLTEXT INDEX ft FOR (d:Doc) ON EACH [d.body]");
    for (options, names) in [
        ("{lmit: 2}", "lmit"),
        ("{limit: -1}", "limit"),
        ("{skip: 'two'}", "skip"),
        ("{limit: 1.5}", "limit"),
        ("'limit 2'", "map"),
    ] {
        match try_run(
            &g,
            &format!("CALL db.index.fulltext.queryNodes('ft', 'rust', {options}) YIELD node RETURN node"),
        ) {
            Err(RunError::Semantic(why)) => assert!(why.contains(names), "{options}: {why}"),
            other => panic!("{options} must be refused, got {other:?}"),
        }
    }
    // An analyzer there is none of: silently using the index's would match
    // different documents.
    match try_run(
        &g,
        "CALL db.index.fulltext.queryNodes('ft', 'rust', {analyzer: 'french'}) YIELD node RETURN node",
    ) {
        Err(RunError::Unsupported(why)) => assert!(why.contains("analyzer `french`"), "{why}"),
        other => panic!("an analyzer there is none of must be refused, got {other:?}"),
    }
}

/// A WHOLE FLOAT IS TAKEN AS ITS INTEGER (ledger L-2454): a driver whose numbers
/// are all floats, as JavaScript's are, sends `{skip: 2, limit: 4}` as `2.0` and
/// `4.0`. A fraction and a negative are refused as before.
#[test]
fn a_whole_float_skip_or_limit_is_taken_as_its_integer() {
    let g = graph();
    seed(&g, "CREATE FULLTEXT INDEX ft FOR (d:Doc) ON EACH [d.body]");
    let want = ranked(&g, "{skip: 2, limit: 4}");
    assert_eq!(want.len(), 4, "the premise: a window of four");
    assert_eq!(ranked(&g, "{skip: 2.0, limit: 4.0}"), want);
    assert_eq!(ranked(&g, "{skip: 2, limit: 4.0}"), want);
    for (options, names) in [("{limit: 2.5}", "limit"), ("{skip: -1.0}", "skip")] {
        match try_run(
            &g,
            &format!("CALL db.index.fulltext.queryNodes('ft', 'rust', {options}) YIELD node RETURN node"),
        ) {
            Err(RunError::Semantic(why)) => assert!(why.contains(names), "{options}: {why}"),
            other => panic!("{options} must be refused, got {other:?}"),
        }
    }
}

// ── CREATE FULLTEXT INDEX … OPTIONS ─────────────────────────────────────────

fn schema_refusal(g: &Graph, src: &str) -> String {
    match try_run(g, src) {
        Err(RunError::Graph(GraphError::SchemaConflict(why))) => why,
        other => panic!("`{src}` must be refused, got {other:?}"),
    }
}

#[test]
fn neo4js_default_OPTIONS_are_accepted() {
    let g = graph();
    run(
        &g,
        "CREATE FULLTEXT INDEX ft FOR (d:Doc) ON EACH [d.body] OPTIONS {\
           indexProvider: 'fulltext-1.0', \
           indexConfig: {`fulltext.analyzer`: 'standard-no-stop-words', \
                         `fulltext.eventually_consistent`: true}}",
    );
    run(&g, "CREATE (:Doc {n: 1, body: 'rust'})");
    assert_eq!(ranked(&g, "").len(), 1);
}

#[test]
fn an_analyzer_this_engine_does_not_have_is_refused() {
    let g = graph();
    for (options, names) in [
        ("{indexConfig: {`fulltext.analyzer`: 'french'}}", "french"),
        ("{indexConfig: {`fulltext.analyzer`: 'standard-folding'}}", "standard-folding"),
        ("{indexConfig: {`fulltext.analyzer`: 'English'}}", "English"),
        ("{indexConfig: {`fulltext.analyzer`: 1}}", "must be the name of an analyzer"),
        ("{indexConfig: {`fulltext.eventually_consistent`: 'no'}}", "eventually_consistent"),
        ("{indexConfig: {`fulltext.analyser`: 'standard'}}", "fulltext.analyser"),
        ("{indexProvider: 'vector-2.0'}", "indexProvider"),
    ] {
        let why = schema_refusal(
            &g,
            &format!("CREATE FULLTEXT INDEX bad FOR (d:Doc) ON EACH [d.body] OPTIONS {options}"),
        );
        assert!(why.contains(names), "{options}: {why}");
    }
    assert!(g.index_def("bad").expect("reads").is_none(), "nothing was created");
}

#[test]
fn SHOW_INDEXES_names_the_analyzer_that_is_applied() {
    let g = graph();
    run(&g, "CREATE FULLTEXT INDEX ft FOR (d:Doc) ON EACH [d.body]");
    let res = run(&g, "SHOW INDEXES YIELD *");
    let at = res.columns.iter().position(|c| c == "options").expect("options column");
    let Value::Map(options) = &res.rows[0][at] else {
        panic!("{:?}", res.rows[0]);
    };
    let Some(Value::Map(cfg)) = options.get("indexConfig") else {
        panic!("{options:?}");
    };
    assert_eq!(
        cfg.get("fulltext.analyzer"),
        Some(&Value::Str(engram_graph::schema::FULLTEXT_ANALYZER.into()))
    );
    assert_eq!(cfg.get("engram.scoring"), Some(&Value::Str("BM25".into())));
}
