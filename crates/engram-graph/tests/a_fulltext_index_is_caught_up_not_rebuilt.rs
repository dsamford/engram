#![allow(non_snake_case)]
//! The fulltext term index as a DERIVED STRUCTURE (the remediation plan's
//! D2): carried forward from the covered properties' change logs and the
//! labels' membership logs rather than rebuilt on any write, and — the
//! contract that makes it a cache rather than a second implementation —
//! answering EXACTLY as a fresh build over the same data, scores included.
//!
//! * every kind of write a document can take (a covered property set,
//!   removed or made a non-string; a node created, deleted, labelled or
//!   unlabelled) is caught up, and the answer equals a fresh build's;
//! * a write to a property the index does not cover is not a change;
//! * a dropped and recreated index over other properties is never answered
//!   from its predecessor (the cache was keyed by name alone);
//! * a range index over the same property, pruning the shared log, never
//!   strands the term index into a rebuild;
//! * a cache smaller than the indexes in use costs rebuilds, never answers.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{FulltextWindow, Graph, QueryResult, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, src: &str) -> QueryResult {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

const WORDS: [&str; 12] = [
    "graph", "vector", "index", "search", "engine", "query", "commit", "shard", "tenant", "score",
    "token", "field",
];

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// A reproducible sentence of `n` words.
fn text(seed: u64, n: usize) -> String {
    (0..n)
        .map(|i| WORDS[(splitmix(seed * 131 + i as u64) % WORDS.len() as u64) as usize])
        .collect::<Vec<_>>()
        .join(" ")
}

fn corpus(n: u64) -> (Store, Graph) {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    run(&g, "CREATE FULLTEXT INDEX docs FOR (d:Doc|Note) ON EACH [d.title, d.body]");
    for i in 0..n {
        let label = if i % 5 == 0 { "Note" } else { "Doc" };
        run(
            &g,
            &format!(
                "CREATE (:{label} {{i: {i}, title: '{}', body: '{}', hits: 0}})",
                text(i, 3),
                text(i + 10_000, 12)
            ),
        );
    }
    (store, g)
}

/// `(i, score bits)` of every hit, best first.
fn answer(g: &Graph, q: &str) -> Vec<(i64, u64)> {
    g.fulltext_query("docs", q, FulltextWindow::default())
        .expect("query")
        .into_iter()
        .map(|(n, s)| match n {
            Value::Node { props, .. } => match props.get("i") {
                Some(Value::Int(i)) => (*i, s.to_bits()),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        })
        .collect()
}

const QUERIES: [&str; 4] = ["graph", "vector search", "tenant score token", "commit shard"];

/// The live graph answers every query exactly as a fresh build does.
fn equals_a_fresh_build(store: &Store, g: &Graph, after: &str) {
    let fresh = Graph::new(store.clone(), Realm(1), Namespace(1));
    for q in QUERIES {
        let (live, built) = (answer(g, q), answer(&fresh, q));
        assert!(!built.is_empty(), "`{q}` matches something");
        assert_eq!(live, built, "after {after}: `{q}`");
    }
    assert_eq!(
        fresh.fulltext_index_stats("docs").map(|s| s.pending),
        Some(0),
        "the comparison is against a real build"
    );
}

#[test]
fn every_kind_of_write_is_caught_up_and_answers_as_a_fresh_build() {
    let (store, g) = corpus(150);
    equals_a_fresh_build(&store, &g, "the build");
    let docs0 = g.fulltext_index_stats("docs").expect("built").docs;
    assert_eq!(docs0, 150);
    for (what, stmt) in [
        ("a covered property set", "MATCH (d {i: 3}) SET d.title = 'graph graph vector'"),
        ("the other covered property", "MATCH (d {i: 4}) SET d.body = 'tenant tenant tenant score'"),
        ("a covered property removed", "MATCH (d {i: 6}) REMOVE d.title"),
        ("a covered property made a non-string", "MATCH (d {i: 7}) SET d.body = 42"),
        ("a document created", "CREATE (:Doc {i: 1000, title: 'commit shard graph', body: 'search'})"),
        ("a document deleted", "MATCH (d {i: 8}) DETACH DELETE d"),
        ("a label lost", "MATCH (d:Doc {i: 9}) REMOVE d:Doc"),
        ("a label gained", "MATCH (d {i: 9}) SET d:Note"),
        ("a node that gains a covered label", "CREATE (:Other {i: 2000, title: 'vector vector', body: 'x'})"),
        ("that node labelled", "MATCH (d:Other {i: 2000}) SET d:Doc"),
        ("a node with both labels losing one", "MATCH (d:Note {i: 10}) SET d:Doc REMOVE d:Note"),
    ] {
        run(&g, stmt);
        equals_a_fresh_build(&store, &g, what);
        let stats = g.fulltext_index_stats("docs").expect("held");
        assert!(stats.pending > 0, "after {what}: caught up, not rebuilt ({stats:?})");
    }
    // +1 created, -1 deleted, 9 left and rejoined, 2000 joined, 10 stayed.
    assert_eq!(g.fulltext_index_stats("docs").expect("held").docs, 151);
}

#[test]
fn a_write_to_a_property_the_index_does_not_cover_is_not_a_change() {
    let (store, g) = corpus(60);
    let before = answer(&g, "graph");
    run(&g, "MATCH (d:Doc) SET d.hits = d.hits + 1");
    assert_eq!(answer(&g, "graph"), before);
    assert_eq!(
        g.fulltext_index_stats("docs").expect("held").pending,
        0,
        "nothing it covers changed, so nothing was carried"
    );
    equals_a_fresh_build(&store, &g, "writes to `hits`");
}

#[test]
fn a_recreated_index_over_other_properties_is_never_answered_from_the_old_one() {
    let (_store, g) = corpus(40);
    run(&g, "CREATE (:Doc {i: 500, title: 'zebra', body: 'plain', tag: 'quokka'})");
    assert!(!answer(&g, "zebra").is_empty(), "the old index covers title");
    run(&g, "DROP INDEX docs");
    run(&g, "CREATE FULLTEXT INDEX docs FOR (d:Doc) ON EACH [d.tag]");
    // Nothing has written `tag` since the old snapshot, so a cache keyed by
    // name alone judged the old snapshot current and answered from `title`.
    assert!(answer(&g, "zebra").is_empty(), "`zebra` is a title, not a tag");
    assert_eq!(answer(&g, "quokka").iter().map(|h| h.0).collect::<Vec<_>>(), [500]);
}

#[test]
fn a_range_index_pruning_the_shared_log_never_strands_the_term_index() {
    let (store, g) = corpus(120);
    run(&g, "CREATE INDEX titles FOR (d:Doc) ON (d.title)");
    let _ = answer(&g, "graph"); // build the term index
    for round in 0..40 {
        let i = 1 + (round * 7) % 119;
        if i % 5 == 0 {
            continue; // a Note, outside the range index's label
        }
        run(&g, &format!("MATCH (d:Doc {{i: {i}}}) SET d.title = 'search {round}'"));
        // Probe the range index, which catches up and prunes the title log.
        let r = run(&g, &format!("MATCH (d:Doc) WHERE d.title = 'search {round}' RETURN d.i AS i"));
        assert_eq!(r.rows.len(), 1);
    }
    assert!(
        g.fulltext_index_stats("docs").expect("held").pending == 0,
        "not yet asked since the build: still the build"
    );
    let _ = answer(&g, "graph");
    let stats = g.fulltext_index_stats("docs").expect("held");
    assert!(stats.pending > 0, "caught up over forty prunes, not rebuilt: {stats:?}");
    equals_a_fresh_build(&store, &g, "forty title writes under a range index");
}

#[test]
fn a_cache_smaller_than_the_indexes_in_use_costs_rebuilds_never_answers() {
    let (_store, g) = corpus(50);
    run(&g, "CREATE FULLTEXT INDEX titles_only FOR (d:Doc) ON EACH [d.title]");
    g.set_term_cache_max(1);
    let a = answer(&g, "graph");
    let b = g.fulltext_query("titles_only", "graph", FulltextWindow::default()).expect("query");
    for _ in 0..3 {
        assert_eq!(answer(&g, "graph"), a);
        let again = g.fulltext_query("titles_only", "graph", FulltextWindow::default()).expect("query");
        assert_eq!(again, b);
    }
}
