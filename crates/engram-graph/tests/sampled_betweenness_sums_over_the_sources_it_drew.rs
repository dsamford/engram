//! `engram.algo.betweenness` with a `samplingSize`: the sum of the definition
//! taken over that many sources, drawn by `samplingSeed`, each once.
//!
//! Which sources a seed draws is no part of the promise, so no test here pins
//! it: each works out what every possible draw would answer, and holds the
//! answer to be one of those.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let s = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_query(g, &s, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn rows(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run(g, q).unwrap_or_else(|e| panic!("run `{q}`: {e}"))
}

/// A line along its arrows: 0 -> 1 -> 2 -> 3.
///
/// What a search from each gives the nodes between:
///   from 0: node 1 is between it and 2, and it and 3: 2. Node 2 is between it
///           and 3: 1.
///   from 1: node 2 is between it and 3: 1.
///   from 2: nothing is between it and 3.
///   from 3: it has no relationship to go along.
/// Together, the exact scores: 0, 2, 2, 0.
fn line() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(&g, "UNWIND range(0, 3) AS k CREATE (:Knot {k: k})");
    rows(&g, "MATCH (a:Knot), (b:Knot) WHERE b.k = a.k + 1 CREATE (a)-[:CORD]->(b)");
    g
}

fn scores(g: &Graph, extra: &str) -> Vec<f64> {
    rows(
        g,
        &format!(
            "CALL engram.algo.betweenness.stream({{nodeLabels: ['Knot'], relationshipTypes: ['CORD']{extra}}}) \
             YIELD node, score RETURN score ORDER BY node.k"
        ),
    )
    .iter()
    .map(|r| match r[0] {
        Value::Float(f) => f,
        ref other => panic!("a score: {other:?}"),
    })
    .collect()
}

/// One source is 0, 1 or 2, never 3; and over thirty seeds each of the three
/// comes up.
#[test]
fn one_source_gives_what_its_own_search_gives() {
    let g = line();
    let each = [vec![0.0, 2.0, 1.0, 0.0], vec![0.0, 0.0, 1.0, 0.0], vec![0.0; 4]];
    let mut seen = [0; 3];
    for seed in 0..30 {
        let got = scores(&g, &format!(", samplingSize: 1, samplingSeed: {seed}"));
        let which = each.iter().position(|e| *e == got).unwrap_or_else(|| panic!("seed {seed}: {got:?} is no source's"));
        seen[which] += 1;
        assert_eq!(scores(&g, &format!(", samplingSize: 1, samplingSeed: {seed}")), got, "seed {seed}, asked again");
    }
    assert!(seen.iter().all(|n| *n > 0), "of thirty seeds: {seen:?}");
}

/// Three sources are the three with a relationship, so the sum is the exact
/// one whatever the seed. A source drawn twice would leave another out.
#[test]
fn every_source_with_a_relationship_is_drawn_once() {
    let g = line();
    let exact = vec![0.0, 2.0, 2.0, 0.0];
    assert_eq!(scores(&g, ""), exact, "the control: no sampling");
    for seed in 0..6 {
        let got = scores(&g, &format!(", samplingSize: 3, samplingSeed: {seed}"));
        assert_eq!(got, exact, "seed {seed}: three sources of three");
    }
    assert_eq!(scores(&g, ", samplingSize: 4"), exact, "as many as there are nodes");
    assert_eq!(scores(&g, ", samplingSize: 1000"), exact, "and more");
}

/// The summary says how many sources there were, and says nothing of them for
/// an exact run.
#[test]
fn the_summary_says_how_many_sources_were_drawn() {
    let g = line();
    let drawn = |extra: &str| {
        let q = format!(
            "CALL engram.algo.betweenness.stats({{nodeLabels: ['Knot'], relationshipTypes: ['CORD']{extra}}}) \
             YIELD distribution RETURN distribution.sampledSources"
        );
        rows(&g, &q)[0][0].clone()
    };
    assert_eq!(drawn(", samplingSize: 2"), Value::Int(2));
    assert_eq!(drawn(""), Value::Null);
}

/// Four nodes and three relationships are 12 of the work ceiling's units with
/// every node a source, and 3 with one: a ceiling of 5 is between them.
#[test]
fn a_sample_is_priced_by_its_sources() {
    let g = line();
    g.set_algo_work_ceiling(5);
    let q = |extra: &str| {
        format!(
            "CALL engram.algo.betweenness.stream({{nodeLabels: ['Knot'], relationshipTypes: ['CORD']{extra}}}) \
             YIELD score RETURN count(score)"
        )
    };
    let e = run(&g, &q("")).expect_err("the exact run is over the ceiling");
    assert!(e.contains("ENGRAM_ALGO_WORK_CEILING"), "{e}");
    let sampled = run(&g, &q(", samplingSize: 1"));
    assert_eq!(sampled, Ok(vec![vec![Value::Int(4)]]), "one source is under the ceiling");
}

/// A size that is none, a seed with nothing to draw, and a key given to an
/// algorithm that draws nothing are refused by name.
#[test]
fn a_sampling_that_means_nothing_is_refused_by_name() {
    let g = line();
    for (call, names) in [
        ("betweenness.stream({samplingSize: 0})", "`samplingSize` must be at least 1"),
        ("betweenness.stream({samplingSize: 1.5})", "`samplingSize` must be a whole number"),
        ("betweenness.stream({samplingSize: 'all'})", "`samplingSize` must be a whole number"),
        ("betweenness.stream({samplingSize: 2, samplingSeed: 'dice'})", "`samplingSeed` must be a whole number"),
        ("betweenness.stream({samplingSeed: 7})", "`samplingSize` how many"),
        ("closeness.stream({samplingSize: 2})", "`samplingSize` is engram.algo.betweenness's"),
    ] {
        let q = format!("CALL engram.algo.{call} YIELD nodeId RETURN count(nodeId)");
        let e = run(&g, &q).err().unwrap_or_else(|| panic!("`{q}` was answered"));
        assert!(e.contains(names), "`{q}`: {e}");
    }
    // A client without integers sends 2 as 2.0.
    assert_eq!(rows(&g, "CALL engram.algo.betweenness.stream({samplingSize: 2.0}) YIELD score RETURN count(score)")[0][0], Value::Int(4));
}
