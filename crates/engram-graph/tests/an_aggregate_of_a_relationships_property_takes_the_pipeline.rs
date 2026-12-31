//! `max`, `min`, `sum`, `avg` and `collect` of a relationship's property over a
//! chain take the columnar pipeline, as `count` of the relationship does, alone
//! or by a node or by its property (ledger L-2777).
//!
//! The shape is a chain of two hops from a start its map names, under an OR of
//! two properties of the second hop's relationship against a time parameter.
//! The recogniser refuses in silence what it does not take, and the general road
//! then makes a row of every relationship: whether a form is claimed is held
//! here, not read off a clock.
//!
//! What was refused is a SECOND aggregate: `WITH max(m.lastSeen) AS l RETURN
//! count(l)`. The first is offered by itself, and the second runs on its rows.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const CLAIMED: &str = "interp.recogniser claimed: the columnar pipeline";
const APART: &str = "interp.the first aggregate of several was answered apart from what follows it";
const LEAN: &str = "interp.matcher bound a lean relationship";

fn traced(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let params = [("x", Value::Int(1)), ("t", Value::Str("2024-01-01T02:00:00Z".to_string()))]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
    engram_observe::with_counters(|| run_query(g, &q, params).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows)
}

/// Three topics of 100 articles, each relationship with two times and a weight.
fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    traced(&g, "CREATE (p:Person {id: 1}) WITH p UNWIND range(0, 2) AS t CREATE (p)-[:LIKES]->(:Tonic {id: t})");
    traced(
        &g,
        "MATCH (i:Tonic) UNWIND range(0, 99) AS e CREATE (:Article {id: i.id * 100 + e})-[:ABOUT {weight: e, \
         firstSeen: datetime({epochSeconds: 1704067200 + e * 60}), \
         lastSeen: datetime({epochSeconds: 1704067200 + e * 120})}]->(i)",
    );
    g
}

#[test]
fn every_aggregate_of_a_relationships_property_is_claimed() {
    let g = corpus();
    let chain = "MATCH (p:Person {id: $x})-[:LIKES]->(i:Tonic)<-[m:ABOUT]-(a:Article) \
                 WHERE m.lastSeen > datetime($t) OR m.firstSeen > datetime($t)";
    for back in [
        "RETURN count(m) AS n",
        "RETURN max(m.lastSeen) AS last",
        "RETURN min(m.firstSeen) AS first",
        "RETURN sum(m.weight) AS s",
        "RETURN avg(m.weight) AS s",
        "RETURN size(collect(m.weight)) AS s",
        "RETURN count(DISTINCT a) AS n, max(m.lastSeen) AS last",
        "RETURN i.id AS id, count(m) AS n ORDER BY id",
        "RETURN i AS i, count(m) AS n ORDER BY i.id",
        "RETURN i.id AS id, count(DISTINCT a) AS n, max(m.lastSeen) AS last ORDER BY id",
        "WITH i, max(m.lastSeen) AS last RETURN i.id AS id, last ORDER BY id",
    ] {
        let src = format!("{chain} {back}");
        g.set_columnar_scans(false);
        let (want, _) = traced(&g, &src);
        g.set_columnar_scans(true);
        let (got, c) = traced(&g, &src);
        assert_eq!(got, want, "`{back}`");
        assert_eq!(c.get(CLAIMED).copied().unwrap_or(0), 1, "`{back}` was refused by the pipeline: {c:?}");
    }
}

/// The statement with every value written in it, as well as the ones with
/// parameters: a `WITH` that aggregates, then one more aggregate, one more
/// `WITH`, or both. Answered as the general road answers, no row made of a
/// relationship. Each `RETURN` gives one row or orders its rows. A topic is passed
/// on by its id: one passed on itself is the general road's, below.
#[test]
fn an_aggregate_over_an_aggregate_has_its_first_claimed() {
    let g = corpus();
    let time = "datetime('2024-01-01T02:00:00Z')";
    let chain = format!(
        "MATCH (p:Person {{id: 1}})-[:LIKES]->(i:Tonic)<-[m:ABOUT]-(a:Article) \
         WHERE m.lastSeen > {time} OR m.firstSeen > {time}"
    );
    let two = format!(
        "MATCH (p:Person {{id: 1}})-[:LIKES]->(i:Tonic) MATCH (i)<-[m:ABOUT]-(a:Article) \
         WHERE m.lastSeen > {time} OR m.firstSeen > {time}"
    );
    let nothing = "MATCH (p:Person {id: 1})-[:LIKES]->(i:Tonic)<-[m:ABOUT]-(a:Article) WHERE m.weight > 1000";
    let claimed = |src: &str, apart: u64| {
        g.set_columnar_scans(false);
        let (want, _) = traced(&g, src);
        g.set_columnar_scans(true);
        let (got, c) = traced(&g, src);
        let n = |k: &str| c.get(k).copied().unwrap_or(0);
        assert_eq!(n(CLAIMED), 1, "`{src}` was refused by the pipeline: {c:?}");
        assert_eq!(n(APART), apart, "`{src}`: {c:?}");
        assert_eq!(n(LEAN), 0, "`{src}` made rows of its relationships: {c:?}");
        assert_eq!(got, want, "the general road answers otherwise: `{src}`");
        got
    };
    assert_eq!(claimed(&format!("{chain} RETURN count(m)"), 0), vec![vec![Value::Int(117)]]);
    assert_eq!(claimed(&format!("{chain} WITH max(m.lastSeen) AS l RETURN count(l)"), 1), vec![vec![Value::Int(1)]]);
    for back in [
        "WITH i.id AS id, count(m) AS n RETURN sum(n) AS n",
        "WITH i.id AS id, count(m) AS n WHERE n > 1000 RETURN sum(n) AS n, count(*) AS rows",
        "WITH i.id AS id, count(m) AS n WHERE id > 0 RETURN sum(n) AS n, count(*) AS rows",
        "WITH i.id AS id, max(m.lastSeen) AS l, count(DISTINCT a) AS n RETURN count(l) AS topics, sum(n) AS n, max(l) AS last",
        "WITH i.id AS id, max(m.lastSeen) AS l WITH id, toString(l) AS l ORDER BY id SKIP 1 RETURN collect(id) AS ids, collect(l) AS ls",
        "WITH i.id AS id, sum(m.weight) AS w ORDER BY id LIMIT 2 RETURN collect(w) AS ws",
        // By a name an item gives: its value, though a node had the name before.
        "WITH i.id AS id, count(m) AS n ORDER BY n DESC, id LIMIT 2 RETURN collect(id) AS ids, sum(n) AS n",
        "WITH i.id AS i, count(m) AS n ORDER BY i DESC LIMIT 2 RETURN collect(i) AS ids, sum(n) AS n",
        "WITH i.id AS id, count(m) AS n ORDER BY i.id DESC LIMIT 2 RETURN collect(id) AS ids, sum(n) AS n",
        "WITH a.id > 100 AS half, count(m) AS n RETURN half, sum(n) AS n ORDER BY half",
        "WITH max(m.lastSeen) AS l WITH l AS last WHERE last IS NOT NULL RETURN last",
    ] {
        for from in [&chain, &two] {
            claimed(&format!("{from} {back}"), 1);
        }
    }
    // No relationship passes: one row over none, where nothing groups.
    assert_eq!(claimed(&format!("{nothing} WITH max(m.lastSeen) AS l RETURN count(l)"), 1), vec![vec![Value::Int(0)]]);
    assert_eq!(claimed(&format!("{nothing} WITH i.id AS id, count(m) AS n RETURN sum(n), count(*)"), 1), vec![vec![Value::Int(0), Value::Int(0)]]);
}

/// What is not taken apart answers as it did: a `*`, a draw, a MATCH after the
/// aggregate; and a node passed on itself, or a list of them, which a lane reads
/// whole for every group and the general road only as far as it is asked for.
#[test]
fn what_is_not_taken_apart_answers_as_it_did() {
    let g = corpus();
    let chain = "MATCH (p:Person {id: 1})-[:LIKES]->(i:Tonic)<-[m:ABOUT]-(a:Article) WHERE m.weight >= 50";
    for back in [
        "WITH i, count(m) AS n WITH * RETURN sum(n) AS n",
        "WITH i, count(m) AS n, rand() AS r RETURN sum(n) AS n",
        "WITH i, count(m) AS n MATCH (i)<-[:LIKES]-(q:Person) RETURN sum(n) AS n, count(q) AS q",
        "WITH i, count(m) AS n RETURN sum(n) AS n",
        "WITH i, count(m) AS n WHERE i.id > 0 RETURN sum(n) AS n, count(*) AS rows",
        "WITH i, sum(m.weight) AS w ORDER BY i.id LIMIT 2 RETURN collect(w) AS ws",
        // By a node an item passes on, under its own name or another.
        "WITH i, count(m) AS n ORDER BY i LIMIT 2 RETURN collect(i.id) AS ids, sum(n) AS n",
        "WITH i AS t, count(m) AS n ORDER BY t LIMIT 2 RETURN collect(t.id) AS ids, sum(n) AS n",
        "WITH i, count(m) AS n RETURN n, count(i) AS topics ORDER BY n",
        "WITH i.id AS id, collect(a) AS articles RETURN sum(size(articles)) AS n",
        "WITH i.id AS id, count(m) AS n, max(properties(i).id) AS most RETURN sum(n) AS n, sum(most) AS ids",
    ] {
        let src = format!("{chain} {back}");
        g.set_columnar_scans(false);
        let (want, _) = traced(&g, &src);
        g.set_columnar_scans(true);
        let (got, c) = traced(&g, &src);
        assert_eq!(got, want, "`{src}`");
        assert_eq!(c.get(APART).copied().unwrap_or(0), 0, "`{src}` was taken apart: {c:?}");
    }
}
