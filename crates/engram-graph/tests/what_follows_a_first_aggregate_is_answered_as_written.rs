//! What follows a statement's first aggregate is answered as it is written where
//! the aggregate is offered to the recognisers by itself (ledger L-2777): the
//! `WHERE` of a `WITH` that orders and cuts is asked of the page and not before
//! it, an aggregate over no row gives no row where it groups and one where it
//! does not, and a `DISTINCT` is the first aggregate's own.
//!
//! Each statement is answered apart, by the lanes, and by the general road alone.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const CLAIMED: &str = "interp.recogniser claimed: the columnar pipeline";
const APART: &str = "interp.the first aggregate of several was answered apart from what follows it";

const CHAIN: &str = "MATCH (p:Person {id: 1})-[:LIKES]->(i:Tonic)<-[m:ABOUT]-(a:Article)";

fn traced(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows)
}

/// Four topics of 30, 60, 90 and 90 articles, of seven kinds in turn; each
/// relationship has a weight, its article's place in the topic halved.
fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    traced(&g, "CREATE (p:Person {id: 1}) WITH p UNWIND range(0, 3) AS t CREATE (p)-[:LIKES]->(:Tonic {id: t})");
    traced(
        &g,
        "MATCH (i:Tonic) UNWIND range(0, CASE i.id WHEN 0 THEN 29 WHEN 1 THEN 59 ELSE 89 END) AS e \
         CREATE (:Article {id: i.id * 100 + e, kind: e % 7})-[:ABOUT {weight: e / 2}]->(i)",
    );
    g
}

/// `src`'s rows, answered apart; the same by the general road.
fn apart(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    g.set_columnar_scans(false);
    let (want, _) = traced(g, src);
    g.set_columnar_scans(true);
    let (got, c) = traced(g, src);
    let n = |k: &str| c.get(k).copied().unwrap_or(0);
    assert_eq!((n(APART), n(CLAIMED)), (1, 1), "`{src}` was not answered apart by the pipeline: {c:?}");
    assert_eq!(got, want, "the general road answers otherwise: `{src}`");
    got
}

fn ints(of: &[i64]) -> Vec<Value> {
    of.iter().map(|i| Value::Int(*i)).collect()
}

/// The page is the three topics with the most, 90, 90 and 60; the `WHERE` keeps
/// one of them. Asked first, it would keep 60 and 30, and the page both.
#[test]
fn a_where_after_order_by_and_limit_is_asked_of_the_page() {
    let g = corpus();
    let page = "WITH i.id AS id, count(m) AS n ORDER BY n DESC, id LIMIT 3 WHERE n < 80";
    assert_eq!(apart(&g, &format!("{CHAIN} {page} RETURN count(*) AS topics, sum(n) AS n")), vec![ints(&[1, 60])]);
    assert_eq!(apart(&g, &format!("{CHAIN} {page} WITH n RETURN n")), vec![ints(&[60])]);
    let further = "WITH i.id AS id, count(m) AS n ORDER BY n DESC, id SKIP 1 LIMIT 2 WHERE n > 60";
    assert_eq!(apart(&g, &format!("{CHAIN} {further} RETURN collect(id) AS ids")), vec![vec![Value::List(ints(&[3]).into())]]);
}

/// Over no relationship: no group, so no row for what follows.
#[test]
fn a_first_aggregate_that_groups_nothing_gives_no_row() {
    let g = corpus();
    let none = format!("{CHAIN} WHERE m.weight > 1000 WITH i.id AS id, count(m) AS n");
    assert_eq!(apart(&g, &format!("{none} RETURN count(*) AS topics, sum(n) AS n")), vec![ints(&[0, 0])]);
    assert_eq!(apart(&g, &format!("{none} WITH n RETURN n")), Vec::<Vec<Value>>::new());
}

/// Over no relationship and with nothing to group by: one row, of 0.
#[test]
fn a_first_aggregate_of_no_group_gives_its_row_of_nothing() {
    let g = corpus();
    let none = format!("{CHAIN} WHERE m.weight > 1000 WITH count(m) AS n");
    assert_eq!(apart(&g, &format!("{none} RETURN count(*) AS rows, sum(n) AS n")), vec![ints(&[1, 0])]);
    assert_eq!(apart(&g, &format!("{none} WITH n RETURN n")), vec![ints(&[0])]);
}

/// A `DISTINCT` in the first aggregate, of a node's property, a relationship's
/// and a node.
#[test]
fn a_distinct_in_the_first_aggregate_is_its_own() {
    let g = corpus();
    assert_eq!(apart(&g, &format!("{CHAIN} WITH i.id AS id, count(DISTINCT a.kind) AS n RETURN sum(n) AS n")), vec![ints(&[28])]);
    assert_eq!(
        apart(&g, &format!("{CHAIN} WITH i.id AS id, count(DISTINCT m.weight) AS n RETURN sum(n) AS n, max(n) AS most")),
        vec![ints(&[135, 45])]
    );
    assert_eq!(
        apart(&g, &format!("{CHAIN} WITH i.id AS id, count(DISTINCT a) AS n, count(DISTINCT a.kind) AS kinds RETURN sum(n) AS n, sum(kinds) AS kinds")),
        vec![ints(&[270, 28])]
    );
}
