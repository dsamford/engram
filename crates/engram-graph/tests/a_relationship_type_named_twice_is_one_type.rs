//! A relationship type named twice in a pattern is one type, on every road
//! (ledger L-2290).
//!
//! The types of a pattern are a set: `[:T|T]` matches what `[:T]` matches
//! (openCypher TCK, Match3 scenario [8]: `MATCH (a)-[:T|:T]->(b) RETURN b`
//! is one row). One road did not hold it. `MATCH ()-[r:T|T]->() RETURN
//! count(r)` is answered from the count store, which summed the statistics
//! over the pattern's type tokens, and a type written twice was two tokens:
//! twice the count of `T`. Every other road tests a relationship's type
//! against the list and counted each relationship once. Neo4j 5.26.27 has
//! the same doubling on its count store's road and on no other (measured
//! 2026-11-12: 377 for `[:GRAFTS_ONTO]`, 754 for `[:GRAFTS_ONTO|GRAFTS_ONTO]`); the
//! difference is pinned here and said in the book.
//!
//! Held here: on every road the statement that names a type twice answers
//! what the statement that names it once answers; the count store's road
//! among them, with a transaction's own relationships counted once too; a
//! hop that names a type twice uses the table of the type and builds no
//! second one; and `CREATE` and `MERGE` still refuse a pattern that names a
//! type twice, as they refuse one that names two.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Dir, Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const TABLES_BUILT: &str = "graph.adjacency tables built";

fn counted(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c)
}

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    counted(g, src).0
}

/// Two hundred and one nodes in a chain of two hundred `common`
/// relationships, and four `RARE` relationships, `w` 0 to 3, from nodes 0,
/// 3, 6 and 9 to the node after each.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let ns: Vec<u64> = (0..=200i64)
        .map(|i| g.create_node(&["N".into()], &BTreeMap::from([("id".to_string(), Value::Int(i))])).expect("node"))
        .collect();
    for w in ns.windows(2) {
        g.create_rel(w[0], "common", w[1], &BTreeMap::new()).expect("common");
    }
    for i in 0..4usize {
        let props = BTreeMap::from([("w".to_string(), Value::Int(i as i64))]);
        g.create_rel(ns[i * 3], "RARE", ns[i * 3 + 1], &props).expect("rare");
    }
    g
}

/// THE COUNT STORE'S ROAD. FAILING FIRST: the bare count of `RARE|RARE` was
/// 8, of `RARE|common|RARE` 208, and inside a transaction that had made one
/// `RARE` the count was 10.
#[test]
fn the_bare_count_of_a_type_named_twice_is_the_count_of_the_type() {
    let g = estate();
    for (twice, want) in [
        ("MATCH ()-[r:RARE|RARE]->() RETURN count(r)", 4),
        ("MATCH ()-[r:RARE|:RARE]->() RETURN count(r)", 4),
        ("MATCH ()-[r:RARE|RARE|RARE]->() RETURN count(r)", 4),
        ("MATCH ()-[r:RARE|common|RARE]->() RETURN count(r)", 204),
        ("MATCH ()-[r:common|RARE|common|RARE]->() RETURN count(r)", 204),
        ("MATCH ()-[:RARE|RARE]->() RETURN count(*)", 4),
        ("MATCH ()<-[r:RARE|RARE]-() RETURN count(r)", 4),
    ] {
        assert_eq!(rows(&g, twice), [vec![Value::Int(want)]], "{twice}");
    }
    assert_eq!(rows(&g, "MATCH ()-[r:RARE]->() RETURN count(r)"), [vec![Value::Int(4)]]);

    // A transaction's own relationship is counted once beside them.
    g.begin_txn().expect("begin");
    rows(&g, "MATCH (a:N {id: 50}), (b:N {id: 51}) CREATE (a)-[:RARE {w: 9}]->(b)");
    let once = rows(&g, "MATCH ()-[r:RARE]->() RETURN count(r)");
    let twice = rows(&g, "MATCH ()-[r:RARE|RARE]->() RETURN count(r)");
    g.commit_txn().expect("commit");
    assert_eq!(once, [vec![Value::Int(5)]]);
    assert_eq!(twice, once, "inside a transaction that has made one");

    // The engine's own count, asked with a list that repeats a name.
    let (rare, common) = ("RARE".to_string(), "common".to_string());
    assert_eq!(g.count_hop(&[], Dir::Out, &[rare.clone(), rare.clone()], &[]).expect("the count"), 5);
    assert_eq!(g.count_hop(&[], Dir::Out, &[rare.clone(), common, rare.clone()], &[]).expect("the count"), 205);
    assert_eq!(g.count_hop_estimate(&[], Dir::Out, &[rare.clone(), rare.clone()], &[]).expect("the estimate"), 5);
    assert_eq!(g.type_tokens_peek(&[rare.clone(), rare]).map(|t| t.len()), Some(1), "the tokens are a set");
}

/// EVERY OTHER ROAD ANSWERS ALIKE, as it did: each statement that names the
/// type twice answers what the one that names it once answers.
#[test]
fn every_road_answers_a_type_named_twice_as_it_answers_the_type() {
    let g = estate();
    let shapes: &[(&str, &str)] = &[
        ("a grouped aggregate", "MATCH ()-[r:TYPES]->() RETURN count(r) AS n, 1 AS one"),
        ("the plain read", "MATCH (a)-[r:TYPES]->(b) RETURN a.id, r.w, b.id ORDER BY a.id"),
        ("a hop from a bound node, counted", "MATCH (a:N {id: 0})-[r:TYPES]->(b) RETURN count(r)"),
        ("a hop from a bound node, its rows", "MATCH (a:N {id: 0})-[r:TYPES]->(b) RETURN b.id"),
        ("a start with a label", "MATCH (a:N)-[r:TYPES]->(b) RETURN count(r)"),
        ("both ends with a label", "MATCH (a:N)-[r:TYPES]->(b:N) RETURN count(*)"),
        ("either direction", "MATCH (a:N)-[r:TYPES]-(b) RETURN count(r)"),
        ("a pattern as a predicate", "MATCH (a:N) WHERE (a)-[:TYPES]->() RETURN count(a)"),
        ("a pattern comprehension", "MATCH (a:N {id: 0}) RETURN size([(a)-[:TYPES]->(b) | b.id]) AS n"),
        ("an optional hop", "MATCH (a:N {id: 0}) OPTIONAL MATCH (a)-[r:TYPES]->(b) RETURN count(r)"),
        ("a hop of several lengths", "MATCH (a:N {id: 0})-[:TYPES*1..2]->(b) RETURN count(b)"),
        ("two hops", "MATCH (a:N {id: 0})-[:TYPES]->()-[:common]->(c) RETURN count(c)"),
        ("a sum over the type", "MATCH (a)-[r:TYPES]->(b) RETURN sum(r.w) AS s, count(r) AS n"),
    ];
    for (what, shape) in shapes {
        let once = rows(&g, &shape.replace("TYPES", "RARE"));
        assert!(!once.is_empty(), "{what}: the case answers nothing");
        for twice in ["RARE|RARE", "RARE|:RARE", "RARE|RARE|RARE"] {
            assert_eq!(rows(&g, &shape.replace("TYPES", twice)), once, "{what}, named as {twice}");
        }
        let both = rows(&g, &shape.replace("TYPES", "RARE|common"));
        assert_eq!(rows(&g, &shape.replace("TYPES", "common|RARE|common")), both, "{what}, two types and one twice");
    }
    // A list in the WHERE that names it twice, written out and as a parameter.
    let by_list = "MATCH ()-[r]->() WHERE type(r) IN ['RARE', 'RARE'] RETURN count(r)";
    assert_eq!(rows(&g, by_list), [vec![Value::Int(4)]]);
    let q = parse_statement("MATCH ()-[r]->() WHERE type(r) IN $types RETURN count(r)").expect("parse");
    let types = Value::List(vec![Value::Str("RARE".into()), Value::Str("RARE".into())].into());
    let by_param = run_query(&g, &q, BTreeMap::from([("types".to_string(), types)])).expect("the count").rows;
    assert_eq!(by_param, [vec![Value::Int(4)]]);
}

/// A HOP THAT NAMES A TYPE TWICE USES THE TYPE'S TABLE. A table is kept
/// under its types' tokens: a list that held the token twice was another
/// key, and the hop built a second table of the same relationships.
/// FAILING FIRST: one table was built for `RARE` and one more for
/// `RARE|RARE`.
#[test]
fn a_hop_that_names_a_type_twice_builds_no_second_table() {
    let g = estate();
    g.set_degree_table_after(0);
    let hop = |types: &str| format!("MATCH (a:N {{id: 0}})-[r:{types}]->(b) RETURN count(r) AS n, b.id AS b");
    let (once, c) = counted(&g, &hop("RARE"));
    assert_eq!(once, [vec![Value::Int(1), Value::Int(1)]]);
    assert!(c.get(TABLES_BUILT).copied().unwrap_or(0) >= 1, "the premise: the hop builds the type's table: {c:#?}");
    for twice in ["RARE|RARE", "RARE|:RARE|RARE"] {
        let (rows, c) = counted(&g, &hop(twice));
        assert_eq!(rows, once, "{twice}");
        assert_eq!(c.get(TABLES_BUILT).copied().unwrap_or(0), 0, "{twice}: a second table of the type: {c:#?}");
    }
}

/// `CREATE` AND `MERGE` STILL REFUSE IT. A relationship is made of exactly
/// one type; a pattern that names two is refused, and one that names the
/// same type twice is refused as it was: the pattern is not rewritten.
#[test]
fn a_create_and_a_merge_still_refuse_a_type_named_twice() {
    let g = estate();
    for (src, words) in [
        ("MATCH (a:N {id: 0}), (b:N {id: 1}) CREATE (a)-[:T|T]->(b)", "exactly one relationship type"),
        ("CREATE (:X)-[:T|T]->(:Y)", "exactly one relationship type"),
        ("MATCH (a:N {id: 0}), (b:N {id: 1}) MERGE (a)-[:T|T]->(b)", "exactly one type"),
    ] {
        let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
        let refused = run_query(&g, &q, BTreeMap::new());
        assert!(
            refused.as_ref().is_err_and(|e| e.to_string().contains(words)),
            "{src}: not refused as a pattern of two types is: {refused:?}"
        );
    }
    assert_eq!(rows(&g, "MATCH ()-[r:T]->() RETURN count(r)"), [vec![Value::Int(0)]], "one was made");
}
