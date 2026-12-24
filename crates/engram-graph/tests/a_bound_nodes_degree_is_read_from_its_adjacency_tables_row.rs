//! A bound node's degree is read from its graph's adjacency table of the
//! types, where one is held: a row's length (ledger L-2222).
//!
//! An application's retraction asks each asset how many `OVERLOOKS` edges
//! it holds before it writes: `WITH a, COUNT { (a)-[:OVERLOOKS]->() } AS
//! held WHERE held > 0 AND ...`. The count is the node's degree by type, and
//! it was taken by reading the node's every adjacency key of the type from
//! the store, a body allocated for each: about 1 ms an asset of 220 edges,
//! 147 ms for 138 assets, on the write path of every projection. The
//! adjacency table of the type, which the hops over it build and keep, holds
//! the same figure as the length of the node's row. A probe now reads it
//! there, and counts keys only where no table is held; no table is built for
//! a count, and a degree table is built only where none is held either.
//!
//! Every count is held to the direct count's answer, with the tables held
//! and without.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Dir, Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const FROM_ROW: &str = "graph.degree answered from an adjacency table's row";
const SCANNED: &str = "graph.adjacency row scanned per type";
const DEGREE_TABLES: &str = "graph.degree tables built";
const ADJ_TABLES: &str = "graph.adjacency tables built";

const ASSETS: i64 = 40;
const VULNS: i64 = 220;

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// 40 assets, each `OVERLOOKS` every one of 220 vulnerabilities and
/// owning the next three assets; asset 1 is also vulnerable to itself and
/// links to itself.
fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, &format!("UNWIND range(1, {ASSETS}) AS i CREATE (:Foxglove {{id: i}})"));
    run(&g, &format!("UNWIND range(1, {VULNS}) AS i CREATE (:Vuln {{id: i}})"));
    run(&g, "MATCH (a:Foxglove), (v:Vuln) CREATE (a)-[:OVERLOOKS]->(v)");
    run(&g, "MATCH (a:Foxglove), (b:Foxglove) WHERE b.id > a.id AND b.id <= a.id + 3 CREATE (a)-[:WADES_IN]->(b)");
    run(&g, "MATCH (a:Foxglove {id: 1}) CREATE (a)-[:OVERLOOKS]->(a), (a)-[:LINK]->(a)");
    g
}

fn ids(g: &Graph, label: &str) -> Vec<u64> {
    run(g, &format!("MATCH (n:{label}) RETURN id(n) ORDER BY n.id"))
        .into_iter()
        .map(|r| match r[0] {
            Value::Int(i) => i as u64,
            ref v => panic!("an id: {v:?}"),
        })
        .collect()
}

/// The type sets asked: each type alone, two together (no table is held of
/// the pair), and every type.
fn type_sets(g: &Graph) -> Vec<Option<Vec<u32>>> {
    let t = |name: &str| g.type_token_peek(name).unwrap_or_else(|| panic!("{name} minted"));
    let mut pair = vec![t("OVERLOOKS"), t("WADES_IN")];
    pair.sort_unstable();
    vec![Some(vec![t("OVERLOOKS")]), Some(vec![t("WADES_IN")]), Some(vec![t("LINK")]), Some(pair), None]
}

/// Have the graph hold the adjacency tables its hops would have built: each
/// side of each type alone and of every type. A table is admitted at the
/// first probe for the while, and the gate put back.
fn hold_tables(g: &Graph) {
    let node = ids(g, "Foxglove")[0];
    g.set_degree_table_after(0);
    for types in type_sets(g) {
        if types.as_ref().is_some_and(|t| t.len() > 1) {
            continue;
        }
        let _ = g.adjacent_slim(node, Dir::Out, &types);
        let _ = g.adjacent_slim(node, Dir::In, &types);
    }
    g.set_degree_table_after(1024);
}

/// The retraction's count, over every asset.
const HELD: &str = "MATCH (a:Foxglove) WITH a, COUNT { (a)-[:OVERLOOKS]->() } AS held WHERE held > 0 RETURN count(a), sum(held)";

/// THE RETRACTION'S COUNT READS NO ADJACENCY KEY WHERE THE TYPE'S TABLE IS
/// HELD: forty assets of 220 edges, forty rows' lengths. Without the table it
/// counts each asset's keys, and answers alike.
#[test]
fn a_typed_hops_count_from_a_bound_node_reads_its_tables_row_and_no_key() {
    let bare = corpus();
    let (want, trace) = engram_observe::with_trace(|| run(&bare, HELD));
    let c = trace.counters();
    assert_eq!(want, vec![vec![Value::Int(ASSETS), Value::Int(ASSETS * VULNS + 1)]], "the direct count's answer");
    assert_eq!(count(c, SCANNED), ASSETS as u64, "the premise: with no table held, each asset's keys are counted: {c:#?}");
    assert_eq!(count(c, FROM_ROW), 0, "the premise: no table is held: {c:#?}");
    assert_eq!(count(c, ADJ_TABLES), 0, "a count built an adjacency table: {c:#?}");

    let g = corpus();
    hold_tables(&g);
    let (rows, trace) = engram_observe::with_trace(|| run(&g, HELD));
    let c = trace.counters();
    assert_eq!(rows, want, "the count from the table's rows answers otherwise than the count of keys");
    assert_eq!(count(c, FROM_ROW), ASSETS as u64, "each asset's degree was not read from its row: {c:#?}");
    assert_eq!(count(c, SCANNED), 0, "an asset's adjacency keys were read with the table held: {c:#?}");
    assert_eq!(count(c, DEGREE_TABLES) + count(c, ADJ_TABLES), 0, "a table was built for the count: {c:#?}");
}

/// EVERY DEGREE THE TABLES ANSWER IS THE DIRECT COUNT'S: each direction, a
/// type alone, a pair no table is held of, every type, the node with
/// self-loops and one with no edge of the type; after writes that leave the
/// tables behind; and past the gate, where a degree table was built by a
/// walk of the whole side and is not while an adjacency table is held.
#[test]
fn every_degree_read_from_a_row_is_the_direct_counts() {
    let g = corpus();
    hold_tables(&g);
    let nodes: Vec<u64> = ids(&g, "Foxglove").into_iter().chain(ids(&g, "Vuln").into_iter().take(5)).collect();
    let agree = |when: &str| {
        for types in type_sets(&g) {
            for dir in [Dir::Out, Dir::In, Dir::Both] {
                for &node in &nodes {
                    assert_eq!(
                        g.count_adjacent_memo(node, dir, &types),
                        g.count_adjacent(node, dir, &types),
                        "{when}: node {node}, {dir:?} over {types:?}"
                    );
                }
            }
        }
    };
    let ((), trace) = engram_observe::with_trace(|| agree("with the tables held"));
    let c = trace.counters();
    // Four of the five type sets have their tables, three directions, 45 nodes.
    assert!(count(c, FROM_ROW) >= 4 * 3 * 45, "the premise: the tables answered: {c:#?}");
    assert_eq!(count(c, DEGREE_TABLES), 0, "a degree table was built under the gate: {c:#?}");

    // Writes that leave the tables behind: an edge more on one asset, one
    // fewer on another, a self-loop more, each read back as the keys say.
    run(&g, "MATCH (a:Foxglove {id: 2}), (v:Vuln {id: 7}) CREATE (a)-[:OVERLOOKS]->(v)");
    run(&g, "MATCH (a:Foxglove {id: 3})-[r:OVERLOOKS]->(v:Vuln {id: 9}) DELETE r");
    run(&g, "MATCH (a:Foxglove {id: 4}) CREATE (a)-[:LINK]->(a)");
    agree("after writes of the types");
    let vt = Some(vec![g.type_token_peek("OVERLOOKS").expect("minted")]);
    let assets = ids(&g, "Foxglove");
    assert_eq!(g.count_adjacent_memo(assets[1], Dir::Out, &vt), VULNS as u64 + 1, "the edge added is counted");
    assert_eq!(g.count_adjacent_memo(assets[2], Dir::Out, &vt), VULNS as u64 - 1, "the edge deleted is not");

    // Past the gate a miss built a degree table, a walk of the type's whole
    // side: with an adjacency table held, its row answers and none is built.
    hold_tables(&g);
    g.set_degree_table_after(0);
    let ((), trace) = engram_observe::with_trace(|| {
        for &node in &nodes {
            assert_eq!(g.count_adjacent_memo(node, Dir::Out, &vt), g.count_adjacent(node, Dir::Out, &vt), "past the gate: node {node}");
        }
    });
    let c = trace.counters();
    assert_eq!(count(c, DEGREE_TABLES), 0, "a degree table was built beside an adjacency table held: {c:#?}");
    assert_eq!(count(c, FROM_ROW), nodes.len() as u64, "past the gate the rows did not answer: {c:#?}");
}
