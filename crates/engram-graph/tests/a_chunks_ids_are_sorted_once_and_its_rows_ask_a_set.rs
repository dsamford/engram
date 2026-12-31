//! A condition over the rows of a chunk is asked once for each id they hold, and each row then by
//! whether its id is among those the condition holds for. The ids gathered in a list and sorted,
//! or through a tree, the rows and their order are the same, and the general plan's: with many
//! rows of one id, ids no condition asks of, a condition that holds for all and one for none.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const BY_A_SET: &str = "interp.pipeline a condition's rows asked a set of the ids it holds for";
const NONE_ASKED: &str = "interp.pipeline a condition held for every id: no row was asked";
const CLOSED: &str = "interp.pipeline expand bound only the peers the next hop closes from";

fn empty() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    let parsed = parse_statement(q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    run_query(g, &parsed, BTreeMap::new()).unwrap_or_else(|e| panic!("`{q}`: {e:?}")).rows
}

/// `rows` with what each list in them holds put in one order. No clause orders what a `collect`
/// gathers: two roads that come to a group's rows from other ends give it in other orders. The
/// rows themselves, how often each value is in a list and every other value stay as they are.
fn lists_in_one_order(rows: &[Vec<Value>]) -> Vec<Vec<Value>> {
    let put = |v: &Value| match v {
        Value::List(items) => {
            let mut items = items.as_ref().clone();
            items.sort_by_cached_key(|item| format!("{item:?}"));
            Value::List(items.into())
        }
        other => other.clone(),
    };
    rows.iter().map(|row| row.iter().map(put).collect()).collect()
}

/// `q` through the tree and through the list, one answer, order and all, and the general plan's, a
/// `collect`'s list as a set of what it holds; and what the last counted.
fn alike(g: &Graph, case: &str, q: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    g.set_columnar_scans(false);
    let general = run(g, q);
    g.set_columnar_scans(true);
    g.set_sorted_distinct_ids(false);
    let (tree, trace) = engram_observe::with_trace(|| run(g, q));
    assert_eq!(lists_in_one_order(&tree), lists_in_one_order(&general), "{case}: through the tree, the rows are apart\n{q}");
    assert!(!trace.counters().contains_key(BY_A_SET), "{case}: a set was asked with the switch off");
    g.set_sorted_distinct_ids(true);
    let (list, trace) = engram_observe::with_trace(|| run(g, q));
    assert_eq!(list, tree, "{case}: through the list, the rows are apart\n{q}");
    (list, trace.counters().clone())
}

/// Five `Reed {id}` that each `HOLDS` every one of thirty `Pond {id, v}`, `v` its id by ten and
/// none for the last three; each `Pond` `LIES_IN` one of two `Moor {id}`; each `Reed` `NEAR` the
/// first `Moor` but the last.
fn estate() -> Graph {
    let g = empty();
    for q in [
        "UNWIND range(0, 4) AS i CREATE (:Reed {id: i}) RETURN 1",
        "UNWIND range(0, 29) AS i CREATE (:Pond {id: i, v: CASE WHEN i < 27 THEN i % 10 END}) RETURN 1",
        "UNWIND range(0, 1) AS i CREATE (:Moor {id: i}) RETURN 1",
        "MATCH (a:Reed), (p:Pond) CREATE (a)-[:HOLDS {n: a.id + p.id}]->(p) RETURN 1",
        "MATCH (p:Pond), (m:Moor) WHERE p.id % 2 = m.id CREATE (p)-[:LIES_IN]->(m) RETURN 1",
        "MATCH (a:Reed), (m:Moor {id: 0}) WHERE a.id < 4 CREATE (a)-[:NEAR]->(m) RETURN 1",
    ] {
        run(&g, q);
    }
    g
}

#[test]
fn each_row_is_asked_by_its_id_among_those_a_condition_holds_for() {
    let g = estate();
    let page = "RETURN a.id AS i, p.id AS j ORDER BY i, j LIMIT 500";
    let hop = "MATCH (a:Reed)-[h:HOLDS]->(p:Pond)";
    for (case, q, by) in [
        ("some pass", format!("{hop} WHERE p.v > 6 {page}"), Some(BY_A_SET)),
        ("none passes", format!("{hop} WHERE p.v > 60 {page}"), Some(BY_A_SET)),
        ("all pass", format!("{hop} WHERE p.id >= 0 {page}"), Some(NONE_ASKED)),
        ("a missing value", format!("{hop} WHERE p.v IS NULL {page}"), Some(BY_A_SET)),
        ("on the relationship", format!("{hop} WHERE h.n > 20 {page}"), Some(BY_A_SET)),
        ("no label", "MATCH (a:Reed)-[:HOLDS]->(p) WHERE p.v < 3 RETURN a.id AS i, p.id AS j ORDER BY i, j LIMIT 500".to_string(), Some(BY_A_SET)),
        ("grouped", format!("{hop} WHERE p.v > 2 RETURN p.v AS v, count(*) AS n, collect(a.id) AS l ORDER BY v LIMIT 50"), Some(BY_A_SET)),
        ("in the order of its rows", format!("{hop} WHERE p.v < 5 RETURN a.id AS i, p.id AS j ORDER BY i LIMIT 17"), Some(BY_A_SET)),
        ("nothing asked", format!("{hop} {page}"), None),
    ] {
        let (_, c) = alike(&g, case, &q);
        for road in [BY_A_SET, NONE_ASKED] {
            if by != Some(road) {
                continue;
            }
            assert!(c.contains_key(road), "{case}: the rows weren't asked so\n{q}\n{c:?}");
        }
    }
}

/// A triangle onto one node: the hop before the last keeps only the peers that close it, asked
/// before their label, and the rows are the general plan's.
#[test]
fn a_hop_keeps_the_peers_the_next_can_close_from() {
    let g = estate();
    let q = "MATCH (m:Moor {id: 0})<-[:NEAR]-(a:Reed)-[:HOLDS]->(p:Pond)-[:LIES_IN]->(m) RETURN a.id AS i, p.id AS j ORDER BY i, j LIMIT 500";
    let (rows, c) = alike(&g, "a triangle", q);
    assert_eq!(rows.len(), 60, "the premise: four of the five, by fifteen");
    assert!(c.contains_key(CLOSED), "the premise: the hop is held to what closes: {c:?}");
}

#[test]
fn the_rows_are_the_same_on_random_graphs() {
    let mut at = 77u64;
    let mut below = |n: usize| {
        at = at.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        ((at >> 33) % n as u64) as usize
    };
    let labels: [&[&str]; 3] = [&["Reed"], &["Pond"], &["Reed", "Pond"]];
    let mut asked = 0u64;
    for seed in 0..40 {
        let g = empty();
        let mut nodes = Vec::new();
        for i in 0..16 {
            let mut props = BTreeMap::from([("id".to_string(), Value::Int(i))]);
            if below(5) > 0 {
                props.insert("v".to_string(), Value::Int(below(4) as i64));
            }
            let labels: Vec<String> = labels[below(3)].iter().map(ToString::to_string).collect();
            nodes.push(g.create_node(&labels, &props).expect("a node"));
            // Nodes that nothing reaches, so that the ids asked of lie apart.
            for _ in 0..below(200) {
                g.create_node(&["Other".to_string()], &BTreeMap::new()).expect("another");
            }
        }
        for _ in 0..50 {
            let (a, b) = (nodes[below(16)], nodes[below(16)]);
            let n = BTreeMap::from([("n".to_string(), Value::Int(below(6) as i64))]);
            g.create_rel(a, ["HOLDS", "NEAR"][below(2)], b, &n).expect("a relationship");
        }
        for _ in 0..8 {
            let chain = ["MATCH (a:Reed)-[h:HOLDS]->(p:Pond)", "MATCH (a:Reed)-[h:HOLDS]-(p)-[:NEAR]->(m:Reed)", "MATCH (a:Pond)<-[h:NEAR]-(p:Reed)"][below(3)];
            let ask = ["p.v = 1", "NOT p.v IN [1, 2]", "h.n < 3 AND a.v > 0", "p.v IS NULL", "p.v >= 0", "a.v = 9"][below(6)];
            let tail = [
                "RETURN a.id AS i, p.id AS j, h.n AS n ORDER BY i LIMIT 9",
                "RETURN p.v AS v, count(*) AS n, collect(a.id) AS l ORDER BY v LIMIT 20",
                "RETURN DISTINCT p.id AS i ORDER BY i LIMIT 50",
            ][below(3)];
            let (_, c) = alike(&g, &format!("graph {seed}"), &format!("{chain} WHERE {ask} {tail}"));
            asked += c.get(BY_A_SET).copied().unwrap_or(0);
        }
    }
    assert!(asked > 500, "the premise: {asked} rows asked a set");
}
