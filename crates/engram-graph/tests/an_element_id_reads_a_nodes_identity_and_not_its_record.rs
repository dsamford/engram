//! `elementId(v)` reads a node's or a relationship's identity, and not its
//! record (ledger L-2293).
//!
//! The demand walk, which says what a statement reads of each variable so
//! that a node is bound with those properties alone, took `id(v)` over a
//! bare variable for an identity read and `elementId(v)` for a use of the
//! node whole: the generic rule for a call over a bare variable. So a
//! statement that returns `elementId(n)` beside the properties it wants,
//! which is how an application names a row (its Bolt 5 identity), bound every
//! property of every node it matched, the ones its filters then dropped
//! among them. An application's constrained similarity search returns
//! `elementId(node)` two stages after its MATCH; its seed bound each of
//! some 115 thousand work items in full.
//!
//! Held here by the count of nodes read in full, which is nothing for a
//! statement that reads identities and properties: in the stage that
//! matches, through a WITH that carries the node past a breaker, and for a
//! relationship; with the answers of `id(v)` spelled out and of the general
//! path. CONTROL: a node returned whole, or handed to `properties()`, is
//! still read in full.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_observe::with_trace;
use engram_store::Store;

const FULL: &str = "graph.nodes materialised in full";

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    run_query(g, &parse_statement(src).expect("parses"), BTreeMap::new())
        .unwrap_or_else(|e| panic!("{src}: {e:?}"))
        .rows
}

/// 400 articles of one organisation, seven owners, each with a body of two
/// kilobytes nothing here reads; every tenth belongs to the one project.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    let project = g
        .create_node(&["Pansy".to_string()], &BTreeMap::from([("id".to_string(), Value::Int(1))]))
        .expect("the project");
    let body = "b".repeat(2_000);
    for i in 0..400i64 {
        let props = BTreeMap::from([
            ("id".to_string(), Value::Int(i)),
            ("userId".to_string(), Value::Str(format!("u{}", i % 7))),
            ("orgId".to_string(), Value::Str("o1".to_string())),
            ("scope".to_string(), Value::Str("personal".to_string())),
            ("body".to_string(), Value::Str(body.clone())),
        ]);
        let n = g.create_node(&["KA".to_string()], &props).expect("an article");
        if i % 10 == 1 {
            g.create_rel(n, "FORAGES_IN", project, &none).expect("in the project");
        }
    }
    g
}

/// The statement's rows with the column scans on and off, which must agree,
/// and how many nodes it read in full with them on.
fn rows_and_full_reads(g: &Graph, src: &str) -> (Vec<Vec<Value>>, u64) {
    g.set_columnar_scans(false);
    let general = run(g, src);
    g.set_columnar_scans(true);
    let (fast, t) = with_trace(|| run(g, src));
    assert_eq!(fast, general, "the column scans and the general path agree: {src}");
    (fast, t.counters().get(FULL).copied().unwrap_or(0))
}

#[test]
fn a_statement_that_returns_element_ids_and_properties_reads_no_node_in_full() {
    let g = graph();
    // In the stage that matches: a filter no column answers, so the general
    // path binds each start.
    let by_element = "MATCH (n:KA) WHERE n.orgId = 'o1' AND EXISTS { MATCH (n)-[:FORAGES_IN]->(:Pansy) } \
                      RETURN elementId(n) AS e, n.id AS id ORDER BY id";
    let by_id = "MATCH (n:KA) WHERE n.orgId = 'o1' AND EXISTS { MATCH (n)-[:FORAGES_IN]->(:Pansy) } \
                 RETURN 'n:' + toString(id(n)) AS e, n.id AS id ORDER BY id";
    let (rows, full) = rows_and_full_reads(&g, by_element);
    assert_eq!(rows.len(), 40, "the project's articles");
    assert_eq!(rows, run(&g, by_id), "elementId(n) is the node's id, spelled");
    assert_eq!(full, 0, "{by_element}: nodes were read in full for their identity");

    // Carried past a breaker and read two stages on, as an application's
    // exact arm reads it.
    let carried = "MATCH (n:KA) WHERE n.userId = 'u1' WITH n WHERE n.orgId = 'o1' \
                   WITH DISTINCT n WHERE n.scope = 'personal' \
                   WITH n, n.id * 2 AS score \
                   RETURN coalesce(n.nodeId, elementId(n)) AS nodeId, elementId(n) AS e, score AS score, n.id AS id \
                   ORDER BY score DESC LIMIT 5";
    let (rows, full) = rows_and_full_reads(&g, carried);
    assert_eq!(rows.len(), 5);
    for row in &rows {
        assert_eq!(row[0], row[1], "an article has no nodeId: the coalesce answers its elementId");
        assert!(matches!(&row[1], Value::Str(e) if e.starts_with("n:")), "{row:?}");
    }
    assert_eq!(full, 0, "{carried}: nodes were read in full for their identity");

    // A relationship's, and both ends'.
    let rel = "MATCH (n:KA)-[r:FORAGES_IN]->(k:Pansy) \
               RETURN elementId(r) AS r, elementId(n) AS n, elementId(k) AS k, n.id AS id ORDER BY id";
    let (rows, full) = rows_and_full_reads(&g, rel);
    assert_eq!(rows.len(), 40);
    assert!(rows.iter().all(|row| matches!(&row[0], Value::Str(e) if e.starts_with("r:"))), "{rows:?}");
    assert_eq!(full, 0, "{rel}: nodes were read in full for their identity");
}

#[test]
fn a_node_read_whole_is_still_read_in_full() {
    let g = graph();
    for src in [
        "MATCH (n:KA) WHERE n.orgId = 'o1' AND EXISTS { MATCH (n)-[:FORAGES_IN]->(:Pansy) } \
         RETURN elementId(n) AS e, n AS n ORDER BY n.id",
        "MATCH (n:KA) WHERE n.orgId = 'o1' AND EXISTS { MATCH (n)-[:FORAGES_IN]->(:Pansy) } \
         RETURN elementId(n) AS e, size(properties(n).body) AS s ORDER BY e",
    ] {
        let (rows, full) = rows_and_full_reads(&g, src);
        assert_eq!(rows.len(), 40, "{src}");
        assert!(full >= 40, "{src}: {full} node(s) read in full, of the 40 it returns whole");
    }
}
