//! A relationship MERGE between two bound nodes, under a hub, reads the
//! pair's adjacency rows and not the hub's (ledger L-2310).
//!
//! An application's scan report digest
//! d5b542ecf1a52adf on a loaded server: 14 runs, 105 s in two hours) is
//!
//! ```text
//! UNWIND $rows AS row
//! MATCH (f:Cairn {id: row.findingId}) WHERE ..
//! MATCH (sr:Oasis {acornReach: row.acornReach}) WHERE ..
//! MERGE (sr)-[rel:ORBITS]->(f) ON CREATE SET .. SET ..
//! ```
//!
//! one Oasis for every row. The MERGE looks for an existing relationship
//! from the Oasis to the finding (`edges_to_peer_slim`). Once the
//! statement's first row had written one, the transaction's own rows overlaid
//! the Oasis's adjacency, no table could serve it, and each row walked
//! every REPORTED relationship of the Oasis to find the one to its
//! finding: quadratic in the rows. The adjacency key is ordered by side,
//! node, type and then peer, so the pair's rows are one prefix read, with the
//! transaction's own rows laid over them as over the whole.
//!
//! Held here: the report's answers, a first time (every relationship made)
//! and a second (every one matched), are those of the probe's own walk (the
//! oracle arm, `set_edge_probe(false)`), and the store gathers a few bodies a
//! row, not the hub's whole list.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_observe::with_trace;
use engram_store::Store;

const PAIR: &str = "graph.edge probe read the pair's rows";
const GATHERED: &str = "store.bodies gathered whole from a span";

const FINDINGS: i64 = 2_000;

const REPORT: &str = "UNWIND $rows AS row \
     MATCH (f:Cairn {id: row.findingId}) WHERE ($viewerOrgId IS NOT NULL AND f.orgId = $viewerOrgId) \
     MATCH (sr:Oasis {acornReach: row.acornReach}) WHERE ($viewerOrgId IS NOT NULL AND sr.orgId = $viewerOrgId) \
     MERGE (sr)-[rel:ORBITS]->(f) ON CREATE SET rel.acornGust = $now SET rel.acornEbb = $now";

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).expect("parse"), BTreeMap::new()).expect("ddl");
}

fn ask(g: &Graph, src: &str, p: BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, t) = with_trace(|| run_query(g, &q, p));
    (r.unwrap_or_else(|e| panic!("{src}: {e}")).rows, t.counters().clone())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// A Oasis and its findings, under an application's constraints.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ddl(&g, "CREATE CONSTRAINT finding_id FOR (f:Cairn) REQUIRE f.id IS UNIQUE");
    ddl(&g, "CREATE CONSTRAINT oasis_id FOR (s:Oasis) REQUIRE s.acornReach IS UNIQUE");
    ask(&g, "CREATE (:Oasis {acornReach: 'sr-1', orgId: 'o1'})", BTreeMap::new());
    ask(
        &g,
        &format!("UNWIND range(1, {FINDINGS}) AS i CREATE (:Cairn {{id: 'f-' + toString(i), orgId: 'o1'}})"),
        BTreeMap::new(),
    );
    g
}

fn report(now: i64) -> BTreeMap<String, Value> {
    let rows = (1..=FINDINGS)
        .map(|i| {
            Value::Map(BTreeMap::from([
                ("findingId".to_string(), Value::Str(format!("f-{i}"))),
                ("acornReach".to_string(), Value::Str("sr-1".into())),
            ]))
        })
        .collect();
    BTreeMap::from([
        ("rows".to_string(), Value::List(std::sync::Arc::new(rows))),
        ("viewerOrgId".to_string(), Value::Str("o1".into())),
        ("now".to_string(), Value::Int(now)),
    ])
}

const READ_BACK: &str = "MATCH (:Oasis {acornReach: 'sr-1'})-[rel:ORBITS]->(f:Cairn) \
     RETURN count(rel) AS n, min(rel.acornGust) AS first, max(rel.acornEbb) AS last, count(DISTINCT f) AS fs";

#[test]
fn a_scan_report_reads_each_pairs_rows_and_answers_as_the_walk() {
    let (g, walked) = (estate(), estate());
    walked.set_edge_probe(false);
    for (now, what) in [(1, "the first report: every relationship made"), (2, "the second: every one matched")] {
        let (_, c) = ask(&g, REPORT, report(now));
        let (_, _) = ask(&walked, REPORT, report(now));
        // Every row's probe reads its pair's rows: the first report's first
        // row excepted, which finds REPORTED not yet minted and reads nothing.
        assert!(count(&c, PAIR) >= FINDINGS as u64 - 1, "{what}: the pair's rows were not read: {c:#?}");
        assert!(
            count(&c, GATHERED) <= 8 * FINDINGS as u64,
            "{what}: the hub's list was gathered for its rows ({} bodies for {FINDINGS} rows): {c:#?}",
            count(&c, GATHERED)
        );
        let (got, _) = ask(&g, READ_BACK, BTreeMap::new());
        let (want, _) = ask(&walked, READ_BACK, BTreeMap::new());
        assert_eq!(got, want, "{what}");
        assert_eq!(
            got,
            [vec![Value::Int(FINDINGS), Value::Int(1), Value::Int(now), Value::Int(FINDINGS)]],
            "{what}"
        );
    }
}

#[test]
fn a_pair_of_two_relationships_and_a_pair_of_none_answer_as_the_walk() {
    let (g, walked) = (estate(), estate());
    walked.set_edge_probe(false);
    for graph in [&g, &walked] {
        // Two relationships of the pair already, made apart from the MERGE.
        ask(
            graph,
            "MATCH (sr:Oasis), (f:Cairn {id: 'f-7'}) CREATE (sr)-[:ORBITS {k: 1}]->(f), (sr)-[:ORBITS {k: 2}]->(f)",
            BTreeMap::new(),
        );
    }
    let merge = "MATCH (sr:Oasis), (f:Cairn) WHERE f.id IN ['f-7', 'f-8'] \
                 MERGE (sr)-[rel:ORBITS]->(f) RETURN f.id AS id, rel.k AS k ORDER BY id, k";
    let (got, _) = ask(&g, merge, BTreeMap::new());
    let (want, _) = ask(&walked, merge, BTreeMap::new());
    assert_eq!(got, want);
    assert_eq!(
        got,
        [
            vec![Value::Str("f-7".into()), Value::Int(1)],
            vec![Value::Str("f-7".into()), Value::Int(2)],
            vec![Value::Str("f-8".into()), Value::Null],
        ]
    );
}
