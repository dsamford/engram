//! A subquery pattern's anonymous node whose map reads the outer row makes
//! the outer statement read what it reads (ledger L-2201).
//!
//! An application's store lists the approval waits
//! whose work item has an approval record with
//!
//! ```cypher
//! AND EXISTS { MATCH (:Meadow {targetLabel: 'WorkItem', targetId: w.matchValue}) }
//! ```
//!
//! The outer statement works out what each bound node must carry from what
//! its clauses read, and a subquery pattern's node maps were walked only for
//! a NAMED node. So `w.matchValue`, read only from an anonymous node's map,
//! was never asked for: the waits were bound without it, the map read null
//! for every row, and the EXISTS was true of none. Named, or written as a
//! WHERE, the same body answered right; those spellings are the oracle.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const WAITS: i64 = 2_000;

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

/// 2,000 waits, one open or claimed in ten, a third of them approval waits;
/// a bramble per wait, completed for one in seven; an approval record for
/// one work item in ten. Each wait waits on its bramble.
fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for d in [
        "CREATE CONSTRAINT osprey_id IF NOT EXISTS FOR (w:Osprey) REQUIRE w.cinderHue IS UNIQUE",
        "CREATE INDEX osprey_status IF NOT EXISTS FOR (w:Osprey) ON (w.status)",
        "CREATE INDEX bramble_id IF NOT EXISTS FOR (e:Bramble) ON (e.chestnut_crest)",
    ] {
        run_stmt(&g, &parse_any(d).expect("parse"), BTreeMap::new()).expect("ddl");
    }
    for i in 0..WAITS {
        let mut m = BTreeMap::new();
        m.insert("cinderHue".to_string(), s(&format!("wait-{i:05}")));
        let st = match i % 20 {
            0 => "open",
            1 => "claimed",
            _ => "settled",
        };
        m.insert("status".to_string(), s(st));
        m.insert("claimedAt".to_string(), s("2026-11-01T00:00:00Z"));
        m.insert("chestnutGirth".to_string(), s(&format!("exec-{i}")));
        m.insert("deadlineAt".to_string(), s(&format!("2026-11-05T00:00:00.{i:05}Z")));
        m.insert("signalType".to_string(), s(if i % 3 == 0 { "approval:work-item" } else { "webhook" }));
        m.insert("matchValue".to_string(), s(&format!("item-{i}")));
        m.insert("expected".to_string(), s(if i % 2 == 0 { "running" } else { "completed" }));
        let w = g.create_node(&["Osprey".into()], &m).expect("wait");
        let mut e = BTreeMap::new();
        e.insert("chestnut_crest".to_string(), s(&format!("exec-{i}")));
        e.insert("status".to_string(), s(if i % 7 == 0 { "completed" } else { "running" }));
        let e = g.create_node(&["Bramble".into()], &e).expect("exec");
        g.create_rel(w, "WAITS_ON", e, &BTreeMap::new()).expect("waits on");
        if i % 10 == 0 {
            let mut a = BTreeMap::new();
            a.insert("targetLabel".to_string(), s("WorkItem"));
            a.insert("targetId".to_string(), s(&format!("item-{i}")));
            g.create_node(&["Meadow".into()], &a).expect("approval");
        }
    }
    g
}

fn params() -> BTreeMap<String, Value> {
    let mut p = BTreeMap::new();
    p.insert("staleBefore".to_string(), s("2026-11-05T00:00:00Z"));
    p.insert("limit".to_string(), Value::Int(200));
    p.insert("terminal".to_string(), Value::List(vec![s("completed"), s("failed"), s("cancelled")].into()));
    p.insert("approvalPrefix".to_string(), s("approval:"));
    p
}

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    rows_with(g, src, params())
}

fn rows_with(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, params).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn count(n: i64) -> Vec<Vec<Value>> {
    vec![vec![Value::Int(n)]]
}

#[test]
fn an_exists_over_an_anonymous_node_reads_the_rows_value() {
    let g = corpus();
    // One wait in ten has an approval record for its work item.
    let want = count(WAITS / 10);
    for (body, oracle) in [
        (
            "EXISTS { MATCH (:Meadow {targetLabel: 'WorkItem', targetId: w.matchValue}) }",
            "EXISTS { MATCH (a:Meadow {targetLabel: 'WorkItem', targetId: w.matchValue}) }",
        ),
        (
            "EXISTS { (:Meadow {targetLabel: 'WorkItem', targetId: w.matchValue}) }",
            "EXISTS { MATCH (a:Meadow) WHERE a.targetLabel = 'WorkItem' AND a.targetId = w.matchValue }",
        ),
        (
            "COUNT { (:Meadow {targetId: w.matchValue}) } > 0",
            "COUNT { (a:Meadow {targetId: w.matchValue}) } > 0",
        ),
    ] {
        let got = rows(&g, &format!("MATCH (w:Osprey) WHERE {body} RETURN count(w)"));
        let oracle = rows(&g, &format!("MATCH (w:Osprey) WHERE {oracle} RETURN count(w)"));
        assert_eq!(oracle, want, "the oracle: {body}");
        assert_eq!(got, want, "{body}");
    }
}

/// A hop's anonymous end whose map reads the bound start.
#[test]
fn a_hops_anonymous_end_reads_the_rows_value() {
    let g = corpus();
    let got = rows(
        &g,
        "MATCH (w:Osprey) WHERE EXISTS { MATCH (w)-[:WAITS_ON]->(:Bramble {status: w.expected}) } RETURN count(w)",
    );
    let oracle = rows(
        &g,
        "MATCH (w:Osprey) WHERE EXISTS { MATCH (w)-[:WAITS_ON]->(e:Bramble) WHERE e.status = w.expected } RETURN count(w)",
    );
    assert_eq!(got, oracle);
    assert_ne!(got, count(0));
}

/// An application's listing: the approval arm's waits are listed. At a limit
/// of 50 the first arm, earliest deadline first, holds the waits up to about
/// wait-00600; the approval waits after it come from the second arm alone.
#[test]
fn the_actionable_listing_lists_the_approval_waits() {
    let g = corpus();
    let list = "CALL {
         MATCH (w:Osprey)
         WHERE (w.status = 'open'
                OR (w.status = 'claimed' AND coalesce(w.claimedAt, '') < $staleBefore))
           AND NOT EXISTS {
             MATCH (e:Bramble {chestnut_crest: w.chestnutGirth})
             WHERE e.status IN $terminal
           }
         RETURN w
         ORDER BY w.deadlineAt ASC
         LIMIT $limit
         UNION
         MATCH (w:Osprey)
         WHERE (w.status = 'open'
                OR (w.status = 'claimed' AND coalesce(w.claimedAt, '') < $staleBefore))
           AND w.signalType STARTS WITH $approvalPrefix
           AND EXISTS { MATCH (:Meadow {targetLabel: 'WorkItem', targetId: w.matchValue}) }
           AND NOT EXISTS {
             MATCH (e:Bramble {chestnut_crest: w.chestnutGirth})
             WHERE e.status IN $terminal
           }
         RETURN w
         LIMIT $limit
       }
       RETURN w.cinderHue AS id ORDER BY id";
    let oracle = list.replace(
        "EXISTS { MATCH (:Meadow {targetLabel: 'WorkItem', targetId: w.matchValue}) }",
        "EXISTS { MATCH (a:Meadow) WHERE a.targetLabel = 'WorkItem' AND a.targetId = w.matchValue }",
    );
    let mut p = params();
    p.insert("limit".to_string(), Value::Int(50));
    let got = rows_with(&g, list, p.clone());
    let want = rows_with(&g, &oracle, p);
    // The open or claimed approval waits with a record and a live
    // bramble: i % 20 < 2, i % 3 == 0, i % 10 == 0 (so i % 60 == 0 and
    // open), i % 7 != 0.
    let approval: Vec<Vec<Value>> = (0..WAITS)
        .filter(|i| i % 60 == 0 && i % 7 != 0)
        .map(|i| vec![s(&format!("wait-{i:05}"))])
        .collect();
    assert!(!approval.is_empty());
    for a in &approval {
        assert!(want.contains(a), "the oracle left out {a:?}");
        assert!(got.contains(a), "the listing left out {a:?}");
    }
    assert_eq!(got, want);
}
