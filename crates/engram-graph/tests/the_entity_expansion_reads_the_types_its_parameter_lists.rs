//! An application's entity expansion reads, from a hub, the relationships of
//! the types its parameter lists and no others, and no relationship's record
//! to name its type (ledger L-2233).
//!
//! `proximityRows` of an application's retrieval runs, for each candidate, a
//! first hop `MATCH (n)-[r1]-(hop1) WHERE type(r1) IN $relTypes WITH r1, hop1
//! LIMIT toInteger($degreeCap)` and a second from what it found, `MATCH
//! (h1)-[r2]-(hop2) WHERE type(r2) IN $relTypes AND hop2 <> n WITH DISTINCT
//! hop2 LIMIT toInteger($hop2Cap)`, each in a `CALL {}`. On a loaded server under
//! build 1042 it ran to a 30 s reset: 34 of its 39 slow lines in
//! two hours. Two causes, traced on a hub of 20,300 relationships of which
//! 300 are of the listed types:
//!
//! * a type test against a PARAMETER's list was left in the WHERE, where one
//!   against a literal list folds into the hop (fix 45): every relationship
//!   of the hub was expanded, 20,350 of them and 20,052 far nodes
//!   materialised in full, 40,402 store reads;
//! * `type(r)` demanded its relationship in full, so even a hop of the
//!   listed types alone read each relationship's record to name a type its
//!   adjacency entry already held.
//!
//! Every statement here is also run with the types written in the pattern:
//! the answers must be the same.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const FOLDED_FROM_A_PARAMETER: &str = "interp.type filter folded into its hop from a parameter";
const RELS_IN_FULL: &str = "graph.rels materialised in full";
const NODES_IN_FULL: &str = "graph.nodes materialised in full";
const LEAN: &str = "interp.matcher bound a lean relationship";
const GETS: &str = "store.gets";

/// The types an application's default profile lists.
const TYPES: [&str; 12] = [
    "BLOOMS_IN_GRAFTS_ONTO",
    "PASTURES",
    "DRIFTS_TO",
    "ABOUT",
    "BRANCHES_TO",
    "BLOOMS_IN",
    "SOARS_OVER",
    "KNOWN_CONTACT",
    "ATTENDED",
    "INVITED",
    "HAS_EMAIL",
    "BLOOMS_IN_FORAGES_IN",
];

fn ok(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, p.clone()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn traced(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let (rows, trace) = engram_observe::with_trace(|| ok(g, src, p));
    (rows, trace.counters().clone())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// An entity that mentions 200 documents (each relationship carries `w`)
/// and is related to 100, and has `others` relationships of a type the
/// platform does not list, to documents of 500 bytes of text each. Every
/// mentioned document is about a second entity, itself a hub of `others`
/// unlisted relationships.
fn hubs(others: u64) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    let p = BTreeMap::from([("text".to_string(), Value::Str("x".repeat(500)))]);
    ok(&g, "CREATE (:Entity {id: 'hub'}), (:Entity {id: 'second'})", &none);
    ok(
        &g,
        "MATCH (h:Entity {id: 'hub'}) UNWIND range(1, 200) AS i \
         CREATE (h)-[:DRIFTS_TO {w: i}]->(:Doc {id: 'm' + toString(i), text: $text})",
        &p,
    );
    ok(
        &g,
        "MATCH (h:Entity {id: 'hub'}) UNWIND range(1, 100) AS i \
         CREATE (h)-[:PASTURES]->(:Doc {id: 'r' + toString(i), text: $text})",
        &p,
    );
    for hub in ["hub", "second"] {
        ok(
            &g,
            &format!(
                "MATCH (h:Entity {{id: '{hub}'}}) UNWIND range(1, {others}) AS i \
                 CREATE (h)-[:OTHER]->(:Doc {{id: '{hub}-o' + toString(i), text: $text}})"
            ),
            &p,
        );
    }
    ok(
        &g,
        "MATCH (s:Entity {id: 'second'}), (h:Entity {id: 'hub'})-[:DRIFTS_TO]->(d:Doc) CREATE (d)-[:ABOUT]->(s)",
        &none,
    );
    g
}

/// An application's statement, with each hop's relationship pattern and WHERE
/// as given.
fn expansion(hop1: &str, where1: &str, hop2: &str, where2: &str) -> String {
    format!(
        "UNWIND $eids AS eid
         MATCH (n) WHERE elementId(n) = eid
         CALL {{
           WITH n
           MATCH (n)-[{hop1}]-(hop1)
           {where1}
           WITH r1, hop1 LIMIT toInteger($degreeCap)
           RETURN collect(DISTINCT hop1) AS hop1s,
                  count(DISTINCT hop1) AS hop1Count,
                  coalesce(sum(CASE
                    WHEN type(r1) = 'BLOOMS_IN_GRAFTS_ONTO' THEN 1.5
                    WHEN type(r1) = 'PASTURES' THEN 1.2
                    WHEN type(r1) IN ['DRIFTS_TO','ABOUT'] THEN 1.0
                    WHEN type(r1) IN ['BRANCHES_TO','BLOOMS_IN'] THEN 0.8
                    ELSE 0.5
                  END), 0.0) AS weightedConn
         }}
         CALL {{
           WITH n, hop1s
           UNWIND hop1s AS h1
           MATCH (h1)-[{hop2}]-(hop2)
           {where2}
           WITH DISTINCT hop2 LIMIT toInteger($hop2Cap)
           RETURN count(hop2) AS hop2Count
         }}
         RETURN eid AS nodeId, hop1Count, hop2Count, weightedConn"
    )
}

fn as_the_platform_writes_it() -> String {
    expansion("r1", "WHERE type(r1) IN $relTypes", "r2", "WHERE type(r2) IN $relTypes AND hop2 <> n")
}

fn with_the_types_in_the_pattern() -> String {
    let piped = TYPES.join("|");
    expansion(&format!("r1:{piped}"), "", &format!("r2:{piped}"), "WHERE hop2 <> n")
}

/// The parameters as an application's driver sends them: the caps as floats.
fn params(g: &Graph, of: &str, degree_cap: f64) -> BTreeMap<String, Value> {
    let eid = ok(g, &format!("MATCH (x {{id: '{of}'}}) RETURN elementId(x)"), &BTreeMap::new())
        .remove(0)
        .remove(0);
    BTreeMap::from([
        ("eids".to_string(), Value::List(vec![eid].into())),
        (
            "relTypes".to_string(),
            Value::List(TYPES.iter().map(|t| Value::Str(t.to_string())).collect::<Vec<_>>().into()),
        ),
        ("degreeCap".to_string(), Value::Float(degree_cap)),
        ("hop2Cap".to_string(), Value::Float(200.0)),
    ])
}

/// FROM A HUB THE EXPANSION READS THE LISTED TYPES' RELATIONSHIPS AND NO
/// OTHERS: what it reads does not move with the hub's relationships of
/// another type, no relationship's record is read, and the answer is the
/// typed pattern's.
#[test]
fn the_expansion_from_a_hub_reads_the_listed_types_and_no_relationships_record() {
    let mut read: Vec<(u64, u64, u64)> = Vec::new();
    for others in [1_000u64, 4_000] {
        let g = hubs(others);
        // Every listed relationship of the hub is under the cap: the whole
        // answer is determined (200 mentions at 1.0 and 100 related at 1.2).
        let p = params(&g, "hub", 1_000.0);
        let want = ok(&g, &with_the_types_in_the_pattern(), &p);
        assert_eq!(want.len(), 1);
        assert_eq!(want[0][1], Value::Int(300), "the premise: 300 first-hop documents: {want:?}");
        assert_eq!(want[0][2], Value::Int(1), "the premise: the second entity alone at the second hop: {want:?}");
        let (got, c) = traced(&g, &as_the_platform_writes_it(), &p);
        assert_eq!(got, want, "{others}: the parameter's list answers otherwise than the typed pattern");
        assert_eq!(count(&c, FOLDED_FROM_A_PARAMETER), 2, "{others}: a fold in each body: {c:#?}");
        assert_eq!(count(&c, RELS_IN_FULL), 0, "{others}: a relationship's record was read: {c:#?}");
        assert!(count(&c, LEAN) >= 300, "{others}: the relationships were not bound lean: {c:#?}");
        read.push((count(&c, NODES_IN_FULL), count(&c, GETS), count(&c, LEAN)));
    }
    assert_eq!(read[0], read[1], "what the expansion reads moved with the hub's relationships of another type");
    // The far nodes read are the 300 it collects and the handful it starts
    // from, not the hub's every neighbour.
    assert!(read[0].0 <= 310, "{} nodes materialised in full", read[0].0);
}

/// THE CAP IS HONOURED AS BEFORE, and a candidate that is a document, whose
/// entities are the hubs, is answered the same way.
#[test]
fn the_expansion_under_its_cap_and_from_a_document_answers_as_the_typed_pattern() {
    let g = hubs(1_000);
    for (of, cap) in [("hub", 50.0), ("m7", 50.0), ("second", 50.0), ("hub-o3", 50.0)] {
        let p = params(&g, of, cap);
        let want = ok(&g, &with_the_types_in_the_pattern(), &p);
        let (got, c) = traced(&g, &as_the_platform_writes_it(), &p);
        // The rows a LIMIT with no ORDER BY keeps are the first the hop
        // gives, and the folded hop gives the typed pattern's.
        assert_eq!(got, want, "{of}");
        assert_eq!(count(&c, RELS_IN_FULL), 0, "{of}: {c:#?}");
    }
    let p = params(&g, "hub", 50.0);
    let got = ok(&g, &as_the_platform_writes_it(), &p);
    assert_eq!(got[0][1], Value::Int(50), "the cap: {got:?}");
}

/// `type(r)` IS READ FROM A RELATIONSHIP BOUND LEAN wherever a statement
/// reads it, with no fold to help: a test the fold does not take, a
/// projection, a grouping key, an order, a carry through a WITH. A property
/// read beside it is still read, and a relationship returned whole is whole.
#[test]
fn a_relationships_type_is_read_with_no_record() {
    let g = hubs(1_000);
    let none = BTreeMap::new();
    let s = |v: &str| Value::Str(v.to_string());
    // A complement is not folded: every relationship of the hub is expanded,
    // lean, and its type tested.
    let (rows, c) = traced(
        &g,
        "MATCH (h:Entity {id: 'hub'}) CALL { WITH h MATCH (h)-[r]-(d) WHERE type(r) <> 'OTHER' \
         RETURN type(r) AS t, count(*) AS c } RETURN t, c ORDER BY t",
        &none,
    );
    assert_eq!(rows, [vec![s("DRIFTS_TO"), Value::Int(200)], vec![s("PASTURES"), Value::Int(100)]]);
    assert_eq!(count(&c, RELS_IN_FULL), 0, "{c:#?}");
    assert_eq!(count(&c, LEAN), 1_300, "every relationship of the hub, lean: {c:#?}");
    // Projected, ordered by, carried through a WITH under a LIMIT (as the
    // platform carries it), collected.
    let (rows, c) = traced(
        &g,
        "MATCH (h:Entity {id: 'hub'}) CALL { WITH h MATCH (h)-[r]->(d) WHERE d.id IN ['m1', 'r1', 'hub-o1'] \
         WITH r, d LIMIT 10 RETURN type(r) AS t, d.id AS id } RETURN t, id ORDER BY t, id",
        &none,
    );
    assert_eq!(
        rows,
        [vec![s("DRIFTS_TO"), s("m1")], vec![s("OTHER"), s("hub-o1")], vec![s("PASTURES"), s("r1")]]
    );
    assert_eq!(count(&c, RELS_IN_FULL), 0, "{c:#?}");
    let (rows, c) = traced(
        &g,
        "MATCH (d:Doc {id: 'm1'}) CALL { WITH d MATCH (d)-[r]-(x) RETURN collect(type(r)) AS ts } RETURN ts",
        &none,
    );
    let mut ts = match &rows[0][0] {
        Value::List(l) => l.as_ref().clone(),
        other => panic!("not a list: {other:?}"),
    };
    ts.sort_by_key(|v| format!("{v:?}"));
    assert_eq!(ts, [s("ABOUT"), s("DRIFTS_TO")]);
    assert_eq!(count(&c, RELS_IN_FULL), 0, "{c:#?}");
    // A property beside the type is read, and it alone.
    let (rows, c) = traced(
        &g,
        "MATCH (d:Doc {id: 'm7'}) CALL { WITH d MATCH (d)-[r]-(x) RETURN type(r) AS t, r.w AS w } RETURN t, w ORDER BY t",
        &none,
    );
    assert_eq!(rows, [vec![s("ABOUT"), Value::Null], vec![s("DRIFTS_TO"), Value::Int(7)]]);
    assert_eq!(count(&c, RELS_IN_FULL), 0, "{c:#?}");
    // Returned whole, the relationship is read whole.
    let (rows, c) = traced(
        &g,
        "MATCH (d:Doc {id: 'm7'}) CALL { WITH d MATCH (d)<-[r]-(x) RETURN type(r) AS t, r } RETURN t, r",
        &none,
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0][0], s("DRIFTS_TO"));
    match &rows[0][1] {
        Value::Rel { props, .. } => assert_eq!(props.get("w"), Some(&Value::Int(7))),
        other => panic!("not a relationship: {other:?}"),
    }
    assert_eq!(count(&c, RELS_IN_FULL), 1, "{c:#?}");
}
