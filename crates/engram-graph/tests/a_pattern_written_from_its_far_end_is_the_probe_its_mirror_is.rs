//! An existence pattern written from its far end is the probe its mirror
//! is (ledger L-2301).
//!
//! The columnar lanes answer `(a)<-[:SURVEYS]-(:Linden)` over a
//! label's members as a probe of the adjacency, and took the same question
//! written from its other end, `(:Linden)-[:SURVEYS]->(a)`, for
//! a shape they do not know: the whole statement went to the general path,
//! which runs the pattern as a subquery for every member. An application's
//! finding projector picks its batch with the second spelling (1.1 to
//! 16.1 s a run on a loaded server).
//!
//! Held here: for each shape, the two spellings are ONE PLAN: asked cold
//! of two estates built alike, they move the same counters by the same
//! amounts, and answer what the general path answers. The shapes: the
//! projector's own statement; a negated pattern under a count; the EXISTS
//! spelling; an undirected hop; a far end with a map; and the arrow the
//! other way. CONTROL: a far end that carries a variable, and a bound end
//! that restates its label, are left to the road they had, and answer the
//! same.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_observe::with_trace;
use engram_store::Store;

const CLAIMED: &str = "interp.recogniser claimed: a columnar projection";

const ASSETS: i64 = 3_000;

/// Three thousand assets: one in fifty deleted, three in ten with an
/// exposure projection, each with a `acornShade` but one in forty.
/// Sixty service groups, each containing twenty assets (four in ten of the
/// estate between them); every ninth asset reports to a group.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    let mut assets = Vec::with_capacity(ASSETS as usize);
    for i in 0..ASSETS {
        let mut props = BTreeMap::from([("id".to_string(), Value::Str(format!("asset-{i:05}")))]);
        if i % 50 == 7 {
            props.insert("deletedAt".to_string(), Value::Int(1_700_000_000 + i));
        }
        if i % 10 < 3 {
            props.insert("acornDrift".to_string(), Value::Int(1_700_000_000 + i));
        }
        if i % 40 != 11 {
            props.insert("acornShade".to_string(), Value::Int(1_700_000_000 + (i * 7919) % 100_000));
        }
        assets.push(g.create_node(&["Garnet".to_string()], &props).expect("an asset"));
    }
    for s in 0..60i64 {
        let props = BTreeMap::from([("id".to_string(), Value::Str(format!("sg-{s:02}")))]);
        let group = g.create_node(&["Linden".to_string()], &props).expect("a group");
        for k in 0..20 {
            let a = assets[((s * 20 + k) * 5 / 2 % ASSETS) as usize];
            g.create_rel(group, "SURVEYS", a, &none).expect("contains");
        }
        for k in 0..6 {
            let a = assets[((s * 6 + k) * 9 % ASSETS) as usize];
            g.create_rel(a, "REPORTS_TO", group, &none).expect("reports");
        }
    }
    g.shared_store().seal();
    g
}

fn params() -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("limit".to_string(), Value::Int(200)),
        ("group".to_string(), Value::Str("sg-17".to_string())),
    ])
}

/// The statement asked cold of an estate of its own: its rows and what it
/// counted.
fn cold(src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let g = estate();
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, t) = with_trace(|| run_query(&g, &q, params()));
    (r.unwrap_or_else(|e| panic!("{src}: {e}")).rows, t.counters().clone())
}

/// The statement on the general path.
fn general(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    g.set_columnar_scans(false);
    let r = run_query(g, &q, params()).unwrap_or_else(|e| panic!("{src}: {e}")).rows;
    g.set_columnar_scans(true);
    r
}

const LISTING: &str = "RETURN a.id AS assetId ORDER BY a.acornShade ASC, a.id ASC LIMIT toInteger($limit)";

/// (what, the pattern from its far end, the pattern from the bound end, the
/// statement around it with `{p}` where the pattern goes, the tail).
fn shapes() -> Vec<(&'static str, &'static str, &'static str, &'static str, &'static str)> {
    vec![
        (
            "the finding projector's batch",
            "(:Linden)-[:SURVEYS]->(a)",
            "(a)<-[:SURVEYS]-(:Linden)",
            "a.deletedAt IS NULL AND (a.acornDrift IS NOT NULL OR {p})",
            LISTING,
        ),
        (
            "a negated pattern under a count",
            "(:Linden)-[:SURVEYS]->(a)",
            "(a)<-[:SURVEYS]-(:Linden)",
            "a.deletedAt IS NULL AND NOT {p}",
            "RETURN count(a) AS n",
        ),
        (
            "the EXISTS spelling",
            "EXISTS { (:Linden)-[:SURVEYS]->(a) }",
            "EXISTS { (a)<-[:SURVEYS]-(:Linden) }",
            "a.acornDrift IS NULL AND {p}",
            LISTING,
        ),
        (
            "an undirected hop",
            "(:Linden)-[:SURVEYS]-(a)",
            "(a)-[:SURVEYS]-(:Linden)",
            "a.deletedAt IS NULL AND {p}",
            LISTING,
        ),
        (
            "a far end with a map",
            "(:Linden {id: $group})-[:SURVEYS]->(a)",
            "(a)<-[:SURVEYS]-(:Linden {id: $group})",
            "a.deletedAt IS NULL AND {p}",
            LISTING,
        ),
        (
            "the arrow the other way",
            "(:Linden)<-[:REPORTS_TO]-(a)",
            "(a)-[:REPORTS_TO]->(:Linden)",
            "a.deletedAt IS NULL AND {p}",
            LISTING,
        ),
    ]
}

#[test]
fn the_two_spellings_of_an_existence_pattern_are_one_plan() {
    let oracle = estate();
    for (what, far, near, where_, tail) in shapes() {
        let stmt = |p: &str| format!("MATCH (a:Garnet) WHERE {} {tail}", where_.replace("{p}", p));
        let (far_rows, far_counted) = cold(&stmt(far));
        let (near_rows, near_counted) = cold(&stmt(near));
        assert_eq!(far_rows, near_rows, "{what}");
        assert_eq!(far_rows, general(&oracle, &stmt(far)), "{what}: against the general path");
        assert!(!far_rows.is_empty() && far_rows[0][0] != Value::Int(0), "{what}: an answer that says nothing: {far_rows:?}");
        assert_eq!(far_counted, near_counted, "{what}: the two spellings counted differently");
        if tail == LISTING {
            assert_eq!(far_counted.get(CLAIMED).copied().unwrap_or(0), 1, "{what}: {far_counted:#?}");
        }
    }
}

#[test]
fn a_far_end_the_lanes_do_not_take_is_left_to_the_road_it_had() {
    let oracle = estate();
    for (what, src) in [
        (
            "a far end that carries a variable",
            "MATCH (a:Garnet) WHERE a.deletedAt IS NULL AND EXISTS { (g:Linden)-[:SURVEYS]->(a) } \
             RETURN a.id AS assetId ORDER BY a.acornShade ASC, a.id ASC LIMIT toInteger($limit)",
        ),
        (
            "a bound end that restates its label",
            "MATCH (a:Garnet) WHERE a.deletedAt IS NULL AND (:Linden)-[:SURVEYS]->(a:Garnet) \
             RETURN a.id AS assetId ORDER BY a.acornShade ASC, a.id ASC LIMIT toInteger($limit)",
        ),
        (
            "a hop of two written from its far end",
            "MATCH (a:Garnet) WHERE a.deletedAt IS NULL AND (:Linden)<-[:REPORTS_TO]-(:Garnet)<-[:SURVEYS]-(:Linden)-[:SURVEYS]->(a) \
             RETURN count(a) AS n",
        ),
    ] {
        let (rows, _) = cold(src);
        assert_eq!(rows, general(&oracle, src), "{what}");
        assert!(!rows.is_empty(), "{what}");
    }
}
