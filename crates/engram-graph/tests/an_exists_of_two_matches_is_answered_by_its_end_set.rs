//! An EXISTS written as two MATCH clauses, its start sought by a list in its
//! WHERE, is answered by its end set once for the statement (ledger L-2312).
//!
//! An application's story list under an interest filter asks of every story
//! `EXISTS { MATCH (art:Basin)-[:HIBERNATES_IN]->(s) MATCH
//! (art)-[:GROWS_NEAR]->(mi:Cobble) WHERE mi.id IN $fInterests }`,
//! which ran to the 30 s limit on a loaded server: a body of two clauses re-entered
//! the interpreter once a story, and the end set, which would walk once from
//! the interests, took only a start sought by its map.
//!
//! Held here: an application's form, an equality and NOT EXISTS answer what the
//! same body written with a WITH between its clauses answers (a body the join
//! does not take), the end set walked once and every later story a lookup;
//! and the bodies it must leave to the interpreter are left there and answer
//! as before: a relationship type the two clauses share, a WHERE on the first
//! clause, a list of more than 64 values, a key with no declared index.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const JOINED: &str = "interp.exists body of two MATCHes joined into one path";
const BY_VALUES: &str = "interp.exists body's end set sought its start by its WHERE's values";
const WALKED: &str = "interp.exists body's end set walked once for the statement";
const ANSWERED: &str = "interp.exists body answered from its end set";

fn counted(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, p.clone()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c.into_iter().collect())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

/// 300 stories, 2,000 articles each HIBERNATES_IN of one, 200 interests
/// (a declared index on `id`, none on `label`), eight GROWS_NEAR an
/// article; and a TAGGED relationship from every article to the interest it
/// mentions first, a type the second clause of a declined body shares.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    for q in [
        "UNWIND range(0, 299) AS i CREATE (:Brook {chestnutBark: 's-' + toString(1000 + i)})",
        "UNWIND range(0, 199) AS k CREATE (:Cobble {id: 'int-' + toString(k), label: 'l-' + toString(k % 50)})",
        "MATCH (st:Brook) WITH collect(st) AS stories UNWIND range(0, 1999) AS a \
         WITH stories[a % 300] AS st, a CREATE (:Basin {cedarWhorl: a})-[:HIBERNATES_IN]->(st)",
        "MATCH (i:Cobble) WITH collect(i) AS ints MATCH (art:Basin) UNWIND range(0, 7) AS j \
         WITH ints[(art.cedarWhorl * 7 + j * 13) % 200] AS mi, art, j CREATE (art)-[:GROWS_NEAR]->(mi) \
         WITH art, mi, j WHERE j = 0 CREATE (art)-[:TAGGED]->(mi)",
    ] {
        counted(&g, q, &none);
    }
    let index = parse_any("CREATE INDEX interest_id FOR (i:Cobble) ON (i.id)").expect("parse the index");
    run_stmt(&g, &index, BTreeMap::new()).expect("the index");
    g
}

fn params(n: usize) -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("ints".to_string(), Value::List((0..n).map(|k| s(&format!("int-{}", (k * 37) % 200))).collect::<Vec<_>>().into())),
        ("one".to_string(), s("int-74")),
        ("labels".to_string(), Value::List(vec![s("l-3"), s("l-7")].into())),
    ])
}

/// The body as written, and the same question with a WITH between its two
/// clauses, which no join takes.
fn forms(body_a: &str, body_b: &str, filter: &str) -> (String, String) {
    (
        format!("MATCH (s:Brook) WHERE {filter} {{ {body_a} {body_b} }} RETURN s.chestnutBark AS id ORDER BY id"),
        format!("MATCH (s:Brook) WHERE {filter} {{ {body_a} WITH art {body_b} }} RETURN s.chestnutBark AS id ORDER BY id"),
    )
}

/// THE APPLICATION'S FORM, an equality, and NOT EXISTS: the end set walked
/// once, every later story a lookup, the oracle's rows.
#[test]
fn the_interest_filter_is_answered_by_its_end_set() {
    let g = estate();
    let p = params(5);
    let first = "MATCH (art:Basin)-[:HIBERNATES_IN]->(s)";
    for (second, filter) in [
        ("MATCH (art)-[:GROWS_NEAR]->(mi:Cobble) WHERE mi.id IN $ints", "EXISTS"),
        ("MATCH (art)-[:GROWS_NEAR]->(mi:Cobble) WHERE mi.id = $one", "EXISTS"),
        ("MATCH (art)-[:GROWS_NEAR]->(mi:Cobble) WHERE mi.id IN $ints", "NOT EXISTS"),
        ("MATCH (mi:Cobble)<-[:GROWS_NEAR]-(art) WHERE mi.id IN $ints", "EXISTS"),
    ] {
        let (src, oracle) = forms(first, second, filter);
        let (rows, c) = counted(&g, &src, &p);
        let (want, oc) = counted(&g, &oracle, &p);
        assert!(!rows.is_empty() && rows.len() < 300, "{src}: {} rows", rows.len());
        assert_eq!(rows, want, "{src}");
        assert!(count(&c, JOINED) >= 1, "{src}: {c:#?}");
        assert_eq!((count(&c, BY_VALUES), count(&c, WALKED)), (1, 1), "{src}: {c:#?}");
        assert!(count(&c, ANSWERED) >= 290, "{src}: {} stories looked up", count(&c, ANSWERED));
        assert_eq!(count(&oc, JOINED), 0, "{oracle}");
    }
}

/// THE BODIES LEFT TO THE INTERPRETER answer as before: a type the two
/// clauses share, a WHERE on the first clause, a list of more than 64
/// values (joined, its end set declined), a key with no declared index.
#[test]
fn the_bodies_it_must_leave_alone_answer_as_before() {
    let g = estate();
    let cases: [(&str, &str, usize, u64); 4] = [
        (
            "MATCH (art:Basin)-[:GROWS_NEAR]->(x:Cobble) MATCH (art)-[:GROWS_NEAR]->(mi:Cobble)",
            "WHERE mi.id IN $ints AND x.id = 'int-0'",
            5,
            0,
        ),
        (
            "MATCH (art:Basin)-[:HIBERNATES_IN]->(s) WHERE art.cedarWhorl > 100 MATCH (art)-[:GROWS_NEAR]->(mi:Cobble)",
            "WHERE mi.id IN $ints",
            5,
            0,
        ),
        ("MATCH (art:Basin)-[:HIBERNATES_IN]->(s) MATCH (art)-[:GROWS_NEAR]->(mi:Cobble)", "WHERE mi.id IN $ints", 65, 1),
        ("MATCH (art:Basin)-[:HIBERNATES_IN]->(s) MATCH (art)-[:GROWS_NEAR]->(mi:Cobble)", "WHERE mi.label IN $labels", 5, 1),
    ];
    for (body, where_, n, joined) in cases {
        let p = params(n);
        let src = format!("MATCH (s:Brook) WHERE EXISTS {{ {body} {where_} }} RETURN s.chestnutBark AS id ORDER BY id");
        let (first, rest) = body.split_once(" MATCH (art)").expect("two clauses");
        let oracle = format!(
            "MATCH (s:Brook) WHERE EXISTS {{ {first} WITH art{} MATCH (art){rest} {where_} }} RETURN s.chestnutBark AS id ORDER BY id",
            if body.contains("(x:Cobble)") { ", x" } else { "" }
        );
        let (rows, c) = counted(&g, &src, &p);
        let (want, _) = counted(&g, &oracle, &p);
        assert_eq!(rows, want, "{src}");
        assert_eq!(count(&c, JOINED).min(1), joined, "{src}: {c:#?}");
        assert_eq!(count(&c, WALKED), 0, "{src}: {c:#?}");
    }
}
