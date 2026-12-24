//! `k IN $list` seeks `k`'s declared index, and a declared candidate
//! outranks an undeclared one wherever it stands (ledger L-2206). On
//! A loaded server an application's Anvil approval listing, `MATCH (w:Anvil)
//! WHERE w.id IN $ids AND w.cedarKnot = $s AND …`, held 21.7% of slow
//! execute time, most of it at a 30 s reset: a parameter list was
//! no seek candidate at any seed site, so the seed took the undeclared
//! `cedarKnot`, built its index (15.8 s cold) or walked 115,608 work
//! items, where the declared `id` index named two.

use std::collections::{BTreeMap, BTreeSet};

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const DECLARED: &str = "interp.seed answered by a declared index";
const UNDECLARED: &str = "interp.seed answered by an undeclared key's index";

fn run(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> Result<Vec<Vec<Value>>, String> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, p.clone()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn ok(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    run(g, src, p).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

fn list(items: &[&str]) -> Value {
    Value::List(items.iter().map(|v| s(v)).collect::<Vec<_>>().into())
}

/// 20,000 work items, `id` declared, `cedarKnot` "none" on all but
/// twenty; 2,000 stories, `chestnutBark` declared; 60,000 other nodes.
fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for ddl in [
        "CREATE INDEX anvil_id FOR (n:Anvil) ON (n.id)",
        "CREATE INDEX brook_id FOR (n:Brook) ON (n.chestnutBark)",
        "CREATE INDEX tagged_k FOR (n:Tagged) ON (n.k)",
    ] {
        run_stmt(&g, &parse_any(ddl).expect("parse"), BTreeMap::new()).expect("ddl");
    }
    let none = BTreeMap::new();
    ok(
        &g,
        "UNWIND range(1, 20000) AS i CREATE (:Anvil {id: 'w-' + toString(i), \
         cedarKnot: CASE WHEN i % 1000 = 0 THEN 'pending' ELSE 'none' END, chestnutHue: 'review'})",
        &none,
    );
    ok(&g, "UNWIND range(1, 2000) AS i CREATE (:Brook {chestnutBark: 's-' + toString(i), title: 't' + toString(i)})", &none);
    ok(&g, "UNWIND range(1, 60000) AS i CREATE (:Other {k: i})", &none);
    ok(&g, "UNWIND range(1, 600) AS i CREATE (:Tagged {k: i})", &none);
    ok(&g, "CREATE (:Tagged {k: [1, 2]})", &none);
    // The declared indexes built once, by a seek of each.
    let mut p = BTreeMap::new();
    p.insert("one".to_string(), s("w-1"));
    ok(&g, "MATCH (w:Anvil {id: $one}) RETURN w.id", &p);
    p.insert("one".to_string(), s("s-1"));
    ok(&g, "MATCH (n:Brook {chestnutBark: $one}) RETURN n.title", &p);
    g
}

fn params() -> BTreeMap<String, Value> {
    let mut p = BTreeMap::new();
    p.insert("ids".to_string(), list(&["w-17", "w-4242"]));
    p.insert("s".to_string(), s("none"));
    p.insert("purpose".to_string(), s("review"));
    p.insert("pageIds".to_string(), list(&["s-5", "s-7", "s-1999"]));
    p
}

/// What a statement counted of the seeds' kinds, the index builds and the
/// store's reads.
fn traced(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let (r, trace) = engram_observe::with_trace(|| ok(g, src, p));
    (r, trace.counters().clone())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

const KM: &str = "MATCH (w:Anvil) WHERE w.id IN $ids AND w.cedarKnot = $s \
                  AND coalesce(w.chestnutHue, 'review') = $purpose RETURN w.id ORDER BY w.id";

#[test]
fn an_in_list_parameter_beside_an_undeclared_equality_seeks_the_declared_index_on_either_lane() {
    let g = corpus();
    let p = params();
    for columnar in [true, false] {
        g.set_columnar_scans(columnar);
        for src in [
            KM,
            "MATCH (w:Anvil) WHERE w.cedarKnot = $s AND w.id IN $ids RETURN w.id ORDER BY w.id",
            "MATCH (w:Anvil) WHERE w.id IN $ids AND w.cedarKnot = $s RETURN count(w) AS n",
        ] {
            let (rows, c) = traced(&g, src, &p);
            let want = if src.contains("count(w)") {
                vec![vec![Value::Int(2)]]
            } else {
                vec![vec![s("w-17")], vec![s("w-4242")]]
            };
            assert_eq!(rows, want, "columnar {columnar}: `{src}`");
            assert_eq!(count(&c, "graph.range index builds"), 0, "columnar {columnar}: `{src}` built an index: {c:#?}");
            assert_eq!(count(&c, UNDECLARED), 0, "columnar {columnar}: `{src}` sought the undeclared key: {c:#?}");
            assert!(count(&c, DECLARED) >= 1, "columnar {columnar}: `{src}` did not seek the declared index: {c:#?}");
            assert!(count(&c, "store.gets") <= 4, "columnar {columnar}: `{src}` read the label: {c:#?}");
        }
    }
    g.set_columnar_scans(true);
}

#[test]
fn an_in_list_parameter_alone_seeks_its_declared_index_and_the_seek_is_the_one_described() {
    let g = corpus();
    let p = params();
    let src = "MATCH (n:Brook) WHERE n.chestnutBark IN $pageIds RETURN n.title ORDER BY n.title";
    for columnar in [true, false] {
        g.set_columnar_scans(columnar);
        let (rows, c) = traced(&g, src, &p);
        assert_eq!(rows, vec![vec![s("t1999")], vec![s("t5")], vec![s("t7")]], "columnar {columnar}");
        assert!(count(&c, DECLARED) >= 1, "columnar {columnar}: {c:#?}");
        assert!(count(&c, "store.gets") <= 6, "columnar {columnar}: the label was read: {c:#?}");
    }
    g.set_columnar_scans(true);
    for src in [src, KM] {
        let described = engram_graph::interp::anchor_attempts_for_test(&g, src, &p).expect("described");
        assert_eq!(described[0].first().copied(), Some(DECLARED), "`{src}`: {described:?}");
        let kinds: BTreeSet<&str> = described.iter().flatten().copied().collect();
        assert!(!kinds.contains(UNDECLARED), "`{src}` describes an undeclared seek: {described:?}");
    }
}

#[test]
fn a_list_that_is_null_or_empty_answers_as_the_where_does_and_an_equality_with_a_list_is_not_split() {
    let g = corpus();
    let mut p = params();
    p.insert("ids".to_string(), Value::Null);
    assert_eq!(ok(&g, KM, &p), Vec::<Vec<Value>>::new(), "IN null");
    p.insert("ids".to_string(), Value::List(Vec::new().into()));
    assert_eq!(ok(&g, KM, &p), Vec::<Vec<Value>>::new(), "IN []");
    // `k = $v` with a list value compares the list whole: the node whose k
    // is [1, 2], not those whose k is 1 or 2.
    let mut q = BTreeMap::new();
    q.insert("v".to_string(), Value::List(vec![Value::Int(1), Value::Int(2)].into()));
    for columnar in [true, false] {
        g.set_columnar_scans(columnar);
        assert_eq!(
            ok(&g, "MATCH (n:Tagged) WHERE n.k = $v RETURN n.k", &q),
            vec![vec![Value::List(vec![Value::Int(1), Value::Int(2)].into())]],
            "columnar {columnar}"
        );
        assert_eq!(
            ok(&g, "MATCH (n:Tagged) WHERE n.k IN $v RETURN n.k ORDER BY n.k", &q),
            vec![vec![Value::Int(1)], vec![Value::Int(2)]],
            "columnar {columnar}"
        );
    }
    g.set_columnar_scans(true);
}
