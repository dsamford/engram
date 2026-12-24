//! Ledger L-2348: a node may keep an element id it was given (a Neo4j elementId, from a migration) as its IMPORTED
//! IDENTITY, which `elementId()` answers and a seek by element id finds, and which is never a property.
//!
//! An application passes Neo4j's element ids in transit (an API answer, a client's next request), and seeks nodes by them:
//! `MATCH (p:Cedar) WHERE p.chestnut_gust = $id OR elementId(p) = $id SET …`, `MATCH (m) WHERE elementId(m) IN $ids`.
//! A node migrated from Neo4j is `n:<id>` to engram, so every such statement found nothing, a write among them silently.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, GraphError, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const NEO_A: &str = "4:92c0b34c-0000-4a5b-8c6d-000000000001:1";
const NEO_B: &str = "4:92c0b34c-0000-4a5b-8c6d-000000000002:2";

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn run(g: &Graph, src: &str, params: &[(&str, Value)]) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let p: BTreeMap<String, Value> = params.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
    run_query(g, &q, p).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn traced(g: &Graph, src: &str, params: &[(&str, Value)]) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let (r, t) = engram_observe::with_trace(|| run(g, src, params));
    (r, t.counters().clone())
}

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

fn persona(g: &Graph, name: &str) -> u64 {
    let mut m = BTreeMap::new();
    m.insert("chestnut_gust".to_string(), s(name));
    m.insert("isActive".to_string(), Value::Bool(false));
    g.create_node(&["Cedar".into()], &m).expect("node")
}

#[test]
fn elementid_answers_the_imported_identity_and_no_property_shows_it() {
    let g = graph();
    let a = persona(&g, "pa");
    let b = persona(&g, "pb");
    assert!(!g.has_imported_identities(), "a graph that adopted nothing has no identities");
    g.adopt_identity(a, NEO_A).expect("adopt");
    assert!(g.has_imported_identities());
    let rows = run(&g, "MATCH (p:Cedar) RETURN p.chestnut_gust AS id, elementId(p) AS e ORDER BY id", &[]);
    assert_eq!(rows, vec![vec![s("pa"), s(NEO_A)], vec![s("pb"), s(&format!("n:{b}"))]]);
    // Never a property: not in properties(), keys() or the node's map.
    let rows = run(&g, "MATCH (p:Cedar {chestnut_gust: 'pa'}) RETURN keys(p) AS k, properties(p) AS m, p AS n", &[]);
    let Value::List(keys) = &rows[0][0] else { panic!("keys") };
    assert!(!keys.iter().any(|k| matches!(k, Value::Str(x) if x.contains("mid") || x == NEO_A)), "{keys:?}");
    let Value::Map(m) = &rows[0][1] else { panic!("properties") };
    assert_eq!(m.len(), 2, "{m:?}");
    let Value::Node { props, .. } = &rows[0][2] else { panic!("node") };
    assert_eq!(props.len(), 2, "{props:?}");
    assert_eq!(g.imported_identity(b).expect("read"), None);
    assert_eq!(g.node_element_id(a).expect("read"), NEO_A);
    assert_eq!(g.node_element_id(b).expect("read"), format!("n:{b}"));
}

#[test]
fn a_seek_by_an_imported_identity_finds_its_node_by_equality_and_in_a_list() {
    let g = graph();
    let a = persona(&g, "pa");
    let b = persona(&g, "pb");
    let c = persona(&g, "pc");
    g.adopt_identity(a, NEO_A).expect("adopt a");
    g.adopt_identity(b, NEO_B).expect("adopt b");
    // Equality: one get, no walk.
    let (rows, t) = traced(&g, "MATCH (n) WHERE elementId(n) = $x RETURN n.chestnut_gust", &[("x", s(NEO_B))]);
    assert_eq!(rows, vec![vec![s("pb")]]);
    assert!(t.get("graph.identity sought a node by its imported identity").copied().unwrap_or(0) >= 1, "{t:?}");
    // A list of native ids and imported identities alike, each node once.
    let list = Value::List(vec![s(NEO_A), s(&format!("n:{c}")), s(NEO_A), s("4:unknown:9")].into());
    let (mut rows, t) = traced(&g, "MATCH (n) WHERE elementId(n) IN $xs RETURN n.chestnut_gust", &[("xs", list)]);
    rows.sort_by(|x, y| format!("{x:?}").cmp(&format!("{y:?}")));
    assert_eq!(rows, vec![vec![s("pa")], vec![s("pc")]]);
    // The seed looked its starts up by id (the IN seek), not by a walk.
    assert!(t.get("interp.seed looked its start up by its id").copied().unwrap_or(0) >= 1, "the IN seek: {t:?}");
    assert!(!t.keys().any(|k| k.contains("walk")), "no walk: {t:?}");
    // An id no node adopted finds nothing, as before.
    assert!(run(&g, "MATCH (n) WHERE elementId(n) = $x RETURN n", &[("x", s("4:nobody:1"))]).is_empty());
    // `IN null` keeps no row. A value that is no list is a list of that one
    // value, as the reference implementation takes it when the statement
    // runs (ledger L-2644): this asserted a refusal before that ruling. The
    // seek looks the one value up, and the WHERE judges what it finds: an
    // integer is no element id, an imported identity finds its node.
    assert!(run(&g, "MATCH (n) WHERE elementId(n) IN $xs RETURN n", &[("xs", Value::Null)]).is_empty());
    let q = parse_statement("MATCH (n) WHERE elementId(n) IN $xs RETURN n").expect("parse");
    let p: BTreeMap<String, Value> = [("xs".to_string(), Value::Int(3))].into();
    let rows = run_query(&g, &q, p).expect("IN over an integer is the integer alone").rows;
    assert!(rows.is_empty(), "an integer is no element id: {rows:?}");
    assert_eq!(
        run(&g, "MATCH (n) WHERE elementId(n) IN $x RETURN n.chestnut_gust", &[("x", s(NEO_A))]),
        vec![vec![s("pa")]],
        "one imported identity, not in a list, finds its node"
    );
}

/// An application's account routes: `p.chestnut_gust = $id OR elementId(p) = $id`, with a Neo4j id, finds and writes the
/// node that adopted it (an OR is no seek: the WHERE asks elementId of each node).
#[test]
fn the_shadows_write_addressed_by_a_neo4j_id_reaches_the_adopted_node() {
    let g = graph();
    let a = persona(&g, "pa");
    persona(&g, "pb");
    g.adopt_identity(a, NEO_A).expect("adopt");
    let rows = run(
        &g,
        "MATCH (p:Cedar) WHERE p.chestnut_gust = $id OR elementId(p) = $id SET p.isActive = true RETURN p.chestnut_gust",
        &[("id", s(NEO_A))],
    );
    assert_eq!(rows, vec![vec![s("pa")]]);
    let rows = run(&g, "MATCH (p:Cedar) WHERE p.isActive RETURN p.chestnut_gust", &[]);
    assert_eq!(rows, vec![vec![s("pa")]]);
}

/// A lane that evaluates without the graph (the columnar lanes) declines a statement calling elementId() on a graph
/// with identities, so the answer is the graph's, and the same on every road.
#[test]
fn every_road_answers_the_same_element_id() {
    let g = graph();
    let mut ids = Vec::new();
    for i in 0..400 {
        ids.push(persona(&g, &format!("p{i:03}")));
    }
    g.adopt_identity(ids[7], NEO_A).expect("adopt");
    let src = "MATCH (p:Cedar) WHERE p.chestnut_gust = 'p007' RETURN elementId(p) AS e";
    let (rows, t) = traced(&g, src, &[]);
    assert_eq!(rows, vec![vec![s(NEO_A)]]);
    g.set_columnar_scans(false);
    assert_eq!(run(&g, src, &[]), rows, "the general path answers the same");
    g.set_columnar_scans(true);
    let agg = run(&g, "MATCH (p:Cedar) RETURN collect(elementId(p)) AS es", &[]);
    let Value::List(es) = &agg[0][0] else { panic!("list") };
    assert!(es.iter().any(|e| e == &s(NEO_A)), "an aggregate answers the identity too: {t:?}");
}

#[test]
fn an_identity_is_set_once_unique_and_never_in_engrams_own_form() {
    let g = graph();
    let a = persona(&g, "pa");
    let b = persona(&g, "pb");
    g.adopt_identity(a, NEO_A).expect("adopt");
    // The same identity again is a no-op (a retried load).
    g.adopt_identity(a, NEO_A).expect("idempotent");
    // Set once.
    assert!(matches!(g.adopt_identity(a, NEO_B), Err(GraphError::ConstraintViolation(_))));
    // Unique.
    assert!(matches!(g.adopt_identity(b, NEO_A), Err(GraphError::ConstraintViolation(_))));
    // Never engram's own form, never empty, never past the bound.
    for bad in ["n:5".to_string(), "r:5".to_string(), String::new(), "x".repeat(513)] {
        assert!(matches!(g.adopt_identity(b, &bad), Err(GraphError::BadPropertyValue(_))), "{bad:.20}");
    }
    // A node that is not there.
    assert!(matches!(g.adopt_identity(9_999_999, NEO_B), Err(GraphError::Missing(..))));
    // Over Cypher, the procedure says the same.
    let q = parse_statement("MATCH (p:Cedar {chestnut_gust: 'pb'}) CALL engram.identity.adopt(p, $x)").expect("parse");
    let p: BTreeMap<String, Value> = [("x".to_string(), s(NEO_A))].into();
    assert!(run_query(&g, &q, p).is_err(), "a taken identity is refused through the procedure");
    run(&g, "MATCH (p:Cedar {chestnut_gust: 'pb'}) CALL engram.identity.adopt(p, $x)", &[("x", s(NEO_B))]);
    assert_eq!(g.imported_identity(b).expect("read"), Some(NEO_B.to_string()));
}

#[test]
fn a_deleted_node_takes_its_identity_with_it_and_frees_it() {
    let g = graph();
    let a = persona(&g, "pa");
    g.adopt_identity(a, NEO_A).expect("adopt");
    run(&g, "MATCH (p:Cedar {chestnut_gust: 'pa'}) DETACH DELETE p", &[]);
    assert_eq!(g.node_by_identity(NEO_A).expect("seek"), None);
    assert!(run(&g, "MATCH (n) WHERE elementId(n) = $x RETURN n", &[("x", s(NEO_A))]).is_empty());
    let b = persona(&g, "pb");
    g.adopt_identity(b, NEO_A).expect("the freed identity is adoptable again");
    assert_eq!(g.node_by_identity(NEO_A).expect("seek"), Some(b));
}

/// An adopt writes no node record and no membership: the node, its labels and its properties are what they were.
#[test]
fn an_adopt_changes_no_record_and_no_membership() {
    let g = graph();
    let a = persona(&g, "pa");
    let before = g.node(a).expect("read");
    let count_before = run(&g, "MATCH (p:Cedar) RETURN count(p)", &[]);
    g.adopt_identity(a, NEO_A).expect("adopt");
    assert_eq!(g.node(a).expect("read"), before);
    assert_eq!(run(&g, "MATCH (p:Cedar) RETURN count(p)", &[]), count_before);
}

/// Inside one transaction, an adopt and then a seek by it see each other (read-your-writes); a rolled-back adopt
/// leaves no identity.
#[test]
fn an_adopt_is_transactional() {
    let g = graph();
    let a = persona(&g, "pa");
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || -> Result<Option<u64>, GraphError> {
        g.adopt_identity(a, NEO_A)?;
        g.node_by_identity(NEO_A)
    });
    assert_eq!(r.expect("in the transaction"), Some(a));
    g.rollback_owned(txn);
    assert_eq!(g.imported_identity(a).expect("read"), None, "a rolled-back adopt leaves nothing");
}

/// Two `L` (k 1 and 2) and four `M` (k 10 to 40): 1 to 10 and 20, 2 to 20, 30 and 40. Imported,
/// every one but the last has an identity, in another order than the nodes were made in. Answers
/// the element id of the last.
fn hops(imported: bool) -> (Graph, String) {
    let g = graph();
    let node = |label: &str, k: i64| {
        g.create_node(&[label.into()], &BTreeMap::from([("k".to_string(), Value::Int(k))])).expect("node")
    };
    let (a1, a2) = (node("L", 1), node("L", 2));
    let (b1, b2, b3, b4) = (node("M", 10), node("M", 20), node("M", 30), node("M", 40));
    for (a, b) in [(a1, b1), (a1, b2), (a2, b2), (a2, b3), (a2, b4)] {
        g.create_rel(a, "T", b, &BTreeMap::new()).expect("relationship");
    }
    if imported {
        for (n, identity) in [(a1, "4:x:9"), (a2, "4:x:8"), (b1, "4:x:3"), (b2, "4:x:1"), (b3, "4:x:2")] {
            g.adopt_identity(n, identity).expect("adopt");
        }
    }
    (g, format!("n:{b4}"))
}

fn claimed(t: &BTreeMap<String, u64>) -> bool {
    t.iter().any(|(k, n)| k.starts_with("interp.recogniser claimed") && *n > 0)
}

/// Past a hop, every lane says the identity a node was imported with, wherever a statement asks it:
/// of the hop's start and of its end, in a condition, an order, a column, a key and an aggregate.
#[test]
fn an_imported_node_has_its_own_id_after_a_hop() {
    let (g, last) = hops(true);
    let i = Value::Int;
    let list = |xs: &[&str]| Value::List(xs.iter().map(|x| s(x)).collect::<Vec<_>>().into());
    // 20 has x, 10 has y; the second L has s.
    let params =
        [("x", s("4:x:1")), ("y", s("4:x:3")), ("s", s("4:x:8")), ("last", s("4:x:1")), ("xs", list(&["4:x:1", "4:x:2", "4:none:1"]))];
    let hop = "MATCH (a:L)-[:T]->(b:M)";
    let cases: Vec<(&str, String, Vec<Vec<Value>>)> = vec![
        ("the end, equal", format!("{hop} WHERE elementId(b) = $x RETURN a.k AS k ORDER BY k"), vec![vec![i(1)], vec![i(2)]]),
        ("the end, equal, in no order", format!("{hop} WHERE elementId(b) = $y RETURN a.k"), vec![vec![i(1)]]),
        ("the end, equal, counted", format!("{hop} WHERE elementId(b) = $x RETURN count(*) AS n"), vec![vec![i(2)]]),
        ("the end, equal, the whole node", format!("{hop} WHERE elementId(b) = $y RETURN properties(b).k AS k"), vec![vec![i(10)]]),
        ("the start, equal", format!("{hop} WHERE elementId(a) = $s RETURN b.k AS j ORDER BY j"), vec![vec![i(20)], vec![i(30)], vec![i(40)]]),
        ("both ends, equal", format!("{hop} WHERE elementId(a) = $s AND elementId(b) = $x RETURN a.k, b.k"), vec![vec![i(2), i(20)]]),
        (
            "the end, in a list",
            format!("{hop} WHERE elementId(b) IN $xs RETURN a.k AS k, b.k AS j ORDER BY k, j"),
            vec![vec![i(1), i(20)], vec![i(2), i(20)], vec![i(2), i(30)]],
        ),
        ("the start, in a list", format!("{hop} WHERE elementId(a) IN [$s] RETURN count(b) AS n"), vec![vec![i(3)]]),
        (
            "the end, a page after the last",
            format!("{hop} WHERE elementId(b) > $last RETURN b.k AS j ORDER BY elementId(b) LIMIT 2"),
            vec![vec![i(30)], vec![i(10)]],
        ),
        (
            "the start, a page after the last",
            format!("{hop} WHERE elementId(a) > $s RETURN b.k AS j ORDER BY elementId(a), j LIMIT 2"),
            vec![vec![i(10)], vec![i(20)]],
        ),
        ("the end, a page", format!("{hop} RETURN b.k AS j ORDER BY elementId(b) LIMIT 3"), vec![vec![i(20)], vec![i(20)], vec![i(30)]]),
        ("the end, a page from the other side", format!("{hop} RETURN b.k AS j ORDER BY elementId(b) DESC LIMIT 2"), vec![vec![i(40)], vec![i(10)]]),
        (
            "the start, a page",
            format!("{hop} RETURN a.k AS k, b.k AS j ORDER BY elementId(a), j LIMIT 4"),
            vec![vec![i(2), i(20)], vec![i(2), i(30)], vec![i(2), i(40)], vec![i(1), i(10)]],
        ),
        (
            "the end, a column",
            format!("{hop} RETURN elementId(b) AS i, b.k AS j ORDER BY j"),
            vec![vec![s("4:x:3"), i(10)], vec![s("4:x:1"), i(20)], vec![s("4:x:1"), i(20)], vec![s("4:x:2"), i(30)], vec![s(&last), i(40)]],
        ),
        (
            "the start, a column",
            format!("{hop} RETURN elementId(a) AS i, b.k AS j ORDER BY j, a.k LIMIT 3"),
            vec![vec![s("4:x:9"), i(10)], vec![s("4:x:9"), i(20)], vec![s("4:x:8"), i(20)]],
        ),
        (
            "the end, beside a count",
            format!("{hop} RETURN elementId(b) AS i, count(*) AS n ORDER BY i"),
            vec![vec![s("4:x:1"), i(2)], vec![s("4:x:2"), i(1)], vec![s("4:x:3"), i(1)], vec![s(&last), i(1)]],
        ),
        (
            "the start, beside a count",
            format!("{hop} RETURN elementId(a) AS i, count(b) AS n ORDER BY i"),
            vec![vec![s("4:x:8"), i(3)], vec![s("4:x:9"), i(2)]],
        ),
        (
            "the end, beside a collect",
            format!("{hop} WHERE b.k = 20 RETURN elementId(b) AS i, collect(DISTINCT b.k) AS l"),
            vec![vec![s("4:x:1"), Value::List(vec![i(20)].into())]],
        ),
        (
            "the end, collected",
            format!("{hop} WITH a.k AS k, collect(elementId(b)) AS l UNWIND l AS i RETURN k, i ORDER BY k, i"),
            vec![vec![i(1), s("4:x:1")], vec![i(1), s("4:x:3")], vec![i(2), s("4:x:1")], vec![i(2), s("4:x:2")], vec![i(2), s(&last)]],
        ),
        (
            "the end, the least, and how many",
            format!("{hop} RETURN min(elementId(b)) AS m, count(DISTINCT elementId(b)) AS n"),
            vec![vec![s("4:x:1"), i(4)]],
        ),
        (
            "the end, in a CASE",
            format!("{hop} RETURN a.k AS k, sum(CASE WHEN elementId(b) = $x THEN 1 ELSE 0 END) AS n ORDER BY k"),
            vec![vec![i(1), i(1)], vec![i(2), i(1)]],
        ),
        (
            "an OPTIONAL end",
            "MATCH (a:L) OPTIONAL MATCH (a)-[:T]->(b:M) WHERE elementId(b) = $y RETURN a.k AS k, elementId(b) AS i ORDER BY k".into(),
            vec![vec![i(1), s("4:x:3")], vec![i(2), Value::Null]],
        ),
        (
            "an OPTIONAL end, collected",
            "MATCH (a:L) OPTIONAL MATCH (a)-[:T]->(b:M) WHERE b.k = 30 RETURN a.k AS k, collect(elementId(b)) AS l ORDER BY k".into(),
            vec![vec![i(1), list(&[])], vec![i(2), list(&["4:x:2"])]],
        ),
        (
            "the end of a second hop",
            "MATCH (a:L {k: 1})-[:T]->(b:M)<-[:T]-(c:L) WHERE elementId(c) = $s RETURN b.k, c.k".into(),
            vec![vec![i(20), i(2)]],
        ),
        (
            "after a WITH",
            format!("{hop} WITH DISTINCT b MATCH (b)<-[:T]-(c:L) WHERE elementId(c) = $s RETURN b.k AS j ORDER BY j"),
            vec![vec![i(20)], vec![i(30)], vec![i(40)]],
        ),
        (
            "after a list, a page",
            "MATCH (a:L) WITH collect(DISTINCT a) AS l UNWIND l AS f MATCH (f)-[:T]->(m) \
             RETURN f.k AS k, m.k AS j ORDER BY elementId(m), f.k LIMIT 3"
                .into(),
            vec![vec![i(1), i(20)], vec![i(2), i(20)], vec![i(2), i(30)]],
        ),
        (
            "inside an EXISTS",
            "MATCH (a:L) WHERE EXISTS { MATCH (a)-[:T]->(b:M) WHERE elementId(b) = $y } RETURN a.k".into(),
            vec![vec![i(1)]],
        ),
    ];
    for (case, q, right) in &cases {
        for roads in [false, true] {
            g.set_columnar_scans(roads);
            let (rows, t) = traced(&g, q, &params);
            assert_eq!(&rows, right, "{case}: not by the ids the nodes were imported with, roads {roads}\n{q}");
            assert!(!claimed(&t), "{case}: a lane without the graph took it\n{q}");
        }
    }
}

/// A write that finds its node so writes that node and no other: by what is stored.
#[test]
fn a_write_past_a_hop_finds_its_node_by_its_imported_id() {
    for roads in [false, true] {
        for (case, q, right) in [
            ("the end", "MATCH (a:L)-[:T]->(b:M) WHERE elementId(b) = $x SET b.seen = 1", vec![20]),
            ("the start", "MATCH (a:L)-[:T]->(b:M) WHERE elementId(a) = $s SET a.seen = 1", vec![2]),
            ("the end, in a list", "MATCH (a:L)-[:T]->(b:M) WHERE elementId(b) IN $xs SET b.seen = 1", vec![20, 30]),
            ("the end, after a WITH", "MATCH (a:L)-[:T]->(b:M) WHERE elementId(b) = $x WITH DISTINCT b SET b.seen = 1", vec![20]),
        ] {
            let (g, _) = hops(true);
            g.set_columnar_scans(roads);
            let xs = Value::List(vec![s("4:x:1"), s("4:x:2")].into());
            run(&g, q, &[("x", s("4:x:1")), ("s", s("4:x:8")), ("xs", xs)]);
            let stored = run(&g, "MATCH (n) WHERE n.seen = 1 RETURN n.k AS k ORDER BY k", &[]);
            let right: Vec<Vec<Value>> = right.iter().map(|k| vec![Value::Int(*k)]).collect();
            assert_eq!(stored, right, "{case}: another node was written, or none, roads {roads}\n{q}");
        }
    }
}

/// A graph that imported nothing answers by the ids it gave, and keeps its lanes.
#[test]
fn a_graph_without_imports_keeps_its_lanes_after_a_hop() {
    let (g, last) = hops(false);
    let i = Value::Int;
    for (case, q, right) in [
        (
            "the end, equal",
            "MATCH (a:L)-[:T]->(b:M) WHERE elementId(b) = $x RETURN a.k AS k, b.k AS j ORDER BY k LIMIT 9",
            vec![vec![i(2), i(40)]],
        ),
        (
            "a page",
            "MATCH (a:L)-[:T]->(b:M) RETURN b.k AS j ORDER BY elementId(b) DESC LIMIT 2",
            vec![vec![i(40)], vec![i(30)]],
        ),
        (
            "a key",
            "MATCH (a:L)-[:T]->(b:M) WHERE b.k > 30 RETURN elementId(b) AS i, count(*) AS n ORDER BY n DESC, i",
            vec![vec![s(&last), i(1)]],
        ),
    ] {
        for roads in [false, true] {
            g.set_columnar_scans(roads);
            let (rows, t) = traced(&g, q, &[("x", s(&last))]);
            assert_eq!(rows, right, "{case}: not by the ids the graph gave, roads {roads}\n{q}");
            assert_eq!(claimed(&t), roads, "{case}: a graph without imports lost its lane, roads {roads}\n{q}");
        }
    }
}
