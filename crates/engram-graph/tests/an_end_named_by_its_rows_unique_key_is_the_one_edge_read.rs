//! A hop between two nodes a unique key names each, `UNWIND $keys AS k MATCH
//! (:P {id: $id})-[r:HAS]->(:A {key: k})`, reads the relationships between the
//! two and none of the rest of the first one's, for each row.
//!
//! Held beside the walk (`Graph::set_bound_end_seek(false)`), row for row and
//! in its order: the key in the end's map and in the WHERE; MATCH and OPTIONAL
//! MATCH; each direction and none; one type, two and any; several
//! relationships between the two; a loop; a key no node has, a null, a key
//! twice; a map whose other key the node does not have. And what is read.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const NAMED: &str = "interp.a hop's far end was named by a unique key its row gives";
const NO_NODE: &str = "interp.a hop to an end no node is found nothing";
const NULL_KEY: &str = "interp.a hop to an end whose map holds a null found nothing";
const PASSED_OVER: &str = "interp.expansion skipped a peer outside the resolved end set before its frame";
const WINDOWS: &str = "interp.a hop expanded a large adjacency a window at a time";
const RELS_READ: &str = "graph.rels materialised in full";
const GETS: &str = "store.gets";

/// A statement's rows and what it counted.
type Ran = (Vec<Vec<Value>>, BTreeMap<String, u64>);

fn run(g: &Graph, src: &str, params: &BTreeMap<String, Value>) -> Ran {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_stmt(g, &stmt, params.clone()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c)
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn node(g: &Graph, labels: &[&str], props: &[(&str, i64)]) -> u64 {
    let labels: Vec<String> = labels.iter().map(ToString::to_string).collect();
    let props = props.iter().map(|(k, v)| (k.to_string(), Value::Int(*v))).collect();
    g.create_node(&labels, &props).expect("a node")
}

fn rel(g: &Graph, from: u64, ty: &str, to: u64, n: i64) {
    g.create_rel(from, ty, to, &BTreeMap::from([("n".to_string(), Value::Int(n))])).expect("a relationship");
}

/// An empty graph whose `P.id` and `A.key` are unique.
fn keyed() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in [
        "CREATE CONSTRAINT p_id FOR (p:P) REQUIRE p.id IS UNIQUE",
        "CREATE CONSTRAINT a_key FOR (a:A) REQUIRE a.key IS UNIQUE",
    ] {
        run(&g, q, &BTreeMap::new());
    }
    g
}

/// `P {id: 1}` with a `HAS` to each of `n` `A {key: 0..n, m: key % 2}`, its
/// `n` the key; and what each of those is.
fn hub(n: i64) -> (Graph, u64, Vec<u64>) {
    let g = keyed();
    let p = node(&g, &["P"], &[("id", 1)]);
    let ends: Vec<u64> = (0..n).map(|k| node(&g, &["A"], &[("key", k), ("m", k % 2)])).collect();
    for (k, a) in ends.iter().enumerate() {
        rel(&g, p, "HAS", *a, k as i64);
    }
    (g, p, ends)
}

fn asked(id: i64, keys: &[Value]) -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("id".to_string(), Value::Int(id)),
        ("keys".to_string(), Value::List(keys.to_vec().into())),
        ("one".to_string(), Value::Int(3)),
    ])
}

fn ints(keys: impl Iterator<Item = i64>) -> Vec<Value> {
    keys.map(Value::Int).collect()
}

/// The shapes, and whether the row's key names the end in each.
const SHAPES: [(&str, bool); 17] = [
    ("UNWIND $keys AS k MATCH (:P {id: $id})-[r:HAS]->(:A {key: k}) RETURN k, properties(r) AS r", true),
    ("UNWIND $keys AS k MATCH (:P {id: $id})-[r:HAS]->(:A {key: k}) RETURN k, r.n AS n", true),
    ("UNWIND $keys AS k MATCH (:P {id: $id})-[r:HAS]->(a:A) WHERE a.key = k RETURN k, properties(r) AS r, a.m AS m", true),
    ("UNWIND $keys AS k MATCH (:P {id: $id})-[r:HAS]->(a:A) WHERE r.n > 0 AND k = a.key RETURN k, r.n AS n", true),
    ("UNWIND $keys AS k OPTIONAL MATCH (:P {id: $id})-[r:HAS]->(a:A {key: k}) RETURN k, properties(r) AS r, a.m AS m", true),
    ("UNWIND $keys AS k OPTIONAL MATCH (:P {id: $id})-[r:HAS]->(a:A) WHERE a.key = k RETURN k, r.n AS n, a.m AS m", true),
    ("UNWIND $keys AS k MATCH (:P {id: $id})-[r:HAS]-(:A {key: k}) RETURN k, properties(r) AS r", true),
    ("UNWIND $keys AS k MATCH (:P {id: $id})-[r:HAS]-(a:A {key: k}) RETURN k, r.n AS n, labels(a) AS l", true),
    ("UNWIND $keys AS k MATCH (:P {id: $id})<-[r:HAS]-(:A {key: k}) RETURN k, properties(r) AS r", true),
    ("UNWIND $keys AS k MATCH (:P {id: $id})-[r]-(:A {key: k}) RETURN k, type(r) AS t, properties(r) AS r", true),
    ("UNWIND $keys AS k MATCH (:P {id: $id})-[r:HAS|SAW]->(:A {key: k}) RETURN k, type(r) AS t, r.n AS n", true),
    ("UNWIND $keys AS k MATCH (:P {id: $id})-[r:HAS {n: 100}]->(:A {key: k}) RETURN k, properties(r) AS r", true),
    ("UNWIND $keys AS k MATCH (:P {id: $id})-[r:HAS]->(a:A {key: k, m: 1}) RETURN k, properties(r) AS r, a.m AS m", true),
    ("UNWIND $keys AS k MATCH (:A {key: k})<-[r:HAS]-(:P {id: $id}) RETURN k, properties(r) AS r", false),
    ("MATCH (p:P {id: $id}) UNWIND $keys AS k MATCH (p)-[r:HAS]->(a:A {key: k}) RETURN k, p.id AS p, r.n AS n, a.m AS m", true),
    ("MATCH (:P {id: $id})-[r:HAS]->(:A {key: $one}) RETURN properties(r) AS r", false),
    ("UNWIND $keys AS k MATCH q = (:P {id: $id})-[r:HAS]->(:A {key: k}) RETURN k, length(q) AS l, r.n AS n", false),
];

/// THE WALK'S ROWS, IN ITS ORDER. Several relationships join `P {id: 1}` and
/// the keys 3 and 4, of two types and both ways round; `P {id: 9}` is an `A`
/// too, with two loops.
#[test]
fn every_shape_gives_the_rows_of_the_walk_in_its_order() {
    let (g, p, ends) = hub(60);
    for (i, end) in [ends[3], ends[4]].into_iter().enumerate() {
        rel(&g, p, "HAS", end, 100);
        rel(&g, end, "HAS", p, 101 + i as i64);
        rel(&g, p, "SAW", end, 103);
        rel(&g, p, "HAS", end, 104);
    }
    let both = node(&g, &["P", "A"], &[("id", 9), ("key", 900), ("m", 1)]);
    rel(&g, both, "HAS", both, 100);
    rel(&g, both, "HAS", both, 101);
    rel(&g, both, "HAS", ends[5], 102);
    let mut keys = ints([3, 4, 5, 3, 7_000, 0, 59, 900].into_iter());
    keys.extend([Value::Null, Value::Float(4.0), Value::Str("4".into()), Value::Bool(true)]);
    let mut rows = 0;
    for (src, named) in SHAPES {
        for id in [1, 9, 77] {
            let params = asked(id, &keys);
            g.set_bound_end_seek(false);
            let (walked, w) = run(&g, src, &params);
            assert_eq!(count(&w, NAMED), 0, "the walk was not held to: {src}");
            g.set_bound_end_seek(true);
            let (got, c) = run(&g, src, &params);
            assert_eq!(got, walked, "with id {id}: {src}");
            if named && id != 77 {
                assert!(count(&c, NAMED) > 0, "no end was named by its key: {src}: {c:?}");
            }
            rows += got.len();
        }
    }
    assert!(rows > 100, "the shapes gave {rows} rows");
}

/// WHAT IS READ. Forty rows, each naming an end of a node of 2,000
/// relationships: none is read but the forty.
#[test]
fn a_rows_other_relationships_are_not_walked() {
    let (g, _, _) = hub(2_000);
    let found = asked(1, &ints((0..40).map(|i| i * 50)));
    let whole = "UNWIND $keys AS k MATCH (:P {id: $id})-[r:HAS]->(:A {key: k}) RETURN k, properties(r) AS r";
    let lean = "UNWIND $keys AS k MATCH (:P {id: $id})-[r:HAS]->(a:A) WHERE a.key = k RETURN k, r.n AS n";
    for src in [whole, lean] {
        // The first run may build what the next ones read by.
        run(&g, src, &found);
        let (rows, c) = run(&g, src, &found);
        assert_eq!(rows.len(), 40, "{src}");
        assert_eq!(count(&c, PASSED_OVER), 0, "{src}: {c:?}");
        assert!(count(&c, RELS_READ) <= 80, "{src}: {c:?}");
        assert!(count(&c, GETS) < 2_000, "{src}: {c:?}");
    }
    // No node of the key, and no key.
    let gone = asked(1, &ints(5_000..5_040));
    for src in [whole, lean] {
        let (rows, c) = run(&g, src, &gone);
        assert_eq!(rows.len(), 0, "{src}");
        assert_eq!(count(&c, NO_NODE), 40, "{src}: {c:?}");
        assert_eq!(count(&c, PASSED_OVER) + count(&c, RELS_READ), 0, "{src}: {c:?}");
    }
    let nulls: Vec<Value> = (0..40).map(|_| Value::Null).collect();
    let (rows, c) = run(&g, whole, &asked(1, &nulls));
    assert_eq!(rows.len(), 0);
    assert_eq!(count(&c, RELS_READ), 0, "a null key walked its start: {c:?}");
    assert_eq!(count(&c, NULL_KEY), 40, "{c:?}");
    // The walk reads every one for each row: the counter sees it.
    g.set_bound_end_seek(false);
    let (_, w) = run(&g, whole, &found);
    assert!(count(&w, RELS_READ) >= 80_000, "{w:?}");
}

/// A row of more than 4,096 relationships is walked a window at a time, the
/// first of 256: four relationships of one pair stand on both sides of the
/// line between the first window and the second.
#[test]
fn a_pair_across_two_windows_keeps_the_walks_order() {
    let (g, p, ends) = hub(5_000);
    for n in 1..4 {
        rel(&g, p, "HAS", ends[255], 10_000 + n);
    }
    let src = "UNWIND $keys AS k MATCH (:P {id: $id})-[r:HAS]->(:A {key: k}) RETURN k, r.n AS n";
    let params = asked(1, &ints([255, 1, 255].into_iter()));
    g.set_bound_end_seek(false);
    let (walked, w) = run(&g, src, &params);
    assert!(count(&w, WINDOWS) > 0, "the walk took no windows: {w:?}");
    assert_eq!(walked.len(), 9);
    g.set_bound_end_seek(true);
    let (got, c) = run(&g, src, &params);
    assert!(count(&c, NAMED) > 0, "{c:?}");
    assert_eq!(got, walked);
}
