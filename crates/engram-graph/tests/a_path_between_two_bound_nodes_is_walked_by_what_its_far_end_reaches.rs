//! `MATCH (p)-[:R]->(:T)-[:S]->(x)` where the row binds `p` and `x`, in a
//! statement that writes: of what `p` holds, only what `x` reaches by the
//! second hop turned round is expanded, for each row.
//!
//! Held beside the walk (`Graph::set_bound_end_seek(false)`), row for row and
//! in its order, with several middles and several relationships between two
//! nodes; by what is counted; and by what refuses the commit.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const CUT: &str = "interp.a path between two nodes its row binds was walked by what its far end reaches";
/// Once for each node a hop expands from toward one node it knows.
const TO_ONE_NODE: &str = "interp.expansion read only the edges to a known peer";
const PASSED_OVER: &str = "interp.expansion skipped a peer outside the resolved end set before its frame";
const REUSED: &str = "interp.hop end reused the row's own binding";

/// A statement's rows and what it counted.
type Ran = (Vec<Vec<Value>>, BTreeMap<String, u64>);

/// One statement in a transaction of its own, committed.
fn run(g: &Graph, src: &str, params: &BTreeMap<String, Value>) -> Ran {
    let (rows, c, committed) = beside(g, src, params, None);
    assert!(committed, "the commit of {src}");
    (rows, c)
}

/// One statement in a transaction of its own, another's write committed
/// between it and its commit: its rows, what it counted, and whether the
/// commit stood.
fn beside(
    g: &Graph,
    src: &str,
    params: &BTreeMap<String, Value>,
    other: Option<&str>,
) -> (Vec<Vec<Value>>, BTreeMap<String, u64>, bool) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let ((txn, r), c) =
        engram_observe::with_counters(|| g.with_autocommit_txn(g.open_txn(), || run_stmt(g, &stmt, params.clone())));
    let rows = r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows;
    if let Some(other) = other {
        let stmt = parse_any(other).unwrap_or_else(|e| panic!("parse {other}: {e}"));
        // Another session's: a thread of its own.
        std::thread::scope(|s| {
            s.spawn(|| {
                run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run {other}: {e:?}"));
            });
        });
    }
    (rows, c, g.commit_owned(txn).is_ok())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// `P {id: 1}` with an `R` to each of 200 `T {n}`, each of those with an `S`
/// to three `X` of its own. `X {id: 0}` has a second `S` from its `T`, one
/// from each of five others, one from a `U` that `P` holds, and one from a `U`
/// and a `T` that it does not. `P` has a second `R` to two `T`s, and one `T`
/// an `R` back to it. `X {id: 5000}` has no relationship.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    // A constraint is made outside any transaction.
    for q in [
        "CREATE CONSTRAINT p_id FOR (p:P) REQUIRE p.id IS UNIQUE",
        "CREATE CONSTRAINT x_id FOR (x:X) REQUIRE x.id IS UNIQUE",
    ] {
        run_stmt(&g, &parse_any(q).expect("parse"), BTreeMap::new()).unwrap_or_else(|e| panic!("run {q}: {e:?}"));
    }
    for q in [
        "CREATE (:P {id: 1}), (:X {id: 5000})",
        "MATCH (p:P) UNWIND range(0, 199) AS n CREATE (p)-[:R {n: n}]->(t:T {n: n}) WITH t, n UNWIND range(0, 2) AS j \
         CREATE (t)-[:S {n: j}]->(:X {id: n * 3 + j})",
        "MATCH (p:P), (x:X {id: 0}) CREATE (p)-[:R {n: 900}]->(:U {n: 900})-[:S {n: 900}]->(x)",
        "MATCH (x:X {id: 0}) CREATE (:U {n: 901})-[:S {n: 901}]->(x), (:T {n: 902})-[:S {n: 902}]->(x)",
        "MATCH (t:T), (x:X {id: 0}) WHERE t.n IN [0, 7, 30, 31, 32, 150] CREATE (t)-[:S {n: 100 + t.n}]->(x)",
        "MATCH (p:P), (t:T) WHERE t.n IN [7, 31] CREATE (p)-[:R {n: 1000 + t.n}]->(t)",
        "MATCH (p:P), (t:T {n: 30}) CREATE (t)-[:R {n: 2000}]->(p)",
    ] {
        run(&g, q, &none);
    }
    g
}

fn asked(ids: &[i64]) -> BTreeMap<String, Value> {
    let ids: Vec<Value> = ids.iter().map(|i| Value::Int(*i)).collect();
    BTreeMap::from([("ids".to_string(), Value::List(ids.into()))])
}

/// `path` between the two bound nodes, in a statement that writes.
fn write(path: &str, returned: &str) -> String {
    format!(
        "MATCH (p:P {{id: 1}}) UNWIND $ids AS id MATCH (x:X {{id: id}}) MATCH {path} SET x.seen = true RETURN id, {returned}"
    )
}

#[test]
fn the_rows_are_the_walks_in_its_order() {
    let g = estate();
    let params = asked(&[0, 5, 0, 5_000, 599, 90, 93]);
    let mut rows = 0;
    for (path, returned, cut) in [
        ("(p)-[:R]->(:T)-[:S]->(x)", "x.id AS x", true),
        ("(p)-[:R]->(t:T)-[:S]->(x)", "t.n AS t", true),
        ("(p)-[r:R]->(t:T)-[s:S]->(x)", "r.n AS r, t.n AS t, s.n AS s", true),
        ("(p)-[r:R]->(t)-[s:S]->(x)", "properties(r) AS r, labels(t) AS t, properties(s) AS s", true),
        ("(p)-[r:R]-(t:T)-[s:S]-(x)", "r.n AS r, t.n AS t, s.n AS s", true),
        ("(p)-[r]-(t:T)-[s]->(x)", "type(r) AS k, r.n AS r, t.n AS t, s.n AS s", true),
        ("(p)-[r:R]->(t:T)-[s:S]->(x) WHERE t.n > 6 AND s.n < 140", "r.n AS r, t.n AS t, s.n AS s", true),
        ("(p)-[r:R]->(t:U)-[s:S]->(x)", "r.n AS r, t.n AS t, s.n AS s", true),
        ("(p)-[r:R]->(t:T {n: 7})-[s:S]->(x)", "r.n AS r, t.n AS t, s.n AS s", false),
        ("(x)<-[s:S]-(t:T)<-[r:R]-(p)", "r.n AS r, t.n AS t, s.n AS s", false),
    ] {
        let src = write(path, returned);
        g.set_bound_end_seek(false);
        let (walked, w) = run(&g, &src, &params);
        assert_eq!(count(&w, CUT), 0, "the walk was not held to: {src}");
        g.set_bound_end_seek(true);
        let (got, c) = run(&g, &src, &params);
        assert_eq!(got, walked, "{src}");
        if cut {
            assert!(count(&c, CUT) > 0, "{src}: {c:?}");
        }
        rows += got.len();
    }
    assert!(rows > 60, "the paths gave {rows} rows");
}

/// Of the 203 relationships `P` holds, each row expands the one or two its
/// `X` reaches; the walk expands each `T` for each row.
#[test]
fn what_the_start_holds_is_not_expanded_for_each_row() {
    let g = estate();
    let ids: Vec<i64> = (100..160).collect();
    let src = write("(p)-[:R]->(t:T)-[:S]->(x)", "t.n AS t");
    let (rows, c) = run(&g, &src, &asked(&ids));
    assert_eq!(rows.len(), 60);
    assert_eq!(count(&c, CUT), 60, "{c:?}");
    assert_eq!(count(&c, REUSED), 60, "{c:?}");
    // Two hops a row, each to one node.
    assert_eq!(count(&c, TO_ONE_NODE), 120, "{c:?}");
    assert_eq!(count(&c, PASSED_OVER), 0, "{c:?}");
    g.set_bound_end_seek(false);
    let (_, w) = run(&g, &src, &asked(&ids));
    assert!(count(&w, TO_ONE_NODE) >= 60 * 200, "{w:?}");
}

/// A property the statement reads of no middle is changed before the commit: of
/// one on a path, of one the start holds without the label, and of one the end
/// alone reaches. The commit stands.
#[test]
fn a_middles_other_property_refuses_nothing() {
    let src = write("(p)-[:R]->(:T)-[:S]->(x)", "x.id AS x");
    for other in [
        "MATCH (t:T {n: 7}) SET t.note = 1",
        "MATCH (u:U {n: 900}) SET u.note = 1",
        "MATCH (t:T {n: 902}) SET t.note = 1",
    ] {
        let g = estate();
        g.set_precision_locking(true);
        let (rows, c, committed) = beside(&g, &src, &asked(&[0]), Some(other));
        assert!(!rows.is_empty());
        assert!(count(&c, CUT) > 0, "{c:?}");
        assert!(committed, "{other}: refused a commit that read nothing of it");
    }
}

/// A path another transaction makes before the commit refuses it, whichever
/// way it is made, as it refuses the walk's.
#[test]
fn a_path_made_before_the_commit_refuses_it() {
    let src = write("(p)-[:R]->(t:T)-[:S]->(x)", "t.n AS t");
    for (what, other) in [
        ("a second hop from a middle the start holds", "MATCH (t:T {n: 60}), (x:X {id: 0}) CREATE (t)-[:S]->(x)"),
        ("a first hop to a middle the end reaches", "MATCH (p:P), (t:T {n: 902}) CREATE (p)-[:R]->(t)"),
        ("a label given to a middle on both", "MATCH (u:U {n: 900}) SET u:T"),
        ("a middle's relationship gone", "MATCH (:T {n: 7})-[s:S]->(:X {id: 0}) DELETE s"),
    ] {
        for on in [false, true] {
            let g = estate();
            g.set_precision_locking(true);
            g.set_bound_end_seek(on);
            let (rows, c, committed) = beside(&g, &src, &asked(&[0]), Some(other));
            assert!(!rows.is_empty());
            assert_eq!(count(&c, CUT) > 0, on, "{c:?}");
            assert!(!committed, "{what}, the cut {on}: the commit stood beside it");
        }
    }
}
