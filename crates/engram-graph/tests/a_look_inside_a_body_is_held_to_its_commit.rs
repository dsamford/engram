//! A transaction that looked for something inside a body, a `CALL { … }` or a whole query in `COUNT { … }` or
//! `EXISTS { … }`, did not find it and wrote on that, is refused where another made just that and committed first:
//! as one that looked by a MATCH of its own is.
//!
//! Each look is a lone MATCH, which a road that reads a label's columns may answer. All of them are run before
//! anything is said, so that one run tells which forms are held and which are not.

use std::collections::BTreeMap;

use engram_cypher::parse_statement;
use engram_graph::{Graph, GraphTxn, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn graph_on(store: &Store) -> Graph {
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    g.set_precision_locking(true);
    g
}

fn run_in(g: &Graph, txn: GraphTxn, src: &str) -> GraphTxn {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (txn, r) = g.with_txn(txn, || run_query(g, &q, BTreeMap::new()));
    r.unwrap_or_else(|e| panic!("run `{src}`: {e:?}"));
    txn
}

/// Whether a transaction that ran `looks` and then wrote commits past `meanwhile`.
fn commits(looks: &str, meanwhile: &str) -> bool {
    let store = Store::new();
    let (one, other) = (graph_on(&store), graph_on(&store));
    let txn = run_in(&one, one.open_txn(), "CREATE (:Leaf {k: 1, x: 1}), (:Leaf {k: 2, x: 2}), (:Total {v: 0})");
    one.commit_owned(txn).expect("seed");
    let txn = run_in(&one, one.open_txn(), looks);
    let txn = run_in(&one, txn, "MATCH (t:Total) SET t.v = 1");
    let theirs = run_in(&other, other.open_txn(), meanwhile);
    other.commit_owned(theirs).expect("the other commits first");
    one.commit_owned(txn).is_ok()
}

#[test]
fn what_a_body_did_not_find_is_not_made_behind_its_back() {
    let looks = [
        ("a map", "MATCH (n:Leaf {k: 7})"),
        ("a WHERE", "MATCH (n:Leaf) WHERE n.k = 7"),
        ("a map and a WHERE", "MATCH (n:Leaf {k: 7}) WHERE n.x > 0"),
        ("a map of two", "MATCH (n:Leaf {k: 7, x: 7})"),
        // Values that read no row and are written out in none: worked out, they are the same for every row.
        ("a map of a sum", "MATCH (n:Leaf {k: 3 + 4})"),
        ("a map of a function", "MATCH (n:Leaf {k: toInteger('7')})"),
        ("a map of an element", "MATCH (n:Leaf {k: [6, 7][1], x: 7})"),
        ("an OPTIONAL MATCH", "OPTIONAL MATCH (n:Leaf {k: 7})"),
    ];
    let forms = [
        // The control: a MATCH of the statement's own.
        ("by itself", "LOOK RETURN n.k AS x"),
        ("a CALL", "CALL { LOOK RETURN n.k AS x } RETURN x"),
        ("a CALL that counts", "CALL { LOOK RETURN count(n) AS x } RETURN x"),
        ("a CALL a row", "UNWIND [1, 2] AS i CALL { LOOK RETURN count(n) AS x } RETURN i, x"),
        ("a COUNT", "RETURN COUNT { LOOK RETURN n.k AS x } AS x"),
        ("a COUNT of different ones", "RETURN COUNT { LOOK RETURN DISTINCT n.k AS x } AS x"),
        ("an EXISTS", "RETURN EXISTS { LOOK RETURN n.k AS x } AS x"),
        ("an EXISTS behind a WITH", "RETURN EXISTS { LOOK WITH n.k AS x RETURN x } AS x"),
        ("a COLLECT", "RETURN COLLECT { LOOK RETURN n.k AS x } AS x"),
        ("a CALL of a UNION", "CALL { LOOK RETURN n.k AS x UNION RETURN 0 AS x } RETURN x"),
        ("a CALL in a CALL", "CALL { CALL { LOOK RETURN n.k AS x } RETURN x } RETURN x"),
        ("a CALL that names a row's", "UNWIND [1, 2] AS i CALL (i) { LOOK RETURN count(n) + count(i) AS x } RETURN i, x"),
    ];
    let mut wrong = Vec::new();
    for (how, form) in forms {
        for (what, look) in looks {
            let q = form.replace("LOOK", look);
            if commits(&q, "CREATE (:Leaf {k: 7, x: 7})") {
                wrong.push(format!("{how}, {what}: committed past what it looked for: `{q}`"));
            }
            // Of another label, it is nothing any of them looked for.
            if !commits(&q, "CREATE (:Other {k: 7, x: 7})") {
                wrong.push(format!("{how}, {what}: refused for what it never looked for: `{q}`"));
            }
        }
    }
    assert!(wrong.is_empty(), "{} of {}:\n{}", wrong.len(), forms.len() * looks.len() * 2, wrong.join("\n"));
}

/// A BODY THAT READS A LABEL WHOLE HOLDS NO LABEL, where a statement that does so by a MATCH of its own holds all of it: a
/// transaction may write on what a body read while another adds one more. A CALL that only counts the label is held, as a
/// count is. Said here, and in the book. Every form is asked before anything is said.
#[test]
fn a_body_that_names_a_label_alone_does_not_hold_it() {
    let mut wrong = Vec::new();
    for (q, held) in [
        ("MATCH (n:Leaf) RETURN count(n) AS x", true),
        ("MATCH (n:Leaf) RETURN n.k AS x", true),
        ("CALL { MATCH (n:Leaf) RETURN count(n) AS x } RETURN x", true),
        ("CALL { MATCH (n:Leaf) RETURN n.k AS x } RETURN x", false),
        ("RETURN COUNT { MATCH (n:Leaf) RETURN n.k AS x } AS x", false),
        ("RETURN EXISTS { MATCH (n:Leaf) RETURN n.k AS x } AS x", false),
        ("RETURN COLLECT { MATCH (n:Leaf) RETURN n.k AS x } AS x", false),
    ] {
        if commits(q, "CREATE (:Leaf {k: 7, x: 7})") == held {
            wrong.push(format!("held {}, not {held}: `{q}`", !held));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Nor does a body that reads a label whole BESIDE what it looks for by a map: it holds what its map says, and of the
/// label nothing.
#[test]
fn a_body_holds_what_its_map_says_and_not_the_label_beside_it() {
    let mut wrong = Vec::new();
    for q in [
        "CALL { MATCH (m:Leaf {k: 1}) MATCH (n:Leaf) RETURN n.k AS x } RETURN x",
        "CALL { MATCH (n:Leaf) MATCH (m:Leaf {k: 1}) RETURN n.k AS x } RETURN x",
        "CALL { MATCH (m:Leaf {k: 1}), (n:Leaf) RETURN n.k AS x } RETURN x",
        "RETURN COLLECT { MATCH (m:Leaf {k: 1}) MATCH (n:Leaf) RETURN n.k AS x } AS x",
    ] {
        if commits(q, "CREATE (:Leaf {k: 1, x: 7})") {
            wrong.push(format!("this shows nothing unless its map is held: `{q}`"));
        }
        if !commits(q, "CREATE (:Leaf {k: 7, x: 7})") {
            wrong.push(format!("the label beside its map is held whole: `{q}`"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// ONE START, HOWEVER MANY ROWS: a body run for each of five thousand rows holds what it looks for once.
#[test]
fn a_body_of_many_rows_holds_its_start_once() {
    use engram_graph::interp::PRECISION_BODY_STARTS_REGISTERED as REGISTERED;
    use std::sync::atomic::Ordering::Relaxed;
    let store = Store::new();
    let g = graph_on(&store);
    let txn = run_in(&g, g.open_txn(), "CREATE (:Leaf {k: 1, x: 1})");
    g.commit_owned(txn).expect("seed");
    // The count is the process's, and the tests beside this one register a few hundred.
    let before = REGISTERED.load(Relaxed);
    let txn = run_in(&g, g.open_txn(), "UNWIND range(1, 5000) AS i CALL { MATCH (n:Leaf {k: 7}) RETURN count(n) AS x } RETURN sum(x) AS s");
    let registered = REGISTERED.load(Relaxed) - before;
    g.rollback_owned(txn);
    assert!((1..2_500).contains(&registered), "{registered} starts registered for one body");
}

/// A VALUE THAT HAS TO BE WORKED OUT for a body's start is so once a statement, however many rows run the body; and one
/// that fails or is stopped is told by the statement, as where nothing is registered.
#[test]
fn a_value_is_worked_out_once_and_fails_as_the_statements_own() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    const WORKED_OUT: &str = "interp.a start's values were worked out for its restriction";
    let store = Store::new();
    let g = graph_on(&store);
    let txn = run_in(&g, g.open_txn(), "CREATE (:Leaf {k: 1, x: 1})");
    g.commit_owned(txn).expect("seed");
    let answer = |q: &str, stop: bool| {
        let stmt = parse_statement(q).expect("parses");
        let flag = Arc::new(AtomicBool::new(stop));
        let (txn, r) = g.with_txn(g.open_txn(), || engram_graph::with_cancel(Some(flag), || run_query(&g, &stmt, BTreeMap::new())));
        g.rollback_owned(txn);
        r.map(|r| r.rows).map_err(|e| e.to_string())
    };
    let q = "UNWIND range(1, 200) AS i CALL { MATCH (n:Leaf {k: size(range(1, 1000))}) RETURN count(n) AS x } RETURN sum(x) AS s";
    let (rows, trace) = engram_observe::with_trace(|| answer(q, false));
    assert_eq!(rows, Ok(vec![vec![engram_cypher::Value::Int(0)]]));
    let n = trace.counters().iter().find(|(k, _)| **k == *WORKED_OUT).map_or(0, |(_, n)| *n);
    assert_eq!(n, 1, "it was worked out {n} times for one body");
    let says = answer("UNWIND [1, 2] AS i CALL { MATCH (n:Leaf {k: 1 / 0}) RETURN count(n) AS x } RETURN x", false).expect_err("no value");
    assert_eq!(says.matches("zero").count(), 1, "{says}");
    assert!(answer(q, true).is_err(), "it was told to stop");
}
