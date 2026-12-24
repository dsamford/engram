#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A read that keys a small label by its row's value, in its map beside a WHERE
//! that pins another key or in its WHERE, is sought by the constraint's
//! markers (ledger L-2691).
//!
//! The WHERE's equality or list chose the start's seek, which is not made over
//! a label under the seek's floor, and the constraint was not asked for: each
//! row tested every member. Held here: such a read walks no label, whatever
//! its size; it answers, in order, what a graph with no constraint answers
//! (the walk, the oracle), for keys repeated, null, missing, of another type,
//! a list, a map. It does so only where its WHERE is of the forms that raise
//! for no node, each held here over odd values on both sides of the floor;
//! every other keeps the walk, and the error a member the map refuses raises.
//! A constraint being built serves none, EXPLAIN names the markers, and in a
//! transaction that can write the walk is kept, with what it records.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any};
use engram_graph::explain::{PlanOperator, describe};
use engram_graph::schema::set_constraint_build_hook_for_test;
use engram_graph::{Graph, GraphError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const BY_ITS_KEY: &str = "interp.seed sought a small label by a constraint's markers: its map or its WHERE pins the key";
const WALKED: &str = "interp.seed walked its label";

/// The keys every statement unwinds: five name a node with `s` `a` or `b`.
const KEYS: &str = "[3, 3, 7, null, 99999, 1.0, '7', 's7', 5, 5.0, 2, true, [3], {k: 3}, 8, -0.0]";

fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("`{q}`: {e:?}")).rows
}

fn counted(g: &Graph, q: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    engram_observe::with_counters(|| run(g, q))
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// `n` F's: `id` `i`, `5.0` for 5, `'s7'` for 9 and absent for 10; `s` `a`,
/// `b`, `c` in turn; `w` `i % 4`; each to a `(:G {n: i})`.
fn world(constrained: bool, n: i64) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_precision_locking(true);
    if constrained {
        run(&g, "CREATE CONSTRAINT f_id FOR (f:F) REQUIRE f.id IS UNIQUE");
    }
    run(
        &g,
        &format!(
            "UNWIND range(0, {}) AS i CREATE (:F {{id: CASE i WHEN 5 THEN 5.0 WHEN 9 THEN 's7' WHEN 10 THEN null ELSE i END, \
             s: ['a', 'b', 'c'][i % 3], w: i % 4}})-[:T]->(:G {{n: i}})",
            n - 1
        ),
    );
    g
}

/// THE GAIN: sixteen rows, no walk of the label, at any size of it.
#[test]
fn a_small_label_is_not_walked_for_a_rows_key() {
    let q = "UNWIND range(1, 16) AS k WITH k, k % 4 AS x MATCH (f:F {id: k}) WHERE f.w = x AND f.s IN ['a', 'b', 'c'] \
             RETURN count(f) AS n";
    for n in [40, 424] {
        let (got, c) = counted(&world(true, n), q);
        assert_eq!(count(&c, WALKED), 0, "a small label was walked for its rows' keys, {n} members: {c:#?}");
        assert_eq!(count(&c, BY_ITS_KEY), 16, "{n} members: {c:#?}");
        let (want, oc) = counted(&world(false, n), q);
        assert_eq!(count(&oc, BY_ITS_KEY), 0, "the oracle has no constraint");
        assert_eq!(got, want, "{n} members");
        // 5 by 5.0; not 9, whose id is a string, nor 10, which has none.
        assert_eq!(got, [vec![Value::Int(14)]], "the fixture, {n} members");
    }
    let q = "UNWIND range(1, 16) AS k MATCH (f:F) WHERE f.id = k RETURN count(f) AS n";
    for n in [40, 424] {
        let (got, c) = counted(&world(true, n), q);
        assert_eq!(count(&c, WALKED), 0, "a small label was walked for its rows' keys, {n} members: {c:#?}");
        assert_eq!((got, count(&c, BY_ITS_KEY)), (vec![vec![Value::Int(14)]], 16), "{n} members: {c:#?}");
    }
    let q = "UNWIND range(1, 16) AS k WITH k, k % 4 AS x MATCH (f:F {id: k}) WHERE f.w = x AND f.s IN ['a', 'b', 'c'] \
             RETURN count(f) AS n";
    // Past the floor the seek was the markers' already, by another branch.
    let (_, c) = counted(&world(true, 700), q);
    assert_eq!((count(&c, WALKED), count(&c, BY_ITS_KEY)), (0, 0), "{c:#?}");
}

/// THE ANSWER, in its order, is the walk's.
#[test]
fn every_key_answers_what_the_walk_answers() {
    let statements = [
        "UNWIND $K AS k MATCH (f:F {id: k}) WHERE f.s IN ['a', 'b'] RETURN k, f.id, f.s",
        "UNWIND $K AS k MATCH (f:F {id: k}) WHERE f.s = 'a' RETURN k, f.id, f.w",
        "UNWIND $K AS k MATCH (f:F {id: k}) WHERE f.s IN [] RETURN k, f.id",
        "UNWIND $K AS k MATCH (f:F {id: k}) WHERE f.s IN ['a', null] RETURN k, f.id",
        "UNWIND $K AS k OPTIONAL MATCH (f:F {id: k}) WHERE f.s IN ['a', 'b'] RETURN k, f.id",
        "UNWIND $K AS k WITH k, 3 AS x MATCH (f:F {id: k}) WHERE f.w = x AND f.s IN ['a', 'b', 'c'] RETURN k, f.id",
        "UNWIND $K AS k MATCH (f:F {id: k, w: 3}) WHERE f.s IN ['a', 'b'] RETURN k, f.id",
        "UNWIND $K AS k MATCH (f:F {id: k})-[:T]->(g:G) WHERE f.s IN ['a', 'b'] RETURN k, g.n",
        "MATCH (h:F {id: 3}) WHERE h.s = 'a' MATCH (f:F {id: h.id + 1}) WHERE f.s IN ['a', 'b'] RETURN h.id, f",
        "UNWIND $K AS k MATCH (f:F) WHERE f.id = k AND f.s IN ['a', 'b'] RETURN k, f.id",
    ];
    // What a statement answers, or the error it raises.
    let answer = |g: &Graph, q: &str| {
        let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
        match run_stmt(g, &s, BTreeMap::new()) {
            Ok(r) => format!("{:?}", r.rows),
            Err(e) => format!("raised {e:?}"),
        }
    };
    for n in [12, 424, 700] {
        let (g, oracle) = (world(true, n), world(false, n));
        for q in statements {
            let q = q.replace("$K", KEYS);
            assert_eq!(answer(&g, &q), answer(&oracle, &q), "over {n} members, `{q}`");
        }
    }
}

/// What a statement answers under `params`, or the error it raises.
fn outcome(g: &Graph, q: &str, params: &BTreeMap<String, Value>) -> String {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    match run_stmt(g, &s, params.clone()) {
        Ok(r) => format!("{:?}", r.rows),
        Err(e) => format!("raised {e:?}"),
    }
}

/// `n` F's whose `id` every fifth lacks, and whose `o` is in turn a value of
/// each kind, `q` one of three or absent.
fn odd(constrained: bool, n: i64) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_precision_locking(true);
    if constrained {
        run(&g, "CREATE CONSTRAINT f_id FOR (f:F) REQUIRE f.id IS UNIQUE");
    }
    run(
        &g,
        &format!(
            "UNWIND range(1, {n}) AS i WITH i, i % 13 AS o CREATE (f:F {{id: CASE WHEN i % 5 = 0 THEN null ELSE i END, \
             s: ['a', 'b', 'c'][i % 3], w: i % 4, q: [5, 'text', null, 5.0][i % 4], \
             o: CASE o WHEN 1 THEN 5 WHEN 2 THEN 5.0 WHEN 3 THEN 'text' WHEN 4 THEN true WHEN 5 THEN date('2020-01-01') \
                WHEN 6 THEN datetime('2020-01-01T00:00:00Z') WHEN 7 THEN duration('P1M') WHEN 8 THEN [1, 2] WHEN 9 THEN [] \
                WHEN 10 THEN 0.0 / 0.0 WHEN 11 THEN '' WHEN 12 THEN -3 ELSE null END}}) \
             FOREACH (x IN CASE WHEN i % 7 = 0 THEN [1] ELSE [] END | SET f:Odd)"
        ),
    );
    g
}

/// THE FORMS THAT RAISE FOR NO NODE, each over properties of every kind, a
/// property a node lacks, a key only some nodes have, and on both sides of the
/// floor: the seek answers what the walk answers. Every form on the list is
/// here (`raises_for_no_member`).
#[test]
fn each_form_that_raises_nothing_answers_as_the_walk() {
    let forms = [
        "f.o = 5",
        "f.o = 'text'",
        "f.o = true",
        "f.o = null",
        "f.o = f.q",
        "f.o = x",
        "f.q = m.k",
        "f.o = m.none",
        "m.k IN [5, 6]",
        "m.none IS NULL",
        "f.o = $map",
        "f.o = $list",
        "f.o <> 5",
        "f.o <> $date",
        "f.o < 5",
        "f.o < 'text'",
        "f.o < f.q",
        "f.o <= $date",
        "f.o <= $list",
        "f.o > $date",
        "f.o > x",
        "f.o >= 5.0",
        "f.o >= $map",
        "x = 5",
        "f.o IN [5, null, 'text']",
        "f.o IN ['text', $date]",
        "f.o IN []",
        "f.o IN $list",
        "f.o IN $five",
        "f.o IN $map",
        "f.o IN $none",
        "x IN [1, 5, null]",
        "f.o IS NULL",
        "f.o IS NOT NULL",
        "x IS NULL",
        "f:Odd",
        "NOT f:Odd",
        "NOT f.o = 5",
        "NOT (f.o < 5 OR f.o IN [5, null])",
        "f.o = 5 OR f.q = 5 OR f.o IS NULL",
        "(f.o > 1 AND f.q = 5) OR f:Odd",
    ];
    let held = BTreeMap::from([
        ("map".to_string(), Value::Map(BTreeMap::from([("k".to_string(), Value::Int(5))]))),
        ("list".to_string(), Value::List(vec![Value::Int(1), Value::Null, Value::Str("text".into())].into())),
        ("five".to_string(), Value::Int(5)),
        ("none".to_string(), Value::Null),
        // 2020-01-01, in days since the epoch.
        ("date".to_string(), Value::Date(18_262)),
    ]);
    for n in [60, 520] {
        let (g, oracle) = (odd(true, n), odd(false, n));
        for form in forms {
            // The key in the map, in the WHERE beside a list, and in the WHERE
            // written the other way round. A null key names no marker: its
            // three rows walk where the WHERE holds it, as they did.
            for (keyed, walks) in [
                (format!("(f:F {{id: k}}) WHERE f.s IN ['a', 'b'] AND ({form})"), 0),
                (format!("(f:F) WHERE f.id = k AND f.s IN ['a', 'b'] AND ({form})"), 3),
                (format!("(f:F) WHERE ({form}) AND k = f.id"), 3),
                // By a property of the row's map, as a batch's rows are read.
                (format!("(f:F) WHERE f.id = r.id AND ({form})"), 3),
            ] {
                let q = format!(
                    "UNWIND range(0, 26) + [null, 'text', 7.0] AS k UNWIND [5, 'text', null] AS x \
                     WITH k, x, {{k: 5}} AS m, {{id: k}} AS r MATCH {keyed} RETURN k, x, f.s, f.w"
                );
                let (got, c) = engram_observe::with_counters(|| outcome(&g, &q, &held));
                assert_eq!(got, outcome(&oracle, &q, &held), "`{keyed}` over {n} members");
                assert!(!got.starts_with("raised"), "`{keyed}` raised: {got}");
                assert_eq!(count(&c, BY_ITS_KEY) > 0, n < 512, "`{keyed}` over {n} members: {c:#?}");
                assert!(count(&c, WALKED) <= walks, "`{keyed}` walked its {n} members: {c:#?}");
            }
        }
    }
}

/// EVERY OTHER FORM KEEPS THE WALK under the floor, and what it answers or
/// refuses.
#[test]
fn every_other_form_keeps_the_walk() {
    let none = BTreeMap::new();
    let (g, oracle) = (odd(true, 300), odd(false, 300));
    for form in [
        "10 / f.w > 1",
        "f.w + 1 > 2",
        "-f.w < 0",
        "f.o",
        "NOT f.o",
        "f.s STARTS WITH 'a'",
        "f.o STARTS WITH 'a'",
        "f.s =~ 'a|b'",
        "size(f.s) = 1",
        "toUpper(f.s) = 'A'",
        "f.o IN [f.q, 5]",
        "f.o IN f.q",
        "f.q = k.x",
        "f.q = r.x + 0",
        "f.q = {x: 5}.x",
        "f.o = [1, 2]",
        "f.w = 1 XOR f.w = 2",
        "CASE WHEN f.w = 1 THEN true ELSE false END",
        "EXISTS { (f)-[:T]->() }",
    ] {
        let q = format!(
            "UNWIND range(1, 20) AS k WITH k, {{x: 5}} AS r MATCH (f:F {{id: k}}) \
             WHERE f.s IN ['a', 'b'] AND ({form}) RETURN k"
        );
        let (got, c) = engram_observe::with_counters(|| outcome(&g, &q, &none));
        assert_eq!(count(&c, BY_ITS_KEY), 0, "a form not on the list was taken to raise nothing: `{form}`");
        assert_eq!(got, outcome(&oracle, &q, &none), "`{form}`");
        let q = format!(
            "UNWIND range(1, 20) AS k WITH k, {{x: 5}} AS r MATCH (f:F) WHERE f.id = k AND ({form}) RETURN k"
        );
        let (_, c) = engram_observe::with_counters(|| outcome(&g, &q, &none));
        assert_eq!(count(&c, BY_ITS_KEY), 0, "a form not on the list was taken to raise nothing: `{form}`");
    }
}

/// A MEMBER THE MAP REFUSES STILL REFUSES THE STATEMENT where the WHERE
/// raises for it: none of the three keys' nodes has a `w` of 0.
#[test]
fn a_member_the_map_refuses_still_raises() {
    let q = "UNWIND [1, 3, 7] AS k MATCH (f:F {id: k}) WHERE f.s IN ['a', 'b'] AND 10 / f.w > 1 RETURN k";
    let none = BTreeMap::new();
    let got = outcome(&world(true, 40), q, &none);
    assert!(got.starts_with("raised"), "a division by zero in a member the map refuses was not raised: {got}");
    assert_eq!(got, outcome(&world(false, 40), q, &none));
}

/// A CONSTRAINT DECLARED MEANWHILE serves no read until its markers are
/// whole. A read inside its build, after the declaration and before any
/// member is marked, walks and finds what is there; once it is built the same
/// read is sought and finds the same.
#[test]
fn a_constraint_being_built_serves_no_read() {
    let q = "UNWIND [1, 3, 7, 999] AS k MATCH (f:F {id: k}) WHERE f.s IN ['a', 'b'] RETURN k, f.w";
    let g = world(false, 40);
    let before = run(&g, q);
    assert_eq!(before.len(), 3, "the fixture");
    /// The rows a read inside the build gave, and what it was counted at.
    type Seen = Option<(Vec<Vec<Value>>, u64)>;
    let seen: Arc<Mutex<Seen>> = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&seen);
    let inside = q.to_string();
    set_constraint_build_hook_for_test(Some(Box::new(move |g: &Graph| {
        let (rows, c) = counted(g, &inside);
        *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some((rows, count(&c, BY_ITS_KEY)));
    })));
    run(&g, "CREATE CONSTRAINT f_id FOR (f:F) REQUIRE f.id IS UNIQUE");
    let (rows, sought) = seen.lock().unwrap_or_else(|e| e.into_inner()).take().expect("the hook ran inside the build");
    assert_eq!((rows, sought), (before.clone(), 0), "a constraint whose members were not marked served a read");
    let (rows, c) = counted(&g, q);
    assert_eq!((rows, count(&c, BY_ITS_KEY)), (before.clone(), 4));
    run(&g, "DROP CONSTRAINT f_id");
    let (rows, c) = counted(&g, q);
    assert_eq!((rows, count(&c, BY_ITS_KEY)), (before, 0));
}

/// A node made, given the key, or deleted is found or not at once.
#[test]
fn what_a_commit_left_is_what_the_next_read_finds() {
    let g = world(true, 40);
    let q = "UNWIND [3, 777] AS k MATCH (f:F {id: k}) WHERE f.s IN ['a', 'b'] RETURN f.id";
    assert_eq!(run(&g, q), [vec![Value::Int(3)]]);
    run(&g, "MATCH (f:F {id: 3}) SET f.id = 777");
    assert_eq!(run(&g, q), [vec![Value::Int(777)]]);
    run(&g, "CREATE (:F {id: 3, s: 'b'})");
    assert_eq!(run(&g, q), [vec![Value::Int(3)], vec![Value::Int(777)]]);
    run(&g, "MATCH (f:F {id: 777}) REMOVE f:F");
    assert_eq!(run(&g, q), [vec![Value::Int(3)]]);
}

/// IN A TRANSACTION THAT CAN WRITE the walk stands, and so does what it
/// records: a rival's write of a member no row names refuses the commit. One
/// opened to read alone validates nothing, and is sought.
#[test]
fn a_transaction_that_can_write_records_what_it_recorded() {
    let q = "UNWIND [3, 4] AS k MATCH (f:F {id: k}) WHERE f.s IN ['a', 'b'] RETURN f.id";
    let s = parse_any(q).expect("parse");
    let refused = |constrained: bool| {
        let g = world(constrained, 40);
        let ((txn, r), c) = engram_observe::with_counters(|| {
            g.with_txn(g.open_txn(), || {
                let rows = run_stmt(&g, &s, BTreeMap::new()).expect("the read").rows;
                run(&g, "CREATE (:Z)");
                rows
            })
        });
        assert_eq!(r, [vec![Value::Int(3)], vec![Value::Int(4)]]);
        assert_eq!(count(&c, BY_ITS_KEY), 0, "a transaction that can write was sought by the markers: {c:#?}");
        run(&g, "MATCH (f:F {id: 20}) SET f.s = 'z'");
        matches!(g.commit_owned(txn), Err(GraphError::TxnConflict))
    };
    assert_eq!(refused(true), refused(false), "the commit's fate is not the walk's");
    let g = world(true, 40);
    let ((txn, r), c) = engram_observe::with_counters(|| {
        g.with_txn(g.open_txn().reading_only(), || run_stmt(&g, &s, BTreeMap::new()).expect("the read").rows)
    });
    g.rollback_owned(txn);
    assert_eq!(r.len(), 2);
    assert_eq!(count(&c, BY_ITS_KEY), 2, "{c:#?}");
}

/// EXPLAIN names the markers where the run takes them.
#[test]
fn explain_names_the_markers() {
    fn walk(op: &PlanOperator, out: &mut Vec<String>) {
        out.push(format!("{} {}", op.operator, op.details.as_deref().unwrap_or("")));
        for c in &op.children {
            walk(c, out);
        }
    }
    for (constrained, q) in [
        (true, "UNWIND [3, 4] AS k MATCH (f:F {id: k}) WHERE f.s IN ['a', 'b'] RETURN f.id"),
        (true, "UNWIND [3, 4] AS k MATCH (f:F) WHERE f.id = k RETURN f.id"),
        (false, "UNWIND [3, 4] AS k MATCH (f:F {id: k}) WHERE f.s IN ['a', 'b'] RETURN f.id"),
        (false, "UNWIND [3, 4] AS k MATCH (f:F) WHERE f.id = k RETURN f.id"),
    ] {
        let g = world(constrained, 40);
        let plan = describe(&g, &parse_any(q).expect("parse"), &BTreeMap::new()).expect("EXPLAIN");
        let mut said = Vec::new();
        walk(&plan.root, &mut said);
        let named = said.iter().any(|op| op.contains("by the markers of the constraint f_id"));
        assert_eq!(named, constrained, "{said:#?}");
    }
}
