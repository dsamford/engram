#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A probe of a composite in a transaction that has written reads only the
//! written nodes that hold its pair (ledger L-2689).
//!
//! The index is committed state, so what the transaction wrote is laid over
//! it. Every written node was, whatever its values, and each row of a batch
//! MERGE by the pair read every row before it. Held here: the nodes read a
//! row do not follow the batch; and in one transaction, node by node as it is
//! made, moved, deleted and labelled, a pair finds what it finds with no
//! index at all.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphTxn, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const PROBED: &str = "interp.seed probed a declared composite";
const FULL: &str = "graph.nodes materialised in full";
const PROJECTED: &str = "graph.projected node materialisations";

fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run_stmt(g, &parse_any(q).expect("parse"), BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e:?}")).rows
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// Three hundred `(:C {a: 'r0'..'r2', b: 'k0'..'k99', n: 0})`, each pair once,
/// under a composite on `(a, b)` or under nothing.
fn graph(composite: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_precision_locking(true);
    if composite {
        run(&g, "CREATE INDEX c_pair FOR (v:C) ON (v.a, v.b)");
    }
    run(
        &g,
        "UNWIND range(0, 299) AS i CREATE (:C {a: 'r' + toString(i % 3), b: 'k' + toString(i / 3), n: 0})",
    );
    g
}

/// The nodes read a row by a MERGE of `n` new pairs.
fn reads_a_row(n: i64) -> f64 {
    let g = graph(true);
    let q = format!("UNWIND range(1, {n}) AS i MERGE (v:C {{a: 'new', b: 'k' + toString(i)}}) SET v.n = i");
    let ((txn, _), c) = engram_observe::with_counters(|| g.with_txn(g.open_txn(), || run(&g, &q)));
    g.commit_owned(txn).expect("commit");
    assert_eq!(count(&c, PROBED), n as u64, "the fixture: a probe a row: {c:#?}");
    assert_eq!(run(&g, "MATCH (v:C {a: 'new'}) RETURN count(v)"), [vec![Value::Int(n)]]);
    (count(&c, FULL) + count(&c, PROJECTED)) as f64 / n as f64
}

/// THE GAIN: the nodes a row reads do not follow the batch.
#[test]
fn a_batch_merge_by_a_pair_reads_as_much_a_row_whatever_its_rows() {
    let (few, many) = (reads_a_row(100), reads_a_row(800));
    assert!(
        many <= few + 2.0,
        "a MERGE by a pair reads the rows before it: {few:.1} nodes a row over 100 rows, {many:.1} over 800"
    );
}

/// THE ANSWER is the walk's. Each script runs in one transaction, over a graph
/// with the composite and over one with none: every statement answers the
/// same, and so does the graph once it is committed.
#[test]
fn a_pair_finds_what_the_transaction_left_it() {
    let merge = |a: &str, b: &str| {
        format!("MERGE (v:C {{a: {a}, b: {b}}}) ON CREATE SET v.n = 'made' ON MATCH SET v.n = toString(v.n) + '+' RETURN v.n")
    };
    let find = |a: &str, b: &str| format!("MATCH (v:C {{a: {a}, b: {b}}}) SET v.seen = true RETURN count(v)");
    let set = |q: &str| q.to_string();
    let scripts: Vec<(&str, Vec<String>)> = vec![
        (
            "made, then found, then written again",
            vec![merge("'x'", "'y'"), merge("'x'", "'y'"), find("'x'", "'y'"), merge("'x'", "'y'")],
        ),
        (
            "one batch that names its pairs twice",
            vec![set("UNWIND ['p', 'q', 'p', 'k1', 'q', 'k1'] AS k MERGE (v:C {a: 'r1', b: k}) \
                      ON CREATE SET v.n = 1 ON MATCH SET v.n = v.n + 10 RETURN k, v.n")],
        ),
        (
            "moved off its pair",
            vec![
                set("MATCH (v:C {a: 'r1', b: 'k1'}) SET v.b = 'moved'"),
                find("'r1'", "'k1'"),
                find("'r1'", "'moved'"),
                merge("'r1'", "'k1'"),
                merge("'r1'", "'moved'"),
            ],
        ),
        (
            "moved one key at a time",
            vec![
                merge("'x'", "'y'"),
                set("MATCH (v:C {a: 'x'}) SET v.a = 'z'"),
                merge("'x'", "'y'"),
                set("MATCH (v:C {a: 'z'}) SET v.b = 'w'"),
                merge("'z'", "'w'"),
                merge("'z'", "'y'"),
            ],
        ),
        (
            "deleted, one held and one made",
            vec![
                merge("'x'", "'y'"),
                set("MATCH (v:C) WHERE v.a = 'x' OR (v.a = 'r2' AND v.b = 'k5') DELETE v"),
                find("'x'", "'y'"),
                merge("'x'", "'y'"),
                merge("'r2'", "'k5'"),
            ],
        ),
        (
            "given its second key by a later statement, and robbed of it",
            vec![
                set("CREATE (:C {a: 'late', n: 0})"),
                find("'late'", "'b'"),
                set("MATCH (v:C {a: 'late'}) SET v.b = 'b'"),
                merge("'late'", "'b'"),
                set("MATCH (v:C {a: 'late'}) SET v.b = null"),
                find("'late'", "'b'"),
                merge("'late'", "'b'"),
            ],
        ),
        (
            "a component that is no string",
            vec![
                set("CREATE (:C {a: 'm', b: 5, n: 0}), (:C {a: 'm', b: true, n: 0}), (:C {a: 'm', b: ['x'], n: 0}), \
                     (:C {a: 'm', b: date('2020-01-01'), n: 0})"),
                find("'m'", "'5'"),
                find("'m'", "'x'"),
                find("'m'", "5"),
                find("'m'", "true"),
                find("'m'", "['x']"),
                find("'m'", "date('2020-01-01')"),
                merge("'m'", "5"),
                merge("'m'", "5.0"),
                merge("'m'", "true"),
                merge("'m'", "'5'"),
                merge("'m'", "'x'"),
                merge("'m'", "'5'"),
                // Given a string where it held none.
                set("MATCH (v:C {a: 'm', b: true}) SET v.b = 'now'"),
                merge("'m'", "'now'"),
            ],
        ),
        (
            "a label put on and taken off",
            vec![
                set("CREATE (:D {a: 'l', b: 'b', n: 0})"),
                find("'l'", "'b'"),
                set("MATCH (v:D) SET v:C"),
                find("'l'", "'b'"),
                merge("'l'", "'b'"),
                set("MATCH (v:D) REMOVE v:C"),
                find("'l'", "'b'"),
                merge("'l'", "'b'"),
                set("MATCH (v:C {a: 'r0', b: 'k7'}) REMOVE v:C"),
                merge("'r0'", "'k7'"),
            ],
        ),
        (
            "neither component written",
            vec![
                set("CREATE (:Z {n: 1})"),
                set("MATCH (v:C {a: 'r0', b: 'k3'}) SET v.n = 7"),
                find("'r0'", "'k3'"),
                merge("'r0'", "'k3'"),
                merge("'r0'", "'k4'"),
            ],
        ),
        (
            "strings that join alike",
            vec![
                merge("'ab'", "'c'"),
                merge("'a'", "'bc'"),
                merge("'abc'", "''"),
                merge("''", "'abc'"),
                merge("'ab'", "'c'"),
            ],
        ),
    ];
    for (what, script) in &scripts {
        let play = |composite: bool| {
            let g = graph(composite);
            let ((txn, mut said), c) = engram_observe::with_counters(|| {
                g.with_txn(g.open_txn(), || {
                    script.iter().map(|q| format!("{q}: {:?}", run(&g, q))).collect::<Vec<String>>()
                })
            });
            g.commit_owned(txn).expect("commit");
            assert_eq!(count(&c, PROBED) > 0, composite, "the premise, {what}: {c:#?}");
            let mut left: Vec<String> =
                run(&g, "MATCH (v:C) RETURN v.a, v.b, v.n, v.seen").iter().map(|r| format!("{r:?}")).collect();
            left.sort();
            said.extend(left);
            said
        };
        assert_eq!(play(true), play(false), "{what}: a pair found otherwise than by the label's walk");
    }
}

/// Two transactions open at once on one thread, a statement of each in turn:
/// neither finds what the other wrote.
#[test]
fn each_transaction_finds_its_own_writes() {
    let g = graph(true);
    let step = |txn: GraphTxn, q: &str| g.with_txn(txn, || run(&g, q));
    let find = "MATCH (v:C {a: 'own', b: 'b'}) SET v.seen = 1 RETURN v.n";
    let (one, _) = step(g.open_txn(), "CREATE (:C {a: 'own', b: 'b', n: 1})");
    let (two, _) = step(g.open_txn(), "CREATE (:C {a: 'own', b: 'c', n: 2})");
    let (one, got) = step(one, find);
    assert_eq!(got, [vec![Value::Int(1)]]);
    let (two, got) = step(two, find);
    assert!(got.is_empty(), "another transaction's node was found: {got:?}");
    let (two, _) = step(two, "MATCH (v:C {a: 'own', b: 'c'}) SET v.b = 'b'");
    let (two, got) = step(two, find);
    assert_eq!(got, [vec![Value::Int(2)]]);
    let (one, got) = step(one, find);
    assert_eq!(got, [vec![Value::Int(1)]]);
    g.rollback_owned(one);
    g.rollback_owned(two);
}
