#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A lookup of many pairs on a declared composite, beside a writer that
//! commits nodes of the same label without a pause, brings its composite
//! current a bounded number of times, not once a row (ledger L-2679).
//!
//! `UNWIND $ks AS k MATCH (v:C {rid: $rid, k: k})` asked for the composite at
//! every row, each ask against the newest commit. Where bringing it current
//! took longer than the writer's pause it was stale again by the next row,
//! so each row paid for one, a read of the whole label, for as long as the
//! writer went on: a lookup of a moment ran for as long as the writer did. A
//! read's statement answers from the composite as it stood once it began,
//! and its rows are checked against the records as ever.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const DERIVED: &str = "graph.composite index derived";
const CARRIED: &str = "graph.composite index carried its own label's written nodes";
const PROBED: &str = "interp.seed probed a declared composite";

const NODES: i64 = 30_000;
const PAIRS: i64 = 400;

fn text(v: String) -> Value {
    Value::Str(v)
}

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for ddl in ["CREATE INDEX c_pair FOR (v:C) ON (v.rid, v.k)", "CREATE INDEX c_k FOR (v:C) ON (v.k)"] {
        run_stmt(&g, &parse_any(ddl).expect("ddl"), BTreeMap::new()).expect("ddl");
    }
    let make = format!("UNWIND range(0, {}) AS i CREATE (:C {{rid: 'r' + toString(i % 10), k: 'k' + toString(i), n: i}})", NODES - 1);
    g.begin_txn().expect("begin");
    run_stmt(&g, &parse_any(&make).expect("parse"), BTreeMap::new()).expect("seed");
    g.commit_txn().expect("commit");
    g
}

/// The lookup, its keys all under `r3`: the rows and what the statement
/// counted.
fn lookup(g: &Graph) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let ks: Vec<Value> = (0..PAIRS).map(|i| text(format!("k{}", i * 10 + 3))).collect();
    let mut p = BTreeMap::new();
    p.insert("rid".to_string(), text("r3".to_string()));
    p.insert("ks".to_string(), Value::List(ks.into()));
    let q = parse_statement("UNWIND $ks AS k MATCH (v:C {rid: $rid, k: k}) RETURN v.n AS n ORDER BY n").expect("parse");
    let (r, t) = engram_observe::with_trace(|| run_query(g, &q, p).expect("the lookup").rows);
    (r, t.counters().clone())
}

fn n(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// THE COMPOSITE IS MADE CURRENT ONCE FOR THE STATEMENT, whatever commits
/// beside it, and the rows are the pairs' nodes.
#[test]
fn a_pair_lookup_beside_a_writer_makes_its_composite_a_bounded_number_of_times() {
    let g = graph();
    let want: Vec<Vec<Value>> = (0..PAIRS).map(|i| vec![Value::Int(i * 10 + 3)]).collect();
    let (quiet, counts) = lookup(&g);
    assert_eq!(quiet, want, "the fixture");
    assert!(n(&counts, PROBED) >= PAIRS as u64, "the fixture: the rows probe no composite: {counts:?}");
    let (stop, commits) = (AtomicBool::new(false), AtomicU64::new(0));
    let (rows, counts, beside) = std::thread::scope(|s| {
        let (writer, stop, commits) = (&g, &stop, &commits);
        s.spawn(move || {
            let mut b = 0i64;
            while !stop.load(Ordering::Relaxed) {
                let q = format!(
                    "UNWIND range(0, 499) AS i CREATE (:C {{rid: 'w' + toString(i % 10), k: 'w{b}-' + toString(i), n: -1}})"
                );
                writer.begin_txn().expect("begin");
                run_stmt(writer, &parse_any(&q).expect("parse"), BTreeMap::new()).expect("a write");
                writer.commit_txn().expect("commit");
                commits.fetch_add(1, Ordering::Relaxed);
                b += 1;
            }
        });
        while commits.load(Ordering::Relaxed) < 2 {
            std::thread::yield_now();
        }
        let before = commits.load(Ordering::Relaxed);
        let (rows, counts) = lookup(&g);
        let beside = commits.load(Ordering::Relaxed) - before;
        stop.store(true, Ordering::Relaxed);
        (rows, counts, beside)
    });
    assert_eq!(rows, want, "beside the writer the lookup answered other rows");
    let made = n(&counts, DERIVED) + n(&counts, CARRIED);
    println!("{beside} commits beside the lookup; the composite derived {} and carried {} times", n(&counts, DERIVED), n(&counts, CARRIED));
    assert!(made <= 2, "a lookup of {PAIRS} pairs made its composite current {made} times beside {beside} commits");
}
