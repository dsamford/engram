//! A write by a list on a uniqueness constraint's key registers every key of
//! its list as its predicate, those no node holds among them (ledger L-2670),
//! and a rival that makes a node with such a key refuses its commit, as it
//! refuses the walk's.
//!
//! Transaction A runs `MATCH (e:L) WHERE e.k IN ['k4', 'missing'] SET …` and
//! stays open; B makes the node `{k: 'missing', s: 'a'}` and commits; A
//! commits. Under the constraint and a declared index on `s`, A's start is
//! sought by the constraint's markers, a point read a key; under neither, it
//! walks the label (the oracle). A answers the same rows, and its commit is
//! refused, both ways; under the constraint it registered a predicate for
//! each key of its list. Also with `AND e.s IN ['a', 'b']` beside the list,
//! and for `UNWIND … AS id MATCH (e:L) WHERE e.s IN […] AND e.k = id SET …`,
//! where each row's key is sought by the markers and registered as its own
//! pair, which a node made with the key matches. The world runs under
//! precision locking, as the server does. A declared key's list is shown
//! registered by `a_writing_match_is_sought_by_its_wheres_list.rs`.

#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Stmt, Value, parse_any};
use engram_graph::{Graph, GraphError, GraphTxn, QueryResult, SnapshotAt, run_stmt_counted};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// A predicate registered by the transaction, as its trace counts one.
const REGISTERED: &str = "graph.predicate restrictions recorded per row";

/// A start sought by the markers: a list, a value at a time; a row's key.
const BY_THE_LISTS_MARKERS: &str = "interp.seed sought a uniqueness constraint's markers for each value of a list";
const BY_A_ROWS_MARKERS: &str = "interp.materialising start sought a uniqueness constraint's markers by its WHERE";

/// The rival: a node of the label with the key the list names and no node
/// holds, and an `s` the second condition keeps.
const RIVAL: &str = "CREATE (:L {k: 'missing', s: 'a', w: -1})";

fn show(v: &Value) -> String {
    match v {
        Value::Int(i) => i.to_string(),
        Value::Str(s) => s.clone(),
        Value::Null => "null".into(),
        other => format!("{other:?}"),
    }
}

fn rows(r: &QueryResult) -> String {
    let body: Vec<String> = r
        .rows
        .iter()
        .map(|row| format!("[{}]", row.iter().map(show).collect::<Vec<_>>().join(", ")))
        .collect();
    format!("{} row(s) {}", r.rows.len(), body.join(" ")).trim_end().to_string()
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// An autocommit write the way the server commits one, run again on a
/// conflict.
fn other(g: &Graph, src: &str) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let retries = g.autocommit_retry_limit();
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        let txn = g.open_txn();
        let (txn, r) = g.with_autocommit_txn(txn, || run_stmt_counted(g, &stmt, BTreeMap::new()));
        match r {
            Err(e) => {
                g.rollback_owned(txn);
                panic!("the rival's `{src}`: {e}");
            }
            Ok(_) => match g.commit_owned_reporting(txn) {
                Ok(()) => return,
                Err((GraphError::TxnConflict, _)) if attempt <= retries => {}
                Err((e, _)) => panic!("the rival's `{src}`: {e}"),
            },
        }
    }
}

/// An explicit transaction, as the server's session holds one.
struct Tx {
    g: Arc<Graph>,
    txn: Option<GraphTxn>,
    at: SnapshotAt,
}

impl Tx {
    fn begin(g: &Arc<Graph>) -> Tx {
        let (txn, at) = g.open_txn_at();
        Tx { g: Arc::clone(g), txn: Some(txn), at }
    }

    fn run(&mut self, src: &str) -> String {
        let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
        let txn = self.txn.take().expect("the transaction");
        let snapshot = !txn.has_writes() && matches!(&stmt, Stmt::Query(_)) && !stmt.may_write();
        let g = Arc::clone(&self.g);
        let (txn, r) = if snapshot {
            let (view, _hold) = g.view_at_snapshot(&self.at).expect("a view at the snapshot");
            g.with_txn(txn, || run_stmt_counted(&view, &stmt, BTreeMap::new()))
        } else {
            g.with_txn(txn, || run_stmt_counted(&g, &stmt, BTreeMap::new()))
        };
        self.txn = Some(txn);
        match r {
            Ok((r, _)) => rows(&r),
            Err(e) => format!("ERROR {e}"),
        }
    }

    fn commit(mut self) -> Result<(), GraphError> {
        let txn = self.txn.take().expect("the transaction");
        self.g.commit_owned_reporting(txn).map_err(|(e, _)| e)
    }
}

/// 200 nodes of `L`, `k` `'k<i>'`, `s` `a`, `b`, `c`, `d` in turn, `w` `i`;
/// `served`, under a uniqueness constraint on `k` and a declared index on
/// `s`, else under neither; precision locking on, as the server runs.
fn world(served: bool) -> Arc<Graph> {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    g.set_precision_locking(true);
    if served {
        for ddl in ["CREATE CONSTRAINT l_k FOR (e:L) REQUIRE e.k IS UNIQUE", "CREATE INDEX l_s FOR (e:L) ON (e.s)"] {
            engram_graph::run_stmt(&g, &parse_any(ddl).expect("ddl"), BTreeMap::new()).expect("ddl");
        }
    }
    other(
        &g,
        "UNWIND range(0, 199) AS i CREATE (:L {k: 'k' + toString(i), s: CASE i % 4 WHEN 0 THEN 'a' WHEN 1 THEN 'b' \
         WHEN 2 THEN 'c' ELSE 'd' END, w: i})",
    );
    g
}

/// A runs `src` and stays open; the rival commits; A commits: A's rows, its
/// trace's counters, and what its commit answered.
fn race(served: bool, src: &str) -> (String, BTreeMap<String, u64>, Result<(), GraphError>) {
    let g = world(served);
    let mut a = Tx::begin(&g);
    let (answered, trace) = engram_observe::with_trace(|| a.run(src));
    assert!(!answered.starts_with("ERROR"), "A's `{src}`: {answered}");
    other(&g, RIVAL);
    (answered, trace.counters().clone(), a.commit())
}

/// `src` under the constraint against the walk: the same rows, sought by the
/// markers (`sought_by`), `keys` predicates registered or more, and both
/// commits refused by the rival.
fn check(src: &str, sought_by: &str, keys: u64) {
    let (served_rows, c, served) = race(true, src);
    let (oracle_rows, _, oracle) = race(false, src);
    assert_eq!(served_rows, oracle_rows, "`{src}` answered other rows under the constraint than the walk");
    assert!(count(&c, sought_by) >= 1, "the premise: `{src}` was not sought by the markers: {c:?}");
    assert!(
        count(&c, REGISTERED) >= keys,
        "`{src}` did not register every key of its list: {} predicate(s) for {keys} key(s): {c:?}",
        count(&c, REGISTERED)
    );
    assert!(
        matches!(oracle, Err(GraphError::TxnConflict)),
        "the oracle: the walk's `{src}` was not refused by a rival making a key it named: {oracle:?}"
    );
    assert!(
        matches!(served, Err(GraphError::TxnConflict)),
        "`{src}` under the constraint was not refused by a rival making a key it named: {served:?}"
    );
}

/// THE LIST: `k IN ['k4', 'missing']`, 'missing' owning nothing.
#[test]
fn a_write_by_a_list_registers_its_key_that_owns_nothing_and_a_rival_making_it_refuses_the_commit() {
    check("MATCH (e:L) WHERE e.k IN ['k4', 'missing'] SET e.hits = 1 RETURN e.k AS k", BY_THE_LISTS_MARKERS, 2);
}

/// THE LIST BESIDE A LIST ON THE DECLARED `s`.
#[test]
fn beside_a_declared_keys_list_a_write_by_a_list_registers_every_key_and_is_refused_alike() {
    check(
        "MATCH (e:L) WHERE e.k IN ['k4', 'missing'] AND e.s IN ['a', 'b'] SET e.hits = 1 RETURN e.k AS k",
        BY_THE_LISTS_MARKERS,
        2,
    );
}

/// A ROW'S KEY, WRITTEN AFTER THE LIST ON `s`: each row's key sought by the
/// markers and registered as its own pair.
#[test]
fn a_row_keyed_write_registers_each_rows_key_and_is_refused_alike() {
    check(
        "UNWIND ['k4', 'missing'] AS id MATCH (e:L) WHERE e.s IN ['a', 'b'] AND e.k = id SET e.hits = 1 \
         RETURN id, e.k AS k",
        BY_A_ROWS_MARKERS,
        2,
    );
}
