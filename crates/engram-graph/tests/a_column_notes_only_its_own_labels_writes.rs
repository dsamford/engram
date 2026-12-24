//! A kept property column notes only its own label's writes (ledger
//! L-2330).
//!
//! A commit's property writes were carried per property, and every kept
//! column of that property took them all: a write of `status` on a
//! Osprey grew Bramble.status's pending changes, and a
//! column of a common property name was retired and rebuilt by a walk of
//! its whole label after that many writes on any label.
//!
//! Held here: another label's writes of the property retire nothing and are
//! passed over; a member's write is still folded; a node that joins the
//! label in the commit that writes its property, one that leaves it, one
//! that holds both labels, a member's property removed, and a member's label
//! and property removed together (the security session's reading); every
//! read equal to a run with no columns.
//!
//! One test in this file: the retirement counters are the process's.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, counters, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const PASSED: &str = "graph.property column delta passed over another label's nodes";

fn counted(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_stmt(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c.into_iter().collect())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

const READS: [&str; 6] = [
    "MATCH (a:Exec) WHERE a.status = 'open' RETURN count(a) AS n",
    "MATCH (a:Exec) WHERE a.status IS NOT NULL RETURN count(a) AS n",
    "MATCH (a:Exec) RETURN count(a.status) AS n",
    "MATCH (a:Exec) WHERE a.status = 'open' RETURN collect(a.k) AS ks",
    "MATCH (a:Exec) WHERE a.status IN ['open', 'done', 'joined'] RETURN a.status AS s, count(*) AS n ORDER BY s",
    "MATCH (a:Exec) WITH a.status AS s, count(*) AS n RETURN s, n ORDER BY s",
];

fn answers(g: &Graph) -> (Vec<Vec<Vec<Value>>>, BTreeMap<String, u64>) {
    let mut all = BTreeMap::new();
    let rows = READS
        .iter()
        .map(|q| {
            let (r, c) = counted(g, q);
            for (k, v) in c {
                *all.entry(k).or_insert(0) += v;
            }
            r
        })
        .collect();
    (rows, all)
}

#[test]
fn another_labels_writes_are_passed_over_and_every_read_holds() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    // The server's settings.
    g.set_prop_column_restamp(true);
    g.set_prop_column_fold(true);
    counted(&g, "UNWIND range(0, 7999) AS i CREATE (:Exec {k: i, status: CASE WHEN i % 4 = 0 THEN 'open' ELSE 'done' END})");
    counted(&g, "UNWIND range(0, 3999) AS i CREATE (:Wait {k: 100000 + i, status: 'open'})");
    counted(&g, "UNWIND range(0, 9) AS i CREATE (:Exec:Wait {k: 200000 + i, status: 'open'})");
    let (first, c) = answers(&g);
    assert!(count(&c, "graph.property column kept") >= 1, "no column kept: {c:#?}");

    // 1,500 commits writing `status` on Wait nodes only: the Exec column's
    // bound is an eighth of its 8,010 members.
    let retired = counters::PROP_COLUMNS_RETIRED_PAST_THE_PENDING_BOUND.load(Relaxed);
    let mut passed = 0;
    for i in 0..1500 {
        let (_, c) = counted(&g, &format!("MATCH (w:Wait {{k: {}}}) SET w.status = 'claimed'", 100000 + i % 4000));
        passed += count(&c, PASSED);
    }
    assert_eq!(
        counters::PROP_COLUMNS_RETIRED_PAST_THE_PENDING_BOUND.load(Relaxed),
        retired,
        "another label's writes retired the column"
    );
    assert!(passed >= 1500, "another label's nodes were not passed over: {passed}");
    let (after, c) = answers(&g);
    assert_eq!(first, after, "another label's writes changed what an Exec read answers");
    assert_eq!(count(&c, "interp.columnar aggregate walked whole to keep its columns"), 0, "a column was rebuilt: {c:#?}");
    assert!(count(&c, "graph.property column served") >= 1, "{c:#?}");

    // A member's write, a node of both labels, one that joins Exec in the
    // commit that writes its status, and one that leaves Exec.
    counted(&g, "MATCH (a:Exec {k: 4}) SET a.status = 'done'");
    counted(&g, "MATCH (a:Exec {k: 200003}) SET a.status = 'done'");
    counted(&g, "MATCH (w:Wait {k: 103999}) SET w:Exec, w.status = 'joined'");
    counted(&g, "MATCH (a:Exec {k: 8}) REMOVE a:Exec");
    counted(&g, "MATCH (a:Exec {k: 12}) SET a.status = null");
    counted(&g, "MATCH (a:Exec {k: 16}) REMOVE a:Exec, a.status");
    let (moved, c) = answers(&g);
    assert!(count(&c, "graph.property column folded its pending delta") >= 1, "no fold: {c:#?}");

    // The truth: no column kept or served.
    g.set_prop_column_budget(0);
    g.set_columnar_scans(false);
    let (truth, _) = answers(&g);
    assert_eq!(moved, truth, "a column answered other than the store");
    assert_eq!(truth[0], vec![vec![Value::Int(2000 + 10 - 5)]], "open: 2,000 + the 10 of both labels, less 4, 8, 12, 16 and 200003");
    assert_eq!(truth[1], vec![vec![Value::Int(8010 + 1 - 2 - 1)]], "with a status: 8,010 members, one joined, two left, one removed");
    assert!(
        truth[4].contains(&vec![Value::Str("joined".into()), Value::Int(1)]),
        "the node that joined: {:?}",
        truth[4]
    );
}
