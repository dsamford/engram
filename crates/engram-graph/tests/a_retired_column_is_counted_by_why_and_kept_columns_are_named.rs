//! A retired property column is counted by why, and the columns kept are
//! named by label and property (ledger L-2328).
//!
//! A loaded server (1052) rebuilt 45,712 property columns in 23 hours, 42,024 of
//! them retired "past the fold bound", a counter that also counted a commit
//! whose changes were not carried. Held here: a commit within the bound
//! notes its nodes on the column and retires nothing; one past an eighth of
//! the label retires it, counted as past the pending bound and in the fold
//! bound's total; and the column kept is named, by its label and property.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, counters, run_stmt, take_kept_columns};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn counted(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_stmt(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c.into_iter().collect())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

#[test]
fn a_column_is_retired_by_why_and_named_when_kept() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    // The server's settings: a commit re-stamps the columns it does not touch
    // and folds its changes into those it does.
    g.set_prop_column_restamp(true);
    g.set_prop_column_fold(true);
    counted(&g, "UNWIND range(0, 1999) AS i CREATE (:ColumnChurn {p: i})");
    let read = "MATCH (n:ColumnChurn) WHERE n.p >= 0 RETURN sum(n.p) AS s";
    let (_, c) = counted(&g, read);
    assert!(count(&c, "graph.property column kept") >= 1, "the read kept no column: {c:#?}");
    let (kept, _) = take_kept_columns();
    let ours = kept
        .iter()
        .find(|k| k.label == "ColumnChurn" && k.prop == "p")
        .unwrap_or_else(|| panic!("not named: {kept:?}"));
    assert!(ours.times >= 1 && ours.bytes > 0 && (ours.realm, ours.namespace) == (1, 1), "{ours:?}");
    // Within the bound: one node changed, noted on the column, nothing retired.
    let pending = counters::PROP_COLUMNS_RETIRED_PAST_THE_PENDING_BOUND.load(Relaxed);
    let (_, c) = counted(&g, "MATCH (n:ColumnChurn {p: 7}) SET n.p = 7007");
    assert!(count(&c, "graph.property column delta noted") >= 1, "{c:#?}");
    let (got, _) = counted(&g, read);
    assert_eq!(got, vec![vec![Value::Int(1_999_000 + 7000)]]);
    // Past an eighth of the label's 2,000: 299 changed in one commit (7 is
    // 7007 now).
    let (_, c) = counted(&g, "MATCH (n:ColumnChurn) WHERE n.p < 300 SET n.p = n.p + 100000");
    assert!(count(&c, "graph.property column retired past the fold bound") >= 1, "{c:#?}");
    assert!(
        counters::PROP_COLUMNS_RETIRED_PAST_THE_PENDING_BOUND.load(Relaxed) > pending,
        "the retirement was not counted as past the pending bound"
    );
    let (got, _) = counted(&g, read);
    assert_eq!(got, vec![vec![Value::Int(1_999_000 + 7000 + 299 * 100_000)]]);
}
