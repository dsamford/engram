//! What a commit carried to a cached column enters it only on a thread that may read the
//! graph's rows (`Graph::carried_fold_admitted`). The column is asked for itself: a statement
//! under another coordinate's key view is refused before it asks for one.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_store::{KeyView, Store, with_key_view};

use crate::{Graph, PropColumn, run_query, run_stmt};

const KEPT: &str = "graph.property column kept";
const SERVED: &str = "graph.property column served";
const FROM_WRITES: &str = "graph.property column folded nodes from what their commits left";
const BY_READING: &str = "graph.property column folded nodes by reading them";

fn traced<T>(work: impl FnOnce() -> T) -> (T, BTreeMap<String, u64>) {
    let (out, t) = engram_observe::with_trace(work);
    (out, t.counters().clone())
}

fn n(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn run(g: &Graph, q: &str) {
    let q = engram_cypher::parse_statement(q).expect("it parses");
    run_query(g, &q, BTreeMap::new()).expect("it is answered");
}

/// Under another coordinate's view the ten notes are read for, which that view refuses, and
/// nothing of them is folded. Under the graph's own the same ten are folded from what their
/// commit wrote, with no node read.
#[test]
fn a_carried_value_is_folded_under_its_graphs_own_view_and_no_other() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_restamp(true);
    run(&g, "UNWIND range(0, 599) AS i CREATE (:Crate {weight: i})");
    let whole = "MATCH (c:Crate) WHERE c.weight >= 0 RETURN sum(c.weight) AS s, count(c) AS n";
    let ((), c) = traced(|| run(&g, whole));
    assert!(n(&c, KEPT) >= 1, "the premise: the column is kept: {c:#?}");
    let heavier = engram_cypher::parse_any("MATCH (c:Crate) WHERE c.weight < 10 SET c.weight = 5000").expect("it parses");
    g.begin_txn().expect("begin");
    run_stmt(&g, &heavier, BTreeMap::new()).expect("the write");
    g.commit_txn().expect("commit");

    let asked_under = |view: &Arc<KeyView>| {
        traced(|| with_key_view(Arc::clone(view), || g.prop_column("Crate", "weight", false)))
    };
    let theirs = KeyView::statement((Realm(9), Namespace(9)), &[]);
    let (column, c) = asked_under(&theirs);
    assert_eq!(n(&c, FROM_WRITES), 0, "a carry was folded under another coordinate's view: {c:#?}");
    assert!(theirs.is_refused(), "the premise: the fold was come to, and read the nodes instead: {c:#?}");
    assert!(column.is_none() && n(&c, SERVED) == 0, "a column was served under a view that was refused: {c:#?}");

    let own = KeyView::statement((Realm(1), Namespace(1)), &[]);
    let (column, c) = asked_under(&own);
    assert_eq!((n(&c, FROM_WRITES), n(&c, BY_READING)), (10, 0), "the control, under its own view: {c:#?}");
    let Some(PropColumn::Values(column)) = column else { panic!("the control: the column is not served: {c:#?}") };
    assert_eq!(column.iter().filter(|(_, v)| *v == Value::Int(5000)).count(), 10, "and it holds what was written");
    assert!(!own.is_refused());
}
