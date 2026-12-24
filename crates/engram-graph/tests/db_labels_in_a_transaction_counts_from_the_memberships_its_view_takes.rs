//! `db.labels` in a transaction's view counts each label from the membership
//! the view takes, and builds no count store (ledger L-1833).
//!
//! A transaction reads through a view of its snapshot, which takes what its
//! statements read from its graph: a label's membership, carried to the
//! snapshot over the label's change log (L-1088). `db.labels` read the
//! label histogram from the view's count store, which a view has none of,
//! and built it from the stored versions: every membership and every
//! relationship row of the graph, once a transaction, whatever the view took.
//!
//! Held here: in a view of a snapshot that later commits passed (a label
//! given to more nodes, a label taken from every node of it, a label made
//! new), `db.labels` answers the labels as they stood at the snapshot, in
//! the order the graph itself answers them, and builds no count store; the
//! same in a view whose graph holds no membership yet; and a label the
//! snapshot holds no node of is not listed, as the graph's own answer leaves
//! such a label out.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_observe::with_trace;
use engram_store::Store;

const BUILT: &str = "graph.a view's count store was built from the stored versions";
const COUNTED: &str = "graph.a view's label histogram was counted from the memberships it takes";

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn labels(g: &Graph) -> (Vec<String>, BTreeMap<String, u64>) {
    let (rows, t) = with_trace(|| run(g, "CALL db.labels() YIELD label RETURN label"));
    let names = rows
        .into_iter()
        .map(|r| match &r[0] {
            Value::Str(s) => s.to_string(),
            other => panic!("a label: {other:?}"),
        })
        .collect();
    (names, t.counters().clone())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// Sixty people, every third an Admin; twenty projects; every person knows
/// the next.
fn estate() -> Arc<Graph> {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    run(&g, "UNWIND range(0, 59) AS i CREATE (:Person {i: i})");
    run(&g, "MATCH (p:Person) WHERE p.i % 3 = 0 SET p:Admin");
    run(&g, "UNWIND range(0, 19) AS i CREATE (:Mesa {i: i})");
    run(&g, "MATCH (a:Person), (b:Person) WHERE b.i = a.i + 1 CREATE (a)-[:KNOWS]->(b)");
    g
}

#[test]
fn a_views_labels_are_its_snapshots_and_no_count_store_is_built() {
    let g = estate();
    // The graph's own answer at the snapshot, before anything moves.
    let (at_snapshot, _) = labels(&g);
    assert_eq!(at_snapshot, ["Person", "Admin", "Mesa"], "the graph's order");
    // Its memberships are held: one read of each label.
    run(&g, "MATCH (p:Person) RETURN count(p) AS n");
    run(&g, "MATCH (p:Admin) RETURN p.i AS i ORDER BY i");
    run(&g, "MATCH (p:Mesa) RETURN p.i AS i ORDER BY i");

    let (open, at) = g.open_txn_at();
    let (view, hold) = g.view_at_snapshot(&at).expect("a view");
    // Later commits move every label the snapshot holds, and mint one.
    run(&g, "MATCH (p:Person) WHERE p.i % 3 = 1 SET p:Admin");
    run(&g, "MATCH (p:Mesa) REMOVE p:Mesa");
    run(&g, "CREATE (:Onyx {i: 1})");
    let (now, _) = labels(&g);
    assert_eq!(now, ["Person", "Admin", "Onyx"], "the graph moved on");

    let (in_view, c) = labels(&view);
    assert_eq!(in_view, at_snapshot, "the view answers as the snapshot stood");
    assert_eq!(count(&c, BUILT), 0, "the view built its count store: {c:#?}");
    assert_eq!(count(&c, COUNTED), 1, "{c:#?}");
    drop((view, hold));
    g.rollback_owned(open);
}

#[test]
fn a_view_whose_graph_holds_no_membership_yet_counts_the_same() {
    let g = estate();
    let (at_snapshot, _) = labels(&g);
    let (open, at) = g.open_txn_at();
    let (view, hold) = g.view_at_snapshot(&at).expect("a view");
    run(&g, "MATCH (p:Person) WHERE p.i < 30 DETACH DELETE p");
    let (in_view, c) = labels(&view);
    assert_eq!(in_view, at_snapshot);
    assert_eq!(count(&c, BUILT), 0, "{c:#?}");
    drop((view, hold));
    g.rollback_owned(open);
}

#[test]
fn a_label_the_snapshot_holds_no_node_of_is_not_listed() {
    let g = estate();
    run(&g, "CREATE (:Gone {i: 1})");
    run(&g, "MATCH (n:Gone) DELETE n");
    let (now, _) = labels(&g);
    assert!(!now.contains(&"Gone".to_string()), "the graph leaves it out: {now:?}");
    let (open, at) = g.open_txn_at();
    let (view, hold) = g.view_at_snapshot(&at).expect("a view");
    let (in_view, c) = labels(&view);
    assert_eq!(in_view, now);
    assert_eq!(count(&c, BUILT), 0, "{c:#?}");
    drop((view, hold));
    g.rollback_owned(open);
}
