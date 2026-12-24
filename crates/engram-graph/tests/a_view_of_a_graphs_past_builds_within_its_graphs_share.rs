#![allow(clippy::disallowed_methods)]
//! A point-in-time view builds within its graph's share of the derived-index
//! bytes, and what it builds counts against that share (the owner's direction
//! of 2026-10-17: views stay inside the tenant's budgets and count against
//! its share, `BEGIN {engram.asOf}` views and pins included).
//!
//! A view is a graph of its own over the store frozen at its point. It was
//! lent its part of its graph's adjacency and property-column budgets and
//! none of the derived-index share, so it held no share at all: every range
//! or composite build it made was held only to the process's line. A view
//! builds an index when its graph cannot vouch for one — and a graph at its
//! share, whose own build was declined, holds none — so a tenant at its share
//! needed only explicit transactions, which under a steady writer almost all
//! read a view, or `BEGIN {engram.asOf}`, to build past it: each view its own
//! copy, up to the views a graph keeps, taking the room other tenants' builds
//! within their shares were then declined for. And what a view built was
//! charged to an account of its own, which its graph's builds never saw.
//!
//! Now a view is lent its part of its graph's share, shares its graph's
//! account of what is charged against the share, and holds what it built
//! itself charged there until it is let go of: a view's build fits only
//! within its own part and within what its graph, its graph's other views
//! and every build in flight of theirs leave of the graph's share. A view
//! makes no room by letting go: what it holds goes when it does.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// What one candidate row of a label's range build over an integer key
/// reserves at its peak: its entry twice, its body held in it (ledger
/// L-2392). The key holds nothing there (the book's 136 bytes allow a short
/// string's 40).
const BUILD_BYTES_PER_ROW: usize = 96;

fn graph() -> Arc<Graph> {
    Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)))
}

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).expect("parse"), BTreeMap::new()).unwrap_or_else(|e| panic!("`{src}`: {e:?}"));
}

fn rows(g: &Graph, src: &str) -> usize {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows.len()
}

/// `n` nodes of `label`, each with an integer `k`.
fn nodes(g: &Graph, label: &str, n: usize) {
    rows(g, &format!("UNWIND range(1, {n}) AS i CREATE (:{label} {{k: i}})"));
}

/// The seek a `(n:<label> {k: 5})` lookup makes: `Some` from an index, `None`
/// when the statement must scan.
fn seek(g: &Graph, label: &str) -> Option<Vec<u64>> {
    g.index_probe_eq_scoped("k", &Value::Int(5), None, Some(label)).expect("a seek")
}

fn index_bytes(g: &Graph) -> usize {
    g.memory_report().range_index_bytes
}

/// A graph at its share has a build declined; a transaction's view of its
/// snapshot over the same label and property is then declined too, where it
/// built the index itself, held only to the process's line. The view's own
/// part of the share would hold the build: only the graph's indexes, counted
/// against the one share, leave no room for it.
#[test]
fn a_transactions_view_declines_the_build_its_graph_at_its_share_declined() {
    let g = graph();
    ddl(&g, "CREATE INDEX a_k FOR (n:A) ON (n.k)");
    ddl(&g, "CREATE INDEX b_k FOR (n:B) ON (n.k)");
    nodes(&g, "A", 40_000);
    nodes(&g, "B", 500);
    assert!(seek(&g, "A").is_some(), "the premise: `:A`'s declared index is built");
    // What `:A`'s index holds and half of `:B`'s build: the graph declines it.
    let b_build = 500 * BUILD_BYTES_PER_ROW;
    let held = index_bytes(&g);
    g.set_derived_index_budget(held + b_build / 2);
    assert!(
        b_build <= g.derived_index_budget() / engram_graph::SNAPSHOT_VIEWS_MAX,
        "the premise: a view's own part of the share holds `:B`'s build"
    );
    assert!(seek(&g, "B").is_none(), "the premise: the graph, at its share, declines `:B`'s build");
    // A transaction whose graph has moved past its snapshot reads a view.
    let (txn, at) = g.open_txn_at();
    rows(&g, "CREATE (:Other {k: 1})");
    let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
    assert!(
        seek(&view, "B").is_none(),
        "a transaction's view built the index its graph, at its share, was declined: a view held no share, and \
         a tenant at its share built past it through its transactions' views"
    );
    assert_eq!(view.memory_report().range_indexes, 0, "the view holds an index its graph's share has no room for");
    assert_eq!(rows(&view, "MATCH (n:B {k: 5}) RETURN n.k"), 1, "the declined view answers from a scan");
    drop((view, hold));
    g.rollback_owned(txn);
}

/// A graph whose share is smaller than a build: a view of it, a
/// transaction's or a read at a point (`BEGIN {engram.asOf}`), declines that
/// build as the graph does.
#[test]
fn a_view_of_a_graph_with_a_small_share_declines_a_build_past_it() {
    let g = graph();
    ddl(&g, "CREATE INDEX b_k FOR (n:B) ON (n.k)");
    nodes(&g, "B", 2_000);
    g.set_derived_index_budget(2_000 * BUILD_BYTES_PER_ROW / 2);
    assert!(seek(&g, "B").is_none(), "the premise: the graph declines a build past its share");
    let (txn, at) = g.open_txn_at();
    rows(&g, "CREATE (:Other {k: 1})");
    let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
    assert!(
        seek(&view, "B").is_none(),
        "a transaction's view built an index past its graph's share: it was lent no part of the share"
    );
    drop((view, hold));
    g.rollback_owned(txn);
    let at_point = g.snapshot_graph(g.commit_point(), 0).expect("a read at a point");
    assert!(
        seek(&at_point, "B").is_none(),
        "a read at a point (`BEGIN {{engram.asOf}}`) built an index past its graph's share"
    );
    assert_eq!(rows(&at_point, "MATCH (n:B {k: 5}) RETURN n.k"), 1, "the declined view answers from a scan");
}

/// What a view built itself counts against its graph's share for as long as
/// the view is held: the graph's own build that would fit its share alone is
/// declined beside it, and admitted once the view is let go of.
#[test]
fn what_a_view_built_counts_against_its_graphs_share_until_the_view_is_let_go_of() {
    let g = graph();
    ddl(&g, "CREATE INDEX b_k FOR (n:B) ON (n.k)");
    ddl(&g, "CREATE INDEX c_k FOR (n:C) ON (n.k)");
    nodes(&g, "B", 500);
    // A share whose view's part holds `:B`'s build twice.
    let share = 2 * 500 * BUILD_BYTES_PER_ROW * engram_graph::SNAPSHOT_VIEWS_MAX;
    // `:C`'s build comes to the share less under one row: it fits the share
    // only while nothing else is charged to it.
    nodes(&g, "C", share / BUILD_BYTES_PER_ROW);
    g.set_derived_index_budget(share);
    let (txn, at) = g.open_txn_at();
    rows(&g, "CREATE (:Other {k: 1})");
    let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
    assert!(seek(&view, "B").is_some(), "the premise: the view builds `:B`'s index within its part of the share");
    assert!(index_bytes(&view) > BUILD_BYTES_PER_ROW, "the premise: the view holds what it built");
    assert!(
        seek(&g, "C").is_none(),
        "the graph built past its share beside what its view built and holds: a view's builds were charged to an \
         account its graph never saw"
    );
    drop((view, hold));
    g.rollback_owned(txn);
    assert!(
        seek(&g, "C").is_some(),
        "the graph's build that fits its share was still declined once the view that held the room was let go of"
    );
}
