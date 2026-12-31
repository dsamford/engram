//! A graph's share of its realm's budgets falls as another graph of the realm
//! fills. A little less lets go of nothing the graph has built; much less
//! lets go of it in steps, and never keeps more than a third past the share.

use std::collections::BTreeMap;

use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, q: &str) {
    let stmt = engram_cypher::parse_any(q).expect("parse");
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e}"));
}

/// A graph whose adjacency tables have sixty entries each.
fn with_tables(budget: usize) -> Graph {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    g.set_adj_table_max_entries(budget);
    run(&g, "UNWIND range(1, 60) AS i CREATE (:A {i: i})-[:R]->(:B {i: i})");
    let _ = g.warm();
    assert!(tables(&g) > 0, "the control: tables were built");
    g
}

fn tables(g: &Graph) -> usize {
    g.memory_report().adjacency_tables
}

#[test]
fn a_table_stands_past_a_share_that_fell_by_less_than_a_quarter() {
    let g = with_tables(64);
    let held = tables(&g);
    g.share_adj_entries(50);
    assert_eq!(g.adj_table_max_entries(), 50, "what is built from now on is held to the share");
    assert_eq!(tables(&g), held, "a share that fell a little let go of a table");
    // Asked again it is no smaller.
    for _ in 0..10 {
        g.share_adj_entries(50);
    }
    assert_eq!(tables(&g), held, "a share that did not move let go of a table");
    // The setter, for a realm whose own part fell, binds at once.
    g.set_adj_table_max_entries(50);
    assert_eq!(tables(&g), 0, "the budget set does not bind what was built before");
}

#[test]
fn a_share_that_falls_far_lets_go_in_steps() {
    let g = with_tables(100);
    let held = tables(&g);
    // 100, then 75, then 57: the tables of sixty go at the second step.
    g.share_adj_entries(10);
    assert_eq!(tables(&g), held, "a share that fell far let go of everything at once");
    g.share_adj_entries(10);
    assert_eq!(tables(&g), 0, "a graph keeps what it built far past its share");
}

/// By the ids it has handed out, and none of its rows read.
#[test]
fn a_graph_says_about_how_much_it_holds() {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(7), Namespace(1));
    assert_eq!(g.holds_about(), None, "nothing is known of a graph nobody looked at");
    g.note_what_it_holds();
    assert_eq!(g.holds_about(), Some(0));
    run(&g, "UNWIND range(1, 3000) AS i CREATE (:A)-[:R]->(:B)");
    let held = g.holds_about().expect("known");
    assert!((9_000..10_000).contains(&held), "nine thousand nodes and relationships: {held}");
    // Another handle on it, as after the graph was let go of.
    let again = Graph::new(store, Realm(7), Namespace(1));
    again.note_what_it_holds();
    assert_eq!(again.holds_about(), Some(held), "a graph opened again is taken for another size");
}
