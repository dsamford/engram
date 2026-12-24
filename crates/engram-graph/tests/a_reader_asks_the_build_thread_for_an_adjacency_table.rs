//! With a build thread (`Graph::set_adj_build_on_thread`), a reader never
//! builds an adjacency table on its own thread, and never waits on one being
//! built: it asks the thread for the table, and answers from the store
//! meanwhile — the same rows. The thread then brings the table current, and
//! the next reader is served from it. A stop ends the thread's turn, between
//! tables and inside a walk.
//!
//! Every assertion reads the reader's own trace, never a process-wide
//! counter, so the tests run beside one another.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use engram_graph::{Dir, Graph};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// A graph of `nodes` nodes, each with `per_node` `U` relationships to
/// others, chosen the same way every time; the table is admitted on the
/// first probe.
fn fixture(nodes: u64, per_node: u64) -> (Graph, Vec<u64>, u32) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_degree_table_after(0);
    let label = vec!["N".to_string()];
    let none = BTreeMap::new();
    let ids: Vec<u64> = (0..nodes)
        .map(|_| g.create_node(&label, &none).expect("node"))
        .collect();
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    for &src in &ids {
        for _ in 0..per_node {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            g.create_rel(src, "U", ids[(x % nodes) as usize], &none).expect("U");
        }
    }
    g.shared_store().seal();
    let u = g.type_tokens_peek(&["U".to_string()]).expect("U")[0];
    (g, ids, u)
}

/// Every node's `U` neighbours, sorted, and what the reads counted.
fn read_all(g: &Graph, ids: &[u64], u: u32) -> (Vec<Vec<u64>>, BTreeMap<String, u64>) {
    let (rows, trace) = engram_observe::with_trace(|| {
        ids.iter()
            .map(|&n| {
                let mut peers: Vec<u64> = g
                    .adjacent_slim(n, Dir::Out, &Some(vec![u]))
                    .iter()
                    .map(|a| a.peer)
                    .collect();
                peers.sort_unstable();
                peers
            })
            .collect::<Vec<_>>()
    });
    let counted = trace.counters().iter().map(|(k, v)| (k.to_string(), *v)).collect();
    (rows, counted)
}

fn count(counted: &BTreeMap<String, u64>, what: &str) -> u64 {
    counted.get(what).copied().unwrap_or(0)
}

#[test]
fn a_reader_asks_the_build_thread_and_is_answered_the_same_rows_meanwhile() {
    // No build thread: the first reader builds the table on its own thread.
    let (bare, ids, u) = fixture(300, 3);
    let (expected, counted) = read_all(&bare, &ids, u);
    assert_eq!(count(&counted, "graph.adjacency tables built"), 1, "the bare graph's reader built no table");

    // A build thread: the reader asks, and builds nothing.
    let (g, ids, u) = fixture(300, 3);
    g.set_adj_build_on_thread(true);
    let (answered, counted) = read_all(&g, &ids, u);
    assert_eq!(answered, expected, "a reader answered from the store gave other rows than the table");
    assert_eq!(count(&counted, "graph.adjacency tables built"), 0, "a reader built a table the thread was asked for");
    assert_eq!(
        count(&counted, "graph.adjacency table asked of the build thread"),
        1,
        "the table was not asked of the thread exactly once"
    );

    // The thread brings it current, and the next reader is served from it.
    assert_eq!(g.bring_asked_adj_tables_current(&|| false), (0, 1), "the thread did not build the table asked of it");
    let (served, counted) = read_all(&g, &ids, u);
    assert_eq!(served, expected, "the table the thread built answers other rows");
    assert_eq!(
        count(&counted, "graph.adjacency table asked of the build thread"),
        0,
        "a reader asked again for a table that is current"
    );
    assert_eq!(count(&counted, "graph.adjacency tables built"), 0, "a reader built the table again");
    assert_eq!(g.bring_asked_adj_tables_current(&|| false), (0, 0), "an ask outlived the build that answered it");
}

#[test]
fn a_stop_ends_the_build_threads_turn_between_tables_and_inside_a_walk() {
    // Between tables: a stop asked before the turn takes nothing, and the
    // ask stays for the next turn.
    let (g, ids, u) = fixture(200, 2);
    g.set_adj_build_on_thread(true);
    let _ = read_all(&g, &ids[..1], u);
    assert_eq!(g.bring_asked_adj_tables_current(&|| true), (0, 0));
    assert_eq!(g.bring_asked_adj_tables_current(&|| false), (0, 1), "a stop dropped the ask");

    // Inside a walk: more than one stop interval of rows, and a stop asked
    // after the turn has begun ends the walk with nothing published.
    let (g, ids, u) = fixture(20_000, 4);
    g.set_adj_build_on_thread(true);
    let _ = read_all(&g, &ids[..1], u);
    let looks = AtomicUsize::new(0);
    let (outcome, trace) = engram_observe::with_trace(|| {
        g.bring_asked_adj_tables_current(&|| looks.fetch_add(1, Ordering::Relaxed) > 0)
    });
    assert_eq!(outcome, (0, 0), "a stop inside the walk published a table");
    assert_eq!(
        trace.counters().get("graph.adjacency table build ended by a stop").copied().unwrap_or(0),
        1,
        "the walk did not end at the stop"
    );
    let (_, counted) = read_all(&g, &ids[..1], u);
    assert_eq!(
        count(&counted, "graph.adjacency table asked of the build thread"),
        1,
        "a reader did not ask again for the table a stop left unbuilt"
    );
}
