//! Where a graph's builds have a thread of their own, the degree table that the direct answers have paid
//! for is asked of it: the statement that finds the account full reads its own node's relationships, as
//! those before it did, and the next after the build is answered from the table.

use std::collections::BTreeMap;

use engram_graph::{Dir, Graph};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const BUILT: &str = "graph.degree tables built";
const ASKED: &str = "graph.degree table asked of the build thread";
const ROWS_READ: &str = "graph.degree rows read from the nodes' own rows";

const TOWNS: usize = 300;
const ROADS: usize = 10;

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn country() -> (Graph, Vec<u64>, Option<Vec<u32>>) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    let towns: Vec<u64> = (0..TOWNS).map(|_| g.create_node(&["Town".into()], &none).expect("a town")).collect();
    for (i, &from) in towns.iter().enumerate() {
        for j in 0..ROADS {
            g.create_rel(from, "ROAD", towns[(i * 7 + j * 13 + 1) % TOWNS], &none).expect("a road");
        }
    }
    let types = Some(vec![g.type_token_peek("ROAD").expect("a type")]);
    g.set_degree_table_after(16);
    (g, towns, types)
}

#[test]
fn a_statement_asks_for_the_table_and_the_thread_builds_it() {
    let (g, towns, types) = country();
    g.set_adj_build_on_thread(true);
    let ask_all = || {
        engram_observe::with_counters(|| {
            for &t in &towns {
                assert_eq!(g.count_adjacent_memo(t, Dir::Out, &types), ROADS as u64);
            }
        })
        .1
    };
    // Three thousand relationships, and 74 rows a question: paid for several times over.
    let c = ask_all();
    assert_eq!(count(&c, BUILT), 0, "a statement built the degree table itself: {c:?}");
    assert_eq!(count(&c, ASKED), 1, "asked once until it is taken: {c:?}");

    // A thread told to stop builds nothing, and what is asked stays asked.
    assert_eq!(g.bring_asked_adj_tables_current(&|| true), (0, 0));
    // One stopped as it walks publishes nothing; the next asker asks again.
    let looks = std::cell::Cell::new(0);
    let stopped = g.bring_asked_adj_tables_current(&|| {
        looks.set(looks.get() + 1);
        looks.get() > 2
    });
    assert_eq!(stopped, (0, 0), "a stopped build was reported as done");
    let c = ask_all();
    assert_eq!((count(&c, BUILT), count(&c, ASKED)), (0, 1), "{c:?}");

    let ((_, built), c) = engram_observe::with_counters(|| g.bring_asked_adj_tables_current(&|| false));
    assert_eq!((built, count(&c, BUILT)), (1, 1), "the thread's work: {c:?}");
    let c = ask_all();
    assert_eq!((count(&c, ROWS_READ), count(&c, BUILT), count(&c, ASKED)), (0, 0, 0), "answered from the table: {c:?}");
}

/// With no such thread it is built where it is paid for.
#[test]
fn without_a_thread_it_is_built_where_it_is_paid_for() {
    let (g, towns, types) = country();
    let (_, c) = engram_observe::with_counters(|| {
        for &t in &towns {
            assert_eq!(g.count_adjacent_memo(t, Dir::Out, &types), ROADS as u64);
        }
    });
    assert_eq!((count(&c, BUILT), count(&c, ASKED)), (1, 0), "{c:?}");
}
