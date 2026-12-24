//! The build thread fills the adjacency tables asked of it together from
//! ONE walk of their side (ledger L-2294).
//!
//! A table's build is a walk of every row of its side, whatever its types
//! hold of it. The thread took its asks one after another, a walk each: on
//! A loaded server (41 million relationships, 2026-11-12) a table took 16 s, and
//! twenty-one asked together took 372 s, through which the statements that
//! had asked for the last of them kept the road they had. Every row carries
//! its type, so one walk fills them all.
//!
//! Held here: the tables asked together are built by one walk; each is the
//! table a reader's own build makes, row for row, for every node and every
//! naming; the tables one walk fills hold together no more entries than one
//! table may, and an ask past that takes another walk; the asks of the
//! two sides take a walk a side; and a stop inside
//! the shared walk publishes nothing, lets the first ask go as a table's
//! own walk does, and keeps the asks that rode it. (A table past its own
//! budget, declined while the others of its walk are built, is held in the
//! crate: src/adj_build_many_tests.rs.)
//!
//! Every assertion reads its own trace, never a process-wide counter, so
//! the tests run beside one another.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use engram_graph::{Dir, Graph};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const BUILT: &str = "graph.adjacency tables built";
const ASKED: &str = "graph.adjacency table asked of the build thread";
const WALKS: &str = "graph.adjacency side walked whole for a table";
const TOGETHER: &str = "graph.adjacency tables asked together were built by one walk of their side";
const STOPPED: &str = "graph.adjacency table build ended by a stop";

/// A graph of `nodes` nodes. Each has `per_node` relationships of `A`, as
/// many of `B` and half as many of `C` to others, chosen the same way every
/// time; a table is admitted on the first probe. The tokens of A, B and C.
fn fixture(nodes: u64, per_node: u64) -> (Graph, Vec<u64>, [u32; 3]) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_degree_table_after(0);
    let label = vec!["N".to_string()];
    let none = BTreeMap::new();
    let ids: Vec<u64> = (0..nodes).map(|_| g.create_node(&label, &none).expect("node")).collect();
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        ids[(x % nodes) as usize]
    };
    for &src in &ids {
        for i in 0..per_node {
            g.create_rel(src, "A", next(), &none).expect("A");
            g.create_rel(src, "B", next(), &none).expect("B");
            if i % 2 == 0 {
                g.create_rel(src, "C", next(), &none).expect("C");
            }
        }
    }
    g.shared_store().seal();
    let token = |name: &str| g.type_tokens_peek(&[name.to_string()]).expect("a minted type")[0];
    let tokens = [token("A"), token("B"), token("C")];
    (g, ids, tokens)
}

/// The four namings the tests ask for: A, B, A and B together, and every
/// type.
fn namings(t: [u32; 3]) -> Vec<Option<Vec<u32>>> {
    let mut ab = vec![t[0], t[1]];
    ab.sort_unstable();
    vec![Some(vec![t[0]]), Some(vec![t[1]]), Some(ab), None]
}

/// A node's adjacency as the tests compare it: each entry's peer, type
/// token and relationship, sorted.
type Row = Vec<(u64, u32, u64)>;

/// Every node's out-neighbours under `types`, each row sorted, and what the
/// reads counted.
fn read(g: &Graph, ids: &[u64], types: &Option<Vec<u32>>) -> (Vec<Row>, BTreeMap<String, u64>) {
    let (rows, trace) = engram_observe::with_trace(|| {
        ids.iter()
            .map(|&n| {
                let mut row: Row =
                    g.adjacent_slim(n, Dir::Out, types).iter().map(|a| (a.peer, a.type_token, a.rel)).collect();
                row.sort_unstable();
                row
            })
            .collect::<Vec<_>>()
    });
    let counted = trace.counters().iter().map(|(k, v)| (k.to_string(), *v)).collect();
    (rows, counted)
}

fn count(counted: &BTreeMap<String, u64>, what: &str) -> u64 {
    counted.get(what).copied().unwrap_or(0)
}

/// The thread's turn, and what it counted.
fn turn(g: &Graph, stop: &dyn Fn() -> bool) -> ((usize, usize), BTreeMap<String, u64>) {
    let (outcome, trace) = engram_observe::with_trace(|| g.bring_asked_adj_tables_current(stop));
    (outcome, trace.counters().iter().map(|(k, v)| (k.to_string(), *v)).collect())
}

#[test]
fn the_tables_asked_together_are_built_by_one_walk_and_are_the_tables_a_reader_builds() {
    // No build thread: a reader builds its own table, by a walk of the side.
    let (bare, ids, t) = fixture(400, 4);
    let mut expected = Vec::new();
    for (i, types) in namings(t).into_iter().enumerate() {
        let (rows, counted) = read(&bare, &ids, &types);
        if i == 0 {
            assert_eq!(count(&counted, BUILT), 1, "{types:?}: the bare graph's reader built no table");
            assert_eq!(count(&counted, WALKS), 1, "{types:?}: a reader's build is one walk of the side");
        }
        expected.push(rows);
    }
    assert!(expected[3].iter().map(Vec::len).sum::<usize>() == 400 * 10, "every type: ten relationships a node");

    // A build thread: four readers ask, and none builds.
    let (g, ids, t) = fixture(400, 4);
    g.set_adj_build_on_thread(true);
    for (types, want) in namings(t).iter().zip(&expected) {
        let (rows, counted) = read(&g, &ids[..40], types);
        assert_eq!(&rows[..], &want[..40], "{types:?}: answered from the store, other rows than the table's");
        assert_eq!(count(&counted, BUILT), 0, "{types:?}: a reader built a table the thread was asked for");
        assert_eq!(count(&counted, ASKED), 1, "{types:?}: not asked of the thread exactly once");
    }

    // One turn, one walk, four tables.
    let (outcome, counted) = turn(&g, &|| false);
    assert_eq!(outcome, (0, 4), "the thread did not build the four tables asked of it");
    assert_eq!(count(&counted, BUILT), 4, "{counted:#?}");
    assert_eq!(count(&counted, WALKS), 1, "the four tables took more than one walk of the side: {counted:#?}");
    assert_eq!(count(&counted, TOGETHER), 1, "{counted:#?}");

    // Each is the table a reader's own build makes, for every node.
    for (types, want) in namings(t).iter().zip(&expected) {
        let (rows, counted) = read(&g, &ids, types);
        assert_eq!(&rows, want, "{types:?}: the table the shared walk built answers other rows");
        assert_eq!(count(&counted, ASKED), 0, "{types:?}: a reader asked again for a table that is current");
        assert_eq!(count(&counted, BUILT), 0, "{types:?}: a reader built the table again");
    }
    assert_eq!(turn(&g, &|| false).0, (0, 0), "an ask outlived the walk that answered it");
}

#[test]
fn one_ask_alone_is_built_as_it_was() {
    let (g, ids, t) = fixture(200, 2);
    g.set_adj_build_on_thread(true);
    let _ = read(&g, &ids[..1], &Some(vec![t[0]]));
    let (outcome, counted) = turn(&g, &|| false);
    assert_eq!(outcome, (0, 1));
    assert_eq!(count(&counted, WALKS), 1, "{counted:#?}");
    assert_eq!(count(&counted, TOGETHER), 0, "one table is no shared walk: {counted:#?}");
}

#[test]
fn the_tables_one_walk_fills_hold_together_no_more_than_one_table_may() {
    // 200 nodes: 800 of A, 800 of B, 400 of C. A budget of 1,700 entries
    // holds any two of the three tables together and not the three: two
    // walks, three tables.
    let (g, ids, t) = fixture(200, 4);
    g.set_adj_build_on_thread(true);
    g.set_adj_table_max_entries(1_700);
    for token in t {
        let (_, counted) = read(&g, &ids[..1], &Some(vec![token]));
        assert_eq!(count(&counted, ASKED), 1, "{token}: {counted:#?}");
    }
    let (outcome, counted) = turn(&g, &|| false);
    assert_eq!(outcome, (0, 3), "{counted:#?}");
    assert_eq!(count(&counted, WALKS), 2, "{counted:#?}");
    assert_eq!(count(&counted, TOGETHER), 1, "{counted:#?}");
    assert_eq!(count(&counted, BUILT), 3, "{counted:#?}");

    // A budget that holds the three together (2,000): one walk.
    let (g, ids, t) = fixture(200, 4);
    g.set_adj_build_on_thread(true);
    g.set_adj_table_max_entries(2_000);
    for token in t {
        let _ = read(&g, &ids[..1], &Some(vec![token]));
    }
    let (outcome, counted) = turn(&g, &|| false);
    assert_eq!(outcome, (0, 3), "{counted:#?}");
    assert_eq!(count(&counted, WALKS), 1, "{counted:#?}");
    assert_eq!(count(&counted, TOGETHER), 1, "{counted:#?}");
}

#[test]
fn a_stop_inside_the_shared_walk_publishes_nothing_and_keeps_the_asks_that_rode_it() {
    // More than one stop interval of rows, and a stop asked after the turn
    // has begun.
    let (g, ids, t) = fixture(8_000, 2);
    g.set_adj_build_on_thread(true);
    for types in namings(t) {
        let _ = read(&g, &ids[..1], &types);
    }
    let looks = AtomicUsize::new(0);
    let (outcome, counted) = turn(&g, &|| looks.fetch_add(1, Ordering::Relaxed) > 0);
    assert_eq!(outcome, (0, 0), "a stop inside the walk published a table");
    assert_eq!(count(&counted, STOPPED), 1, "the walk did not end at the stop: {counted:#?}");
    assert_eq!(count(&counted, BUILT), 0, "{counted:#?}");

    // The asks that rode the walk are still asked: the next turn builds
    // them, with no reader asking again. The first was let go of.
    let (outcome, counted) = turn(&g, &|| false);
    assert_eq!(outcome, (0, 3), "the asks that rode the stopped walk were dropped: {counted:#?}");
    assert_eq!(count(&counted, WALKS), 1, "{counted:#?}");
    let first = namings(t).into_iter().min_by_key(|types| types.clone().unwrap_or_default()).expect("four");
    let (_, counted) = read(&g, &ids[..1], &first);
    assert_eq!(count(&counted, ASKED), 1, "a reader did not ask again for the table a stop left unbuilt");
}

#[test]
fn the_asks_of_two_sides_take_a_walk_a_side() {
    // What a hop of either direction asks: its types' tables of the out
    // side and of the in side. A side is a span of its own.
    let (bare, ids, t) = fixture(300, 2);
    let incoming = |g: &Graph, token: u32| -> Vec<Vec<u64>> {
        ids.iter()
            .map(|&n| {
                let mut peers: Vec<u64> = g.adjacent_slim(n, Dir::In, &Some(vec![token])).iter().map(|a| a.peer).collect();
                peers.sort_unstable();
                peers
            })
            .collect()
    };
    let expected = [incoming(&bare, t[0]), incoming(&bare, t[1])];

    let (g, _, t) = fixture(300, 2);
    g.set_adj_build_on_thread(true);
    for dir in [Dir::Out, Dir::In] {
        for token in [t[0], t[1]] {
            let _ = g.adjacent_slim(ids[0], dir, &Some(vec![token]));
        }
    }
    let (outcome, counted) = turn(&g, &|| false);
    assert_eq!(outcome, (0, 4), "{counted:#?}");
    assert_eq!(count(&counted, WALKS), 2, "two sides, two walks: {counted:#?}");
    assert_eq!(count(&counted, TOGETHER), 2, "{counted:#?}");
    assert_eq!(count(&counted, BUILT), 4, "{counted:#?}");
    let (served, trace) = engram_observe::with_trace(|| [incoming(&g, t[0]), incoming(&g, t[1])]);
    assert_eq!(served, expected, "the in-side tables the shared walk built answer other rows");
    assert_eq!(trace.counters().get(ASKED).copied().unwrap_or(0), 0, "a reader asked again for a table that is current");
}
