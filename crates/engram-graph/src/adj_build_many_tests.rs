//! One walk of a side builds several adjacency tables, each the table its
//! own walk builds (ledger L-2294).
//!
//! [`Graph::build_adj_tables_until`] fills the table of every type set it
//! is given from one walk of the span, where
//! [`Graph::build_adj_table_until`] walks the span for one. Held here, on
//! the builders themselves: the two give one table for a type, for another,
//! for two together, for a set that names a type twice, and for every type,
//! directory and entries alike; a table that reaches the entry budget is
//! declined and the others of its walk are built; a walk no table is left
//! to fill for ends; a stop ends them all; and the rows of a node past the
//! tables' id bound are left out of every table of the walk, the untyped
//! one among them, as a table's own walk leaves them out, which is what the
//! readers' check of that bound rests on (ledger L-2287). And on the
//! thread's turn at a group (`Graph::bring_adj_tables_current`): a table the
//! turn finds current is not guarded through the walk of another's, and a
//! table the walk builds is.
//!
//! In the crate because the builders are the graph's own: a reader or the
//! build thread reaches them through an admission and a statistic, and the
//! statistic is exact here, so no ask through them puts a table past its
//! budget in a walk beside others.

use std::collections::BTreeMap;

use engram_key::{Namespace, Realm};
use engram_store::Store;

use crate::derived::slot_in;
use crate::{ADJ_TABLE_CACHE_MAX, DEGREE_TABLE_MAX_ID, Graph};

/// Sixty nodes. Each has an `A` to the next and an `A` to the node nine on;
/// every second a `B` to the node seven on; every third a `C` to itself and
/// a `C` to the node before. 120 of `A`, 30 of `B`, 40 of `C`; a node's row
/// of two types runs through one type's peers and then the other's, so it
/// is not sorted by peer. The nodes, and the tokens of A, B and C.
fn estate() -> (Graph, Vec<u64>, [u32; 3]) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    let ns: Vec<u64> = (0..60).map(|_| g.create_node(&["N".to_string()], &none).expect("node")).collect();
    for i in 0..60usize {
        g.create_rel(ns[i], "A", ns[(i + 9) % 60], &none).expect("A");
        g.create_rel(ns[i], "A", ns[(i + 1) % 60], &none).expect("A");
        if i % 2 == 0 {
            g.create_rel(ns[i], "B", ns[(i + 7) % 60], &none).expect("B");
        }
        if i % 3 == 0 {
            g.create_rel(ns[i], "C", ns[i], &none).expect("a C to itself");
            g.create_rel(ns[i], "C", ns[(i + 59) % 60], &none).expect("C");
        }
    }
    g.shared_store().seal();
    let token = |name: &str| g.type_tokens_peek(&[name.to_string()]).expect("a minted type")[0];
    let tokens = [token("A"), token("B"), token("C")];
    (g, ns, tokens)
}

fn sorted(mut tokens: Vec<u32>) -> Vec<u32> {
    tokens.sort_unstable();
    tokens
}

#[test]
fn each_table_of_a_shared_walk_is_the_table_its_own_walk_builds() {
    let (g, _, t) = estate();
    let sets = [
        Some(vec![t[0]]),
        Some(vec![t[1]]),
        Some(sorted(vec![t[0], t[1]])),
        // A set that names a type twice takes each of its rows once.
        Some(vec![t[2], t[2]]),
        None,
    ];
    let sizes = [120usize, 30, 150, 40, 190];
    let (many, counted) = engram_observe::with_counters(|| g.build_adj_tables_until(b'O', &sets, &|| false));
    let many = many.expect("nothing stopped the walk");
    assert_eq!(many.len(), sets.len());
    assert_eq!(counted.get("graph.adjacency side walked whole for a table").copied(), Some(1), "{counted:#?}");
    assert_eq!(counted.get("graph.adjacency tables built").copied(), Some(5), "{counted:#?}");
    for ((set, table), size) in sets.iter().zip(&many).zip(sizes) {
        let table = table.as_ref().unwrap_or_else(|| panic!("{set:?}: declined"));
        let alone = g.build_adj_table(b'O', set).unwrap_or_else(|| panic!("{set:?}: its own walk declined"));
        assert_eq!(table.entries.len(), size, "{set:?}");
        assert_eq!(*table.entries, *alone.entries, "{set:?}: the entries");
        assert_eq!(*table.index, *alone.index, "{set:?}: the directory");
        assert_eq!(table.sorted_by_peer, alone.sorted_by_peer, "{set:?}: the sorted claim");
        assert!(table.overlay.is_empty() && !table.base_lent, "{set:?}");
    }
}

#[test]
fn a_table_past_its_budget_is_declined_and_the_others_of_its_walk_are_built() {
    let (g, _, t) = estate();
    // 120 of A, 30 of B, 190 in all: a budget of 100 holds B alone.
    g.set_adj_table_max_entries(100);
    let sets = [Some(vec![t[0]]), Some(vec![t[1]]), None];
    let many = g.build_adj_tables_until(b'O', &sets, &|| false).expect("nothing stopped the walk");
    assert!(many[0].is_none(), "A is past the budget");
    assert!(many[2].is_none(), "every type is past the budget");
    let b = many[1].as_ref().expect("B is within the budget");
    g.set_adj_table_max_entries(1_000);
    let alone = g.build_adj_table(b'O', &sets[1]).expect("B alone");
    assert_eq!(*b.entries, *alone.entries);
    assert_eq!(*b.index, *alone.index);

    // No table left to fill: every one is declined, and the walk ends.
    g.set_adj_table_max_entries(10);
    let many = g.build_adj_tables_until(b'O', &sets, &|| false).expect("nothing stopped the walk");
    assert!(many.iter().all(Option::is_none));
}

#[test]
fn a_stop_ends_the_walk_for_every_table() {
    // More than one stop interval of rows.
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    let ns: Vec<u64> = (0..1_500).map(|_| g.create_node(&["N".to_string()], &none).expect("node")).collect();
    for i in 0..1_500usize {
        g.create_rel(ns[i], "A", ns[(i + 1) % 1_500], &none).expect("A");
        g.create_rel(ns[i], "B", ns[(i + 2) % 1_500], &none).expect("B");
    }
    g.shared_store().seal();
    let a = g.type_tokens_peek(&["A".to_string()]).expect("A")[0];
    let (many, counted) =
        engram_observe::with_counters(|| g.build_adj_tables_until(b'O', &[Some(vec![a]), None], &|| true));
    assert!(many.is_none(), "a stop inside the walk built a table");
    assert_eq!(counted.get("graph.adjacency table build ended by a stop").copied(), Some(1), "{counted:#?}");
    assert_eq!(counted.get("graph.adjacency tables built").copied(), None, "{counted:#?}");
}

#[test]
fn every_table_of_a_shared_walk_leaves_out_the_rows_of_a_node_past_the_bound() {
    let (g, ns, t) = estate();
    // The next node id is past the bound: a reservation of one id there, as
    // a graph that had minted that far would hold.
    g.id_reservations
        .borrow_mut()
        .insert("node".to_string(), (DEGREE_TABLE_MAX_ID + 2, DEGREE_TABLE_MAX_ID + 3));
    let far = g.create_node(&["N".to_string()], &BTreeMap::new()).expect("node");
    assert!(far > DEGREE_TABLE_MAX_ID, "the node's id {far} is within the bound");
    g.create_rel(far, "A", ns[3], &BTreeMap::new()).expect("an A from it");
    g.create_rel(far, "B", ns[4], &BTreeMap::new()).expect("a B from it");
    let sets = [Some(vec![t[0]]), Some(vec![t[1]]), None];
    let many = g.build_adj_tables_until(b'O', &sets, &|| false).expect("nothing stopped the walk");
    for ((set, table), size) in sets.iter().zip(&many).zip([120usize, 30, 190]) {
        let table = table.as_ref().unwrap_or_else(|| panic!("{set:?}: declined"));
        let alone = g.build_adj_table(b'O', set).unwrap_or_else(|| panic!("{set:?}: its own walk declined"));
        assert_eq!(table.entries.len(), size, "{set:?}: the rows of the node past the bound are in the table");
        assert_eq!(*table.entries, *alone.entries, "{set:?}: the entries");
        assert_eq!(*table.index, *alone.index, "{set:?}: the directory");
    }
}

/// EACH TABLE'S BUILD GUARD IS HELD FOR ITS OWN TURN ALONE. The turn at a
/// group of asks finds the first table current and walks the side for the
/// second. While it walks, the first table's guard is free: a reader that
/// finds that table stale meanwhile repairs it under its own guard, and
/// does not wait, unheard, on a walk that is building another's. The second
/// table's guard is held through its own walk, as a table's own turn held
/// it. Seen from the walk's own look at its stop, which is where a waiter
/// would be woken. (Found by the library session's reading of the first
/// cut, which took every guard of the group before it looked at any table.)
#[test]
fn a_table_the_turn_finds_current_is_not_guarded_through_the_walk_of_another() {
    // More than two stop intervals of rows on the side.
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    let ns: Vec<u64> = (0..1_500).map(|_| g.create_node(&["N".to_string()], &none).expect("node")).collect();
    for i in 0..1_500usize {
        g.create_rel(ns[i], "A", ns[(i + 1) % 1_500], &none).expect("A");
        g.create_rel(ns[i], "B", ns[(i + 2) % 1_500], &none).expect("B");
    }
    g.shared_store().seal();
    let token = |name: &str| g.type_tokens_peek(&[name.to_string()]).expect("a minted type")[0];
    let (key_a, key_b) = ((b'O', vec![token("A")]), (b'O', vec![token("B")]));
    // The table of A, built and current.
    assert_eq!(g.bring_adj_tables_current(std::slice::from_ref(&key_a), &|| false), (0, 1));

    let slot_a = slot_in(&g.adj_tables, &key_a, ADJ_TABLE_CACHE_MAX);
    let slot_b = slot_in(&g.adj_tables, &key_b, ADJ_TABLE_CACHE_MAX);
    let (looks, a_held, b_free) =
        (std::cell::Cell::new(0usize), std::cell::Cell::new(0usize), std::cell::Cell::new(0usize));
    let outcome = g.bring_adj_tables_current(&[key_a.clone(), key_b.clone()], &|| {
        looks.set(looks.get() + 1);
        if slot_a.try_enter_build().is_none() {
            a_held.set(a_held.get() + 1);
        }
        if slot_b.try_enter_build().is_some() {
            b_free.set(b_free.get() + 1);
        }
        false
    });
    assert_eq!(outcome, (0, 1), "A is current and B is built");
    assert!(looks.get() >= 2, "the walk looked at its stop {} time(s)", looks.get());
    assert_eq!(a_held.get(), 0, "the current table's build guard was held through the walk of another's");
    assert_eq!(b_free.get(), 0, "the table the walk builds was not guarded through its walk");
    // Both guards are free once the turn is over.
    assert!(slot_a.try_enter_build().is_some() && slot_b.try_enter_build().is_some());
}
