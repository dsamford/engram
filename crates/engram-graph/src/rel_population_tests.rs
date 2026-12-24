//! A relationship population read from its types' adjacency table is the
//! one the walk of the out side builds, element for element (ledger
//! L-2287); and past the tables' node-id bound no reader of every
//! relationship of a type takes a table.
//!
//! [`Graph::rel_members`] answers every relationship of named types as
//! three aligned lists: ids ascending, each one's type token, each one's
//! ends. It walked every key of the out side to gather them; it is now
//! built from the types' out-side adjacency table where
//! [`Graph::every_rel_table`] answers one. The two are compared here as
//! they are, not through a statement: on a graph whose nodes have
//! relationships of several of the asked types and self-loops of two of
//! them, for one type, two, two named the other way round, one named twice,
//! three, and every type; before a relationship of the type is made, and
//! after.
//!
//! In the crate because the second test has a node id minted past the bound,
//! by an id reservation placed there, which no statement can do.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_key::{Namespace, Realm};
use engram_store::Store;

use crate::{DEGREE_TABLE_MAX_ID, Graph, run_query};

const FROM_TABLE: &str = "graph.relationship population read from its types' adjacency table";
const WALKED: &str = "graph.relationship population adjacency rows walked";

/// Forty nodes. Each has an `A` to the next; every third a `B` to the node
/// five on; every fourth a `B` to itself; every fifth an `A` to itself;
/// every second a `C` to the node before it. So a node has relationships of
/// several types, and self-loops of two of them. The admission gate is open
/// at the first asking: the partition is small.
fn estate(ask: bool) -> (Graph, Vec<u64>) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let ns: Vec<u64> = (0..40i64)
        .map(|i| g.create_node(&["N".into()], &BTreeMap::from([("id".to_string(), Value::Int(i))])).expect("node"))
        .collect();
    let none = BTreeMap::new();
    for i in 0..40usize {
        g.create_rel(ns[i], "A", ns[(i + 1) % 40], &none).expect("A");
        if i % 3 == 0 {
            g.create_rel(ns[i], "B", ns[(i + 5) % 40], &none).expect("B");
        }
        if i % 4 == 0 {
            g.create_rel(ns[i], "B", ns[i], &none).expect("a B to itself");
        }
        if i % 5 == 0 {
            g.create_rel(ns[i], "A", ns[i], &none).expect("an A to itself");
        }
        if i % 2 == 0 {
            g.create_rel(ns[i], "C", ns[(i + 39) % 40], &none).expect("C");
        }
    }
    g.set_degree_table_after(0);
    g.set_rel_seed_table_ask(ask);
    (g, ns)
}

/// A population as it is: ids ascending, each one's type token, each one's
/// ends.
type Population = (Vec<u64>, Vec<u32>, Vec<(u64, u64)>);

/// The population of `types` and the counters of reading it.
fn population(g: &Graph, types: &[String]) -> (Population, BTreeMap<String, u64>) {
    let (pop, c) = engram_observe::with_counters(|| g.rel_members(types));
    let (ids, toks, ends) = pop.expect("no fault").expect("within the entry budget");
    (((*ids).clone(), (*toks).clone(), (*ends).clone()), c)
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

#[test]
fn a_population_from_its_table_is_the_walks_element_for_element() {
    let namings: [&[&str]; 7] = [&["A"], &["B"], &["A", "B"], &["B", "A"], &["A", "B", "A"], &["C", "B", "A"], &[]];
    // What each naming holds: 48 `A` (40 and 8 to themselves), 24 `B` (14
    // and 10 to themselves), 20 `C`.
    let sizes = [48usize, 24, 72, 72, 72, 92, 92];
    for (names, size) in namings.into_iter().zip(sizes) {
        let types: Vec<String> = names.iter().map(|s| (*s).to_string()).collect();
        let (subject, ns) = estate(true);
        let (main, _) = estate(false);

        let (from_table, c) = population(&subject, &types);
        assert_eq!(count(&c, FROM_TABLE), 1, "{names:?}: {c:#?}");
        assert_eq!(count(&c, WALKED), 0, "{names:?}: the out side was walked: {c:#?}");
        let (walked, c) = population(&main, &types);
        assert_eq!(count(&c, FROM_TABLE), 0, "{names:?}: {c:#?}");
        assert_eq!(count(&c, WALKED), 92, "{names:?}: the premise: main walks every key of the side: {c:#?}");
        assert_eq!(from_table, walked, "{names:?}");
        assert_eq!(walked.0.len(), size, "{names:?}");
        assert!(walked.0.windows(2).all(|w| w[0] < w[1]), "{names:?}: the ids ascend, each once");
        assert!(walked.2.iter().any(|(src, dst)| src == dst), "{names:?}: no relationship to itself among them");

        // A relationship of the first type named (an `A` where every type
        // is asked), made after the first reading: the next reading holds
        // it, on both arms, and the subject's is from the table again.
        let made_type = names.first().copied().unwrap_or("A");
        let mut made = Vec::new();
        for g in [&subject, &main] {
            made.push(g.create_rel(ns[7], made_type, ns[9], &BTreeMap::new()).expect("one more"));
        }
        assert_eq!(made[0], made[1], "{names:?}: the two arms mint alike");
        let (from_table, c) = population(&subject, &types);
        assert_eq!(count(&c, FROM_TABLE), 1, "{names:?}: after a change: {c:#?}");
        assert_eq!(count(&c, WALKED), 0, "{names:?}: after a change the out side was walked: {c:#?}");
        let (walked, c) = population(&main, &types);
        assert_eq!(count(&c, WALKED), 93, "{names:?}: the premise: main walks the side again: {c:#?}");
        assert_eq!(from_table, walked, "{names:?}: after a change");
        assert_eq!(walked.0.len(), size + 1, "{names:?}: after a change");
        let at = walked.0.binary_search(&made[0]).unwrap_or_else(|_| panic!("{names:?}: the one made is not held"));
        assert_eq!(walked.2[at], (ns[7], ns[9]), "{names:?}: its ends");
    }
}

/// PAST THE TABLES' NODE-ID BOUND NO READER OF EVERY RELATIONSHIP TAKES A
/// TABLE. A table's build leaves out the rows of a node whose id is past
/// `DEGREE_TABLE_MAX_ID`: a hop from that node knows and walks its rows; a
/// reader of every relationship of a type cannot know which sources its
/// table is short of. A node is minted past the bound here, from an id
/// reservation placed there, and given an `A`; the table of `A` built after
/// it is shown short of that source. Then, with the ask on and off alike: the
/// population holds the relationship and reads no table; the plain read
/// answers it and walks no table; and the question the hop of ledger L-2283
/// asks of the type answers no, so its planner keeps the plan it had.
///
/// FAILING FIRST, the seed: it took a table that was held with no look at
/// the bound, with the ask on or off, and walked it: the relationship from
/// the node past the bound was not answered.
#[test]
fn past_the_tables_node_bound_every_relationship_is_read_from_the_store() {
    const POPULATION_TOOK_NONE: &str =
        "graph.relationship population took no table: a node id is past the tables' bound";
    const SEED_TOOK_NONE: &str = "graph.rel-driven seed took no table: a node id is past the tables' bound";
    const NOT_HELD: &str = "graph.a type's relationships are not held as a table: a node id is past the tables' bound";
    const VIA_TABLE: &str = "graph.rel-driven seed walked the adjacency table";
    let a = vec!["A".to_string()];
    for ask in [true, false] {
        let (g, ns) = estate(ask);
        // The next node id is past the bound: a reservation of one id
        // there, as a graph that had minted that far would hold.
        g.id_reservations
            .borrow_mut()
            .insert("node".to_string(), (DEGREE_TABLE_MAX_ID + 2, DEGREE_TABLE_MAX_ID + 3));
        let far = g.create_node(&["N".into()], &BTreeMap::from([("id".to_string(), Value::Int(-1))])).expect("node");
        assert!(far > DEGREE_TABLE_MAX_ID, "the node's id {far} is within the bound");
        let made = g.create_rel(far, "A", ns[3], &BTreeMap::new()).expect("an A from it");

        // The table of the type, built now, is short of that source.
        let tokens = g.type_tokens_peek(&a);
        let epoch = g.adjacency_epoch(&tokens);
        let table = g.adj_table(b'O', &tokens, epoch).expect("the table of the type");
        assert!(!table.sources().contains(&far), "the premise: a table holds the rows of a node past its bound");
        assert_eq!(table.sources().len(), 40, "the premise: every other source has its row");

        let (pop, c) = population(&g, &a);
        assert_eq!(pop.0.len(), 49, "the ask {ask}: {} relationships of the type", pop.0.len());
        let at = pop.0.binary_search(&made).unwrap_or_else(|_| panic!("the ask {ask}: the one past the bound is not held"));
        assert_eq!(pop.2[at], (far, ns[3]), "the ask {ask}");
        assert_eq!(count(&c, FROM_TABLE), 0, "the ask {ask}: {c:#?}");
        assert_eq!(count(&c, WALKED), 93, "the ask {ask}: {c:#?}");
        assert_eq!(count(&c, POPULATION_TOOK_NONE), u64::from(ask), "the ask {ask}: {c:#?}");

        let q = parse_statement("MATCH (a)-[r:A]->(b) RETURN id(a), id(r), id(b)").expect("parse");
        let (rows, c) = engram_observe::with_counters(|| run_query(&g, &q, BTreeMap::new()));
        let rows = rows.expect("the plain read").rows;
        assert_eq!(rows.len(), 49, "the ask {ask}: the plain read answered {} of the 49", rows.len());
        let far_row = vec![Value::Int(far as i64), Value::Int(made as i64), Value::Int(ns[3] as i64)];
        assert!(rows.contains(&far_row), "the ask {ask}: the relationship from the node past the bound is not answered");
        assert_eq!(count(&c, VIA_TABLE), 0, "the ask {ask}: {c:#?}");
        assert!(count(&c, SEED_TOOK_NONE) >= 1, "the ask {ask}: {c:#?}");

        let (held, c) = engram_observe::with_counters(|| g.typed_rels_are_held(&a));
        assert!(!held, "the ask {ask}: the type's relationships are said to be held as a table");
        assert_eq!(count(&c, NOT_HELD), 1, "the ask {ask}: {c:#?}");
    }
}

/// THE FIRST LOOK AT THE NODE ID COUNTER IS NOT KEPT ACROSS A REFUSED READ
/// (remediation plan M26). A graph opened over a store it has minted no
/// node in learns whether a node id is past the tables' bound by one read
/// of the counter. A read the statement's key view refuses answers none:
/// the end reads as 1, and "none has", kept, would outlive the refusal and
/// hand every later reader of a type's relationships a table that is short.
/// The store here holds a node counter past the bound, written by another
/// graph's reservation. Asked under a view that refuses the read, the graph
/// answers "past" (no table) and keeps nothing; asked again once the view
/// is gone, it reads the counter and answers "past" from what it read.
///
/// FAILING FIRST: the refused read's 1 was kept, and both askings answered
/// that no node id is past the bound.
#[test]
fn the_first_look_at_the_node_counter_is_not_kept_across_a_refused_read() {
    let store = Store::new();
    let writer = Graph::new(store.clone(), Realm(1), Namespace(1));
    // One reservation that ends past the bound: the counter's row says so.
    writer.id_reservation.set(usize::try_from(DEGREE_TABLE_MAX_ID).expect("a 64-bit usize") + 10);
    writer.create_node(&["N".into()], &BTreeMap::new()).expect("a node");
    assert!(writer.a_node_id_is_past_the_tables_bound(), "the premise: the writer knows it from its mint");

    // A graph over the same store that has minted nothing.
    let opened = Graph::new(store, Realm(1), Namespace(1));
    // A statement's view of another realm: this graph's counter is not its
    // to read.
    let view = engram_store::KeyView::statement((Realm(2), Namespace(1)), &[]);
    let under =
        engram_store::with_key_view(std::sync::Arc::clone(&view), || opened.a_node_id_is_past_the_tables_bound());
    assert!(view.is_refused(), "the premise: the read of the counter was refused");
    assert!(under, "under a refused read the graph said no node id is past the bound");
    assert!(opened.a_node_id_is_past_the_tables_bound(), "the refused read's answer was kept");
}

/// A KEPT POPULATION'S THREE LISTS ARE SHARED BY EVERY READING (ledger
/// L-2291). The type tokens were a plain list: four bytes a relationship
/// copied for each statement that read the population, and every kept
/// population's copied whenever another was kept beside it.
#[test]
fn a_reading_of_a_kept_population_copies_none_of_its_lists() {
    use std::sync::Arc;
    let (g, _) = estate(true);
    let a = vec!["A".to_string()];
    let read = |types: &[String]| g.rel_members(types).expect("no fault").expect("within the entry budget");
    let first = read(&a);
    assert_eq!(first.1.len(), 48, "the population of A");
    let second = read(&a);
    assert!(
        Arc::ptr_eq(&first.0, &second.0) && Arc::ptr_eq(&first.1, &second.1) && Arc::ptr_eq(&first.2, &second.2),
        "a second reading holds lists of its own"
    );
    let held = g.rel_members_held(&a).expect("held current");
    assert!(Arc::ptr_eq(&first.1, &held.1), "the held reading copied the tokens");
    // Another population kept beside it copies nothing of this one.
    let other = read(&["B".to_string()]);
    assert_eq!(other.1.len(), 24, "the population of B");
    let again = read(&a);
    assert!(
        Arc::ptr_eq(&first.0, &again.0) && Arc::ptr_eq(&first.1, &again.1) && Arc::ptr_eq(&first.2, &again.2),
        "keeping another population copied this one's lists"
    );
}
