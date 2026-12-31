//! THE PAGE OF ONE OWNER'S NODES THAT HAVE A TIME, greatest first, read in a composite's order
//! over `(owner, time)`: the composite holds strings alone, and a time that is a boolean, a
//! duration or a list is not null and comes before every string. The node that holds one is on
//! the page, whether it held it when the index was built or was given it since.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const CLAIMED: &str = "interp.recogniser claimed: a page in its index's order";
const PAGE: &str = "MATCH (n:Item) WHERE n.owner = 'a' AND n.time IS NOT NULL RETURN n.k AS k ORDER BY n.time DESC LIMIT 5";

/// The number of the item given another kind of time.
const ODD: i64 = 77;
/// The items, and the number of the latest: a label of fewer than 512 nodes is read whole by
/// any seek, and no index of it is made.
const ITEMS: i64 = 2_000;

fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{q}`: {e}")).rows
}

/// The page's first item, and whether the page was read in the index's order.
fn first_of_the_page(g: &Graph, by_the_index: bool) -> (Value, bool) {
    g.set_index_order_page(by_the_index);
    let (rows, c) = engram_observe::with_counters(|| run(g, PAGE));
    assert_eq!(rows.len(), 5, "{rows:?}");
    (rows[0][0].clone(), c.get(CLAIMED).copied().unwrap_or(0) > 0)
}

#[test]
fn the_node_with_a_time_of_another_kind_is_on_the_page() {
    let mut wrong = Vec::new();
    // The last two are under no key of any index.
    for value in ["true", "duration('P1D')", "['z']", "5", "[0.0 / 0.0]", "range(1, 300)"] {
        for since in [false, true] {
            let g = Graph::new(Store::new(), Realm(1), Namespace(1));
            run(&g, "CREATE INDEX item_page FOR (n:Item) ON (n.owner, n.time)");
            run(&g, &format!("UNWIND range(1, {ITEMS}) AS i CREATE (:Item {{k: i, owner: 'a', time: '2026-01-01T' + toString(10000 + i)}})"));
            let give = format!("MATCH (n:Item {{k: {ODD}}}) SET n.time = {value}");
            let build = || {
                for _ in 0..2 {
                    run(&g, "MATCH (n:Item {owner: 'none', time: 'none'}) RETURN n.k AS k");
                }
            };
            if since {
                build();
                assert_eq!(first_of_the_page(&g, true), (Value::Int(ITEMS), true), "the premise: strings alone, and the page by the index");
                run(&g, &give);
            } else {
                run(&g, &give);
                build();
            }
            // The answer is judged, and not the road it came by.
            let (is, _) = first_of_the_page(&g, false);
            let (page, _) = first_of_the_page(&g, true);
            if page != is {
                wrong.push((value, since));
            }
        }
    }
    assert!(wrong.is_empty(), "the page lacks a node ORDER BY puts first (its value, whether given after the build): {wrong:?}");
}

/// THE SAME BY AN INDEX OVER THE TIME ALONE, held as the value is given and carried over the write. A list
/// that holds a NaN and a long one are under no key, and nothing but the count its property's log tells it
/// says that one is there: a composite reads the record of each node written, and counts by itself.
#[test]
fn an_index_over_one_property_is_told_of_a_value_under_no_key() {
    let mut wrong = Vec::new();
    for value in ["true", "['z']", "[0.0 / 0.0]", "range(1, 300)"] {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        run(&g, "CREATE INDEX item_time FOR (n:Item) ON (n.time)");
        run(&g, &format!("UNWIND range(1, {ITEMS}) AS i CREATE (:Item {{k: i, time: 't' + toString(10000 + i)}})"));
        for _ in 0..2 {
            run(&g, "MATCH (n:Item {time: 'none'}) RETURN n.k AS k");
        }
        let page = |way: &str, by_the_index: bool| {
            let src = format!("MATCH (n:Item) WHERE n.time IS NOT NULL RETURN n.k AS k ORDER BY n.time{way} LIMIT 5");
            g.set_index_order_page(by_the_index);
            let (rows, c) = engram_observe::with_counters(|| run(&g, &src));
            (rows, c.contains_key(CLAIMED), c.contains_key("graph.range index builds"))
        };
        assert!(page(" DESC", true).1 && page("", true).1, "the premise: strings alone, and the page by the index");
        run(&g, &format!("MATCH (n:Item {{k: {ODD}}}) SET n.time = {value}"));
        for way in [" DESC", ""] {
            let (rows, by_the_index, built) = page(way, true);
            assert!(!built, "the premise: the index was carried over the write: {value}");
            let (is, _, _) = page(way, false);
            assert_eq!(is[0][0], Value::Int(if way.is_empty() { 1 } else { ODD }), "the premise: such a value is behind every string");
            assert!(by_the_index || !way.is_empty(), "the premise: from the end where it is not, the page is by the index: {value}");
            if rows != is {
                wrong.push((value, way));
            }
        }
    }
    assert!(wrong.is_empty(), "a page by one property lacks a node ORDER BY puts first (its value, and the way): {wrong:?}");
}

/// ONE NODE WHOSE SECOND KEY IS NO STRING among an owner's two thousand: a number, none, or a list,
/// given after the build or before it. The page is the sort's at both ends, greatest first and least
/// first, and as far as that node.
#[test]
fn a_page_beside_one_node_of_another_kind_is_the_sorts_at_both_ends() {
    for give in ["SET n.time = 5", "REMOVE n.time", "SET n.time = ['z']", "SET n.time = [0.0 / 0.0]"] {
        for since in [false, true] {
            let g = Graph::new(Store::new(), Realm(1), Namespace(1));
            run(&g, "CREATE INDEX item_page FOR (n:Item) ON (n.owner, n.time)");
            run(&g, "UNWIND range(1, 2000) AS i CREATE (:Item {k: i, owner: 'a', time: 't' + toString(10000 + i * 7919 % 700)})");
            let build = || (0..2).for_each(|_| drop(run(&g, "MATCH (n:Item {owner: 'none', time: 'none'}) RETURN n.k AS k")));
            if since {
                build();
            }
            run(&g, &format!("MATCH (n:Item {{k: 77}}) {give}"));
            build();
            for way in ["", " DESC"] {
                for page in ["LIMIT 1", "LIMIT 30", "SKIP 1970 LIMIT 29", "SKIP 1970 LIMIT 30"] {
                    let src = format!("MATCH (n:Item {{owner: 'a'}}) RETURN n.k AS k ORDER BY n.time{way} {page}");
                    g.set_index_order_page(false);
                    let is = run(&g, &src);
                    g.set_index_order_page(true);
                    assert_eq!(run(&g, &src), is, "`{give}`, after the build {since}: the page is not what ORDER BY gives: `{src}`");
                }
            }
        }
    }
}

/// WHERE ORDER BY HAS TWO KEYS the second is looked through for one of another kind, and no further
/// than its bound: at one more the page is the sort's, and the same.
#[test]
fn a_page_by_two_keys_gives_up_past_what_is_looked_through() {
    const LOOKED_THROUGH: i64 = 65_536;
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE INDEX item_page FOR (n:Item) ON (n.owner, n.time, n.kind)");
    let make = "CREATE (:Item {k: i, owner: 'a', time: 't' + toString(i * 7919 % 9000), kind: 'x' + toString(i % 5)})";
    run(&g, &format!("UNWIND range(1, {LOOKED_THROUGH}) AS i {make}"));
    for _ in 0..2 {
        run(&g, "MATCH (n:Item {owner: 'none', time: 'none', kind: 'none'}) RETURN n.k AS k");
    }
    let src = "MATCH (n:Item {owner: 'a'}) RETURN n.k AS k ORDER BY n.time DESC, n.kind DESC LIMIT 20";
    let by_the_index = || {
        g.set_index_order_page(false);
        let is = run(&g, src);
        g.set_index_order_page(true);
        let (rows, c) = engram_observe::with_counters(|| run(&g, src));
        assert_eq!(rows, is, "the page is not what ORDER BY gives");
        c.get(CLAIMED).copied().unwrap_or(0) > 0
    };
    assert!(by_the_index(), "the premise: as many as are looked through, and the page by the index");
    run(&g, &format!("WITH {LOOKED_THROUGH} + 1 AS i {make}"));
    assert!(!by_the_index(), "one more than is looked through, and the page by the index");
}
