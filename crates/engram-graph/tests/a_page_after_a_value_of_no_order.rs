//! A PAGE READ IN AN INDEX'S ORDER AFTER A NODE WAS GIVEN A VALUE THE INDEX HAS IN NO ORDER, or under no
//! key at all: the index was built of strings alone, stands in memory, and is carried over the write.
//! The node is on the page where ORDER BY has it, least first and greatest first. Each page is held to
//! what was written, and so is the same statement answered without an index.
//!
//! Most such values are under a key, a digest: the index holds the node, and so tells of it. A list that
//! holds a NaN and one of more than 256 elements are under none, and an index that has left one out has
//! nothing but its count of them to say so. An index over ONE property is carried from its property's
//! log, whose count is all there is. A composite reads the record of each node written, and counts by
//! itself; derived anew it has the count of its parts.
//!
//! What each page came by is printed, and every one before the first that is wrong fails.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const CLAIMED: &str = "interp.recogniser claimed: a page in its index's order";
const BUILT: &str = "graph.range index builds";
const BY_KEY: &str = "graph.range index nodes carried by key";
const BY_BODY: &str = "graph.range index nodes carried by body";
const DERIVED: &str = "graph.composite index derived";
const CARRIED: &str = "graph.composite index carried its own label's written nodes";

/// A label of fewer than 512 nodes is read whole by any seek, and no index of it is made.
const ITEMS: i64 = 2_000;
const ODD: i64 = 77;
const NEW: i64 = 9_000;

const SINGLE: &str = "CREATE INDEX item_time FOR (n:Item) ON (n.time)";
const OWNER: &str = "CREATE INDEX item_owner FOR (n:Item) ON (n.owner)";
const PAIR: &str = "CREATE INDEX item_page FOR (n:Item) ON (n.owner, n.time)";

/// Where a value stands beside the strings, least first.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Side {
    Before,
    After,
}

/// The values, where each stands, and whether an index has no key for it.
const VALUES: [(&str, Side, bool); 11] = [
    ("true", Side::After, false),
    ("duration('P1D')", Side::After, false),
    ("['z']", Side::After, false),
    ("point({x: 1.0, y: 2.0})", Side::After, false),
    ("date('2026-01-01')", Side::After, false),
    ("datetime('2026-01-01T00:00:00Z')", Side::After, false),
    ("localtime('10:00:00')", Side::After, false),
    ("5", Side::Before, false),
    ("0.0 / 0.0", Side::Before, false),
    ("[0.0 / 0.0]", Side::After, true),
    ("range(1, 300)", Side::After, true),
];

fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{q}`: {e}")).rows
}

/// The items whose time is a string, in its order, and the one whose time is not, with its place.
#[derive(Clone)]
struct Written {
    strings: Vec<i64>,
    odd: Option<(i64, Side)>,
}

impl Written {
    fn strings_alone() -> Written {
        Written { strings: (1..=ITEMS).collect(), odd: None }
    }

    fn with(&self, k: i64, side: Side) -> Written {
        Written { strings: self.strings.iter().copied().filter(|s| *s != k).collect(), odd: Some((k, side)) }
    }

    fn page(&self, desc: bool) -> Vec<i64> {
        let mut all = self.strings.clone();
        match self.odd {
            Some((k, Side::Before)) => all.insert(0, k),
            Some((k, Side::After)) => all.push(k),
            None => {}
        }
        if desc {
            all.reverse();
        }
        all.truncate(5);
        all
    }
}

/// Strings alone, `declared` over them.
fn strings(g: &Graph, declared: &[&str]) {
    for d in declared {
        run(g, d);
    }
    run(g, &format!("UNWIND range(1, {ITEMS}) AS i CREATE (:Item {{k: i, owner: 'a', time: 't' + toString(10000 + i)}})"));
}

/// Have the indexes made that a seek of `by` makes.
fn sought(g: &Graph, by: &str) {
    for _ in 0..2 {
        assert!(run(g, &format!("MATCH (n:Item {{{by}}}) RETURN n.k AS k")).is_empty());
    }
}

const BY_TIME: &str = "time: 'none'";
const BY_OWNER: &str = "owner: 'none'";
const BY_BOTH: &str = "owner: 'none', time: 'none'";

/// What the pages of one look came to.
#[derive(Default, Debug, PartialEq)]
struct Came {
    by_the_index: usize,
    built: u64,
}

/// The pages over all of the label, or of the owner's, both ways, on `g`, each held to `is`.
fn pages(g: &Graph, of_owner: bool, is: &Written, when: &str, wrong: &mut Vec<String>) -> Came {
    let mut came = Came::default();
    let wheres = if of_owner {
        ["WHERE n.owner = 'a' AND n.time IS NOT NULL", "WHERE n.owner = 'a'"]
    } else {
        ["WHERE n.time IS NOT NULL", ""]
    };
    for where_ in wheres {
        for desc in [true, false] {
            let src = format!("MATCH (n:Item) {where_} RETURN n.k AS k ORDER BY n.time{} LIMIT 5", if desc { " DESC" } else { "" });
            let want = is.page(desc);
            for by_an_index in [true, false] {
                g.set_index_order_page(by_an_index);
                let (rows, c) = engram_observe::with_counters(|| run(g, &src));
                let n = |k: &str| c.get(k).copied().unwrap_or(0);
                let got: Vec<i64> = rows.iter().map(|r| if let Value::Int(k) = &r[0] { *k } else { panic!("{r:?}") }).collect();
                println!(
                    "  {} by the index {}; built {}, carried by key {} by body {}; composite derived {} carried {}: {got:?}: `{src}`, {when}",
                    if got == want { "right" } else { "WRONG" },
                    n(CLAIMED),
                    n(BUILT),
                    n(BY_KEY),
                    n(BY_BODY),
                    n(DERIVED),
                    n(CARRIED)
                );
                if got != want {
                    let way = if by_an_index { "an index allowed" } else { "without an index" };
                    wrong.push(format!("{when}, {way}, by the index {}: `{src}` gives {got:?}, and not {want:?}", n(CLAIMED)));
                }
                came.by_the_index += usize::from(n(CLAIMED) > 0);
                came.built += n(BUILT);
            }
            g.set_index_order_page(true);
        }
    }
    came
}

fn left_out(g: &Graph, when: &str) -> u64 {
    let n = g.range_index_values_left_out_for_test("time", Some("Item")).expect("the index over time");
    println!("  the index over time says it left out {n}, {when}");
    n
}

fn none_is(wrong: &[String]) {
    assert!(wrong.is_empty(), "the page lacks a node ORDER BY puts first, {} times:\n{}", wrong.len(), wrong.join("\n"));
}

/// Each way a node of the label comes to hold a value: what is run before the index is made, the write,
/// and which node has it.
fn ways(value: &str) -> [(&'static str, Option<String>, String, i64); 5] {
    [
        ("SET", None, format!("MATCH (n:Item {{k: {ODD}}}) SET n.time = {value}"), ODD),
        ("SET +=", None, format!("MATCH (n:Item {{k: {ODD}}}) SET n += {{time: {value}}}"), ODD),
        ("SET =", None, format!("MATCH (n:Item {{k: {ODD}}}) SET n = {{k: {ODD}, owner: 'a', time: {value}}}"), ODD),
        ("CREATE", None, format!("CREATE (:Item {{k: {NEW}, owner: 'a', time: {value}}})"), NEW),
        (
            "SET a label",
            Some(format!("CREATE (:Other {{k: {NEW}, owner: 'a', time: {value}}})")),
            format!("MATCH (n:Other {{k: {NEW}}}) SET n:Item"),
            NEW,
        ),
    ]
}

/// AN INDEX OVER ONE PROPERTY, CARRIED over the write: nothing but what the property's log says of the value
/// tells it of one under no key.
#[test]
fn a_page_by_one_property_whose_index_was_carried_has_the_node() {
    let mut wrong = Vec::new();
    for (value, side, no_key) in VALUES {
        for (way, first, write, k) in ways(value) {
            let g = Graph::new(Store::new(), Realm(1), Namespace(1));
            strings(&g, &[SINGLE]);
            if let Some(first) = &first {
                run(&g, first);
            }
            sought(&g, BY_TIME);
            let before = Written::strings_alone();
            println!("-- {value}, by {way}");
            let came = pages(&g, false, &before, "strings alone", &mut wrong);
            assert_eq!(came, Came { by_the_index: 4, built: 0 }, "the premise: strings alone, and each page by the index");
            assert_eq!(left_out(&g, "before"), 0, "the premise: none left out");
            run(&g, &write);
            let when = format!("{value} by {way}, after the build");
            let came = pages(&g, false, &before.with(k, side), &when, &mut wrong);
            assert_eq!(came.built, 0, "the premise: the index was carried and not built again: {when}");
            assert!(came.by_the_index > 0, "the premise: no page came by the index after the write: {when}");
            let n = left_out(&g, &when);
            if (n > 0) != no_key {
                wrong.push(format!("{when}: the index says it left out {n}"));
            }
        }
    }
    none_is(&wrong);
}

/// A COMPOSITE held as the value is written, which is carried; and one derived after from parts that were.
#[test]
fn a_page_by_two_properties_has_the_node_whether_the_index_was_carried_or_derived() {
    let mut wrong = Vec::new();
    for (value, side, _) in VALUES {
        for is_derived in [false, true] {
            let g = Graph::new(Store::new(), Realm(1), Namespace(1));
            strings(&g, if is_derived { &[SINGLE, OWNER] } else { &[PAIR] });
            let before = Written::strings_alone();
            println!("-- {value}, the composite {}", if is_derived { "derived after" } else { "carried" });
            if is_derived {
                sought(&g, BY_TIME);
                sought(&g, BY_OWNER);
            } else {
                sought(&g, BY_BOTH);
                let came = pages(&g, true, &before, "strings alone", &mut wrong);
                assert_eq!(came, Came { by_the_index: 4, built: 0 }, "the premise: strings alone, and each page by the index");
            }
            run(&g, &format!("MATCH (n:Item {{k: {ODD}}}) SET n.time = {value}"));
            if is_derived {
                // Carried over the write before it is a part of anything.
                sought(&g, BY_TIME);
                let ((), c) = engram_observe::with_counters(|| {
                    run(&g, PAIR);
                    sought(&g, BY_BOTH);
                });
                println!("  composite derived {}, parts built {}", c.get(DERIVED).unwrap_or(&0), c.get(BUILT).unwrap_or(&0));
                assert!(c.contains_key(DERIVED) && !c.contains_key(BUILT), "the premise: derived, of parts that were carried: {c:?}");
            }
            let when = format!("{value} after the build, the composite {}", if is_derived { "derived after" } else { "carried" });
            let came = pages(&g, true, &before.with(ODD, side), &when, &mut wrong);
            println!("  {came:?}");
            assert!(came.by_the_index > 0, "the premise: no page came by the index after the write: {when}");
            left_out(&g, &when);
        }
    }
    none_is(&wrong);
}

/// IN THE TRANSACTION THAT WROTE IT, beside it, on the view of one that began before, and on the view of one
/// that began after.
#[test]
fn a_transaction_has_the_node_on_its_page_where_it_is_there() {
    let mut wrong = Vec::new();
    for (value, side, _) in VALUES {
        let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
        strings(&g, &[SINGLE]);
        sought(&g, BY_TIME);
        let before = Written::strings_alone();
        let after = before.with(ODD, side);
        println!("-- {value}, in transactions");
        let (early, early_at) = g.open_txn_at();
        let (txn, ()) = g.with_txn(g.open_txn(), || {
            run(&g, &format!("MATCH (n:Item {{k: {ODD}}}) SET n.time = {value}"));
            pages(&g, false, &after, &format!("{value}, in the transaction that wrote it"), &mut wrong);
        });
        pages(&g, false, &before, &format!("{value}, beside the transaction that wrote it"), &mut wrong);
        g.commit_owned(txn).expect("committed");
        pages(&g, false, &after, &format!("{value}, committed"), &mut wrong);
        let (late, late_at) = g.open_txn_at();
        // Something since, so that each of the two reads its view.
        run(&g, "CREATE (:Item {k: 1, owner: 'b', time: 't00000'})");
        for (txn, at, is, which) in [(early, early_at, &before, "before"), (late, late_at, &after, "after")] {
            let (view, hold) = g.view_at_snapshot(&at).expect("a view");
            let when = format!("{value}, on the view of one that began {which}");
            let (txn, ()) = g.with_txn(txn, || {
                let _came = pages(&view, false, is, &when, &mut wrong);
            });
            g.rollback_owned(txn);
            drop((view, hold));
        }
    }
    none_is(&wrong);
}

/// A folder that goes with the test.
struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// AFTER A RESTART that takes the index from its file: the value written before the file was, with the index
/// carried over it, and after.
#[test]
fn a_page_after_a_restart_has_the_node() {
    let mut wrong = Vec::new();
    for (i, (value, side, _)) in VALUES.into_iter().enumerate() {
        for in_the_file in [true, false] {
            let at = std::env::temp_dir().join(format!("engram-page-no-order-{}-{i}-{in_the_file}", std::process::id()));
            let _ = std::fs::remove_dir_all(&at);
            std::fs::create_dir_all(&at).expect("a folder");
            let folder = Folder(at);
            let dir = folder.0.as_path();
            let open = || Store::open_paged_dir_with_wal(dir, 1 << 20, &dir.join("engram.wal")).expect("opened");
            let write = format!("MATCH (n:Item {{k: {ODD}}}) SET n.time = {value}");
            {
                let (store, cache) = open();
                let g = Graph::new(store.clone(), Realm(1), Namespace(1));
                strings(&g, &[SINGLE]);
                sought(&g, BY_TIME);
                if in_the_file {
                    run(&g, &write);
                    sought(&g, BY_TIME);
                }
                store.seal();
                let (_, upto) = store.spill_sealed_into_reporting(dir, &cache).expect("spilled");
                if let Some(upto) = upto {
                    store.checkpoint_wal(upto).expect("a checkpoint");
                }
                assert!(g.persist_indexes_behind(dir).expect("persisted") > 0, "the premise: the index has a file");
                if !in_the_file {
                    run(&g, &write);
                }
            }
            let (store, _cache) = open();
            let g = Graph::new(store, Realm(1), Namespace(1));
            let ((), c) = engram_observe::with_counters(|| sought(&g, BY_TIME));
            println!("-- {value}, after a restart, {} the file; index built {}", if in_the_file { "in" } else { "after" }, c.get(BUILT).unwrap_or(&0));
            // One written after the file may have the index made again: the page is right by either.
            assert!(!in_the_file || !c.contains_key(BUILT), "the premise: the index was taken from its file");
            let when = format!("{value}, after a restart, written {} the index's file", if in_the_file { "before" } else { "after" });
            let came = pages(&g, false, &Written::strings_alone().with(ODD, side), &when, &mut wrong);
            println!("  {came:?}");
            left_out(&g, &when);
        }
    }
    none_is(&wrong);
}
