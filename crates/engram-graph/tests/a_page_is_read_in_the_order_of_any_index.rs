//! `ORDER BY` WITH A LIMIT, READ IN AN INDEX'S ORDER, is the page the sort gives, node by node and
//! ties by their ids: over one property and over two or three, of a whole label and of the nodes an
//! equality names, least first and greatest first, for every kind of value and for several kinds
//! beside each other, for whole numbers among fractions, and beside nodes that lack the property.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{AccessScope, Graph, run_stmt, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Vec<Vec<Value>>;

const CLAIMED: &str = "interp.recogniser claimed: a page in its index's order";
const READ: &str = "interp.records read for a page in its index's order";

fn run(g: &Graph, src: &str) -> Rows {
    let s = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

/// What the `i`th of the things holds, by a name for the lot, and whether there is an order the
/// index has for all of it: over one property, and over several.
const LOTS: [(&str, &str, bool, bool); 11] = [
    ("whole numbers", "i * 7919 % 600 - 300", true, true),
    ("fractions", "toFloat(i * 7919 % 600) / 4 - 50", true, true),
    ("fractions, the two zeroes", "CASE i % 4 WHEN 0 THEN -0.0 WHEN 1 THEN 0.0 ELSE toFloat(i % 50) - 25.5 END", true, true),
    (
        "numbers of both sorts, at the ends of a double's reach",
        "[0, -0.0, 0.0, 1, 1.0, 1.5, 9007199254740992, 9007199254740993, 9007199254740992.0, 9223372036854775807, 9.223372036854775807e18, -3, -2.5, 1e300, -1e300][i % 15]",
        false,
        true,
    ),
    ("texts", "'t' + toString(i * 7919 % 600)", true, true),
    ("dates", "date('2026-01-01') + duration({days: i * 7919 % 600})", true, true),
    ("datetimes", "datetime('2026-01-01T00:00:00Z') + duration({minutes: i * 7919 % 600})", true, true),
    ("local times", "localtime('00:00') + duration({seconds: i * 7919 % 600})", true, true),
    ("dates, and some with none", "CASE i % 4 WHEN 0 THEN null ELSE date('2026-01-01') + duration({days: i * 7919 % 600}) END", false, true),
    ("numbers, texts, dates, times and none", "[i % 40, 'x' + toString(i % 40), date('2026-01-01'), time('09:30:00Z'), null][i % 5]", false, true),
    (
        "every kind, and what has no order",
        "[i % 40, 'x' + toString(i % 40), i % 2 = 0, date('2026-01-01'), [i % 7], duration({days: i % 9}), point({x: i % 5, y: 0}), null, 0.0 / 0.0, range(1, 300)][i % 10]",
        false,
        false,
    ),
];

const THINGS: usize = 3_000;

/// The things under `declare`d indexes, each held; `v` as `holds` says, `g` one of two owners and
/// `w` a number.
fn things(declare: &[&str], holds: &str) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for d in declare {
        run(&g, d);
    }
    run(&g, &format!("UNWIND range(1, {THINGS}) AS i CREATE (:Thing {{k: i, v: {holds}, g: CASE i % 3 WHEN 0 THEN 'b' ELSE 'a' END, w: i % 11}})"));
    for _ in 0..2 {
        for seek in ["{v: 'none'}", "{g: 'none', v: 'none'}", "{g: 'none', v: 'none', w: 'none'}"] {
            run(&g, &format!("MATCH (t:Thing {seek}) RETURN t.k"));
        }
    }
    g
}

/// `src` by the index, held to the sort; whether it was read in the index's order, and how many
/// records for it.
fn asked(g: &Graph, src: &str, when: &str) -> (bool, u64) {
    g.set_index_order_page(false);
    let is = run(g, src);
    g.set_index_order_page(true);
    let (got, c) = engram_observe::with_counters(|| run(g, src));
    assert_eq!(got, is, "{when}: the page is not what ORDER BY gives: `{src}`");
    let n = |k: &str| c.get(k).copied().unwrap_or(0);
    (n(CLAIMED) > 0, n(READ))
}

const PAGES: [&str; 4] = ["LIMIT 7", "SKIP 333 LIMIT 30", "LIMIT 900", "SKIP 1500 LIMIT 700"];

#[test]
fn a_page_of_every_kind_is_the_sorts() {
    for (lot, holds, in_one, in_several) in LOTS {
        for (declare, wheres, whole) in [
            (&["CREATE INDEX t FOR (t:Thing) ON (t.v)"][..], &["", "t.v IS NOT NULL", "t.v >= 10", "t.v < 'x3'", "t.v > date('2026-03-01')", "t.k % 2 = 0"][..], in_one),
            (
                &["CREATE INDEX t FOR (t:Thing) ON (t.g, t.v)"][..],
                &["t.g = 'a'", "t.g = 'a' AND t.v IS NOT NULL", "t.g = 'b' AND t.v <= 2.5", "t.g = 'b' AND t.v <> 5"][..],
                in_several,
            ),
            (&["CREATE INDEX t FOR (t:Thing) ON (t.g, t.v, t.w)"][..], &["t.g = 'a'"][..], in_several),
        ] {
            let g = things(declare, holds);
            for where_ in wheres {
                let mut taken = 0;
                for way in ["", " DESC"] {
                    for page in PAGES {
                        let filter = if where_.is_empty() { String::new() } else { format!("WHERE {where_}") };
                        // By the third key too, where there is an index of three.
                        let both = declare[0].contains("t.w").then(|| format!("t.v{way}, t.w{way}"));
                        for order in std::iter::once(format!("t.v{way}")).chain(both) {
                            let src = format!("MATCH (t:Thing) {filter} RETURN t.k AS k ORDER BY {order} {page}");
                            let (by_the_index, _) = asked(&g, &src, &format!("{lot}, {declare:?}"));
                            taken += u64::from(by_the_index);
                        }
                    }
                }
                let plain = where_.is_empty() || *where_ == "t.g = 'a'";
                assert!(!plain || !whole || taken >= 6, "{lot}, {declare:?}, `{where_}`: {taken} pages were read in the index's order");
            }
        }
    }
}

/// AN INDEX OVER EVERY LABEL'S NODES holds as many as the label has, and others among them: that none of
/// the label lacks the property is not to be told by it.
#[test]
fn an_index_over_every_labels_nodes_tells_nothing_of_one_label() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_label_scoped_indexes(false);
    run(&g, "CREATE INDEX t FOR (t:Thing) ON (t.v)");
    run(&g, "UNWIND range(1, 2000) AS i CREATE (:Thing {k: i, v: CASE WHEN i % 10 = 0 THEN null ELSE i END})");
    run(&g, "UNWIND range(1, 200) AS i CREATE (:Other {k: i, v: i})");
    run(&g, "MATCH (t:Thing {v: 'none'}) RETURN t.k");
    for way in ["", " DESC"] {
        asked(&g, &format!("MATCH (t:Thing) RETURN t.k AS k ORDER BY t.v{way} LIMIT 7"), "over every label's");
    }
}

/// NO MORE IS READ THAN IS SHOWN, whichever end the page begins at, of a label and of an owner; and
/// none by the index where nodes lack the property and come first, but the least, which come before.
#[test]
fn a_page_reads_its_rows_and_no_more() {
    let g = things(&["CREATE INDEX t FOR (t:Thing) ON (t.v)", "CREATE INDEX u FOR (t:Thing) ON (t.g, t.v)"], LOTS[5].1);
    for src in [
        "MATCH (t:Thing) RETURN t.k AS k ORDER BY t.v LIMIT 12",
        "MATCH (t:Thing) RETURN t.k AS k ORDER BY t.v DESC LIMIT 12",
        "MATCH (t:Thing) RETURN t.v AS v ORDER BY v DESC SKIP 2 LIMIT 10",
        "MATCH (t:Thing {g: 'a'}) RETURN t.k AS k ORDER BY t.v LIMIT 12",
        "MATCH (t:Thing {g: 'a'}) RETURN t.k AS k ORDER BY t.v DESC LIMIT 12",
        "MATCH (t:Thing) WHERE t.v > date('2026-05-01') RETURN t.k AS k ORDER BY t.v LIMIT 12",
        "MATCH (t:Thing) RETURN t.k AS k ORDER BY t.g, t.v LIMIT 12",
        "MATCH (t:Thing) RETURN t.k AS k ORDER BY t.g DESC, t.v DESC LIMIT 12",
    ] {
        assert_eq!(asked(&g, src, "dates"), (true, 12), "`{src}`");
    }
    // Both ways at once, no LIMIT, and an equality on a key no index orders by.
    for src in [
        "MATCH (t:Thing {g: 'a'}) RETURN t.k AS k ORDER BY t.v, t.w DESC LIMIT 12",
        "MATCH (t:Thing) RETURN t.k AS k ORDER BY t.v",
        "MATCH (t:Thing {w: 3}) RETURN t.k AS k ORDER BY t.v LIMIT 12",
    ] {
        assert!(!asked(&g, src, "dates").0, "`{src}`");
    }
    let g = things(&["CREATE INDEX t FOR (t:Thing) ON (t.v)"], LOTS[8].1);
    let page = |more: &str, way: &str| asked(&g, &format!("MATCH (t:Thing) {more} RETURN t.k AS k ORDER BY t.v{way} LIMIT 12"), "dates and none");
    assert_eq!(page("", ""), (true, 12), "the nodes with none come after the page");
    assert_eq!(page("", " DESC"), (false, 0), "the nodes with none come first, and are in no index of one property");
    assert_eq!(page("WHERE t.v IS NOT NULL", " DESC"), (true, 12));
    // Written since, and seen: a node comes first, one goes, one has none now.
    for w in [
        "CREATE (:Thing {k: 9000, g: 'a', v: date('2020-01-01')})",
        "MATCH (t:Thing {k: 9000}) SET t.v = date('2040-01-01')",
        "MATCH (t:Thing {k: 9000}) REMOVE t.v",
        "MATCH (t:Thing {k: 9000}) DELETE t",
    ] {
        run(&g, w);
        for way in ["", " DESC"] {
            page("", way);
            page("WHERE t.v IS NOT NULL", way);
        }
    }
}

/// A BOUND BY A NUMBER OF THE OTHER SORT begins where it stands, and not at the index's end: fractions
/// from a whole number, and whole numbers from a fraction equal to one.
#[test]
fn a_bound_by_the_other_sort_of_number_is_where_the_page_begins() {
    for (holds, at) in [(LOTS[1].1, "40"), (LOTS[0].1, "40.0")] {
        let g = things(&["CREATE INDEX t FOR (t:Thing) ON (t.v)"], holds);
        for (op, way) in [(">", ""), (">=", ""), ("<", " DESC"), ("<=", " DESC"), (">", " DESC"), ("<", "")] {
            let src = format!("MATCH (t:Thing) WHERE t.v {op} {at} RETURN t.k AS k ORDER BY t.v{way} LIMIT 12");
            assert_eq!(asked(&g, &src, "numbers"), (true, 12), "`{src}`");
        }
    }
}

/// A BEGINNING OF THE TEXTS is where the page begins and ends, over one property and over several, from
/// either end: no text before it is read, and none after it is on the page, one with a zero byte neither.
#[test]
fn a_page_of_the_texts_that_begin_alike_begins_with_them() {
    for declare in ["CREATE INDEX t FOR (t:Thing) ON (t.v)", "CREATE INDEX t FOR (t:Thing) ON (t.g, t.v)"] {
        let g = things(&[declare], LOTS[4].1);
        let owner = if declare.contains("t.g") { "t.g = 'a' AND " } else { "" };
        for begins in ["t", "t3", "t30", "t59"] {
            for way in ["", " DESC"] {
                let src = format!("MATCH (t:Thing) WHERE {owner}t.v STARTS WITH '{begins}' RETURN t.k AS k ORDER BY t.v{way} LIMIT 4");
                assert_eq!(asked(&g, &src, "texts that begin alike"), (true, 4), "a page of a beginning reads more than its rows: `{src}`");
            }
        }
        for other in ["t.v STARTS WITH ''", "t.v STARTS WITH 'u'", "t.v STARTS WITH 5", "t.v STARTS WITH null", "'t300' STARTS WITH t.v", "t.v STARTS WITH 't3' AND t.v > 't35'", "t.v STARTS WITH 't3' AND t.v < 't2'"] {
            for way in ["", " DESC"] {
                asked(&g, &format!("MATCH (t:Thing) WHERE {owner}{other} RETURN t.k AS k ORDER BY t.v{way} LIMIT 4"), "beginnings of other sorts");
            }
        }
        let g = things(&[declare], "['a', 'a\\u0000', 'a\\u0000b', 'a\\u0001', 'ab', 'b', '', 5, null][i % 9]");
        for begins in ["a", "a\\u0000", "a\\u0000b", "a\\u0001", ""] {
            for way in ["", " DESC"] {
                for page in ["LIMIT 4", "SKIP 200 LIMIT 300"] {
                    asked(&g, &format!("MATCH (t:Thing) WHERE {owner}t.v STARTS WITH '{begins}' RETURN t.k AS k ORDER BY t.v{way} {page}"), "texts with a zero byte");
                }
            }
        }
    }
}

/// WHERE ANOTHER DECLARED KEY NAMES FEW NODES they are sought and sorted: a list of its values, and a bound
/// that few are within. One that most are within is asked of the page's nodes.
#[test]
fn a_page_is_not_looked_for_where_another_key_names_few() {
    let g = things(&["CREATE INDEX t FOR (t:Thing) ON (t.v)", "CREATE INDEX u FOR (t:Thing) ON (t.k)"], LOTS[4].1);
    run(&g, "MATCH (t:Thing {k: 'none'}) RETURN t.k");
    for (where_, by_the_page) in [
        ("t.k IN [5, 77, 2990]", false),
        ("t.k IN [5, null, 77]", false),
        // Near the beginning of the page's order, where it would come upon all three before it gives up.
        ("t.k IN [122, 127, 132]", false),
        ("t.k IN range(20, 2990)", true),
        ("t.k < 20", false),
        ("2990 < t.k", false),
        ("t.k > 20", true),
        ("t.w IN [1, 2, 3, 4, 5, 6, 7]", true),
    ] {
        let src = format!("MATCH (t:Thing) WHERE {where_} RETURN t.k AS k ORDER BY t.v LIMIT 3");
        assert_eq!(asked(&g, &src, "another key").0, by_the_page, "which of two keys the nodes are found by: `{src}`");
    }
}

/// AN INDEX A SESSION MAY NOT KNOW OF, one over a property it may not read among its own, chooses no road for
/// it: it is answered as where the index is not declared.
#[test]
fn an_index_hidden_from_a_session_chooses_no_road_for_it() {
    let g = things(&["CREATE INDEX t FOR (t:Thing) ON (t.v)", "CREATE INDEX u FOR (t:Thing) ON (t.k, t.w)"], LOTS[4].1);
    run(&g, "MATCH (t:Thing {k: 'none'}) RETURN t.k");
    let denied = Arc::new(AccessScope { denied_props: ["w".to_string()].into_iter().collect(), ..AccessScope::default() });
    let without = things(&["CREATE INDEX t FOR (t:Thing) ON (t.v)"], LOTS[4].1);
    // Three of them are among the first 128 of the page's order, the order of texts: a page that comes upon
    // none in an eighth of the label is given up, whoever asks.
    for where_ in ["t.k < 60", "t.k IN [122, 127, 132]"] {
        let src = format!("MATCH (t:Thing) WHERE {where_} RETURN t.k AS k ORDER BY t.v LIMIT 3");
        assert!(!asked(&g, &src, "told of both").0, "the premise: the other key finds them: `{src}`");
        assert!(asked(&without, &src, "with one index").0, "the premise: where the other is not declared, the page does: `{src}`");
        let by_the_page = with_access(Some(Arc::clone(&denied)), || asked(&g, &src, "told of one").0);
        assert!(by_the_page, "an index hidden from the session chose its road: `{src}`");
    }
}

/// THE ZEROES, which an index of several properties has under one key: told apart by ORDER BY, and
/// each of them ordered by the next key among its own.
#[test]
fn the_two_zeroes_stand_apart_and_are_ordered_by_the_next_key() {
    let g = things(&["CREATE INDEX t FOR (t:Thing) ON (t.g, t.v, t.w)"], LOTS[2].1);
    let mut taken = 0;
    for way in ["", " DESC"] {
        for page in ["LIMIT 600", "LIMIT 760", "LIMIT 1001", "SKIP 900 LIMIT 5"] {
            let src = format!("MATCH (t:Thing {{g: 'a'}}) RETURN t.k AS k, t.v AS v ORDER BY t.v{way}, t.w{way} {page}");
            taken += u64::from(asked(&g, &src, "the zeroes").0);
        }
    }
    assert_eq!(taken, 8, "the premise: each page was read in the index's order");
}

/// THE KEYS BEHIND THE FIRST ARE LOOKED THROUGH before the page is read, and the statement's stop is
/// asked for at every 1,024 of them.
#[test]
fn the_look_through_the_other_keys_asks_for_its_stop() {
    const ASKED: &str = "interp.a page in its index's order asked for its stop as it looked through its keys";
    let g = things(&["CREATE INDEX t FOR (t:Thing) ON (t.g, t.v, t.w)"], LOTS[0].1);
    g.set_index_order_page(true);
    for (order, times) in [("t.v, t.w", 2), ("t.v", 0)] {
        let src = format!("MATCH (t:Thing {{g: 'a'}}) RETURN t.k AS k ORDER BY {order} LIMIT 7");
        let (_, c) = engram_observe::with_counters(|| run(&g, &src));
        assert_eq!(c.get(CLAIMED), Some(&1), "the premise: `{src}`");
        assert_eq!(c.get(ASKED).copied().unwrap_or(0), times, "two thousand looked through: `{src}`");
    }
}
