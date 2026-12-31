//! A PROPERTY THAT HOLDS STRINGS, BOOLEANS AND LISTS under a declared index: a page in its order,
//! up and down, and a text looked for in it, are what they are without the index.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Vec<Vec<Value>>;

fn run(g: &Graph, src: &str) -> Rows {
    let s = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

/// Two thousand notes of one owner and as many of another, `named` with a string, but every
/// eleventh with a boolean, every thirteenth with a list and every seventeenth with nothing.
fn notes(declare: &[&str]) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for d in declare {
        run(&g, d);
    }
    run(
        &g,
        "UNWIND range(1, 4000) AS i CREATE (:Note {k: i, owner: CASE i % 2 WHEN 0 THEN 'a' ELSE 'b' END, \
         named: CASE WHEN i % 11 = 0 THEN i % 3 = 0 WHEN i % 13 = 0 THEN ['n' + toString(i % 7)] WHEN i % 17 = 0 THEN null \
         ELSE 'n' + toString(100000 + i * 7919 % 4000) END})",
    );
    g
}

/// A PAGE OF THE FIRST AND OF THE LAST, where the order of the index and ORDER BY's are not one:
/// a list comes before every string and a boolean after it. Built over such values, and given
/// them since.
#[test]
fn a_page_in_its_order_is_the_one_without_the_index() {
    let plain = notes(&[]);
    for declare in [
        &["CREATE INDEX note_named FOR (n:Note) ON (n.named)"][..],
        &["CREATE INDEX note_page FOR (n:Note) ON (n.owner, n.named)"][..],
        &["CREATE INDEX note_page FOR (n:Note) ON (n.owner, n.named)", "CREATE INDEX note_named FOR (n:Note) ON (n.named)"][..],
    ] {
        let g = notes(declare);
        let plain_too = notes(&[]);
        for when in ["built", "moved"] {
            for order in ["", " DESC"] {
                for fixed in [
                    "",
                    "WHERE n.owner = 'a'",
                    "WHERE n.owner = 'a' AND n.named IS NOT NULL",
                    "WHERE n.owner = 'a' AND n.named < 'n102'",
                    "WHERE n.owner = 'a' AND n.named >= 'n102'",
                    "WHERE n.named IS NOT NULL",
                    "WHERE n.named STARTS WITH 'n10'",
                ] {
                    for page in ["LIMIT 25", "SKIP 150 LIMIT 40"] {
                        let src = format!("MATCH (n:Note) {fixed} RETURN n.k AS k, n.named AS t ORDER BY n.named{order}, n.k {page}");
                        let alone = format!("MATCH (n:Note) {fixed} RETURN n.named AS t ORDER BY n.named{order} {page}");
                        for src in [src, alone] {
                            let is = run(if when == "built" { &plain } else { &plain_too }, &src);
                            assert_eq!(is.len(), if page == "LIMIT 25" { 25 } else { 40 }, "the premise: a full page: `{src}`");
                            // Twice: the first may build what the second is read from.
                            for by_the_index in [true, true, false] {
                                g.set_index_order_page(by_the_index);
                                assert_eq!(run(&g, &src), is, "{when}, {declare:?}: another page than without an index: `{src}`");
                            }
                        }
                    }
                }
            }
            if when == "built" {
                for h in [&g, &plain_too] {
                    run(h, "MATCH (n:Note) WHERE n.k IN [2, 4, 6] SET n.named = true");
                    run(h, "MATCH (n:Note) WHERE n.k IN [8, 10] SET n.named = ['z']");
                    run(h, "MATCH (n:Note) WHERE n.k IN [22, 26] SET n.named = 'n999999'");
                    run(h, "MATCH (n:Note {k: 34}) SET n.named = [1, 2]");
                }
            }
        }
    }
}

/// WHAT A TEXT CONTAINS, BEGINS OR ENDS WITH is null of what is no text, of whatever kind, on either side.
#[test]
fn a_look_into_what_is_no_text_is_null() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for v in ["true", "['n1']", "7", "duration('P1D')", "date('2026-01-01')", "localtime('10:00')", "datetime('2026-01-01T00:00:00Z')", "point({x: 1, y: 2})"] {
        for op in ["CONTAINS", "STARTS WITH", "ENDS WITH"] {
            let rows = run(&g, &format!("WITH {v} AS v RETURN v {op} '1' AS a, '1' {op} v AS b"));
            assert_eq!(rows, [[Value::Null, Value::Null]], "a look into what is no text: {v} {op}");
        }
    }
}

/// THE TEXT INDEX OF A TRANSACTION'S VIEW IS NOT TAKEN FROM ITS GRAPH where a node given a
/// boolean or a list since is among those it would have to be carried over: it is declined there,
/// and what is looked for is found as without one.
#[test]
fn a_views_text_index_is_declined_over_a_value_with_no_order() {
    const DECLINED: &str = "graph.a view's text index was built: a node read again holds a value it cannot index";
    let looked = "MATCH (n:Note) WHERE n.named CONTAINS '1023' RETURN n.k AS k ORDER BY k";
    for given in ["true", "['n100023']", "duration('P1D')", "point({x: 1, y: 2})"] {
        let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
        run(&g, "CREATE TEXT INDEX note_text FOR (n:Note) ON (n.named)");
        run(&g, "UNWIND range(1, 3000) AS i CREATE (:Note {k: i, named: 'n' + toString(100000 + i)})");
        let before = run(&g, looked);
        assert!(!before.is_empty(), "the premise: some are found, and the graph's index is built");
        // Given one that is found and one that is not, and seen by nobody before the transaction.
        run(&g, &format!("MATCH (n:Note) WHERE n.k IN [1023, 7] SET n.named = {given}"));
        let (txn, at) = g.open_txn_at();
        run(&g, "CREATE (:Note {k: 5000, named: 'n1023'})");
        let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
        let (found, c) = engram_observe::with_counters(|| run(&view, looked));
        assert!(c.get(DECLINED).copied().unwrap_or(0) > 0, "{given}: the view took a text index carried over it: {c:?}");
        let is: Rows = before.into_iter().filter(|r| r[0] != Value::Int(1023)).collect();
        assert_eq!(found, is, "{given}: a text is found otherwise than at the snapshot");
        view.set_trigram_indexes(false);
        assert_eq!(run(&view, looked), is, "{given}: without the text index");
        drop((view, hold));
        g.rollback_owned(txn);
    }
}
