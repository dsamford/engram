//! THE RETURN OF A `CALL {}` BODY ORDERS ITS ROWS BY THE NAMES IT RETURNS THEM UNDER: `RETURN w AS v ORDER BY
//! v.rank` by the rank of each node, with a page or without one, for a relationship as for a node, by a
//! property, an expression over it, the labels or a pattern, in each arm of a UNION, with two names for one
//! node and with two names exchanged, whatever the clauses after the CALL read.
//!
//! Each question is held to an answer written out, and to its own answer where a `WITH *` right after the CALL
//! reads every column whole; an order that can be asked by the name the node was matched under is asked by both.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Vec<Vec<Value>>;

const ITEMS: i64 = 2_000;

fn run(g: &Graph, src: &str) -> Rows {
    let s = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

/// The rank of the `k`th item: each has its own, and they are in no order.
fn rank(k: i64) -> i64 {
    k * 7 % ITEMS
}

/// Items in a ring, each linked to the next by a relationship of its own number and rank; those of the ranks
/// 100 to 106 are `Marked`, and have a tag. The items' ids are in the order of their numbers.
fn ring() -> (Graph, Vec<u64>) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let props = |k: i64, rank: i64| BTreeMap::from([("k".to_string(), Value::Int(k)), ("rank".to_string(), Value::Int(rank))]);
    let is_marked = |k: i64| (100..107).contains(&rank(k));
    let items: Vec<u64> = (0..ITEMS)
        .map(|k| {
            let mut labels = vec!["Item".to_string()];
            if is_marked(k) {
                labels.push("Marked".to_string());
            }
            let mut of = props(k, rank(k));
            of.insert("name".to_string(), Value::Str(format!("Name {:04}", rank(k))));
            g.create_node(&labels, &of).expect("an item")
        })
        .collect();
    let tag = g.create_node(&["Tag".to_string()], &BTreeMap::new()).expect("a tag");
    for (at, from) in items.iter().enumerate() {
        let k = at as i64;
        g.create_rel(*from, "TIED", items[(at + 1) % items.len()], &props(k, rank(k))).expect("a link");
        if is_marked(k) {
            g.create_rel(*from, "TAGGED", tag, &props(-1, -1)).expect("a tag's");
        }
    }
    (g, items)
}

/// The numbers of the items, or of the links, of `ranks`, ascending.
fn numbers(ranks: impl IntoIterator<Item = i64>) -> Vec<i64> {
    let ranks: Vec<i64> = ranks.into_iter().collect();
    (0..ITEMS).filter(|k| ranks.contains(&rank(*k))).collect()
}

fn of(ranks: impl IntoIterator<Item = i64>) -> Rows {
    numbers(ranks).into_iter().map(|k| vec![Value::Int(k)]).collect()
}

/// The seven greatest ranks.
fn last() -> std::ops::Range<i64> {
    ITEMS - 7..ITEMS
}

/// `before CALL { body } after`, held to `expected`; and so with every column read whole.
fn held(g: &Graph, before: &str, body: &str, after: &str, expected: &Rows) {
    let src = format!("{before}CALL {{ {body} }} {after}");
    assert_eq!(&run(g, &src), expected, "the body's order is not its rows': `{src}`");
    let whole = format!("{before}CALL {{ {body} }} WITH * {after}");
    assert_eq!(&run(g, &whole), expected, "the premise, every column read whole: `{whole}`");
}

const BY_NUMBER: &str = "RETURN v.k AS k ORDER BY k";
/// The first row's alone: the order itself, with no page in the body.
const FIRST: &str = "WITH collect(v.k) AS l RETURN l[0] AS k";

#[test]
fn the_rows_of_a_body_are_those_its_order_names() {
    let (g, ids) = ring();
    let marked = || 100..107;
    // `#` is the node: by the name it is returned under, and by the one it was matched under. Nothing the
    // order reads is read after the CALL.
    for (order, expected) in [
        ("#.rank DESC LIMIT 7", numbers(last())),
        ("#.rank SKIP 3 LIMIT 5", numbers(3..8)),
        ("#.rank SKIP 1995", numbers(1_995..ITEMS)),
        ("#.rank + 1 DESC LIMIT 7", numbers(last())),
        ("0 - #.rank LIMIT 7", numbers(last())),
        ("coalesce(#.rank, 0) DESC LIMIT 7", numbers(last())),
        ("toLower(#.name) DESC LIMIT 7", numbers(last())),
        ("CASE WHEN #.rank > 1000 THEN #.rank ELSE 0 END DESC LIMIT 7", numbers(last())),
        ("size(labels(#)) DESC LIMIT 7", numbers(marked())),
        ("'Marked' IN labels(#) DESC LIMIT 7", numbers(marked())),
        ("#:Marked DESC, #.rank DESC LIMIT 9", numbers(marked().chain(ITEMS - 2..ITEMS))),
        ("EXISTS { (#)-[:TAGGED]->() } DESC LIMIT 7", numbers(marked())),
        ("EXISTS { MATCH (#)-[:TIED]->() WHERE #.rank >= 1993 } DESC LIMIT 7", numbers(last())),
    ] {
        for name in ["v", "w"] {
            let body = format!("MATCH (w:Item) RETURN w AS v ORDER BY {}", order.replace('#', name));
            let rows = |of: &dyn Fn(i64) -> i64| -> Rows { expected.iter().map(|k| vec![Value::Int(of(*k))]).collect() };
            held(&g, "", &body, BY_NUMBER, &rows(&|k| k));
            held(&g, "", &body, "RETURN id(v) AS id ORDER BY id", &rows(&|k| ids[k as usize] as i64));
        }
    }
}

#[test]
fn what_stands_beside_the_order_changes_nothing_of_it() {
    let (g, _) = ring();
    let first = || of([ITEMS - 1]);
    for (before, body, after, expected) in [
        // No page at all.
        ("", "MATCH (w:Item) RETURN w AS v ORDER BY v.rank DESC", FIRST, first()),
        ("", "MATCH (w:Item) RETURN w AS v ORDER BY v.rank", FIRST, of([0])),
        // What stands before it: a row, a name imported, a WITH that renames, filters or pages.
        ("", "UNWIND [1] AS one MATCH (w:Item) RETURN w AS v ORDER BY v.rank DESC LIMIT 7", BY_NUMBER, of(last())),
        ("UNWIND [1] AS o ", "WITH o MATCH (w:Item) RETURN w AS v ORDER BY v.rank DESC LIMIT 7", BY_NUMBER, of(last())),
        ("", "MATCH (w:Item) WHERE w.rank IS NOT NULL RETURN w AS v ORDER BY v.rank DESC LIMIT 7", BY_NUMBER, of(last())),
        ("", "MATCH (w:Item) WITH w AS u WHERE u.rank < 1000 RETURN u AS v ORDER BY v.rank DESC LIMIT 7", BY_NUMBER, of(993..1_000)),
        ("", "MATCH (w:Item) WITH w AS v WHERE v.rank < 5 RETURN v", BY_NUMBER, of(0..5)),
        ("", "MATCH (w:Item) WITH w AS v ORDER BY v.rank DESC LIMIT 7 RETURN v", BY_NUMBER, of(last())),
        // DISTINCT, an aggregate, and a second name for the node.
        ("", "MATCH (w:Item) RETURN DISTINCT w AS v ORDER BY v.rank DESC LIMIT 7", BY_NUMBER, of(last())),
        ("", "MATCH (w:Item) RETURN w AS v, count(*) AS c ORDER BY v.rank DESC LIMIT 7", BY_NUMBER, of(last())),
        ("", "MATCH (w:Item) RETURN w AS v, w AS u ORDER BY u.rank DESC LIMIT 7", BY_NUMBER, of(last())),
        // A relationship, of a type or of any, and a node whose other end is returned too.
        ("", "MATCH (:Item)-[r:TIED]->(:Item) RETURN r AS v ORDER BY v.rank DESC LIMIT 7", BY_NUMBER, of(last())),
        ("", "MATCH (:Item)-[r:TIED]->(:Item) RETURN r AS v ORDER BY v.rank DESC", FIRST, first()),
        ("", "MATCH (:Item)-[r]->() RETURN r AS v ORDER BY v.rank DESC LIMIT 7", BY_NUMBER, of(last())),
        ("", "MATCH (w:Item)-[:TIED]->(x:Item) RETURN w AS v, x AS y ORDER BY v.rank DESC LIMIT 7", BY_NUMBER, of(last())),
        ("", "MATCH (w:Item)-[:TIED]->(x:Item) RETURN w AS v, x AS y ORDER BY v.rank DESC", FIRST, first()),
        ("", "MATCH (x:Item)-[:TIED]->(w:Item) RETURN w AS v, x AS y ORDER BY v.rank DESC", FIRST, first()),
        // Arms that call it otherwise.
        (
            "",
            "MATCH (w:Item) RETURN w AS v ORDER BY v.rank DESC LIMIT 7 UNION MATCH (x:Item) RETURN x AS v ORDER BY v.rank LIMIT 3",
            BY_NUMBER,
            of((0..3).chain(last())),
        ),
        (
            "",
            "MATCH (w:Item) RETURN w AS v ORDER BY v.rank DESC LIMIT 7 UNION ALL MATCH (x:Item) RETURN x AS v ORDER BY v.rank LIMIT 3",
            BY_NUMBER,
            of((0..3).chain(last())),
        ),
        // A CALL within, the order in it or behind it.
        ("", "CALL { MATCH (w:Item) RETURN w AS v ORDER BY v.rank DESC LIMIT 7 } RETURN v", BY_NUMBER, of(last())),
        ("", "CALL { MATCH (w:Item) RETURN w } RETURN w AS v ORDER BY v.rank DESC LIMIT 7", BY_NUMBER, of(last())),
    ] {
        held(&g, before, body, after, &expected);
    }
}

/// TWO NAMES EXCHANGED: each orders by the node it is the name of, and both are returned as asked.
#[test]
fn an_order_by_a_name_given_to_another_is_by_the_other() {
    let (g, _) = ring();
    // By the item a link ends at, called `a`; and by the one it begins at, called `b`.
    for (by, number) in [("a", "b.k + 1"), ("b", "a.k - 1")] {
        let expected: Rows = of(last()).into_iter().map(|row| vec![row[0].clone(), row[0].clone()]).collect();
        for hop in ["-[:TIED]->", "-->"] {
            let body = format!("MATCH (a:Item){hop}(b:Item) RETURN a AS b, b AS a ORDER BY {by}.rank DESC LIMIT 7");
            let after = format!("RETURN {by}.k AS k, ({number} + {ITEMS}) % {ITEMS} AS same ORDER BY k");
            held(&g, "", &body, &after, &expected);
        }
    }
}

/// A `COLLECT {}` body with the same ending gives its nodes in that order, and a `COUNT {}` and an `EXISTS {}`
/// that ask something of a page ask it of the page so ordered.
#[test]
fn the_other_bodies_are_ordered_by_the_name_too() {
    let (g, _) = ring();
    let number = |r: i64| numbers([r])[0];
    let expected: Vec<Value> = last().rev().map(|r| Value::Int(number(r))).collect();
    for by in ["v", "w"] {
        let src = format!(
            "WITH COLLECT {{ MATCH (w:Item) RETURN w AS v ORDER BY {by}.rank DESC LIMIT 7 }} AS l RETURN [x IN l | x.k] AS ks"
        );
        assert_eq!(run(&g, &src), [[Value::List(expected.clone().into())]], "`{src}`");
    }
    let page = "MATCH (w:Item) WITH w AS v ORDER BY v.rank DESC LIMIT 7";
    let (in_it, not) = (number(ITEMS - 1), number(5));
    for (src, expected) in [
        (format!("RETURN COUNT {{ {page} WHERE v.k IN [{in_it}, {not}] RETURN v }} AS n"), Value::Int(1)),
        (format!("RETURN EXISTS {{ {page} WHERE v.k = {in_it} RETURN v }} AS is"), Value::Bool(true)),
        (format!("RETURN EXISTS {{ {page} WHERE v.k = {not} RETURN v }} AS is"), Value::Bool(false)),
    ] {
        assert_eq!(run(&g, &src), [[expected]], "`{src}`");
    }
}
