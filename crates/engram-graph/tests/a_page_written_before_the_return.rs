//! `WITH t, count(h) AS c WHERE c > 0 ORDER BY c DESC LIMIT 5 RETURN t.a`, a page after its
//! WITH's WHERE, and the same page on a second WITH that carries `t` and `c`: the page is moved
//! into the RETURN, and its groups are chosen before their properties are read. Where that could
//! change the answer it is left where it is written: a RETURN that could raise is evaluated for
//! the page's rows alone.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const MOVED: &str = "interp.where-first WITH tail fused into the RETURN";
const CHOSEN: &str = "interp.agg groups chosen by the clauses after their WITH before their properties were read";
const RUNS: &str = "interp.pipeline aggregate runs";

type Rows = Vec<Vec<Value>>;

/// Pump 0 fills four jars that the other pumps fill too, and those water 60 beds, by turns one,
/// two or three of them each. A bed's `depth` is 0 to 6, and every eleventh has none.
fn garden() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_columnar_scans(true);
    let node = |label: &str, of: &[(&str, Value)]| {
        let of: BTreeMap<String, Value> = of.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect();
        g.create_node(&[label.to_string()], &of).expect("a node")
    };
    let rel = |a: u64, t: &str, b: u64| {
        g.create_rel(a, t, b, &BTreeMap::new()).expect("a relationship");
    };
    let jars: Vec<u64> = (0..4).map(|i| node("Jar", &[("w", Value::Int(i))])).collect();
    let pumps: Vec<u64> = (0..9).map(|i| node("Pump", &[("key", Value::Int(i))])).collect();
    for &jar in &jars {
        rel(pumps[0], "FILLS", jar);
    }
    for (i, &pump) in pumps.iter().enumerate().skip(1) {
        rel(pump, "FILLS", jars[i % 4]);
        rel(pump, "FILLS", jars[i / 3]);
    }
    for i in 0..60usize {
        let mut of =
            vec![("name", Value::Str(format!("b{i}"))), ("soil", Value::Str("a long text of a bed ".repeat(30)))];
        if i % 11 != 10 {
            of.push(("depth", Value::Int((i % 7) as i64)));
        }
        let bed = node("Bed", &of);
        for k in 0..=(i % 3) {
            rel(pumps[1 + (i * 5 + k * 3) % 8], "WATERS", bed);
        }
    }
    g
}

const CHAIN: &str = "MATCH (a:Pump {key: 0})-[:FILLS]->(h:Jar)<-[:FILLS]-(m:Pump)-[:WATERS]->(t:Bed)";

fn run(g: &Graph, rest: &str) -> (Result<Rows, String>, BTreeMap<String, u64>) {
    let src = format!("{CHAIN} {rest}");
    let q = parse_statement(&src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (r, t) = engram_observe::with_trace(|| run_query(g, &q, BTreeMap::new()));
    (r.map(|r| r.rows).map_err(|e| e.to_string()), t.counters().clone())
}

fn general(g: &Graph, rest: &str) -> Result<Rows, String> {
    g.set_columnar_scans(false);
    let rows = run(g, rest).0;
    g.set_columnar_scans(true);
    rows
}

fn n(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// THE PAGE MAY HANG ON A SECOND WITH that carries names of the first: all of them or some, in
/// another order, with a WHERE before or none, up or down, skipping, and cut among many equals.
#[test]
fn a_page_on_a_second_with_chooses_its_groups_first() {
    let g = garden();
    for with in ["WITH t, count(DISTINCT h) AS c", "WITH t, count(DISTINCT h) AS c, max(t.depth) AS d WHERE c >= 1"] {
        for second in ["WITH t, c", "WITH c, t"] {
            for page in ["ORDER BY c DESC LIMIT 5", "ORDER BY c SKIP 4 LIMIT 9", "ORDER BY c DESC SKIP 40 LIMIT 9"] {
                for returns in ["RETURN t.name AS a, t.depth AS b, t.soil AS e, c", "RETURN t, c AS shared"] {
                    let rest = format!("{with} {second} {page} {returns}");
                    let (rows, c) = run(&g, &rest);
                    let rows = rows.unwrap_or_else(|e| panic!("{rest}: {e}"));
                    assert!(!rows.is_empty(), "{rest}");
                    assert_eq!(Ok(rows), general(&g, &rest), "the general plan's rows: {rest}");
                    assert!(n(&c, MOVED) > 0, "the page was moved into the RETURN: {rest}: {c:#?}");
                    assert!(n(&c, RUNS) > 0, "the pipeline serves it: {rest}: {c:#?}");
                    assert!(n(&c, CHOSEN) > 0, "its groups were chosen first: {rest}: {c:#?}");
                }
            }
        }
    }
    // Sorted by a name that is not carried on.
    let rest =
        "WITH t, count(DISTINCT h) AS c, max(t.depth) AS d WITH t, c ORDER BY d DESC, c LIMIT 7 RETURN t.name AS a, c";
    let (rows, c) = run(&g, rest);
    assert_eq!(rows, general(&g, rest), "the general plan's rows");
    assert!(n(&c, CHOSEN) > 0, "{c:#?}");
}

/// A SECOND WITH THAT DOES MORE is left as it is written: one that gives a name anew, computes,
/// takes each row once, aggregates, keeps some, or has no page.
#[test]
fn a_second_with_that_does_more_than_carry_names_is_left_as_it_is() {
    let g = garden();
    for rest in [
        "WITH t, count(DISTINCT h) AS c, max(t.depth) AS d WITH t, c AS d, d AS c ORDER BY d DESC, c LIMIT 6 \
         RETURN t.name AS a, c, d",
        "WITH t, count(DISTINCT h) AS c WITH t AS u, c ORDER BY c DESC LIMIT 5 RETURN u.name AS a, c",
        "WITH t, count(DISTINCT h) AS c WITH t, c + 1 AS c ORDER BY c DESC LIMIT 5 RETURN t.name AS a, c",
        "WITH t.depth AS e, count(DISTINCT h) AS c WITH DISTINCT c ORDER BY c DESC LIMIT 5 RETURN c",
        "WITH t.depth AS e, count(DISTINCT h) AS c WITH c, count(e) AS k ORDER BY c DESC LIMIT 5 RETURN c, k",
        "WITH t, count(DISTINCT h) AS c WITH t, c WHERE c > 1 RETURN t.name AS a, c",
    ] {
        let (rows, c) = run(&g, rest);
        assert!(!rows.as_ref().expect("answers").is_empty(), "{rest}");
        assert_eq!(rows, general(&g, rest), "the general plan's rows: {rest}");
        assert_eq!(n(&c, MOVED), 0, "the page was moved into the RETURN: {rest}: {c:#?}");
    }
}

/// WHAT COULD RAISE IS EVALUATED FOR THE PAGE ALONE. The deepest beds are the page's, and a
/// depth divides ten; that of a bed left out is 0. On the page itself, a 0 still raises, and so
/// it does where every row is answered with.
#[test]
fn an_item_is_evaluated_for_the_page_alone_where_it_could_raise() {
    let g = garden();
    let deepest = "WITH t, count(DISTINCT h) AS c, max(t.depth) AS d WHERE d >= 0";
    for page in ["ORDER BY d DESC, c DESC LIMIT 5", "WITH t, c, d ORDER BY d DESC SKIP 1 LIMIT 4"] {
        for item in ["10 / t.depth AS r", "CASE WHEN t.depth > 0 THEN 10 ELSE 10 / t.depth END AS r"] {
            let rest = format!("{deepest} {page} RETURN t.name AS a, {item}");
            let (rows, c) = run(&g, &rest);
            let rows = rows.unwrap_or_else(|e| panic!("a row the page left out raised: {rest}: {e}"));
            assert!(rows.len() >= 4, "{rest}: {rows:?}");
            assert_eq!(Ok(rows), general(&g, &rest), "the general plan's rows: {rest}");
            assert_eq!(n(&c, MOVED), 0, "{rest}: {c:#?}");
        }
    }
    for raises in ["ORDER BY d LIMIT 5 RETURN 10 / t.depth AS r", "ORDER BY d RETURN 10 / t.depth AS r"] {
        let rest = format!("{deepest} {raises}");
        for (how, got) in [("as served", run(&g, &rest).0), ("by the general plan", general(&g, &rest))] {
            let said = got.expect_err(&format!("{how}, a depth of 0 that is answered with raises: {rest}"));
            assert!(said.contains("division by zero"), "{how}: {said}");
        }
    }
}

/// AND WHAT CANNOT RAISE is moved, each by itself and all together, from either place a page has:
/// after its WITH's WHERE, and on a second WITH.
#[test]
fn a_page_before_items_that_cannot_raise_is_moved() {
    let g = garden();
    let items = [
        "t.name AS a",
        "c",
        "t",
        "7 AS seven",
        "-1.5 AS less",
        "'none' AS word",
        "t.depth IS NULL AS k",
        "coalesce(t.depth, -1, 'none') AS b",
        "properties(t) AS whole",
        "id(t) AS i",
    ];
    let together = items.join(", ");
    for page in ["WHERE c >= 1 ORDER BY c DESC LIMIT 8", "WITH t, c ORDER BY c DESC LIMIT 8"] {
        for returns in items.into_iter().chain([together.as_str()]) {
            let rest = format!("WITH t, count(DISTINCT h) AS c {page} RETURN {returns}");
            let (rows, c) = run(&g, &rest);
            assert_eq!(rows.as_ref().expect("answers").len(), 8, "{rest}");
            assert_eq!(rows, general(&g, &rest), "the general plan's rows: {rest}");
            assert!(n(&c, MOVED) > 0, "nothing in it can raise, and its page was not moved: {rest}: {c:#?}");
        }
    }
}

/// A PAGE ON THE AGGREGATING WITH ITSELF, no WHERE before it, is that WITH's own tail and no
/// clause between it and the RETURN: it is not moved, and the rows are the same page's.
#[test]
fn a_page_of_the_aggregating_with_itself_stays_there() {
    let g = garden();
    let own = "WITH t, count(DISTINCT h) AS c ORDER BY c DESC, t.name LIMIT 8 RETURN t.name AS a, t.soil AS e, c";
    let after = "WITH t, count(DISTINCT h) AS c WHERE c >= 0 ORDER BY c DESC, t.name LIMIT 8 \
                 RETURN t.name AS a, t.soil AS e, c";
    let (rows, c) = run(&g, own);
    assert_eq!(rows.as_ref().expect("answers").len(), 8);
    assert_eq!(rows, general(&g, own), "the general plan's rows");
    assert_eq!(n(&c, MOVED), 0, "{c:#?}");
    let (same, c) = run(&g, after);
    assert_eq!(rows, same, "the page after a WHERE that keeps every row");
    assert!(n(&c, MOVED) > 0, "{c:#?}");
}
