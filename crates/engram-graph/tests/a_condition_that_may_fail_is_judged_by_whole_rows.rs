//! A WHERE of several conditions one of which may raise an error, for a hop's end: a value of the wrong kind,
//! a division by nought, an item of what is no list, a parameter that is null or not given. The columnar roads
//! ask a WHERE's conditions one at a time, and before later hops: whatever they answer, the rows are the general
//! plan's, and so is the error. A row another condition is false for raises nothing, in either order of the two;
//! one it is null for does.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Result<Vec<Vec<Value>>, String>;

const DECLINED: &str = "interp.pipeline declined for a condition that raised: the general plan judges its rows";

/// Three reeds that hold twelve ponds, each in one moor. A pond of even `id` has a text of its `id` in `v`, `kind`
/// 'text', and lies in the open moor; one of odd `id` a number, 0 for three of them, `kind` 'number', and lies in the
/// closed one. In a third moor, which nobody knows to be open, there is none.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in [
        "UNWIND range(0, 2) AS i CREATE (:Reed {id: i})",
        "UNWIND range(0, 11) AS i CREATE (:Pond {id: i, kind: CASE i % 2 WHEN 0 THEN 'text' ELSE 'number' END, \
         v: CASE i % 2 WHEN 0 THEN 'v' + toString(i) ELSE i % 4 - 1 END, l: [i, i + 1]})",
        "CREATE (:Moor {id: 0, open: true}), (:Moor {id: 1, open: false}), (:Moor {id: 2})",
        "MATCH (a:Reed), (p:Pond) WHERE p.id % 3 = a.id CREATE (a)-[:HOLDS]->(p)",
        "MATCH (a:Reed), (b:Reed) CREATE (a)-[:NEAR]->(b)",
        "MATCH (p:Pond), (m:Moor) WHERE p.id % 2 = m.id CREATE (p)-[:LIES_IN]->(m)",
    ] {
        run(&g, q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    }
    g
}

fn run(g: &Graph, q: &str) -> Rows {
    let parsed = parse_statement(q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    let params = BTreeMap::from([("none".to_string(), Value::Null), ("two".to_string(), Value::Int(2))]);
    run_query(g, &parsed, params).map(|r| r.rows).map_err(|e| format!("{e:?}"))
}

/// What both roads answer, which must be one thing; and whether the columns declined for an error.
fn both(g: &Graph, q: &str) -> (Rows, bool) {
    g.set_columnar_scans(false);
    let general = run(g, q);
    g.set_columnar_scans(true);
    let (columnar, c) = engram_observe::with_counters(|| run(g, q));
    assert_eq!(columnar, general, "another answer than the general plan's: `{q}`");
    (general, c.contains_key(DECLINED))
}

/// A first stage, a second, and a third, up to a hop to `p` and one to `m`; the ends with their labels and without.
const CHAINS: [&str; 6] = [
    "MATCH (a:Reed)-[:HOLDS]->(p:Pond)-[:LIES_IN]->(m:Moor)",
    "MATCH (a:Reed)-[:HOLDS]->(p)-[:LIES_IN]->(m)",
    "MATCH (b:Reed)-[:NEAR]->(a:Reed) WITH DISTINCT a MATCH (a)-[:HOLDS]->(p:Pond)-[:LIES_IN]->(m:Moor)",
    "MATCH (b:Reed)-[:NEAR]->(a:Reed) WITH DISTINCT a MATCH (a)-[:HOLDS]->(p)-[:LIES_IN]->(m)",
    "MATCH (c:Reed)-[:NEAR]->(b:Reed) WITH DISTINCT b MATCH (b)-[:NEAR]->(a:Reed) WITH DISTINCT a \
     MATCH (a)-[:HOLDS]->(p:Pond)-[:LIES_IN]->(m:Moor)",
    "MATCH (c:Reed)-[:NEAR]->(b:Reed) WITH DISTINCT b MATCH (b)-[:NEAR]->(a:Reed) WITH DISTINCT a \
     MATCH (a)-[:HOLDS]->(p)-[:LIES_IN]->(m)",
];

const PAGE: &str = "RETURN p.id AS i, m.id AS j ORDER BY i, j LIMIT 50";

/// Both orders of `one AND other`, behind every chain: the statements.
fn each(one: &str, other: &str) -> Vec<String> {
    CHAINS
        .iter()
        .flat_map(|chain| [format!("{chain} WHERE {one} AND {other} {PAGE}"), format!("{chain} WHERE {other} AND {one} {PAGE}")])
        .collect()
}

#[test]
fn a_row_another_condition_refuses_raises_nothing() {
    let g = estate();
    let mut declined = 0;
    for (fails, guard, rows) in [
        // Of the wrong kind: the size of a number.
        ("size(p.v) > 2", "p.kind = 'text'", 1),
        ("size(p.v) > 2", "m.open = true", 1),
        ("toUpper(p.v) = 'V4'", "p.kind = 'text'", 1),
        ("toUpper(p.v) = 'V4'", "m.open", 1),
        // By nought, and by a text.
        ("10 / p.id > 4", "p.id <> 0", 2),
        ("10 / p.v > 4", "p.kind = 'number' AND p.v <> 0", 3),
        // An item of what is no list; and one past a list's end, which is null and no error.
        ("p.v[0] = 1", "p.kind = 'none'", 0),
        ("p.l[1] = 5", "m.open = true", 1),
        ("p.l[7] = 5", "m.open = true", 0),
        ("p.l[$two] = 5", "m.open = true", 0),
        // Compared with nothing, or a number with a text: null.
        ("p.v > $none", "m.open = true", 0),
        ("p.v > 1", "m.open = true", 0),
    ] {
        for q in each(fails, guard) {
            let (is, has_declined) = both(&g, &q);
            assert_eq!(is.as_ref().map(Vec::len), Ok(rows), "`{q}`: {is:?}");
            declined += usize::from(has_declined);
        }
    }
    assert!(declined > 0, "the premise: the columns met an error a whole row hides");
}

#[test]
fn a_row_nothing_refuses_raises_the_one_error() {
    let g = estate();
    for (fails, beside) in [
        ("size(p.v) > 2", "p.id >= 0"),
        ("size(p.v) > 2", "m.id < 9"),
        ("toUpper(p.v) = 'V4'", "m.open = false"),
        ("10 / p.id > 4", "p.l IS NOT NULL"),
        ("p.v[0] = 1", "p.kind = 'number'"),
        ("p.id > $not_given", "m.open = true"),
        // Under an OR nothing is refused by the other.
        ("(size(p.v) > 2 OR p.id = 99)", "m.id < 9"),
    ] {
        for q in each(fails, beside) {
            assert!(both(&g, &q).0.is_err(), "the premise, an error: `{q}`");
        }
    }
}

/// `null AND <error>` RAISES. One pond with a number lies in a moor nobody knows to be open: of its row the one
/// condition is null, and the other's error is the statement's. In a second stage, whose WHERE of several names is
/// taken apart only where nothing can fail. (A first stage, and the later ones of three, take theirs apart always.)
#[test]
fn a_row_another_condition_is_null_for_raises() {
    let g = estate();
    run(&g, "MATCH (a:Reed {id: 0}), (m:Moor {id: 2}) CREATE (a)-[:HOLDS]->(:Pond {id: 12, v: 7, kind: 'text'})-[:LIES_IN]->(m)")
        .expect("one more");
    for chain in &CHAINS[2..4] {
        for wheres in ["m.open = true AND size(p.v) > 2", "size(p.v) > 2 AND m.open = true"] {
            let q = format!("{chain} WHERE {wheres} {PAGE}");
            assert!(both(&g, &q).0.is_err(), "a null hid the error beside it: `{q}`");
        }
    }
}
