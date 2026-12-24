//! What only a stage's breaker and the stages after it read of a start is
//! bound for the rows that reach the breaker (ledger L-2293).
//!
//! A statement that matches a label, filters its members, and then scores
//! what is left by a wide property and names it by its labels (the
//! application's constrained similarity search) carried the wide property for
//! every candidate of its seed, or read every candidate's record for its
//! labels, though a fraction of them reach the scoring.
//!
//! Held here on such a statement over 2,000 items of which 1,000 pass the
//! MATCH's own filter and 200 the filter after it:
//!  - the later reads are bound by one projected read for each of the 200,
//!    and no node is read in full;
//!  - the answers are those of the lever's other arm
//!    (`set_bind_at_the_breaker(false)`: everything bound at the seed) and
//!    of the general path;
//!  - the labels returned are the record's, every one, and a label the
//!    PREFIX tests still holds on the seed's binding;
//!  - a property the prefix only tests for presence, and the breaker reads
//!    the value of, is right at both;
//!  - CONTROL: narrow later properties, a breaker that folds, a pattern
//!    with a hop and a prefix that reads every label are bound as they were.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_observe::with_trace;
use engram_store::Store;

const FULL: &str = "graph.nodes materialised in full";
const TAKEN: &str = "interp.stage binds what only its breaker reads for the rows that reach it";
const BOUND: &str = "interp.stage bound its breaker's reads for a row that reached it";

const ITEMS: i64 = 2_000;

fn open(i: i64) -> bool {
    i % 2 == 0
}

fn has_vec(i: i64) -> bool {
    i % 50 != 49
}

fn doc(i: i64) -> bool {
    i % 3 == 0
}

/// 2,000 items of ten tenants: every second open; each but one in fifty
/// with a vector of 64 floats whose first is its id; a body of two
/// kilobytes nothing reads; every third a `Doc` as well. One group holds
/// every hundredth. The property-column cache keeps a megabyte: the narrow
/// columns and not the vectors'.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    let group = g
        .create_node(&["Group".to_string()], &BTreeMap::from([("id".to_string(), Value::Int(1))]))
        .expect("the group");
    let body = "b".repeat(2_000);
    for i in 0..ITEMS {
        let mut props = BTreeMap::from([
            ("id".to_string(), Value::Int(i)),
            ("status".to_string(), Value::Str(if open(i) { "open" } else { "done" }.to_string())),
            ("tenant".to_string(), Value::Str(format!("t{}", i % 10))),
            ("body".to_string(), Value::Str(body.clone())),
        ]);
        if has_vec(i) {
            let vec: Vec<Value> = (0..64).map(|k| Value::Float(if k == 0 { i as f64 } else { 0.5 })).collect();
            props.insert("vec".to_string(), Value::List(vec.into()));
        }
        let mut labels = vec!["Item".to_string()];
        if doc(i) {
            labels.push("Doc".to_string());
        }
        let n = g.create_node(&labels, &props).expect("an item");
        if i % 100 == 4 {
            g.create_rel(group, "HOLDS", n, &none).expect("held");
        }
    }
    g.shared_store().seal();
    g.set_prop_column_budget(1 << 20);
    g
}

fn ask(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, t) = with_trace(|| run_query(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("{src}: {e}")).rows, t.counters().clone())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// The statement's rows with the lever off, and on the general path with
/// it on: both must be the rows `ask` gives.
fn held_to_both_oracles(g: &Graph, src: &str, rows: &[Vec<Value>]) {
    g.set_bind_at_the_breaker(false);
    let (off, c) = ask(g, src);
    g.set_bind_at_the_breaker(true);
    assert_eq!(count(&c, TAKEN), 0, "the lever off: {c:#?}");
    assert_eq!(off, rows, "against everything bound at the seed: {src}");
    g.set_columnar_scans(false);
    let (general, _) = ask(g, src);
    g.set_columnar_scans(true);
    assert_eq!(general, rows, "against the general path: {src}");
}

const HEAD: &str = "MATCH (n:Item) WHERE n.status = 'open' WITH n WHERE n.vec IS NOT NULL AND n.tenant = 't4' \
                    WITH DISTINCT n WHERE size(n.vec) = 64 WITH n, n.vec[0] AS score ";

/// The ids that reach the breaker.
fn reach() -> Vec<i64> {
    (0..ITEMS).filter(|i| open(*i) && has_vec(*i) && i % 10 == 4).collect()
}

#[test]
fn a_wide_property_only_the_breaker_reads_is_read_for_the_rows_that_reach_it() {
    let g = estate();
    assert_eq!(reach().len(), 200);
    let src = format!("{HEAD}RETURN n.id AS id, score ORDER BY score DESC, id LIMIT 10");
    let (rows, c) = ask(&g, &src);
    let want: Vec<Vec<Value>> = reach().into_iter().rev().take(10).map(|i| vec![Value::Int(i), Value::Float(i as f64)]).collect();
    assert_eq!(rows, want);
    assert_eq!(count(&c, TAKEN), 1, "{c:#?}");
    assert_eq!(count(&c, BOUND), 200, "one read for each row that reached the breaker: {c:#?}");
    assert_eq!(count(&c, FULL), 0, "{c:#?}");
    held_to_both_oracles(&g, &src, &rows);
}

#[test]
fn the_labels_a_later_clause_reads_are_the_records_and_are_read_with_the_rest() {
    let g = estate();
    let src = format!("{HEAD}RETURN n.id AS id, size(labels(n)) AS ls, labels(n) AS all, score ORDER BY score DESC, id LIMIT 500");
    let (rows, c) = ask(&g, &src);
    assert_eq!(rows.len(), 200);
    for r in &rows {
        let (Value::Int(id), Value::Int(ls), Value::List(all)) = (&r[0], &r[1], &r[2]) else {
            panic!("an id, a count and the labels: {r:?}");
        };
        assert_eq!(*ls, 1 + i64::from(doc(*id)), "{r:?}");
        assert_eq!(all.contains(&Value::Str("Doc".into())), doc(*id), "{r:?}");
    }
    assert_eq!(count(&c, TAKEN), 1, "{c:#?}");
    assert_eq!(count(&c, BOUND), 200, "{c:#?}");
    assert_eq!(count(&c, FULL), 0, "{c:#?}");
    held_to_both_oracles(&g, &src, &rows);

    // A label the PREFIX tests is judged on the seed's binding, which the
    // label's columns give: it must still hold there.
    let tested = "MATCH (n:Item) WHERE n.status = 'open' WITH n WHERE n:Doc AND n.tenant = 't4' \
                  WITH DISTINCT n WHERE size(n.vec) = 64 RETURN n.id AS id, size(labels(n)) AS ls ORDER BY id";
    let (rows, c) = ask(&g, tested);
    let want: Vec<Vec<Value>> =
        reach().into_iter().filter(|i| doc(*i)).map(|i| vec![Value::Int(i), Value::Int(2)]).collect();
    assert!(!want.is_empty());
    assert_eq!(rows, want);
    assert_eq!(count(&c, TAKEN), 1, "{c:#?}");
    assert_eq!(count(&c, BOUND), want.len() as u64, "{c:#?}");
    held_to_both_oracles(&g, tested, &rows);
}

#[test]
fn a_stage_that_ends_the_statement_binds_them_for_the_rows_it_returns() {
    let g = estate();
    // One stage: the RETURN is its breaker, and reads the wide property.
    let src = "MATCH (n:Item) WHERE n.status = 'open' WITH n WHERE n.vec IS NOT NULL AND n.tenant = 't4' RETURN n.id AS id, n.vec[0] AS first ORDER BY id";
    let (rows, c) = ask(&g, src);
    let want: Vec<Vec<Value>> = reach().into_iter().map(|i| vec![Value::Int(i), Value::Float(i as f64)]).collect();
    assert_eq!(rows, want);
    assert_eq!(count(&c, TAKEN), 1, "{c:#?}");
    assert_eq!(count(&c, BOUND), 200, "{c:#?}");
    assert_eq!(count(&c, FULL), 0, "{c:#?}");
    held_to_both_oracles(&g, src, &rows);

    // Where the concluding RETURN reads the node's labels, the stage's
    // older rule answers first (a whole-node read of a concluding RETURN is
    // bound lean and read in full for the rows that reach it): the rows are
    // right, and no node is read that did not reach the RETURN.
    let labelled = "MATCH (n:Item) WHERE n.status = 'open' WITH n WHERE n.vec IS NOT NULL AND n.tenant = 't4' RETURN n.id AS id, size(labels(n)) AS ls, n.vec[0] AS first ORDER BY id";
    let (rows, c) = ask(&g, labelled);
    let want: Vec<Vec<Value>> = reach()
        .into_iter()
        .map(|i| vec![Value::Int(i), Value::Int(1 + i64::from(doc(i))), Value::Float(i as f64)])
        .collect();
    assert_eq!(rows, want);
    assert!(count(&c, FULL) <= 200, "a node that did not reach the RETURN was read in full: {c:#?}");
    held_to_both_oracles(&g, labelled, &rows);
}

#[test]
fn what_is_bound_as_it_was() {
    let g = estate();
    for (what, src) in [
        (
            "narrow later properties and no labels: bound whole from their columns",
            "MATCH (n:Item) WHERE n.status = 'open' WITH n WHERE n.tenant = 't4' WITH DISTINCT n WHERE n.id >= 0 \
             RETURN n.id AS id, n.tenant AS t ORDER BY id LIMIT 500",
        ),
        (
            "a breaker that folds",
            "MATCH (n:Item) WHERE n.status = 'open' WITH n WHERE n.vec IS NOT NULL AND n.tenant = 't4' \
             RETURN count(n) AS c, sum(n.vec[0]) AS s",
        ),
        (
            "a pattern with a hop",
            "MATCH (:Group)-[:HOLDS]->(n:Item) WHERE n.status = 'open' WITH n WHERE n.tenant = 't4' \
             WITH DISTINCT n WHERE size(n.vec) = 64 RETURN n.id AS id, size(labels(n)) AS ls ORDER BY id",
        ),
        (
            "a prefix that reads every label itself",
            "MATCH (n:Item) WHERE n.status = 'open' WITH n WHERE size(labels(n)) = 2 AND n.tenant = 't4' \
             WITH DISTINCT n WHERE size(n.vec) = 64 RETURN n.id AS id, size(labels(n)) AS ls ORDER BY id",
        ),
    ] {
        let (rows, c) = ask(&g, src);
        assert!(!rows.is_empty(), "{what}");
        assert_eq!(count(&c, TAKEN), 0, "{what}: {c:#?}");
        assert_eq!(count(&c, BOUND), 0, "{what}: {c:#?}");
        g.set_columnar_scans(false);
        let (general, _) = ask(&g, src);
        g.set_columnar_scans(true);
        assert_eq!(general, rows, "{what}: against the general path");
    }
}
