//! `labels(v)` reads a node's labels, and a statement that returns them
//! beside the properties it wants reads no node whole (ledger L-2293).
//!
//! The demand walk took `labels(v)` over a bare variable for a use of the
//! node whole. An application's constrained similarity search returns
//! `labels(node)[0]` two stages after its MATCH, so every candidate of its
//! exact arm was read in full, the ones its filters then dropped among
//! them.
//!
//! A demand for a node's labels has its own key, which a label TEST already
//! used: here `labels(v)` notes it for the whole set, and it rides back
//! through a WITH, and out of a CALL body, to the stage that binds the
//! node. That stage reads its start from the record, projected to the
//! properties the statement reads, where every label comes along: a bind
//! from the label's columns would carry the pattern's labels alone.
//!
//! Held here: the labels returned are EVERY label of the node, the ones
//! its pattern does not name among them, in each shape; they are the
//! general path's; and no node is read in full. The shapes: in the stage
//! that matches; carried past a WITH and a WITH DISTINCT; indexed
//! (`labels(n)[0]`) two stages on, as the similarity search writes it;
//! returned out of a CALL body; a hop's end; and a label TEST after a
//! carry, which rides back the same way.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_observe::with_trace;
use engram_store::Store;

const FULL: &str = "graph.nodes materialised in full";
const CARRIED_BACK: &str = "interp.live projection carried back the labels read after it";

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    run_query(g, &parse_statement(src).expect("parses"), BTreeMap::new())
        .unwrap_or_else(|e| panic!("{src}: {e:?}"))
        .rows
}

/// 400 articles of seven owners, each with a body of two kilobytes nothing
/// here reads. Every third is a `Doc` as well, every fifth a `Pinned`; the
/// labels are given in an order that is not the alphabet's. Every tenth
/// belongs to the one project.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    let project = g
        .create_node(&["Mesa".to_string()], &BTreeMap::from([("id".to_string(), Value::Int(1))]))
        .expect("the project");
    let body = "b".repeat(2_000);
    for i in 0..400i64 {
        let props = BTreeMap::from([
            ("id".to_string(), Value::Int(i)),
            ("userId".to_string(), Value::Str(format!("u{}", i % 7))),
            ("body".to_string(), Value::Str(body.clone())),
        ]);
        let mut labels = vec!["KA".to_string()];
        if i % 5 == 0 {
            labels.push("Pinned".to_string());
        }
        if i % 3 == 0 {
            labels.push("Doc".to_string());
        }
        let n = g.create_node(&labels, &props).expect("an article");
        if i % 10 == 1 {
            g.create_rel(project, "HOLDS", n, &none).expect("held");
        }
    }
    g
}

/// How many labels the article at `i` has.
fn labels_of(i: i64) -> i64 {
    1 + i64::from(i % 5 == 0) + i64::from(i % 3 == 0)
}

/// The statement's rows with the column scans on and off, which must agree,
/// and what it counted with them on.
fn rows_and_counters(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    g.set_columnar_scans(false);
    let general = run(g, src);
    g.set_columnar_scans(true);
    let (fast, t) = with_trace(|| run(g, src));
    assert_eq!(fast, general, "the column scans and the general path agree: {src}");
    (fast, t.counters().clone())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// Each row is `[id, how many labels, ..]`: every article the statement
/// keeps is there once, with every label it has.
fn holds_every_label(rows: &[Vec<Value>], kept: impl Fn(i64) -> bool, what: &str) {
    let want: Vec<(i64, i64)> = (0..400).filter(|i| kept(*i)).map(|i| (i, labels_of(i))).collect();
    let got: Vec<(i64, i64)> = rows
        .iter()
        .map(|r| match (&r[0], &r[1]) {
            (Value::Int(id), Value::Int(n)) => (*id, *n),
            other => panic!("{what}: a row of an id and a count: {other:?}"),
        })
        .collect();
    assert_eq!(got, want, "{what}");
}

#[test]
fn a_statement_that_returns_labels_reads_every_label_and_no_node_in_full() {
    let g = graph();
    let not_u0 = |i: i64| i % 7 != 0;
    for (what, src, carried) in [
        (
            "in the stage that matches",
            "MATCH (n:KA) WHERE n.userId <> 'u0' RETURN n.id AS id, size(labels(n)) AS ls ORDER BY id",
            false,
        ),
        (
            "carried past a WITH",
            "MATCH (n:KA) WHERE n.userId <> 'u0' WITH n ORDER BY n.id RETURN n.id AS id, size(labels(n)) AS ls ORDER BY id",
            // A columnar stage answers this one and hydrates its rows
            // projected, labels and all: nothing is carried back.
            false,
        ),
        (
            "carried past a WITH DISTINCT and read two stages on",
            "MATCH (n:KA) WHERE n.userId <> 'u0' WITH DISTINCT n WHERE n.id >= 0 WITH n, n.id * 2 AS twice \
             RETURN n.id AS id, size(labels(n)) AS ls, twice ORDER BY id",
            true,
        ),
    ] {
        let (rows, c) = rows_and_counters(&g, src);
        holds_every_label(&rows, not_u0, what);
        assert_eq!(count(&c, FULL), 0, "{what}: nodes were read in full for their labels: {c:#?}");
        if carried {
            assert!(count(&c, CARRIED_BACK) >= 1, "{what}: {c:#?}");
        }
    }
}

#[test]
fn the_labels_are_the_records_and_not_the_patterns() {
    let g = graph();
    // As the similarity search writes it: the first label, two stages on.
    // A node's labels are its record's, whatever the pattern named: a bind
    // from the columns of `Doc` would carry that label alone.
    let first = "MATCH (n:Doc) WHERE n.userId <> 'u0' WITH DISTINCT n WITH n, n.id + 1 AS next \
                 RETURN n.id AS id, labels(n)[0] AS first, labels(n) AS all ORDER BY id";
    let (rows, c) = rows_and_counters(&g, first);
    assert_eq!(rows.len(), (0..400).filter(|i| i % 3 == 0 && i % 7 != 0).count());
    for r in &rows {
        let Value::List(all) = &r[2] else { panic!("a list of labels: {r:?}") };
        assert_eq!(r[1], all[0], "{r:?}");
        assert!(all.contains(&Value::Str("Doc".into())) && all.contains(&Value::Str("KA".into())), "{r:?}");
        let Value::Int(id) = r[0] else { panic!("an id: {r:?}") };
        assert_eq!(all.len() as i64, labels_of(id), "{r:?}");
    }
    assert_eq!(count(&c, FULL), 0, "{c:#?}");

    // Out of a CALL body: the clauses after the CALL read every label of the
    // column it returns.
    let called = "CALL { MATCH (n:KA) WHERE n.id < 60 RETURN n } RETURN n.id AS id, size(labels(n)) AS ls ORDER BY id";
    let (rows, _) = rows_and_counters(&g, called);
    holds_every_label(&rows, |i| i < 60, "returned out of a CALL body");

    // A hop's end, which its pattern gives no label.
    let end = "MATCH (:Mesa)-[:HOLDS]->(n) WITH DISTINCT n RETURN n.id AS id, size(labels(n)) AS ls ORDER BY id";
    let (rows, _) = rows_and_counters(&g, end);
    holds_every_label(&rows, |i| i % 10 == 1, "a hop's end");

    // A label TEST a stage after the carry rides back the same way: the
    // start is bound lean and carries the tested label from its membership.
    let tested =
        "MATCH (n:KA) WHERE n.userId <> 'u0' WITH DISTINCT n WITH n, n.id AS i WHERE n:Pinned RETURN i AS id, 2 AS ls ORDER BY id";
    let (rows, c) = rows_and_counters(&g, tested);
    assert_eq!(
        rows.iter().map(|r| r[0].clone()).collect::<Vec<_>>(),
        (0..400).filter(|i| i % 7 != 0 && i % 5 == 0).map(Value::Int).collect::<Vec<_>>()
    );
    assert_eq!(count(&c, FULL), 0, "a label test after a carry read its nodes in full: {c:#?}");
}
