//! A list predicate, a comprehension or a reduce that reads a carried node
//! by its properties reads those properties, and not the node whole (ledger
//! L-2293).
//!
//! A WITH that carries a node on is asked what the clauses after it read of
//! the node, so that the node is bound with those properties alone. The
//! walk that answers (`group_key_prop_only`) took a comprehension that
//! mentions the node at all for a use of the node whole: `WITH DISTINCT node
//! WHERE any(x IN node.embedding WHERE x <> 0.0)`, a clause of the
//! application's constrained similarity search, made the MATCH before it bind
//! every property of every node it kept. In process, 18,000 of 18,000
//! candidates were read in full to score the 800 the filters left.
//!
//! Held here by the count of nodes read in full, which is nothing where a
//! comprehension reads the node by property: a list predicate, a list
//! comprehension with a filter and a map, and a reduce, each after a WITH
//! that carries the node. With the answers of the general path. CONTROL: a
//! comprehension whose own variable shadows the node's name, one that reads
//! the node bare, and a map projection of everything still read it whole,
//! and answer the same.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_observe::with_trace;
use engram_store::Store;

const FULL: &str = "graph.nodes materialised in full";
const BY_PROPERTY: &str = "interp.comprehension over a carry reads it by its properties alone";

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    run_query(g, &parse_statement(src).expect("parses"), BTreeMap::new())
        .unwrap_or_else(|e| panic!("{src}: {e:?}"))
        .rows
}

/// 400 articles of seven owners, each with three scores (one in five has a
/// zero among them) and a body of two kilobytes nothing here reads.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let body = "b".repeat(2_000);
    for i in 0..400i64 {
        let scores: Vec<Value> = vec![Value::Int(i % 5), Value::Int(1 + i % 3), Value::Int(7)];
        let props = BTreeMap::from([
            ("id".to_string(), Value::Int(i)),
            ("userId".to_string(), Value::Str(format!("u{}", i % 7))),
            ("scores".to_string(), Value::List(scores.into())),
            ("body".to_string(), Value::Str(body.clone())),
        ]);
        g.create_node(&["KA".to_string()], &props).expect("an article");
    }
    g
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

const HEAD: &str = "MATCH (n:KA) WHERE n.userId <> 'u0' WITH n WHERE n.id >= 0 ";

#[test]
fn a_comprehension_that_reads_the_carried_node_by_property_reads_no_node_in_full() {
    let g = graph();
    // 400 articles less the 58 of u0; of those, the ones with no zero score.
    let kept = (0..400i64).filter(|i| i % 7 != 0 && i % 5 != 0).count() as i64;
    for (what, tail, want) in [
        (
            "a list predicate, as the similarity search writes it",
            "WITH DISTINCT n WHERE size(n.scores) = 3 AND all(x IN n.scores WHERE x <> 0) RETURN count(n) AS c, min(n.id) AS least",
            vec![Value::Int(kept), Value::Int(1)],
        ),
        (
            "a list comprehension with a filter and a map",
            "WITH DISTINCT n WHERE size([x IN n.scores WHERE x > 0 | x + n.id]) = 3 RETURN count(n) AS c, min(n.id) AS least",
            vec![Value::Int(kept), Value::Int(1)],
        ),
        (
            "a reduce",
            "WITH DISTINCT n WHERE reduce(p = 1, x IN n.scores | p * x) <> 0 RETURN count(n) AS c, min(n.id) AS least",
            vec![Value::Int(kept), Value::Int(1)],
        ),
    ] {
        let q = format!("{HEAD}{tail}");
        let (rows, c) = rows_and_counters(&g, &q);
        assert_eq!(rows, vec![want], "{what}: {q}");
        assert_eq!(count(&c, FULL), 0, "{what}: nodes were read in full for a comprehension over a property: {c:#?}");
        assert!(count(&c, BY_PROPERTY) >= 1, "{what}: {c:#?}");
    }
}

#[test]
fn a_comprehension_that_can_see_the_node_itself_still_reads_it_whole() {
    let g = graph();
    let carried = (0..400i64).filter(|i| i % 7 != 0).count() as i64;
    let kept = (0..400i64).filter(|i| i % 7 != 0 && i % 5 != 0).count() as i64;
    for (what, tail, want) in [
        (
            "its own variable shadows the node's name",
            "WITH DISTINCT n WHERE all(n IN n.scores WHERE n <> 0) RETURN count(n) AS c",
            vec![Value::Int(kept)],
        ),
        (
            "it reads the node bare",
            "WITH DISTINCT n WHERE size([x IN n.scores WHERE n IS NOT NULL]) = 3 RETURN count(n) AS c",
            vec![Value::Int(carried)],
        ),
        (
            "a map projection of everything",
            "WITH DISTINCT n WHERE size(keys(n {.*})) = 4 RETURN count(n) AS c",
            vec![Value::Int(carried)],
        ),
    ] {
        let q = format!("{HEAD}{tail}");
        let (rows, c) = rows_and_counters(&g, &q);
        assert_eq!(rows, vec![want], "{what}: {q}");
        assert!(count(&c, FULL) >= carried as u64, "{what}: the node is read whole here: {c:#?}");
    }
}
