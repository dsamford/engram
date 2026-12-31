//! An algorithm run twice on one thread runs, the second time, over the graph as it
//! stands then: called with no statement open after one that ended, in the next batch of
//! a `CALL {} IN TRANSACTIONS`, and after the statement's own write.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::algo::{AlgoConfig, Algorithm, ProjectionKey};
use engram_graph::{Dir, Graph, SerialExec, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// Two nodes `P`.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    directly(&g, "CREATE (:P), (:P)");
    g
}

/// `src` with no transaction around it: each write is a commit of its own.
fn directly(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

/// `src` in a transaction of its own, committed after, as a session runs it.
fn as_a_session(g: &Graph, src: &str) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (txn, ran) = g.with_autocommit_txn(g.open_txn(), || run_query(g, &q, BTreeMap::new()));
    ran.unwrap_or_else(|e| panic!("run `{src}`: {e}"));
    g.commit_owned(txn).unwrap_or_else(|e| panic!("commit `{src}`: {e}"));
}

#[test]
fn a_run_with_no_statement_open_sees_what_was_committed_since_the_last() {
    let g = graph();
    let cfg = AlgoConfig {
        projection: ProjectionKey { labels: vec!["P".into()], types: Vec::new(), dir: Dir::Both, weight: None },
        ..AlgoConfig::default()
    };
    let nodes = || g.algo_run(Algorithm::Wcc, &cfg, &SerialExec).expect("a run").ids.len();
    directly(&g, "MATCH (p:P) RETURN count(p) AS n");
    assert_eq!(nodes(), 2, "the premise: both nodes");
    g.create_node(&["P".to_string()], &BTreeMap::new()).expect("a node");
    assert_eq!(nodes(), 3, "a run after a commit is over the graph from before it");
}

#[test]
fn a_batch_sees_what_the_batches_before_it_committed() {
    let g = graph();
    as_a_session(
        &g,
        "UNWIND range(1, 3) AS i CALL { WITH i CALL engram.algo.wcc.stats({nodeLabels: ['P']}) YIELD nodeCount \
         CREATE (:P {i: i, seen: nodeCount}) } IN TRANSACTIONS OF 1 ROWS",
    );
    let seen = directly(&g, "MATCH (p:P) WHERE p.i > 0 RETURN p.seen AS seen ORDER BY p.i");
    let each = [2, 3, 4].map(|n| vec![Value::Int(n)]);
    assert_eq!(seen, each, "a batch's algorithm ran over the graph from before the batches that stand");
}

#[test]
fn a_statement_sees_what_it_wrote_directly_between_two_calls() {
    let g = graph();
    let rows = directly(
        &g,
        "CALL engram.algo.wcc.stats({nodeLabels: ['P']}) YIELD nodeCount WITH nodeCount AS before CREATE (:P) \
         WITH before CALL engram.algo.wcc.stats({nodeLabels: ['P']}) YIELD nodeCount RETURN before, nodeCount AS after",
    );
    assert_eq!(rows, [[Value::Int(2), Value::Int(3)]], "the second call ran over the graph from before the write");
}
