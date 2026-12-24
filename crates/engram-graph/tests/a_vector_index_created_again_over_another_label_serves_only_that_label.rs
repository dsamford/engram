//! A vector index dropped and created again over another label serves only
//! that label's nodes, whatever a transaction opened before the change
//! records when it commits (remediation plan M39).
//!
//! A write resolves which vector indexes it touches against the definitions
//! it read when it ran; a transaction keeps that resolution, by index NAME,
//! until it commits. Opened while `faces` was over `:Old`, a transaction that
//! writes an `:Old` node with a vector still commits a change to `faces`
//! after `faces` has been created again over `:New` and built — and the fold
//! that keeps the built index current took the change as the new definition's
//! and inserted the `:Old` node's vector into an index of `:New` nodes, where
//! it sat until the next rebuild.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn ddl(g: &Graph, q: &str) {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{q}`: {e}"));
}

fn rows(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    let s = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_query(g, &s, BTreeMap::new())
        .unwrap_or_else(|e| panic!("run `{q}`: {e}"))
        .rows
}

/// The labels of every node `faces` answers.
fn answered(g: &Graph) -> Vec<String> {
    let mut out: Vec<String> = rows(
        g,
        "CALL db.index.vector.queryNodes('faces', 10, [1.0, 0.0]) YIELD node \
         RETURN labels(node)[0] AS l",
    )
    .into_iter()
    .map(|r| match &r[0] {
        Value::Str(s) => s.clone(),
        other => panic!("a label: {other:?}"),
    })
    .collect();
    out.sort();
    out
}

#[test]
fn a_vector_index_created_again_over_another_label_serves_only_that_label() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ddl(&g, "CREATE VECTOR INDEX faces FOR (n:Old) ON (n.v)");
    ddl(&g, "CREATE (:Old {v: [1.0, 0.0]})");
    assert_eq!(answered(&g), vec!["Old".to_string()], "the old definition answers its node");

    // A transaction writes an :Old node while `faces` is still over :Old.
    let txn = g.open_txn();
    let (txn, wrote) = g.with_txn(txn, || {
        run_query(
            &g,
            &parse_statement("CREATE (:Old {v: [0.9, 0.1]})").expect("parses"),
            BTreeMap::new(),
        )
    });
    wrote.expect("the buffered write");

    // `faces` is created again over :New, and built over :New's nodes.
    ddl(&g, "DROP INDEX faces");
    ddl(&g, "CREATE VECTOR INDEX faces FOR (n:New) ON (n.v)");
    ddl(&g, "CREATE (:New {v: [1.0, 0.0]}), (:New {v: [0.0, 1.0]})");
    assert_eq!(answered(&g), vec!["New".to_string(), "New".to_string()]);

    // The transaction commits its change, noted against the old definition.
    g.commit_owned(txn).expect("commit");
    assert_eq!(
        answered(&g),
        vec!["New".to_string(), "New".to_string()],
        "an index over :New answered a node of another label"
    );
}

/// The other side of the same race: a transaction opened before `faces`
/// existed writes a node `faces` covers. Its write resolved against a list
/// holding no vector index, so it records no change for `faces`; `faces` is
/// created and built before the transaction commits, without the node. The
/// commit finds the list it resolved against is no longer the graph's and
/// has every index rebuild, so the node is found.
#[test]
fn a_node_committed_by_a_transaction_opened_before_its_vector_index_existed_is_found() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let txn = g.open_txn();
    let (txn, wrote) = g.with_txn(txn, || {
        run_query(
            &g,
            &parse_statement("CREATE (:New {v: [0.9, 0.1]})").expect("parses"),
            BTreeMap::new(),
        )
    });
    wrote.expect("the buffered write");

    ddl(&g, "CREATE VECTOR INDEX faces FOR (n:New) ON (n.v)");
    ddl(&g, "CREATE (:New {v: [1.0, 0.0]})");
    assert_eq!(answered(&g), vec!["New".to_string()], "built before the transaction commits");

    g.commit_owned(txn).expect("commit");
    assert_eq!(
        answered(&g),
        vec!["New".to_string(), "New".to_string()],
        "the transaction's node is missing from the index"
    );
}
