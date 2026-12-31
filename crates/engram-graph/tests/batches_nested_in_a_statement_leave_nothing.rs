#![allow(clippy::disallowed_methods)]
//! A `CALL { … } IN TRANSACTIONS` inside another CALL, or in an arm of a UNION,
//! committed what the statement wrote around it, and a statement that then failed
//! left it behind (ledger L-2772). It is refused, and nothing is written.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// `src` as the server runs an autocommit statement.
fn autocommit(g: &Graph, src: &str) -> Result<Vec<Vec<Value>>, String> {
    let q = parse_statement(src).map_err(|e| format!("does not parse: {e}"))?;
    let txn = g.open_txn();
    let (txn, r) = g.with_autocommit_txn(txn, || run_query(g, &q, BTreeMap::new()));
    match r {
        Ok(result) => {
            g.commit_owned(txn).map_err(|e| e.to_string())?;
            Ok(result.rows)
        }
        Err(e) => {
            g.rollback_owned(txn);
            Err(e.to_string())
        }
    }
}

/// The error `src` ends in, and how many `:Outer` nodes it left.
fn left_by(src: &str) -> (String, Vec<Vec<Value>>) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let e = autocommit(&g, src).expect_err(src);
    (e, autocommit(&g, "MATCH (n:Outer) RETURN count(n) AS n").expect("a count"))
}

fn leaves_nothing(src: &str, words: &str) {
    let (e, left) = left_by(src);
    assert!(e.contains(words), "`{src}`: {e}");
    assert_eq!(left, [vec![Value::Int(0)]], "`{src}` ended in `{e}` and left its write");
}

/// THE CONTROL: without the inner batches a failed statement leaves nothing.
#[test]
fn without_batches_a_failed_statement_leaves_nothing() {
    leaves_nothing("CREATE (:Outer) WITH 1 AS x CALL { WITH x CREATE (:Inner) RETURN 1 AS y } RETURN 1 / (y - 1) AS v", "zero");
}

#[test]
fn batches_inside_a_call_after_a_write_leave_nothing() {
    leaves_nothing(
        "CREATE (:Outer) WITH 1 AS x \
         CALL { WITH x CALL { WITH x CREATE (:Inner) } IN TRANSACTIONS RETURN 1 AS y } RETURN 1 / (y - 1) AS v",
        "inside another subquery",
    );
}

#[test]
fn batches_in_a_later_arm_of_a_union_leave_nothing() {
    leaves_nothing(
        "CREATE (:Outer) RETURN 1 AS v UNION ALL \
         UNWIND [1] AS i CALL { WITH i CREATE (:Inner) } IN TRANSACTIONS RETURN 1 / (i - 1) AS v",
        "a UNION without",
    );
}

/// Batches in batches: the outer batch fails after the inner one committed.
#[test]
fn batches_inside_a_batch_leave_nothing() {
    leaves_nothing(
        "UNWIND [1] AS x CALL { WITH x CREATE (:Outer) WITH x \
         CALL { WITH x CALL { WITH x CREATE (:Inner) } IN TRANSACTIONS RETURN 1 AS y } RETURN 1 / (y - 1) AS v } \
         IN TRANSACTIONS RETURN v",
        "inside another subquery",
    );
}
