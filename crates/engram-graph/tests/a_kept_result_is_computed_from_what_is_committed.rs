//! `mutate` keeps an algorithm's result for every session of the graph, at once
//! and past a ROLLBACK. So a result is computed from what is committed: in a
//! transaction that has written the call is refused by name, whether the
//! transaction is a client's or one statement's own. A projection built from rows
//! over the writes of a batch that is undone goes with them, so no mode reads it
//! after; one built over writes that were committed stands. A transaction that has
//! only read keeps its result, and `stream` and `stats` answer from its own writes.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Vec<Vec<Value>>;

fn run(g: &Graph, src: &str) -> Result<Rows, String> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn ok(g: &Graph, src: &str) -> Rows {
    run(g, src).unwrap_or_else(|e| panic!("`{src}`: {e}"))
}

/// `src` as a server runs a statement by itself: a transaction of its own,
/// committed if it answers.
fn autocommit(g: &Graph, src: &str) -> Result<Rows, String> {
    let (txn, r) = g.with_autocommit_txn(g.open_txn(), || run(g, src));
    match r {
        Ok(rows) => g.commit_owned(txn).map(|()| rows).map_err(|e| e.to_string()),
        Err(e) => {
            g.rollback_owned(txn);
            Err(e)
        }
    }
}

/// Two stops, one way between them.
fn two_stops() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ok(&g, "CREATE (:Stop {k: 0})-[:WAY]->(:Stop {k: 1})");
    g
}

fn count(n: i64) -> Rows {
    vec![vec![Value::Int(n)]]
}

fn mutate(key: &str) -> String {
    format!("CALL engram.algo.degree.mutate({{nodeLabels: ['Stop'], mutateKey: '{key}'}}) YIELD nodeCount RETURN nodeCount")
}

fn served(g: &Graph, key: &str) -> Result<Rows, String> {
    run(g, &format!("CALL engram.algo.result.stream({{mutateKey: '{key}'}}) YIELD nodeId RETURN count(nodeId)"))
}

fn refused(r: Result<Rows, String>, what: &str) {
    match r {
        Err(e) => assert!(e.contains("cannot run in a transaction that has written"), "{what}: refused by name: {e}"),
        Ok(rows) => panic!("{what}: a result was kept over writes nobody committed: {rows:?}"),
    }
}

#[test]
fn a_transaction_that_has_written_keeps_no_result() {
    let g = two_stops();
    g.begin_txn().expect("begin");
    ok(&g, "CREATE (:Stop {k: 2})");
    refused(run(&g, &mutate("kept")), "a client's transaction");
    // What answers this transaction alone is computed from its writes.
    assert_eq!(ok(&g, "CALL engram.algo.degree.stream({nodeLabels: ['Stop']}) YIELD nodeId RETURN count(nodeId)"), count(3));
    assert_eq!(ok(&g, "CALL engram.algo.degree.stats({nodeLabels: ['Stop']}) YIELD nodeCount RETURN nodeCount"), count(3));
    g.rollback_txn();
    assert!(served(&g, "kept").is_err(), "nothing is served under the key");
    assert_eq!(ok(&g, "CALL engram.algo.result.list() YIELD mutateKey RETURN count(mutateKey)"), count(0));

    // Refused, it left a result under the same key as it was.
    ok(&g, &mutate("kept"));
    g.begin_txn().expect("begin");
    ok(&g, "MATCH (s:Stop) DETACH DELETE s");
    refused(run(&g, &mutate("kept")), "a transaction that deleted");
    g.rollback_txn();
    assert_eq!(served(&g, "kept"), Ok(count(2)));
}

/// A statement by itself is a transaction too: what it wrote before the call is
/// not committed when the call runs.
#[test]
fn a_statement_that_has_written_keeps_no_result() {
    let g = two_stops();
    let wrote = format!("CREATE (:Stop {{k: 2}}) WITH count(*) AS made {}", mutate("kept"));
    refused(autocommit(&g, &wrote), "a statement that wrote before the call");
    assert_eq!(ok(&g, "MATCH (s:Stop) RETURN count(s)"), count(2), "the refused statement left its write");
    assert_eq!(autocommit(&g, &mutate("kept")), Ok(count(2)), "the call by itself is answered");
    assert_eq!(served(&g, "kept"), Ok(count(2)));
}

#[test]
fn a_transaction_that_has_only_read_keeps_its_result() {
    let g = two_stops();
    g.begin_txn().expect("begin");
    ok(&g, "MATCH (s:Stop) RETURN count(s)");
    assert_eq!(ok(&g, &mutate("read")), count(2));
    g.rollback_txn();
    assert_eq!(served(&g, "read"), Ok(count(2)));

    g.begin_txn().expect("begin");
    ok(&g, "CREATE (:Stop {k: 2})");
    g.commit_txn().expect("commit");
    assert_eq!(ok(&g, &mutate("read")), count(3), "after the commit it is computed anew");
}

/// A projection built from rows holds the nodes and the weights of the
/// transaction it was built in: a batch that failed is undone, and takes with it
/// the one it built over its writes, for every mode; the statement goes on.
#[test]
fn a_projection_built_over_writes_keeps_no_result() {
    let g = two_stops();
    let project = "CALL engram.algo.project({name: 'lot', nodeLabels: ['Stop'], edges: []}) YIELD projection";
    let kept = "CALL engram.algo.degree.mutate({projection: 'lot', mutateKey: 'lot'}) YIELD nodeCount RETURN nodeCount";
    refused(autocommit(&g, &format!("CREATE (:Stop {{k: 2}}) WITH count(*) AS made {project} {kept}")), "one statement");
    let batch = |body: &str| {
        format!(
            "UNWIND [1] AS i CALL (i) {{ {body} {project} RETURN 1 / (i - 1) AS never }} \
             IN TRANSACTIONS ON ERROR CONTINUE WITH count(*) AS batches {kept}"
        )
    };
    match autocommit(&g, &batch("CREATE (:Stop {k: 3}) WITH i")) {
        Err(e) => assert!(e.contains("no projection `lot`"), "a batch that was undone: {e}"),
        Ok(rows) => panic!("a batch that was undone: a result was kept over writes nobody committed: {rows:?}"),
    }
    assert!(served(&g, "lot").is_err(), "nothing is served under the key");
    let kept_on = "CALL engram.algo.degree.write({projection: 'lot', writeProperty: 'd'}) YIELD nodesWritten RETURN nodesWritten";
    let e = autocommit(&g, &batch("CREATE (:Stop {k: 3}) WITH i").replace(kept, kept_on)).expect_err("a write of it");
    assert!(e.contains("no projection `lot`"), "{e}");
    assert_eq!(ok(&g, "MATCH (s:Stop) WHERE s.d IS NOT NULL RETURN count(s)"), count(0), "nothing of it is stored");
    // The control: the same projections with nothing written.
    assert_eq!(autocommit(&g, &batch("")), Ok(count(2)));
    assert_eq!(autocommit(&g, &format!("{project} {kept}")), Ok(count(2)));
}

/// A batch that is committed leaves its projection to the clauses after it.
#[test]
fn a_projection_built_over_writes_that_were_committed_stands() {
    let g = two_stops();
    let batches = "UNWIND [1] AS i CALL (i) { CREATE (:Stop {k: 2}) WITH i \
                   CALL engram.algo.project({name: 'lot', nodeLabels: ['Stop'], edges: []}) YIELD projection \
                   RETURN projection } IN TRANSACTIONS WITH count(*) AS batches \
                   CALL engram.algo.degree.mutate({projection: 'lot', mutateKey: 'lot'}) YIELD nodeCount RETURN nodeCount";
    assert_eq!(autocommit(&g, batches), Ok(count(3)));
    assert_eq!(served(&g, "lot"), Ok(count(3)));
    assert_eq!(ok(&g, "MATCH (s:Stop) RETURN count(s)"), count(3), "what it was computed from is committed");
}

/// `write`'s own refusal in an open transaction says where each mode goes.
#[test]
fn the_refusal_of_write_says_what_answers_there() {
    let g = two_stops();
    g.begin_txn().expect("begin");
    let e = run(&g, "CALL engram.algo.degree.write({nodeLabels: ['Stop'], writeProperty: 'd'}) YIELD nodesWritten RETURN nodesWritten")
        .expect_err("a write in an open transaction");
    g.rollback_txn();
    assert!(e.contains("Use `stream` here") && e.contains("where the transaction has written nothing"), "{e}");
}
