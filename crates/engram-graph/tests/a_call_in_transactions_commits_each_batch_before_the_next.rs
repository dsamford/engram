#![allow(clippy::disallowed_methods)]
//! `CALL { … } IN TRANSACTIONS [OF n ROWS]` commits a batch of rows at a
//! time (ledger L-2211).
//!
//! The batch size was accepted and dropped: the whole statement was one
//! transaction, holding every batch's writes until its one commit. Each
//! statement here runs as the server runs an autocommit statement (its
//! transaction installed by `with_autocommit_txn`, committed after), and is
//! held to what its batches left: a failure after the first batch leaves
//! that batch's rows, which one transaction would have undone.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const COMMITTED: &str = "interp.CALL IN TRANSACTIONS committed a batch";

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

/// What an autocommit statement answered, and the counters it fired.
type Answered = (Result<Vec<Vec<Value>>, String>, BTreeMap<String, u64>);

/// `src` as an autocommit statement: its rows, and the counters it fired.
fn autocommit(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> Answered {
    let (r, c) = engram_observe::with_counters(|| {
        let q = parse_statement(src).map_err(|e| e.to_string())?;
        let txn = g.open_txn();
        let (txn, r) = g.with_autocommit_txn(txn, || run_query(g, &q, params));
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
    });
    (r, c.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn ok(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let (r, c) = autocommit(g, src, BTreeMap::new());
    (r.unwrap_or_else(|e| panic!("{src}: {e}")), c)
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn n_of(g: &Graph, label: &str) -> i64 {
    match ok(g, &format!("MATCH (x:{label}) RETURN count(x) AS n")).0[0][0] {
        Value::Int(n) => n,
        ref v => panic!("{v:?}"),
    }
}

/// Twenty-five rows of ten: three batches, each committed.
#[test]
fn each_batch_of_rows_is_committed() {
    let g = graph();
    let (_, c) = ok(&g, "UNWIND range(1, 25) AS i CALL { WITH i CREATE (:X {i: i}) } IN TRANSACTIONS OF 10 ROWS");
    assert_eq!(count(&c, COMMITTED), 3, "{c:#?}");
    assert_eq!(n_of(&g, "X"), 25);
    // With no size, a batch is 1,000 rows.
    let (_, c) = ok(&g, "UNWIND range(1, 2500) AS i CALL { WITH i CREATE (:Y {i: i}) } IN TRANSACTIONS");
    assert_eq!(count(&c, COMMITTED), 3, "{c:#?}");
    assert_eq!(n_of(&g, "Y"), 2500);
    // The size a parameter.
    let p = BTreeMap::from([("n".to_string(), Value::Int(5))]);
    let (r, c) = autocommit(&g, "UNWIND range(1, 25) AS i CALL { WITH i CREATE (:Z {i: i}) } IN TRANSACTIONS OF $n ROWS", p);
    r.expect("a parameter's size");
    assert_eq!(count(&c, COMMITTED), 5, "{c:#?}");
}

/// A batch whose body fails is undone and the statement fails; the batches
/// before it stand. As one transaction, nothing would.
#[test]
fn a_failing_batch_leaves_the_batches_before_it() {
    let g = graph();
    let (r, _) = autocommit(
        &g,
        "UNWIND range(1, 25) AS i CALL { WITH i CREATE (:X {i: i, r: 10 / (15 - i)}) } IN TRANSACTIONS OF 10 ROWS",
        BTreeMap::new(),
    );
    assert!(r.is_err(), "the fifteenth row divides by zero: {r:?}");
    assert_eq!(n_of(&g, "X"), 10, "the first batch stands, the second is undone");
    let (r, _) = autocommit(&g, "UNWIND range(1, 25) AS i CALL { WITH i CREATE (:W {i: i, r: 10 / (15 - i)}) }", BTreeMap::new());
    assert!(r.is_err());
    assert_eq!(n_of(&g, "W"), 0, "without IN TRANSACTIONS the statement is one transaction");
}

/// The clauses after the CALL read what every batch wrote, as Neo4j's do
/// (5.26.33: 25 and 25), and a body reads what the statement read before.
#[test]
fn the_clauses_after_read_every_batch() {
    let g = graph();
    let (rows, _) = ok(
        &g,
        "UNWIND range(1, 25) AS i CALL { WITH i CREATE (:X {i: i}) } IN TRANSACTIONS OF 10 ROWS \
         WITH count(*) AS c MATCH (x:X) RETURN c, count(x) AS n",
    );
    assert_eq!(rows, [vec![Value::Int(25), Value::Int(25)]]);
    ok(&g, "CREATE (:Pre)");
    let (rows, _) = ok(
        &g,
        "MATCH (p:Pre) UNWIND range(1, 5) AS i CALL { WITH p, i CREATE (p)-[:R]->(:Y {i: i}) } \
         IN TRANSACTIONS OF 2 ROWS RETURN count(*) AS n",
    );
    assert_eq!(rows, [vec![Value::Int(5)]]);
    assert_eq!(ok(&g, "MATCH (:Pre)-[:R]->(y:Y) RETURN count(y) AS n").0, [vec![Value::Int(5)]]);
    // A body that only reads returns its rows, batch by batch.
    let (rows, _) = ok(&g, "UNWIND range(1, 5) AS i CALL { WITH i RETURN i * 2 AS d } IN TRANSACTIONS OF 2 ROWS RETURN sum(d) AS s");
    assert_eq!(rows, [vec![Value::Int(30)]]);
}

/// An application's retraction: the
/// stale edges of every stamped asset deleted ten assets a transaction, and
/// their count summed.
#[test]
fn the_projectors_retraction_deletes_ten_assets_a_transaction() {
    let g = graph();
    ok(
        &g,
        "UNWIND range(1, 23) AS a CREATE (k:Garnet {id: a, acornTone: 'run-2'}) \
         WITH k, a UNWIND range(1, 4) AS e CREATE (k)-[:OVERLOOKS {acornBloom: CASE WHEN e <= 2 THEN 'run-1' ELSE 'run-2' END}]->(:Cowslip {id: a * 10 + e})",
    );
    let p = BTreeMap::from([("runId".to_string(), Value::Str("run-2".into()))]);
    let (r, c) = autocommit(
        &g,
        "MATCH (a:Garnet) WHERE a.acornTone = $runId \
         WITH a, COUNT { (a)-[:OVERLOOKS]->() } AS held WHERE held > 0 \
           AND NOT coalesce(a.cinderGirth = $runId AND held = a.cinderGlow, false) \
         CALL { WITH a MATCH (a)-[v:OVERLOOKS]->(:Cowslip) WHERE v.acornBloom IS NULL OR v.acornBloom <> $runId \
                DELETE v RETURN count(v) AS retracted } IN TRANSACTIONS OF 10 ROWS \
         RETURN sum(retracted) AS retractedCount",
        p,
    );
    assert_eq!(r.expect("the retraction"), [vec![Value::Int(46)]], "two stale edges on each of 23 assets");
    assert_eq!(count(&c, COMMITTED), 3, "23 assets, ten a transaction: {c:#?}");
    assert_eq!(ok(&g, "MATCH ()-[v:OVERLOOKS]->() RETURN count(v) AS n").0, [vec![Value::Int(46)]]);
}

/// Inside a follower replay's transaction (ledger L-2378) it runs as one CALL
/// of that transaction: no batch commits on its own, the replay's commit takes
/// every batch and its rollback none, and the statement reads what each batch
/// wrote. The same transaction refuses it when it is no replay, and a replay
/// still refuses one after a write clause, which its primary refused.
#[test]
fn inside_a_follower_replay_it_is_one_call_of_the_replay() {
    const REPLAYED: &str = "interp.a follower replay ran CALL IN TRANSACTIONS as one CALL of its transaction";
    let g = graph();
    let q = parse_statement(
        "UNWIND range(1, 25) AS i CALL { WITH i CREATE (:X {i: i}) } IN TRANSACTIONS OF 10 ROWS \
         WITH count(*) AS made MATCH (x:X) RETURN made, count(x) AS seen",
    )
    .expect("parses");
    let replay = |q: &engram_cypher::Query| {
        let (out, c) = engram_observe::with_counters(|| {
            let txn = g.open_txn();
            let (txn, r) =
                g.with_txn(txn, || engram_graph::follower::with_replay(true, || run_query(&g, q, BTreeMap::new())));
            (txn, r.map(|result| result.rows).map_err(|e| e.to_string()))
        });
        (out, c.into_iter().map(|(k, v)| (k.to_string(), v)).collect::<BTreeMap<String, u64>>())
    };

    let ((txn, r), c) = replay(&q);
    assert_eq!(r.expect("a replay runs it"), [vec![Value::Int(25), Value::Int(25)]], "it reads every batch it wrote");
    assert_eq!(count(&c, REPLAYED), 1, "{c:#?}");
    assert_eq!(count(&c, COMMITTED), 0, "no batch committed on its own: {c:#?}");
    g.rollback_owned(txn);
    assert_eq!(n_of(&g, "X"), 0, "the replay undone leaves no batch");

    let ((txn, r), _) = replay(&q);
    r.expect("a replay runs it");
    g.commit_owned(txn).expect("the replay commits");
    assert_eq!(n_of(&g, "X"), 25, "every batch, at the replay's one commit");

    // No replay: the explicit transaction refuses it.
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || run_query(&g, &q, BTreeMap::new()));
    assert!(r.expect_err("no replay").to_string().contains("implicit transaction"));
    g.rollback_owned(txn);

    // A write before it, refused in a replay as its primary refused it.
    let after_write = parse_statement(
        "CREATE (:W) WITH 1 AS one UNWIND range(1, 3) AS i CALL { WITH i CREATE (:X {i: i}) } IN TRANSACTIONS",
    )
    .expect("parses");
    let ((txn, r), _) = replay(&after_write);
    assert!(r.expect_err("after a write").contains("after a write clause is not supported"));
    g.rollback_owned(txn);
    assert_eq!(n_of(&g, "X"), 25);
}

/// Inside an explicit transaction it is refused, and after a write clause,
/// as Neo4j 5.26.33 refuses both; a RETRY for too long, a REPORT STATUS with no
/// error to go on past, and a size that is not a positive integer are refused
/// by name.
#[test]
fn what_is_not_modelled_is_refused() {
    let g = graph();
    let q = parse_statement("UNWIND range(1, 3) AS i CALL { WITH i CREATE (:X {i: i}) } IN TRANSACTIONS").expect("parses");
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || run_query(&g, &q, BTreeMap::new()));
    let refused = r.expect_err("inside an explicit transaction").to_string();
    assert!(refused.contains("implicit transaction"), "{refused}");
    g.rollback_owned(txn);
    assert_eq!(n_of(&g, "X"), 0);
    for (src, says) in [
        ("UNWIND range(1, 3) AS i CALL { WITH i CREATE (:X {i: i}) } IN TRANSACTIONS OF 0 ROWS", "'0' is not a valid value"),
        (
            "CREATE (:X {i: 0}) WITH 1 AS one UNWIND range(1, 3) AS i CALL { WITH i CREATE (:X {i: i}) } IN TRANSACTIONS",
            "after a write clause is not supported",
        ),
        ("UNWIND range(1, 3) AS i CALL { WITH i CREATE (:X {i: i}) } IN TRANSACTIONS OF 'ten' ROWS", "positive integer"),
        ("UNWIND range(1, 3) AS i CALL { WITH i CREATE (:X {i: i}) } IN TRANSACTIONS OF 2 ROWS ON ERROR RETRY 301 SECONDS", "from 0 to 300"),
        ("UNWIND range(1, 3) AS i CALL { WITH i CREATE (:X {i: i}) } IN TRANSACTIONS REPORT STATUS AS s", "REPORT STATUS"),
    ] {
        let (r, _) = autocommit(&g, src, BTreeMap::new());
        let e = r.expect_err(src);
        assert!(e.contains(says), "{src}: {e}");
    }
    assert_eq!(n_of(&g, "X"), 0);
}
