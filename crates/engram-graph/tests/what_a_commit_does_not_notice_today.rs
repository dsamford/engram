//! What a transaction's commit does not notice, form by form, beside the nearest form it
//! does: a node another transaction makes meanwhile that a condition would have matched. A
//! form that gets through is pinned as it is today, so that the pin goes red on the day it
//! is held. And what refuses one statement that takes the oldest of a queue.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, GraphTxn, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn asked(g: &Graph, src: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows)
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    asked(g, src).unwrap_or_else(|e| panic!("run {src}: {e:?}"))
}

/// Committed by another transaction.
fn commit(g: &Graph, src: &str) {
    let (txn, _) = g.with_txn(g.open_txn(), || run(g, src));
    g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}"));
}

/// Whether the commit was refused as a conflict.
fn refused(g: &Graph, txn: GraphTxn) -> bool {
    match g.commit_owned(txn) {
        Ok(()) => false,
        Err(GraphError::TxnConflict) => true,
        Err(e) => panic!("the commit failed otherwise than by a conflict: {e:?}"),
    }
}

/// Six hundred `Item`s with an index on their owner and as many `Loose` ones with none, all
/// of owner `b` and kind `x`: past the size under which a label is walked whatever its
/// indexes. Six hundred `Depot`s with an index on `n`, from 1000 on, and a `Crate` stowed in
/// each of the first ten.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE INDEX item_owner FOR (n:Item) ON (n.owner)");
    run(&g, "CREATE INDEX depot_n FOR (n:Depot) ON (n.n)");
    for label in ["Item", "Loose"] {
        run(&g, &format!("UNWIND range(0, 599) AS k CREATE (:{label} {{k: k, owner: 'b', kind: 'x', seen: 0}})"));
    }
    run(&g, "UNWIND range(1000, 1599) AS n CREATE (:Depot {n: n, seen: 0})");
    run(&g, "MATCH (d:Depot) WHERE d.n < 1010 CREATE (:Crate {k: d.n, seen: 0})-[:STOWED_IN]->(d)");
    for _ in 0..2 {
        run(&g, "MATCH (n:Item {owner: 'nobody'}) RETURN n.k");
        run(&g, "MATCH (n:Depot {n: 0}) RETURN n.n");
    }
    g.set_precision_locking(true);
    g
}

/// A form, what another commits after it ran, and whether that refuses the commit.
type Case = (&'static str, &'static str, bool);

/// Each form finds nothing and its transaction writes; then the other commits, and then the
/// transaction does. Every verdict is told before any is held to what it should be.
fn check(cases: &[Case]) {
    let said = |refused: bool| if refused { "refused" } else { "gets through" };
    let mut wrong = Vec::new();
    for (own, beside, expected) in cases {
        let g = graph();
        let (txn, rows) = g.with_txn(g.open_txn(), || {
            let rows = run(&g, own);
            run(&g, "CREATE (:Kept)");
            rows
        });
        assert!(rows.is_empty(), "the premise: `{own}` finds nothing: {rows:?}");
        commit(&g, beside);
        let got = refused(&g, txn);
        println!("VERDICT {:<12} `{own}`  beside  `{beside}`", said(got));
        if got != *expected {
            wrong.push(format!("`{own}` beside `{beside}`: {}, not {}", said(got), said(*expected)));
        }
    }
    assert!(wrong.is_empty(), "what a commit notices is not what is written here: {wrong:#?}");
}

const NEW: &str = "CREATE (:Item {k: 7000, owner: 'new', kind: 'y'})";
const NEW_LOOSE: &str = "CREATE (:Loose {k: 7000, owner: 'new', kind: 'y'})";

/// AN `OR` WHOSE BRANCHES FIX DIFFERENT PROPERTIES holds nothing, in a statement that reads
/// or one that writes.
#[test]
fn an_or_over_two_properties_gets_through_today() {
    check(&[
        ("MATCH (n:Item) WHERE n.owner = 'new' OR n.k = 7000 RETURN n.k", NEW, false),
        ("MATCH (n:Item) WHERE n.owner = 'new' OR n.k = 7000 SET n.seen = 1", NEW, false),
        ("MATCH (n:Loose) WHERE n.owner = 'new' OR n.k = 7000 RETURN n.k", NEW_LOOSE, false),
        ("MATCH (n:Loose) WHERE n.owner = 'new' OR n.k = 7000 SET n.seen = 1", NEW_LOOSE, false),
    ]);
}

/// BESIDE AN EQUALITY the equality holds, and the `OR` is asked of who comes to hold it.
#[test]
fn an_or_over_two_properties_beside_an_equality_is_held() {
    let other = "CREATE (:Item {k: 7001, owner: 'new', kind: 'z'})";
    check(&[
        ("MATCH (n:Item) WHERE n.owner = 'new' AND (n.kind = 'y' OR n.k = 7000) RETURN n.k", NEW, true),
        ("MATCH (n:Item) WHERE n.owner = 'new' AND (n.kind = 'y' OR n.k = 7000) SET n.seen = 1", NEW, true),
        ("MATCH (n:Loose) WHERE n.owner = 'new' AND (n.kind = 'y' OR n.k = 7000) RETURN n.k", NEW_LOOSE, true),
        ("MATCH (n:Item) WHERE n.owner = 'new' AND (n.kind = 'y' OR n.k = 7000) RETURN n.k", other, false),
        ("MATCH (n:Item) WHERE n.owner = 'new' AND (n.kind = 'y' OR n.k = 7000) SET n.seen = 1", other, false),
    ]);
}

/// AN `OR` OVER ONE PROPERTY WITH NO INDEX, in a statement that only reads and finds none.
#[test]
fn an_or_over_one_property_with_no_index_gets_through_a_read_today() {
    check(&[
        ("MATCH (n:Loose) WHERE n.owner = 'new' OR n.owner = 'newer' RETURN n.k", NEW_LOOSE, false),
    ]);
}

/// The forms nearest to it are held: a list of the same values, a statement that writes, and
/// an index that answers.
#[test]
fn an_or_over_one_property_is_held_as_a_list_in_a_write_and_by_an_index() {
    check(&[
        ("MATCH (n:Loose) WHERE n.owner IN ['new', 'newer'] RETURN n.k", NEW_LOOSE, true),
        ("MATCH (n:Loose) WHERE n.owner = 'new' OR n.owner = 'newer' SET n.seen = 1", NEW_LOOSE, true),
        ("MATCH (n:Item) WHERE n.owner = 'new' OR n.owner = 'newer' RETURN n.k", NEW, true),
    ]);
}

/// A PATH TO AN END THAT IS NOT THERE, sought from that end by its index: another makes the
/// end and a relationship to it.
#[test]
fn a_path_to_an_end_that_is_not_there_gets_through_today() {
    let made = "CREATE (:Crate {k: 1, seen: 0})-[:STOWED_IN]->(:Depot {n: 9})";
    check(&[
        ("MATCH (x)-[:STOWED_IN]->(:Depot {n: 9}) RETURN x.k AS k", made, false),
        ("MATCH (x)-[:STOWED_IN]->(:Depot {n: 9}) SET x.seen = 1", made, false),
    ]);
}

/// The end looked for by itself is held.
#[test]
fn an_end_that_is_not_there_looked_for_by_itself_is_held() {
    let made = "CREATE (:Crate {k: 1, seen: 0})-[:STOWED_IN]->(:Depot {n: 9})";
    check(&[
        ("MATCH (d:Depot {n: 9}) RETURN d.n", made, true),
        ("MATCH (d:Depot {n: 9}) SET d.seen = 1", made, true),
    ]);
}

const TAKE: &str = "MATCH (n:Job) WHERE n.status = 'waiting' WITH n ORDER BY n.at LIMIT 1 SET n.status = 'taken'";

/// How a queue's waiting jobs are found.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Found {
    /// Sought by the index on their status.
    Sought,
    /// With no index: every job is read.
    Walked,
    /// With the index, among fewer jobs than are worth a seek: every job is read.
    WalkedAsFew,
}

const FOUND: [Found; 3] = [Found::Sought, Found::Walked, Found::WalkedAsFew];

/// Jobs 1, 2 and 3 wait, in that order, and those from 100 on are done.
fn queue(found: Found) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    if found != Found::Walked {
        run(&g, "CREATE INDEX job_status FOR (n:Job) ON (n.status)");
    }
    let last = if found == Found::WalkedAsFew { 200 } else { 700 };
    run(&g, &format!("UNWIND range(100, {last}) AS k CREATE (:Job {{k: k, at: k, status: 'done', note: 0}})"));
    run(&g, "UNWIND range(1, 3) AS k CREATE (:Job {k: k, at: k * 10, status: 'waiting', note: 0})");
    for _ in 0..2 {
        run(&g, "MATCH (n:Job {status: 'none'}) RETURN n.k");
    }
    g.set_precision_locking(true);
    g
}

fn status(g: &Graph, k: i64) -> Vec<Vec<Value>> {
    run(g, &format!("MATCH (n:Job {{k: {k}}}) RETURN n.status AS s"))
}

/// ONE STATEMENT TAKES THE OLDEST: what another commits after it ran and before its commit.
///
/// Where it walks its label, today, a job added behind refuses it too: the walk holds the
/// WHERE's equality whole, without the end of the page the jobs were read for. And it has
/// read every job's status, so a change of any refuses it.
#[test]
fn what_refuses_one_statement_that_takes_the_oldest() {
    let mut wrong = Vec::new();
    for found in FOUND {
        let walked = found != Found::Sought;
        for (what, beside, expected) in [
            ("nothing of the queue", "CREATE (:Other)", false),
            ("a job added that does not wait", "CREATE (:Job {k: 4, at: 5, status: 'done'})", false),
            ("a job added behind", "CREATE (:Job {k: 4, at: 40, status: 'waiting'})", walked),
            ("a job done, its status changed", "MATCH (n:Job {k: 150}) SET n.status = 'filed'", walked),
            ("a job added before", "CREATE (:Job {k: 4, at: 5, status: 'waiting'})", true),
            ("a job passed over, taken", "MATCH (n:Job {k: 2}) SET n.status = 'taken'", true),
            ("a job passed over, its time changed", "MATCH (n:Job {k: 2}) SET n.at = 25", true),
            ("a job passed over, deleted", "MATCH (n:Job {k: 2}) DELETE n", true),
            ("a job passed over, another property", "MATCH (n:Job {k: 2}) SET n.note = 1", false),
            ("the job taken, another property", "MATCH (n:Job {k: 1}) SET n.note = 1", true),
            ("the job taken, deleted", "MATCH (n:Job {k: 1}) DELETE n", true),
        ] {
            let g = queue(found);
            let (txn, _) = g.with_txn(g.open_txn(), || run(&g, TAKE));
            commit(&g, beside);
            let got = refused(&g, txn);
            println!("VERDICT {what}, {found:?}: refused {got}");
            if got != expected {
                wrong.push(format!("{what}, {found:?}: refused {got}, not {expected}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// IN AN OLDER TRANSACTION one statement does as two do: a job committed since the
/// transaction began, which it finds, refuses it, and run again it is taken. One it passes
/// over does not where the jobs are sought; where they are walked it does, today, as one
/// added behind after the statement ran.
#[test]
fn one_statement_in_an_older_transaction_is_refused_a_job_newer_than_it() {
    for found in FOUND {
        let sought = found == Found::Sought;
        for (what, at, stands, taken) in [("found", 5, false, 4), ("passed over", 40, sought, 1)] {
            let what = format!("a newer job, {what}, {found:?}");
            let g = queue(found);
            let txn = g.open_txn();
            commit(&g, &format!("CREATE (:Job {{k: 4, at: {at}, status: 'waiting', note: 0}})"));
            let (txn, took) = g.with_txn(txn, || asked(&g, TAKE));
            let stood = match took {
                Ok(_) => !refused(&g, txn),
                // The write says so itself, before any commit.
                Err(RunError::Graph(GraphError::TxnConflict)) => {
                    g.rollback_owned(txn);
                    false
                }
                Err(e) => panic!("{what}: {e:?}"),
            };
            assert_eq!(stood, stands, "{what}");
            if !stood {
                commit(&g, TAKE);
            }
            assert_eq!(status(&g, taken), vec![vec![Value::Str("taken".into())]], "{what}");
            let all = run(&g, "MATCH (n:Job) WHERE n.status = 'taken' RETURN n.k AS k");
            assert_eq!(all, vec![vec![Value::Int(taken)]], "{what}: one is taken");
        }
    }
}
