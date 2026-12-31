//! `CALL (x) { .. } IN TRANSACTIONS` and `CALL { WITH x .. } IN TRANSACTIONS` are read alike,
//! with `CONCURRENT` and without, and refused alike.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const COMMITTED: &str = "interp.CALL IN TRANSACTIONS committed a batch";

/// What an autocommit statement answered, and how many batches it committed.
type Answered = (Result<Vec<Vec<Value>>, String>, u64);

fn autocommit(g: &Graph, src: &str) -> Answered {
    let params = BTreeMap::from([("n".to_string(), Value::Int(2)), ("none".to_string(), Value::Null)]);
    let (r, c) = engram_observe::with_counters(|| {
        let q = parse_statement(src).map_err(|e| e.to_string())?;
        let (txn, r) = g.with_autocommit_txn(g.open_txn(), || run_query(g, &q, params));
        match r {
            Ok(r) => g.commit_owned(txn).map(|()| r.rows).map_err(|e| e.to_string()),
            Err(e) => {
                g.rollback_owned(txn);
                Err(e.to_string())
            }
        }
    });
    (r, c.get(COMMITTED).copied().unwrap_or(0))
}

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn made(g: &Graph) -> Vec<Vec<Value>> {
    autocommit(g, "MATCH (n:Made) RETURN n.i AS i ORDER BY i").0.expect("the read")
}

const CALLS: [&str; 3] = [
    "CALL (i) { CREATE (:Made {i: i}) }",
    "CALL (*) { CREATE (:Made {i: i}) }",
    "CALL { WITH i CREATE (:Made {i: i}) }",
];

#[test]
fn every_form_runs_a_batch_a_transaction() {
    let five: Vec<Vec<Value>> = (1..=5).map(|i| vec![Value::Int(i)]).collect();
    for call in CALLS {
        for (behind, batches) in [
            ("", 0),
            ("IN TRANSACTIONS", 1),
            ("IN TRANSACTION OF 2 ROW", 3),
            ("IN TRANSACTIONS OF 2 ROWS", 3),
            ("in transactions of $n rows", 3),
            ("IN TRANSACTIONS OF 1 + 1 ROWS", 3),
            ("IN CONCURRENT TRANSACTIONS OF 2 ROWS", 3),
            ("IN 3 CONCURRENT TRANSACTIONS OF 2 ROWS", 3),
            ("IN $n CONCURRENT TRANSACTIONS OF 2 ROWS", 3),
            ("IN $n CONCURRENT TRANSACTION OF $n ROWS", 3),
            ("IN -1 CONCURRENT TRANSACTIONS OF 2 ROWS", 3),
            ("IN 3 CONCURRENT TRANSACTIONS", 1),
            ("IN TRANSACTIONS OF 2 ROWS ON ERROR FAIL", 3),
            ("in transactions of 2 rows on error continue", 3),
            ("IN 2 CONCURRENT TRANSACTIONS OF 2 ROWS ON ERROR BREAK", 3),
            ("IN TRANSACTIONS OF 2 ROWS ON ERROR CONTINUE REPORT STATUS AS s", 3),
            ("IN TRANSACTIONS OF 2 ROWS REPORT STATUS AS s ON ERROR BREAK", 3),
            ("IN TRANSACTIONS OF 2 ROWS ON ERROR RETRY", 3),
            ("IN TRANSACTIONS OF 2 ROWS ON ERROR RETRY RETURN count(*) AS c", 3),
            ("IN TRANSACTIONS OF 2 ROWS ON ERROR RETRY WITH i WHERE i > 9 RETURN i", 3),
            ("in transactions of 2 rows on error retry for 3 seconds", 3),
            ("IN TRANSACTIONS OF 2 ROWS ON ERROR RETRY 0.5 SEC THEN FAIL", 3),
            ("IN 2 CONCURRENT TRANSACTIONS OF 2 ROWS ON ERROR RETRY $n SECOND THEN BREAK REPORT STATUS AS s", 3),
            ("IN TRANSACTIONS OF 2 ROWS REPORT STATUS AS s ON ERROR RETRY (1 + 1) SECONDS THEN CONTINUE", 3),
            ("IN TRANSACTIONS OF 2 ROWS ON ERROR RETRY FOR toInteger('300') SECONDS THEN CONTINUE", 3),
            ("IN TRANSACTIONS OF 2 ROWS ON ERROR RETRY THEN CONTINUE", 3),
        ] {
            let g = graph();
            let (r, committed) = autocommit(&g, &format!("UNWIND range(1, 5) AS i {call} {behind}"));
            assert!(r.is_ok(), "{call} {behind}: {r:?}");
            assert_eq!((made(&g), committed), (five.clone(), batches), "{call} {behind}");
        }
        // What the body returns is bound for each of its rows.
        let g = graph();
        let returned = call.replace(" }", " RETURN i * 2 AS d }");
        let src = format!("UNWIND range(1, 3) AS i {returned} IN TRANSACTIONS OF 2 ROWS RETURN sum(d) AS s");
        assert_eq!(autocommit(&g, &src).0, Ok(vec![vec![Value::Int(12)]]), "{src}");
    }
}

/// Refused with nothing written, each by words that say what of it.
#[test]
fn what_is_no_form_of_it_is_refused() {
    for call in CALLS {
        for (behind, says) in [
            ("IN TRANSACTIONS OF 0 ROWS", "'0' is not a valid value. Must be a positive integer"),
            ("IN TRANSACTIONS OF 1.5 ROWS", "Must be a positive integer"),
            ("IN TRANSACTIONS OF $none ROWS", "Must be a positive integer"),
            ("IN 0 CONCURRENT TRANSACTIONS", "'0' is not a valid value. Must be an integer other than zero"),
            ("IN 'two' CONCURRENT TRANSACTIONS", "'two' is not a valid value. Must be an integer other than zero"),
            ("IN $none CONCURRENT TRANSACTIONS", "Must be an integer other than zero"),
            ("IN 3 TRANSACTIONS", "CONCURRENT"),
            ("IN 3 CONCURRENT", "TRANSACTIONS after CONCURRENT"),
            ("IN TRANSACTIONS OF 2", "ROWS after the batch size"),
            ("IN TRANSACTIONS ON ERROR", "CONTINUE, BREAK or FAIL after ON ERROR"),
            ("IN TRANSACTIONS ON ERROR RETRY 3 THEN CONTINUE", "SECONDS after the time to retry for"),
            ("IN TRANSACTIONS ON ERROR RETRY 3 MINUTES", "SECONDS after the time to retry for"),
            ("IN TRANSACTIONS ON ERROR RETRY 3 SECONDS THEN RETRY", "CONTINUE, BREAK or FAIL after RETRY's THEN"),
            ("IN TRANSACTIONS ON ERROR RETRY ON ERROR CONTINUE", "one ON ERROR"),
            ("IN TRANSACTIONS ON ERROR RETRY REPORT STATUS AS s", "ON ERROR CONTINUE or ON ERROR BREAK"),
            ("IN TRANSACTIONS ON ERROR RETRY 3 SECONDS THEN FAIL REPORT STATUS AS s", "ON ERROR CONTINUE or ON ERROR BREAK"),
            ("IN TRANSACTIONS ON ERROR RETRY -1 SECONDS", "a number of seconds from 0 to 300"),
            ("IN TRANSACTIONS ON ERROR RETRY 301 SECONDS THEN CONTINUE", "a number of seconds from 0 to 300"),
            ("IN TRANSACTIONS ON ERROR RETRY FOR 'long' SECONDS", "a number of seconds from 0 to 300"),
            ("IN TRANSACTIONS ON ERROR RETRY $none SECONDS", "a number of seconds from 0 to 300"),
            ("IN TRANSACTIONS ON CONTINUE", "ERROR after ON"),
            ("IN TRANSACTIONS ON ERROR CONTINUE ON ERROR BREAK", "one ON ERROR"),
            ("IN TRANSACTIONS ON ERROR CONTINUE REPORT STATUS", "AS after REPORT STATUS"),
            ("IN TRANSACTIONS ON ERROR CONTINUE REPORT STATUS AS s REPORT STATUS AS t", "one REPORT STATUS"),
            ("IN TRANSACTIONS REPORT STATUS AS s", "ON ERROR CONTINUE or ON ERROR BREAK"),
            ("IN TRANSACTIONS ON ERROR FAIL REPORT STATUS AS s", "ON ERROR CONTINUE or ON ERROR BREAK"),
            ("IN TRANSACTIONS ON ERROR CONTINUE REPORT STATUS AS i", "Variable `i` already declared"),
            ("IN 2 CONCURRENT TRANSACTIONS OF 2 ROWS REPORT STATUS AS s", "REPORT STATUS"),
            ("IN 2 CONCURRENT TRANSACTIONS DISJOINT BY i", "DISJOINT BY"),
        ] {
            let g = graph();
            let src = format!("UNWIND range(1, 5) AS i {call} {behind}");
            let (r, _) = autocommit(&g, &src);
            let refused = r.err().unwrap_or_else(|| panic!("a form that is none was taken: {src}"));
            assert!(refused.contains(says), "{src}: {refused}");
            assert!(made(&g).is_empty(), "{src}: refused, and something was written");
        }
    }
}

/// A NUMBER THAT WOULD READ THE GRAPH, or a row, is refused before anything runs: its value,
/// or its refusal, would tell of nodes the session may not see.
#[test]
fn its_numbers_read_nothing_of_the_graph() {
    for call in CALLS {
        for number in ["COUNT { (:Hidden) }", "COUNT { MATCH (h:Hidden) WHERE h.p = 1 }", "size([(h:Hidden)-->() | h.p])", "1 + COUNT { (:Hidden) }", "i"] {
            for behind in [
                format!("IN TRANSACTIONS OF {number} ROWS"),
                format!("IN {number} CONCURRENT TRANSACTIONS"),
                format!("IN TRANSACTIONS ON ERROR RETRY FOR {number} SECONDS"),
            ] {
                let g = graph();
                autocommit(&g, "CREATE (:Hidden {p: 1})").0.expect("the premise");
                let src = format!("UNWIND range(1, 5) AS i {call} {behind}");
                let (r, _) = autocommit(&g, &src);
                assert!(r.is_err(), "a batch's number read the graph: {src}");
                assert!(made(&g).is_empty(), "{src}: refused, and something was written");
            }
        }
    }
}

/// WHAT STANDS BEFORE IT: another batched CALL, whose writes are committed; not a write of the
/// statement's own, in a plain CALL's body or out of one.
#[test]
fn it_follows_a_batched_call_and_no_other_write() {
    let batched = "CALL (i) { CREATE (:Made {i: i}) } IN TRANSACTIONS OF 2 ROWS";
    let g = graph();
    let (r, committed) = autocommit(&g, &format!("UNWIND range(1, 3) AS i {batched} {batched}"));
    assert!(r.is_ok(), "{r:?}");
    assert_eq!((made(&g).len(), committed), (6, 4), "each committed its own batches");
    for (what, between) in [
        ("a CREATE", "CREATE (:Outer)"),
        ("a plain CALL that writes", "CALL (i) { CREATE (:Outer) }"),
        ("a batched CALL and then a write", "CALL (i) { CREATE (:Made {i: i}) } IN TRANSACTIONS CREATE (:Outer)"),
    ] {
        let g = graph();
        let (r, _) = autocommit(&g, &format!("UNWIND range(1, 3) AS i {between} WITH i {batched}"));
        let refused = r.err().unwrap_or_else(|| panic!("a batch committed what the statement wrote before it: {what}"));
        assert!(refused.contains("after a write clause is not supported"), "{what}: {refused}");
        let outer = autocommit(&g, "MATCH (n:Outer) RETURN count(n) AS n").0;
        assert_eq!(outer, Ok(vec![vec![Value::Int(0)]]), "{what}");
        assert!(made(&g).is_empty(), "{what}: refused, and a batch before it was committed");
    }
}

const FIRST: &str = "CALL (i) { CREATE (:Made {i: i}) } IN TRANSACTIONS OF 1 ROW";

/// A STATEMENT WHOSE SECOND BATCHED CALL IS NO FORM OF ONE IS REFUSED BEFORE THE FIRST RUNS:
/// no failure takes back what a batch has committed, and nothing the first does makes a form
/// of the second.
#[test]
fn a_form_that_is_none_is_refused_before_the_first_batch_of_another() {
    let mut late: Vec<String> = Vec::new();
    for call in CALLS {
        for (behind, says) in [
            ("IN TRANSACTIONS OF 0 ROWS", "Must be a positive integer"),
            ("IN TRANSACTIONS OF 'two' ROWS", "Must be a positive integer"),
            ("IN TRANSACTIONS OF $none ROWS", "Must be a positive integer"),
            ("IN 0 CONCURRENT TRANSACTIONS", "Must be an integer other than zero"),
            ("IN $none CONCURRENT TRANSACTIONS OF 2 ROWS", "Must be an integer other than zero"),
            ("IN TRANSACTIONS OF $missing ROWS", "missing"),
        ] {
            let g = graph();
            let src = format!("UNWIND range(1, 3) AS i {FIRST} {call} {behind}");
            let (r, committed) = autocommit(&g, &src);
            let refused = r.err().unwrap_or_else(|| panic!("a form that is none was taken: {src}"));
            assert!(refused.contains(says), "{src}: {refused}");
            if committed > 0 || !made(&g).is_empty() {
                late.push(format!("{src}: {committed} batches"));
            }
        }
    }
    assert!(late.is_empty(), "a statement was refused after the first batches were committed: {late:#?}");
}

/// A NUMBER THAT DRAWS IS DRAWN ONCE: what was asked before the statement began is what its
/// clause takes. Drawn again there, one that was a number at first is refused as none.
#[test]
fn a_number_that_draws_is_drawn_once() {
    let src = format!("UNWIND range(1, 2) AS i {FIRST} CALL (i) {{ CREATE (:Made {{i: i}}) }} IN TRANSACTIONS OF toInteger(rand() * 2) ROWS");
    let (mut refused, mut taken) = (0, 0);
    for _ in 0..60 {
        let g = graph();
        let (r, committed) = autocommit(&g, &src);
        match r {
            Ok(_) => {
                taken += 1;
                assert_eq!((made(&g).len(), committed), (4, 4), "each CALL committed its own batches");
            }
            Err(e) => {
                refused += 1;
                assert!(e.contains("'0' is not a valid value"), "{e}");
                assert!(committed == 0 && made(&g).is_empty(), "a statement was refused after the first batches were committed: {committed}");
            }
        }
    }
    assert!(refused > 0 && taken > 0, "set-up: sixty draws of 0 or 1 came out alike: {refused} and {taken}");
}

/// Inside another query it is refused in the form with a list as in the other.
#[test]
fn it_stands_at_the_statements_own_level() {
    for (src, says) in [
        ("UNWIND [1] AS i CALL (i) { CALL (i) { CREATE (:Made {i: i}) } IN TRANSACTIONS }", "own level"),
        ("UNWIND [1] AS i CALL (i) { CALL (i) { CREATE (:Made {i: i}) } IN 2 CONCURRENT TRANSACTIONS } IN TRANSACTIONS", "own level"),
        ("CREATE (:Made {i: 0}) RETURN 1 AS v UNION ALL UNWIND [1] AS i CALL (i) { CREATE (:Made {i: i}) } IN TRANSACTIONS RETURN i AS v", "UNION"),
        // One in each arm, the second's no form of it: the first's is not begun.
        (
            "UNWIND [1] AS i CALL (i) { CREATE (:Made {i: i}) } IN TRANSACTIONS RETURN i AS v UNION ALL \
             UNWIND [2] AS i CALL (i) { CREATE (:Made {i: i}) } IN TRANSACTIONS OF 0 ROWS RETURN i AS v",
            "UNION",
        ),
    ] {
        let g = graph();
        let (r, _) = autocommit(&g, src);
        assert!(r.as_ref().is_err_and(|e| e.contains(says)), "{src}: {r:?}");
        assert!(made(&g).is_empty(), "{src}");
    }
}

/// EXPLAIN says what becomes of a batch that fails.
#[test]
fn explain_says_that_a_batch_is_tried_again() {
    let g = graph();
    for (behind, says) in [
        ("ON ERROR RETRY 3 SECONDS", "IN TRANSACTIONS ON ERROR RETRY\""),
        ("ON ERROR RETRY THEN CONTINUE", "IN TRANSACTIONS ON ERROR RETRY THEN CONTINUE\""),
        ("ON ERROR RETRY THEN BREAK", "IN TRANSACTIONS ON ERROR RETRY THEN BREAK\""),
    ] {
        let stmt = parse_any(&format!("UNWIND [1] AS i CALL (i) {{ CREATE (:Made {{i: i}}) }} IN TRANSACTIONS {behind}")).expect("parses");
        let plan = format!("{:?}", engram_graph::explain::describe(&g, &stmt, &BTreeMap::new()).expect("described"));
        assert!(plan.contains(says), "{behind}: {plan}");
    }
}

/// EXPLAIN says that it is batched, and nothing of batches at once: they run one after another.
#[test]
fn explain_promises_no_batches_at_once() {
    let g = graph();
    for behind in ["IN TRANSACTIONS", "IN 4 CONCURRENT TRANSACTIONS"] {
        let stmt = parse_any(&format!("UNWIND [1] AS i CALL (i) {{ CREATE (:Made {{i: i}}) }} {behind}")).expect("parses");
        let plan = format!("{:?}", engram_graph::explain::describe(&g, &stmt, &BTreeMap::new()).expect("described"));
        assert!(plan.contains("TransactionApply") && plan.contains("IN TRANSACTIONS"), "{behind}: {plan}");
        assert!(!plan.contains("CONCURRENT"), "{behind}: {plan}");
    }
}
