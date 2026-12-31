//! A GRAPH ALGORITHM IS CALLED THROUGH C IN EACH OF ITS MODES, by a statement
//! and by the typed call, and both answer the same. That every algorithm of the
//! catalogue answers in process as the engine does is held in the library's own
//! tests, which this interface calls and adds nothing to; here is that a
//! configuration, its rows and its refusal pass through the interface whole, and
//! that a run is ended by the database's time limit, by the session's own and by
//! a stop from another thread, which the session's latch keeps nobody from.

#![allow(unsafe_code)]
#![allow(clippy::disallowed_methods)] // A wall clock and another thread: a stop comes from outside.

mod common;

use std::time::{Duration, Instant};

use common::*;
use engram_cypher::Value;

/// Call `name` with one configuration, its bytes made by `config`.
fn call(session: u64, name: &str, config: Vec<u8>) -> Result<Vec<Vec<Value>>, Failure> {
    let mut result = 0u64;
    // SAFETY: the name and the arguments are live for the call, and `result`
    // is a local.
    checked(|e| unsafe {
        engram_graph_call(session, name.as_ptr(), name.len(), config.as_ptr(), config.len(), &mut result, e)
    })?;
    Ok(rows(result))
}

/// `[{nodeLabels: ['N'], relationshipTypes: ['R'], <key>: '<value>' ..}]`.
fn config(more: &[(&str, &str)]) -> Vec<u8> {
    let w = Writer::new();
    w.list(1).map(2 + more.len());
    w.string("nodeLabels").list(1).string("N");
    w.string("relationshipTypes").list(1).string("R");
    for (key, value) in more {
        w.string(key).string(value);
    }
    w.finish()
}

/// Rows without the point in the store's time they were computed at, which is
/// the last column of these answers or the one before a write's own.
fn without_time(rows: Vec<Vec<Value>>, columns: usize) -> Vec<Vec<Value>> {
    rows.into_iter().map(|mut r| {
        r.truncate(columns);
        r
    }).collect()
}

#[test]
fn a_statement_and_the_typed_call_answer_one_thing_in_each_mode() {
    let db = open_memory();
    let s = session(db).expect("a session");
    exec(s, "UNWIND range(0, 9) AS k CREATE (:N {k: k})").expect("nodes");
    exec(s, "MATCH (a:N), (b:N) WHERE b.k = a.k / 2 AND a.k > 0 CREATE (a)-[:R]->(b)").expect("a tree");
    let over = "nodeLabels: ['N'], relationshipTypes: ['R']";
    // What each mode answers, up to its time: a node and its score come first
    // in a stream, whose node is left out here.
    let columns = "YIELD nodeId, score RETURN nodeId, score ORDER BY nodeId";
    let stream = query(s, &format!("CALL engram.algo.pageRank.stream({{{over}}}) {columns}"));
    assert_eq!(stream.len(), 10);

    let typed = call(s, "engram.algo.pageRank.stream", config(&[])).expect("stream");
    let streamed: Vec<Vec<Value>> = typed
        .into_iter()
        .map(|r| vec![r[0].clone(), r.iter().find(|v| matches!(v, Value::Float(_))).expect("a score").clone()])
        .collect();
    assert_eq!(streamed, stream);

    let stats = call(s, "engram.algo.pageRank.stats", config(&[])).expect("stats");
    let same = query(s, &format!("CALL engram.algo.pageRank.stats({{{over}}})"));
    assert_eq!(without_time(stats, 4), without_time(same, 4));

    let kept = call(s, "engram.algo.pageRank.mutate", config(&[("mutateKey", "rank")])).expect("mutate");
    assert_eq!(kept[0][0], Value::Str("rank".into()));
    let read = "CALL engram.algo.result.stream({mutateKey: 'rank'}) YIELD nodeId, value RETURN nodeId, value ORDER BY nodeId";
    assert_eq!(query(s, read), stream, "what mutate kept");

    let written = call(s, "engram.algo.pageRank.write", config(&[("writeProperty", "rank")])).expect("write");
    assert_eq!(written[0][..2], [Value::Str("rank".into()), Value::Int(10)]);
    assert_eq!(query(s, "MATCH (n:N) RETURN id(n), n.rank ORDER BY id(n)"), stream, "what write wrote");

    let e = call(s, "engram.algo.pageRank.stream", config(&[("orientation", "SIDEWAYS")])).expect_err("no such way");
    assert!(e.message.contains("orientation"), "{e:?}");
    assert_eq!(count(s, "RETURN 1"), 1, "the session goes on");
    assert_eq!(close_session(s), 0);
    close(db).expect("closed");
}

/// Betweenness over [`star`], a search from each node over the whole graph:
/// nearly as much work as a run may ask for, and far more than any time given
/// here. An algorithm of rounds would not do, which has a hundred at most.
const ENDLESS: &str = "CALL engram.algo.betweenness.stats({nodeLabels: ['N'], relationshipTypes: ['R']})";

/// Nodes around the hub of a [`star`], and how many one statement makes.
const LEAVES: usize = 70_000;
const AT_ONCE: usize = 2_000;

/// A hub and [`LEAVES`] nodes around it, each joined to it both ways, in a
/// database that ends a statement after so many milliseconds.
fn star(statement_timeout: &str) -> (u64, u64) {
    let db = open(&[("workers", "2"), ("statement_timeout", statement_timeout)]).expect("a database");
    let s = session(db).expect("a session");
    exec(s, "CREATE (:N:Hub)").expect("the hub");
    let more = format!("MATCH (h:Hub) UNWIND range(1, {AT_ONCE}) AS k CREATE (h)-[:R]->(:N)-[:R]->(h)");
    for _ in 0..LEAVES / AT_ONCE {
        exec(s, &more).expect("the nodes around it");
    }
    (db, s)
}

/// A run nothing else ends fails its test at this limit, and does not hang it.
const LAST: &str = "40000";

fn set_timeout(session: u64, milliseconds: u64) -> Result<(), Failure> {
    // SAFETY: `e` is what `checked` hands: a pointer it owns.
    checked(|e| unsafe { engram_session_set_timeout(session, milliseconds, e) })
}

fn stop(session: u64) -> Result<bool, Failure> {
    let mut stopped = 9i32;
    // SAFETY: `stopped` is a local.
    checked(|e| unsafe { engram_session_stop(session, &mut stopped, e) })?;
    Ok(stopped == 1)
}

#[test]
fn a_time_set_on_the_session_ends_each_kind_of_call_until_it_is_taken_away() {
    let (db, s) = star(LAST);
    set_timeout(s, 300).expect("a time");
    let ended = |what: &str, began: Instant, answered: Result<(), Failure>| {
        let e = answered.expect_err(&format!("{what} answered"));
        assert_eq!(e.status, code(ErrorCode::StatementTimedOut), "{what}: {e:?}");
        assert!(began.elapsed() < Duration::from_secs(20), "{what} was ended late");
    };
    let began = Instant::now();
    ended("a statement", began, exec(s, ENDLESS));
    let began = Instant::now();
    ended("a typed call", began, call(s, "engram.algo.betweenness.stats", config(&[])).map(drop));

    // A transaction's runs from its beginning, and cannot be changed in it.
    // SAFETY: no bookmark is a null pointer and no bytes.
    checked(|e| unsafe { engram_session_begin(s, 0, std::ptr::null(), 0, e) }).expect("a transaction");
    let began = Instant::now();
    let refused = set_timeout(s, 0).expect_err("a transaction's time was changed");
    assert_eq!(refused.status, code(ErrorCode::TransactionState), "{refused:?}");
    ended("a statement in a transaction", began, exec(s, ENDLESS));
    // SAFETY: a call of numbers and the pointer `checked` hands.
    checked(|e| unsafe { engram_session_rollback(s, e) }).expect("the end it is owed");

    // Taken away: what takes longer than it was answers.
    set_timeout(s, 1).expect("a time");
    set_timeout(s, 0).expect("none");
    let long = "UNWIND range(1, 300000) AS i WITH i % 7 AS k, count(*) AS n RETURN sum(n)";
    assert_eq!(count(s, long), 300_000);
    assert_eq!(close_session(s), 0);
    close(db).expect("closed");
}

#[test]
fn another_thread_stops_a_run_that_holds_its_session() {
    let (db, s) = star(LAST);
    assert_eq!(stop(s), Ok(false), "a stop with nothing running says it stopped something");
    let e = std::thread::scope(|scope| {
        let run = scope.spawn(|| exec(s, ENDLESS));
        let began = Instant::now();
        // Until it runs there is nothing to stop, and the stop is never busy.
        while !stop(s).expect("a stop is refused for nothing") {
            assert!(began.elapsed() < Duration::from_secs(20), "the run was never there to stop");
            std::thread::sleep(Duration::from_millis(1));
        }
        run.join().expect("the thread that ran it").expect_err("a run that was stopped answered")
    });
    assert_eq!(e.status, code(ErrorCode::StatementStopped), "{e:?}");
    assert_eq!(e.category, ENGRAM_CATEGORY_CLIENT);
    assert!(!e.retryable, "a caller would run again what it stopped");
    assert_eq!(count(s, "RETURN 1"), 1, "the session goes on");
    assert_eq!(close_session(s), 0);
    assert_eq!(stop(s).expect_err("a freed session").status, code(ErrorCode::InvalidHandle));
    close(db).expect("closed");
}

#[test]
fn a_run_past_the_databases_time_limit_is_ended() {
    // Time enough for each statement that makes the graph.
    let (db, s) = star("3000");
    let e = exec(s, ENDLESS).expect_err("a run without an end answered");
    assert_eq!(e.status, code(ErrorCode::StatementTimedOut), "{e:?}");
    assert_eq!(count(s, "RETURN 1"), 1, "the session goes on");
    assert_eq!(close_session(s), 0);
    close(db).expect("closed");
}
