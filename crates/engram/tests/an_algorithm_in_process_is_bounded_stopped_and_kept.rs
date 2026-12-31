#![allow(clippy::disallowed_methods)] // A wall clock and another thread: a stop comes from outside.
//! A LONG ALGORITHM IN PROCESS ENDS WHEN ITS PROGRAM SAYS SO, AND WHAT ONE LEAVES
//! BEHIND IS KEPT AS A SERVER KEEPS IT.
//!
//! * A time given to a typed operation, to a statement or to a transaction ends
//!   it, and so do a stop from another thread and a close; nothing it wrote
//!   stands and the session goes on.
//! * A stop with nothing running touches no later statement.
//! * The projection of a run is there for the next one until its graph commits.
//! * A result kept with `keep: true` is there after the directory was opened
//!   again, and one asked for in memory is refused by name.
//! * Which threads of a server's an embedded database has, and which it hasn't.

use std::sync::Mutex;
use std::sync::PoisonError;
use std::time::{Duration, Instant};

use engram::{Database, Error, ErrorCode, Options, Param, Params, Row, RunOptions, Session, TxOptions, Value};

#[path = "support/scratch.rs"]
mod scratch;

/// What graphs keep of their projections is counted for the process: one test
/// at a time.
static ALONE: Mutex<()> = Mutex::new(());

/// Betweenness over [`star`], a search from each node over the whole graph:
/// nearly as much work as a run may ask for, and far more than any time given
/// here. An algorithm of rounds would not do, which has a hundred at most.
const ENDLESS: &str = "{nodeLabels: ['N'], relationshipTypes: ['R']}";

/// Nodes around the hub of a [`star`], and how many one statement makes.
const LEAVES: usize = 70_000;
const AT_ONCE: usize = 2_000;

fn endless() -> Params {
    Params::new()
        .with("nodeLabels", Param::List(vec![Param::from("N")]))
        .with("relationshipTypes", Param::List(vec![Param::from("R")]))
}

fn answer(s: &mut Session, text: &str) -> Vec<Vec<Value>> {
    s.run(text, ())
        .unwrap_or_else(|e| panic!("`{text}`: {e}"))
        .into_result_set()
        .into_rows()
        .map(Row::into_values)
        .collect()
}

fn ring(options: Options) -> Database {
    // A run that nothing else ends fails its test here, and does not hang it.
    let options = options.workers(2).set("statement_timeout", "40000").expect("a setting");
    let db = Database::open(options).expect("a database opens");
    let mut s = db.session().expect("a session");
    answer(&mut s, "UNWIND range(0, 199) AS k CREATE (:N {k: k})");
    answer(&mut s, "MATCH (a:N), (b:N) WHERE b.k = (a.k + 1) % 200 CREATE (a)-[:R]->(b)");
    drop(s);
    db
}

/// A hub and [`LEAVES`] nodes around it, each joined to it both ways.
fn star() -> Database {
    // A run that nothing else ends fails its test here, and does not hang it.
    let options = Options::in_memory().workers(2).set("statement_timeout", "40000").expect("a setting");
    let db = Database::open(options).expect("a database opens");
    let mut s = db.session().expect("a session");
    answer(&mut s, "CREATE (:N:Hub)");
    let more = format!("MATCH (h:Hub) UNWIND range(1, {AT_ONCE}) AS k CREATE (h)-[:R]->(:N)-[:R]->(h)");
    for _ in 0..LEAVES / AT_ONCE {
        answer(&mut s, &more);
    }
    drop(s);
    db
}

/// The session still answers, and nothing was written.
fn goes_on(s: &mut Session) {
    assert_eq!(answer(s, "MATCH (n:N) WHERE n.rank IS NOT NULL RETURN count(n)")[0][0].as_int(), Some(0));
}

#[test]
fn a_time_given_ends_an_endless_run_and_the_session_goes_on() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let db = star();
    let mut s = db.session().expect("a session");
    let short = Duration::from_millis(300);
    let ended = |what: &str, began: Instant, answered: Result<(), Error>| {
        let e = answered.expect_err(&format!("{what} ran for ever"));
        assert_eq!(e.code(), ErrorCode::StatementTimedOut, "{what}: {e}");
        assert!(began.elapsed() < Duration::from_secs(20), "{what} was ended late");
    };

    let began = Instant::now();
    let typed = s.graph().within(short).expect("a session's graph").algorithm("betweenness", "stats", endless()).map(drop);
    ended("the typed call", began, typed);
    let began = Instant::now();
    let mut config = endless();
    config.set("writeProperty", "rank");
    let typed = s.graph().within(short).expect("a session's graph").algorithm("betweenness", "write", config).map(drop);
    ended("a write", began, typed);
    goes_on(&mut s);
    // The time was that operation's: the next typed one has none.
    let stats = s.graph().algorithm("pageRank", "stats", ()).expect("a run that ends");
    assert_eq!(stats.into_rows().count(), 1);

    let began = Instant::now();
    let stats = format!("CALL engram.algo.betweenness.stats({ENDLESS})");
    let run = s.run_with(&stats, (), &RunOptions::within(short)).map(drop);
    ended("a statement", began, run);

    let began = Instant::now();
    let mut tx = s.begin_with(&TxOptions::within(short)).expect("a transaction");
    let refused = tx.graph().within(short).map(drop).expect_err("a transaction's time is its own");
    assert_eq!(refused.code(), ErrorCode::TransactionState);
    let run = tx.graph().algorithm("betweenness", "stats", endless()).map(drop);
    ended("a transaction", began, run);
    drop(tx);
    goes_on(&mut s);
    drop(s);
    db.close().expect("the database closes");
}

#[test]
fn another_thread_stops_a_run_and_no_later_statement() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let db = star();
    let mut s = db.session().expect("a session");
    let stopper = s.stopper();
    assert!(!stopper.stop(), "a stop with nothing running says it stopped something");
    goes_on(&mut s);

    let stopped = std::thread::scope(|scope| {
        let run = scope.spawn(|| s.graph().algorithm("betweenness", "stats", endless()).map(drop));
        // Until it runs there is nothing to stop.
        let began = Instant::now();
        while !stopper.stop() {
            assert!(began.elapsed() < Duration::from_secs(20), "the run was never there to stop");
            std::thread::sleep(Duration::from_millis(1));
        }
        run.join().expect("the thread that ran it")
    });
    let e = stopped.expect_err("a run that was stopped answered");
    assert_eq!(e.code(), ErrorCode::StatementStopped, "another error than a stop's: {e}");
    assert!(!e.is_retryable(), "a driver would run again what its program stopped");
    goes_on(&mut s);
    drop(s);
    assert!(!stopper.stop(), "it outlives its session and stops nothing");
    db.close().expect("the database closes");
    assert!(!stopper.stop());
}

#[test]
fn a_close_ends_a_run_that_does_not_end() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let db = star();
    let mut s = db.session().expect("a session");
    let stopper = s.stopper();
    std::thread::scope(|scope| {
        let run = scope.spawn(|| s.graph().algorithm("betweenness", "stats", endless()).map(drop));
        // Its time to begin: a close before it is answered the same.
        std::thread::sleep(Duration::from_millis(300));
        db.close_within(Duration::from_millis(100)).expect("the close ends it");
        let e = run.join().expect("the thread that ran it").expect_err("it was ended");
        assert_eq!(e.code(), ErrorCode::Closed, "{e}");
    });
    assert!(!stopper.stop());
}

#[test]
fn a_runs_projection_is_there_for_the_next_until_its_graph_commits() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let db = ring(Options::in_memory());
    let mut s = db.session().expect("a session");
    let held = engram_graph::algo::kept_projections_held;
    let (none, _) = held();
    let run = "CALL engram.algo.wcc.stats({nodeLabels: ['N'], relationshipTypes: ['R']}) YIELD nodeCount RETURN nodeCount";
    assert_eq!(answer(&mut s, run)[0][0].as_int(), Some(200));
    let (one, bytes) = held();
    assert_eq!(one, none + 1, "a run in process left no projection for the next");
    assert!(bytes > 0);
    assert_eq!(answer(&mut s, run)[0][0].as_int(), Some(200));
    assert_eq!(held().0, one, "the next run built one of its own");
    // One read after a commit is of the graph as it is.
    answer(&mut s, "CREATE (:N {k: 200})");
    assert_eq!(answer(&mut s, run)[0][0].as_int(), Some(201), "a run was answered from before the commit");
    drop(s);
    db.close().expect("the database closes");
    assert_eq!(held().0, none, "a closed database's projections are still held");
}

struct Scratch(std::path::PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        scratch::clear(&self.0);
    }
}

#[test]
fn a_kept_result_is_there_after_the_directory_was_opened_again() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let keep = |s: &mut Session| {
        let config = Params::new()
            .with("nodeLabels", Param::List(vec![Param::from("N")]))
            .with("relationshipTypes", Param::List(vec![Param::from("R")]))
            .with("mutateKey", "rank_of_all")
            .with("keep", true);
        s.graph().algorithm("pageRank", "mutate", config).map(|set| set.into_rows().count())
    };
    let read = "CALL engram.algo.result.stream({mutateKey: 'rank_of_all'}) YIELD node, value RETURN node.k, value ORDER BY node.k";

    let memory = ring(Options::in_memory());
    let mut s = memory.session().expect("a session");
    let e = keep(&mut s).expect_err("there is nowhere to keep it");
    assert!(e.message().contains("held in memory alone"), "{e}");
    drop(s);
    memory.close().expect("the database closes");

    let dir = Scratch(std::env::temp_dir().join(format!("engram-lib-kept-result-{}", std::process::id())));
    scratch::clear(&dir.0);
    let db = ring(Options::paged(&dir.0, 64 << 20));
    let mut s = db.session().expect("a session");
    assert_eq!(keep(&mut s).expect("it is kept"), 1);
    let before = answer(&mut s, read);
    assert_eq!(before.len(), 200);
    drop(s);
    db.close().expect("the database closes");

    let db = Database::open(Options::paged(&dir.0, 64 << 20).workers(2)).expect("the directory opens again");
    let mut s = db.session().expect("a session");
    assert_eq!(answer(&mut s, read), before, "a kept result is another after a reopen, or gone");
    drop(s);
    db.close().expect("the database closes");
}

/// The page says which of a server's background work runs in an embedded
/// database; this holds it to that. The memory reclaim and the governor are the
/// server binary's: they answer for a process, and this one is the program's.
#[test]
fn the_background_threads_of_an_embedded_database_are_those_the_page_names() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let db = ring(Options::in_memory());
    let threads = db.admin().threads();
    // Outdated projections go in `stats`; a time given and a statement's own
    // time limit are `statement-watchdog`'s to end.
    for name in ["stats", "statement-watchdog", "derived-refresh", "maintenance"] {
        assert!(threads.iter().any(|t| t == name), "an embedded database runs no `{name}`: {threads:?}");
    }
    for name in ["memory-reclaim", "engram-metrics"] {
        assert!(!threads.iter().any(|t| t == name), "an embedded database runs `{name}`: {threads:?}");
    }
    db.close().expect("the database closes");
}
