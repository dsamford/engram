//! `CALL { .. } IN TRANSACTIONS ON ERROR RETRY [FOR] n SECONDS [THEN ..]`.
//!
//! A batch another session's commit undid is tried again until the statement's time for it is
//! up, which every batch of it shares; then `THEN` decides, as `ON ERROR` does without RETRY.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_cypher::{Value, parse_statement};
use engram_graph::{AccessScope, Graph, Visibility, run_query, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Vec<Vec<Value>>;

/// When another session's commit undid an attempt.
type Undone = Arc<Mutex<Vec<Instant>>>;

/// An autocommit statement's rows, or its error's text.
fn answer(g: &Graph, src: &str) -> Result<Rows, String> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (txn, r) = g.with_autocommit_txn(g.open_txn(), || run_query(g, &q, BTreeMap::new()));
    match r {
        Ok(r) => g.commit_owned(txn).map(|()| r.rows).map_err(|e| e.to_string()),
        Err(e) => {
            g.rollback_owned(txn);
            Err(e.to_string())
        }
    }
}

fn ok(g: &Graph, src: &str) -> Rows {
    answer(g, src).unwrap_or_else(|e| panic!("`{src}`: {e}"))
}

/// A graph whose conflicts are tried again no more than `limit` times where no time is given.
fn graph(limit: u32) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_precision_locking(true);
    g.set_autocommit_retry_limit(limit);
    ok(&g, "CREATE (:Clock {n: 0})");
    g
}

/// Each of the next `times` attempts of [`batches`] reads the clock, and another session moves
/// it before the attempt commits.
fn undo_the_next(g: &Graph, times: u32, undone: &Undone) {
    if times == 0 {
        return;
    }
    let undone = Arc::clone(undone);
    g.set_merge_race_hook_for_test(Some(Arc::new(move |g: &Graph| {
        std::thread::scope(|s| {
            s.spawn(|| ok(g, "MATCH (c:Clock) SET c.n = c.n + 1"));
        });
        undone.lock().expect("lock").push(Instant::now());
        undo_the_next(g, times - 1, &undone);
    })));
}

fn batches(upto: u32, behind: &str) -> String {
    format!(
        "UNWIND range(1, {upto}) AS i CALL {{ WITH i MATCH (c:Clock) MERGE (:Made {{i: i, n: c.n}}) }} IN TRANSACTIONS OF 1 ROW {behind}"
    )
}

fn made(g: &Graph) -> Rows {
    ok(g, "MATCH (m:Made) RETURN m.i AS i ORDER BY i")
}

const TOLD: &str = "REPORT STATUS AS s RETURN s.committed AS c ORDER BY i";

/// PAST THE COUNT that bounds a batch without RETRY, and each batch is written once.
#[test]
fn a_batch_that_goes_on_losing_is_tried_until_it_wins() {
    let undone = Undone::default();
    let g = graph(1);
    undo_the_next(&g, 4, &undone);
    let r = answer(&g, &batches(3, "RETURN count(*) AS n"));
    assert!(r.is_err() && made(&g).is_empty(), "the premise: without RETRY the first conflict is the last: {r:?}");
    for behind in ["ON ERROR RETRY", "ON ERROR RETRY FOR 60 SECONDS THEN CONTINUE"] {
        let undone = Undone::default();
        let g = graph(1);
        undo_the_next(&g, 4, &undone);
        let r = answer(&g, &batches(3, &format!("{behind} RETURN count(*) AS n")));
        assert_eq!(r, Ok(vec![vec![Value::Int(3)]]), "{behind}: a batch was given up");
        assert_eq!(undone.lock().expect("lock").len(), 4, "{behind}: the premise");
        assert_eq!(made(&g), [1, 2, 3].map(|i| vec![Value::Int(i)]), "{behind}");
    }
}

/// THE TIME IS THE STATEMENT'S: the second batch finds it used up, and is tried again once.
#[test]
fn every_batch_shares_the_one_time() {
    let undone = Undone::default();
    let g = graph(1);
    undo_the_next(&g, u32::MAX, &undone);
    let rows = ok(&g, &batches(2, &format!("ON ERROR RETRY 0.5 SECONDS THEN CONTINUE {TOLD}")));
    g.set_merge_race_hook_for_test(None);
    assert_eq!(rows, vec![vec![Value::Bool(false)]; 2]);
    let undone = undone.lock().expect("lock");
    assert!(undone.len() >= 5, "the first batch was given up before its time: {}", undone.len());
    let up = undone[0] + Duration::from_millis(500);
    // The first batch's last attempt, and the second's two; one more for a slow clock.
    let late = undone.iter().filter(|at| **at >= up).count();
    assert!(late <= 4, "a batch had a time of its own: {late} attempts once the statement's was up");
    assert!(made(&g).is_empty());
}

/// What another session does in one attempt of [`batches`].
#[derive(Clone, Copy)]
enum Meanwhile {
    /// Moves the clock the attempt read.
    Undoes,
    Nothing,
    /// Nothing, and the attempt takes so long.
    TakesMs(u64),
}

fn in_each_attempt(g: &Graph, mut steps: std::collections::VecDeque<Meanwhile>) {
    let Some(step) = steps.pop_front() else {
        return;
    };
    g.set_merge_race_hook_for_test(Some(Arc::new(move |g: &Graph| {
        match step {
            Meanwhile::Undoes => std::thread::scope(|s| {
                s.spawn(|| ok(g, "MATCH (c:Clock) SET c.n = c.n + 1"));
            }),
            Meanwhile::Nothing => {}
            Meanwhile::TakesMs(ms) => std::thread::sleep(Duration::from_millis(ms)),
        }
        in_each_attempt(g, steps.clone());
    })));
}

/// ONLY REPEATING SPENDS THE TIME: a conflict early on, a batch that takes longer than the whole
/// of it and meets none, and the next conflict has what is left.
#[test]
fn what_runs_without_a_conflict_spends_none_of_it() {
    use Meanwhile::{Nothing, TakesMs, Undoes};
    let g = graph(1);
    let steps = [Undoes, Nothing, TakesMs(1_500), Undoes, Undoes, Undoes, Undoes, Nothing];
    in_each_attempt(&g, steps.into());
    let r = answer(&g, &batches(3, "ON ERROR RETRY 1 SECOND RETURN count(*) AS n"));
    assert_eq!(r, Ok(vec![vec![Value::Int(3)]]), "a batch that met no conflict spent the time to retry");
    assert_eq!(made(&g), [1, 2, 3].map(|i| vec![Value::Int(i)]));
}

/// NO TIME AT ALL gives each batch one repeat; and then what THEN says, FAIL unless said.
#[test]
fn no_time_is_one_repeat_a_batch() {
    for (then, left, attempts) in [("THEN CONTINUE", 3, 6), ("THEN BREAK", 3, 2)] {
        let undone = Undone::default();
        let g = graph(1);
        undo_the_next(&g, u32::MAX, &undone);
        let rows = ok(&g, &batches(3, &format!("ON ERROR RETRY 0 SECONDS {then} {TOLD}")));
        g.set_merge_race_hook_for_test(None);
        assert_eq!(rows, vec![vec![Value::Bool(false)]; left], "{then}");
        assert_eq!(undone.lock().expect("lock").len(), attempts, "{then}");
    }
    for then in ["", "THEN FAIL"] {
        let undone = Undone::default();
        let g = graph(9);
        undo_the_next(&g, u32::MAX, &undone);
        let r = answer(&g, &batches(3, &format!("ON ERROR RETRY 0 SECONDS {then}")));
        g.set_merge_race_hook_for_test(None);
        assert!(r.is_err_and(|e| e.contains("conflict")), "`{then}`");
        assert_eq!(undone.lock().expect("lock").len(), 2, "`{then}`");
    }
}

/// ONLY WHAT ANOTHER SESSION DID: a fault of a batch's own data is the same at every attempt.
/// And an entity met gone twice is one of the statement's rows, which no attempt will find.
#[test]
fn what_no_attempt_can_change_is_not_tried_again() {
    let began = Instant::now();
    let g = graph(9);
    let src = "UNWIND [1, 0, 2] AS i CALL { WITH i CREATE (:Made {i: 4 / i}) } IN TRANSACTIONS OF 1 ROW ON ERROR RETRY 20 SECONDS \
               THEN CONTINUE REPORT STATUS AS s RETURN s.committed AS c";
    assert_eq!(ok(&g, src), [true, false, true].map(|c| vec![Value::Bool(c)]));

    ok(&g, "CREATE (:Acct {k: 1})");
    g.set_merge_race_hook_for_test(Some(Arc::new(|g: &Graph| {
        std::thread::scope(|s| {
            s.spawn(|| ok(g, "MATCH (n:Acct) DELETE n"));
        });
    })));
    let src = "MATCH (n:Acct) CALL { WITH n MERGE (m:Mark {k: n.k}) SET n.x = 1 } IN TRANSACTIONS ON ERROR RETRY 20 SECONDS";
    let r = answer(&g, src);
    assert!(r.is_err(), "a deleted node was written: {r:?}");
    assert!(ok(&g, "MATCH (m:Mark) RETURN m.k AS k").is_empty(), "a batch that failed wrote");
    assert!(began.elapsed() < Duration::from_secs(10), "what no attempt can change was tried again until its time was up");
}

/// In a replay THEN CONTINUE and BREAK are refused as they are without RETRY; and a session
/// that does not see all of the graph is told of no conflict row by row.
#[test]
fn what_follows_it_is_held_to_what_it_is_held_to_alone() {
    for (behind, taken) in [("", true), ("THEN FAIL", true), ("THEN CONTINUE", false), ("THEN BREAK", false)] {
        let g = graph(1);
        let q = parse_statement(&batches(2, &format!("ON ERROR RETRY {behind}"))).expect("parses");
        let (txn, r) = g.with_txn(g.open_txn(), || engram_graph::follower::with_replay(true, || run_query(&g, &q, BTreeMap::new())));
        assert_eq!(r.is_ok(), taken, "`{behind}` in a replay: {:?}", r.err());
        g.rollback_owned(txn);
    }
    let labels = Visibility { only: None, hidden: ["Secret".to_string()].into() };
    let scope = Arc::new(AccessScope { labels, ..AccessScope::default() });
    let g = graph(1);
    undo_the_next(&g, u32::MAX, &Undone::default());
    let r = with_access(Some(scope), || answer(&g, &batches(2, &format!("ON ERROR RETRY 0 SECONDS THEN CONTINUE {TOLD}"))));
    g.set_merge_race_hook_for_test(None);
    assert!(r.is_err(), "a restricted session was told of a conflict row by row: {r:?}");
}
