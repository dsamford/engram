#![allow(clippy::disallowed_methods)] // A wall clock and a thread that sets the flag: the stop comes from outside.
//! WHAT A FULL-TEXT SEARCH HOLDS FOR THE WORDS OF ITS QUESTION IS ON ITS
//! STATEMENT'S METER, AND THE SEARCH HEARS ITS STATEMENT'S STOP AS IT GOES.
//!
//! A question of a few words is answered within a small share. One of many
//! thousand words that are all in a document holds a place for each, and past
//! the share its statement is refused by name. A search told to stop a tenth
//! of the way through ends well before one that runs whole.
//!
//! The ceiling, the pool and the share floor are the process's: a test takes
//! [`ALONE`] while it sets them, and puts them back.

use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use engram_cypher::{Value, parse_any};
use engram_graph::cancel::with_cancel;
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR};
use engram_graph::{Graph, QueryResult, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// One test at a time.
static ALONE: Mutex<()> = Mutex::new(());

/// What the statements may hold together in the test of the meter: some 100
/// bytes for each word of the long question.
const POOL: u64 = 2 << 20;
/// The words of the long question.
const WORDS: usize = 20_000;
const SEARCH: &str = "CALL engram.fulltext.search('page_words', $q, {limit: 1}) YIELD score RETURN count(score) AS k";

/// The process's three figures, put back when dropped.
struct Pool((u64, u64, u64));

impl Pool {
    fn of(pool: u64) -> Pool {
        Pool((MEMORY_MAX_MB.swap(1000, Relaxed), STATEMENT_POOL.swap(pool, Relaxed), STATEMENT_SHARE_FLOOR.swap(pool, Relaxed)))
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.0.0, Relaxed);
        STATEMENT_POOL.store(self.0.1, Relaxed);
        STATEMENT_SHARE_FLOOR.store(self.0.2, Relaxed);
    }
}

fn run(g: &Graph, src: &str, param: (&str, &str)) -> Result<QueryResult, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::from([(param.0.to_string(), Value::Str(param.1.to_string()))]))
}

/// `n` different words.
fn words(n: usize) -> String {
    (0..n).map(|i| format!("w{i}")).collect::<Vec<_>>().join(" ")
}

/// `pages` pages, each holding `text`, under a full-text index already built.
fn pages(pages: usize, text: &str) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE FULLTEXT INDEX page_words FOR (p:Page) ON EACH [p.note]", ("q", "")).expect("the index");
    run(&g, &format!("UNWIND range(1, {pages}) AS i CREATE (:Page {{n: i, note: $note}})"), ("note", text)).expect("the pages");
    assert_eq!(found(&run(&g, SEARCH, ("q", "w1")).expect("a first search")), 1, "a page has the word");
    g
}

fn found(r: &QueryResult) -> i64 {
    match r.rows[0][0] {
        Value::Int(n) => n,
        ref other => panic!("{other:?}"),
    }
}

#[test]
fn a_question_of_many_words_is_refused_past_its_share_and_one_of_two_is_answered() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let text = words(WORDS);
    let g = pages(1, &text);
    let _pool = Pool::of(POOL);
    // THE CONTROL: the same page, the same share.
    let short = run(&g, SEARCH, ("q", "w1 w2"));
    assert!(matches!(&short, Ok(r) if found(r) == 1), "THE CONTROL FAILED: two words within the share were not answered: {short:?}");
    let long = run(&g, SEARCH, ("q", &text));
    match &long {
        Ok(_) => println!("FOUND: {WORDS} words were answered under a share of {POOL} bytes: what they take is on no meter"),
        Err(e) => println!("HELD: {WORDS} words under a share of {POOL} bytes: {e}"),
    }
    assert!(
        matches!(long, Err(RunError::StatementMemory { .. })),
        "a question of {WORDS} words is not refused past its share by name: {long:?}"
    );
}

#[test]
fn a_search_told_to_stop_ends_before_one_that_runs_whole() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let text = words(1_000);
    let g = pages(500, &text);
    let timed = |flag: &Arc<AtomicBool>| {
        let from = Instant::now();
        let r = with_cancel(Some(Arc::clone(flag)), || run(&g, SEARCH, ("q", &text)));
        (r, from.elapsed())
    };
    // THE CONTROL: with its flag clear it is answered, and says how long it takes.
    let mut whole = Duration::MAX;
    for _ in 0..3 {
        let (r, took) = timed(&Arc::new(AtomicBool::new(false)));
        assert!(matches!(&r, Ok(r) if found(r) == 1), "THE CONTROL FAILED: the search was not answered: {r:?}");
        whole = whole.min(took);
    }
    let mut stopped = Duration::MAX;
    for _ in 0..5 {
        let flag = Arc::new(AtomicBool::new(false));
        let setter = {
            let flag = Arc::clone(&flag);
            std::thread::spawn(move || {
                std::thread::sleep(whole / 10);
                flag.store(true, Relaxed);
            })
        };
        let (r, took) = timed(&flag);
        setter.join().expect("the setter");
        assert!(matches!(&r, Ok(_) | Err(RunError::Cancelled)), "neither answered nor stopped: {r:?}");
        stopped = stopped.min(took);
    }
    let heard = stopped < whole / 2;
    println!(
        "{}: whole {whole:?}, told to stop at {:?} it ended at {stopped:?}",
        if heard { "HELD" } else { "FOUND: the search does not hear its stop" },
        whole / 10
    );
    assert!(heard, "a search told to stop at a tenth ran on: {stopped:?} of {whole:?}");
}
