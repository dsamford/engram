//! AN EMBEDDER IS CALLED ONCE WHAT OTHERS WAIT FOR IS GIVEN BACK, AND WHAT IT
//! ANSWERS IS MEASURED BEFORE IT IS BELIEVED.
//!
//! * What a statement holds that others may wait for is given back before the
//!   call, on the thread that makes it.
//! * Every vector has the length of the others, and the length the embedder
//!   said, and at most 4,096 coordinates.
//! * The texts and the vectors are on the statement's meter: where the length
//!   is known beforehand, a statement past its share never asks.
//! * A statement told to stop while it waited says that, whatever came back.
//!
//! The ceiling, the pool and the share floor are the process's: a test that
//! sets them takes [`ALONE`], and puts them back.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::{Relaxed, SeqCst};
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::{Arc, Mutex, PoisonError};

use engram_cypher::parse_any;
use engram_graph::cancel::with_cancel;
use engram_graph::embed::{EmbedError, Embedded, Embedder, with_release_before_embedding};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR};
use engram_graph::{Graph, QueryResult, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// One test at a time.
static ALONE: Mutex<()> = Mutex::new(());

/// Answers vectors of the lengths it holds, one after another, and counts its
/// calls.
struct Lengths {
    said: Option<usize>,
    lengths: Vec<usize>,
    calls: AtomicUsize,
}

fn lengths(said: Option<usize>, lengths: &[usize]) -> Arc<Lengths> {
    Arc::new(Lengths { said, lengths: lengths.to_vec(), calls: AtomicUsize::new(0) })
}

impl Embedder for Lengths {
    fn embed(&self, texts: &[String], _space: Option<&str>) -> Result<Embedded, EmbedError> {
        self.calls.fetch_add(1, SeqCst);
        let of = |i: usize| vec![1.0; self.lengths[i % self.lengths.len()]];
        Ok(Embedded { space: "s@1".into(), vectors: (0..texts.len()).map(of).collect() })
    }

    fn dimension(&self) -> Option<usize> {
        self.said
    }
}

fn graph(p: Arc<dyn Embedder>) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_embedder("p", Some(p));
    g
}

fn run(g: &Graph, src: &str) -> Result<QueryResult, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new())
}

const TWO: &str = "CALL ai.text.embedBatch(['a', 'b'], 'p') YIELD vector RETURN vector";

#[test]
fn what_a_statement_holds_is_given_back_before_the_embedder_is_called() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let p = lengths(None, &[2]);
    let g = graph(Arc::clone(&p) as Arc<dyn Embedder>);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let note = {
        let (seen, p) = (Arc::clone(&seen), Arc::clone(&p));
        Arc::new(move || seen.lock().expect("the list").push(p.calls.load(SeqCst)))
    };
    with_release_before_embedding(note, || {
        run(&g, "RETURN 1").expect("no embedder is asked");
        assert!(seen.lock().expect("the list").is_empty(), "given back for a statement that asks no embedder");
        run(&g, "RETURN ai.text.embed('a', 'p'), ai.text.embed('b', 'p')").expect("answered");
    });
    assert_eq!(*seen.lock().expect("the list"), [0, 1], "what was held was not given back before each call");
    run(&g, "RETURN ai.text.embed('a', 'p')").expect("answered");
    assert_eq!(seen.lock().expect("the list").len(), 2, "the statement after it gives back what is not its own");
}

#[test]
fn vectors_of_different_lengths_and_of_another_length_than_said_are_refused() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let answered = run(&graph(lengths(Some(3), &[3])), TWO).expect("two vectors of the length said");
    assert_eq!(answered.rows.len(), 2);
    // THE CONTROLS: nothing said ahead, and the longest there may be, said and not.
    for (said, has) in [(None, 3), (None, 4096), (Some(4096), 4096)] {
        run(&graph(lengths(said, &[has])), TWO).unwrap_or_else(|e| panic!("{has} where {said:?} was said: {e}"));
    }
    for (said, has, says) in [
        (None, vec![3, 2], "vector 1 has 2 coordinates where 3 were expected"),
        (Some(4), vec![3], "vector 0 has 3 coordinates where 4 were expected"),
        (None, vec![4097], "4097 coordinates, more than the 4096"),
        (None, vec![0], "empty or not finite"),
        (Some(4097), vec![4097], "must have 1 to 4096 coordinates"),
        (Some(0), vec![1], "must have 1 to 4096 coordinates"),
    ] {
        let e = run(&graph(lengths(said, &has)), TWO).expect_err("refused").to_string();
        assert!(e.contains(says), "vectors of {has:?} where {said:?} was said: {e}");
    }
}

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

#[test]
fn a_statement_past_its_share_is_refused_before_it_asks_for_the_vectors() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let p = lengths(Some(4096), &[4096]);
    let g = graph(Arc::clone(&p) as Arc<dyn Embedder>);
    let _pool = Pool::of(4 << 20);
    // THE CONTROL: two vectors of 16 KiB are within the share.
    assert_eq!(run(&g, TWO).expect("within the share").rows.len(), 2);
    assert_eq!(p.calls.load(SeqCst), 1);
    // A thousand are 16 MiB.
    let many = "CALL ai.text.embedBatch([i IN range(1, 1000) | toString(i)], 'p') YIELD index RETURN count(index)";
    let e = run(&g, many).expect_err("past its share");
    assert!(matches!(e, RunError::StatementMemory { .. }), "not refused past its share by name: {e}");
    assert_eq!(p.calls.load(SeqCst), 1, "the embedder was asked for vectors there is no room for");
}

/// Has its statement told to stop while it is asked, and answers all the same.
struct Stopped(Arc<AtomicBool>);

impl Embedder for Stopped {
    fn embed(&self, texts: &[String], _space: Option<&str>) -> Result<Embedded, EmbedError> {
        self.0.store(true, SeqCst);
        Ok(Embedded { space: "s@1".into(), vectors: vec![vec![1.0]; texts.len()] })
    }
}

#[test]
fn a_statement_told_to_stop_while_it_waited_says_that() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let nobody = graph(Arc::new(Stopped(Arc::new(AtomicBool::new(false)))));
    run(&nobody, "RETURN ai.text.embed('a', 'p')").expect("THE CONTROL: with no flag of its statement's");
    let flag = Arc::new(AtomicBool::new(false));
    let g = graph(Arc::new(Stopped(Arc::clone(&flag))));
    let e = with_cancel(Some(flag), || run(&g, "RETURN ai.text.embed('a', 'p')")).expect_err("it was told to stop");
    assert!(matches!(e, RunError::Cancelled), "answered as something else than stopped: {e}");
}
