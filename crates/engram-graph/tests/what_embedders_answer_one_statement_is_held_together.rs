//! What embedding providers answer one statement is held together: vectors of two spaces are not
//! compared, one batch is of one length whenever its vectors were answered, a hybrid search says
//! that a space is another before it sends a text, once a first answer says how long the vectors are
//! the rest is asked for only where there is room for it, and what was answered is kept though the
//! rest was not.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::{Relaxed, SeqCst};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use engram_cypher::{Value, parse_any};
use engram_graph::embed::{EmbedError, Embedded, Embedder, across_runs};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR};
use engram_graph::{Graph, QueryResult, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The memory's figures are the process's.
static ALONE: Mutex<()> = Mutex::new(());

/// Answers in its space, call after call vectors of the next of its lengths, and counts the texts
/// it is asked for.
struct Model {
    space: &'static str,
    lengths: Vec<usize>,
    calls: AtomicUsize,
    texts: AtomicUsize,
}

impl Embedder for Model {
    fn embed(&self, texts: &[String], _space: Option<&str>) -> Result<Embedded, EmbedError> {
        let length = self.lengths[self.calls.fetch_add(1, SeqCst) % self.lengths.len()];
        self.texts.fetch_add(texts.len(), SeqCst);
        Ok(Embedded { space: self.space.into(), vectors: vec![vec![1.0; length]; texts.len()] })
    }

    fn space(&self) -> Option<String> {
        Some(self.space.into())
    }
}

fn install(g: &Graph, name: &str, space: &'static str, lengths: &[usize]) -> Arc<Model> {
    let (calls, texts) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let model = Arc::new(Model { space, lengths: lengths.to_vec(), calls, texts });
    g.set_embedder(name, Some(model.clone()));
    model
}

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn run(g: &Graph, src: &str) -> Result<QueryResult, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new())
}

#[test]
fn vectors_of_two_spaces_are_not_compared() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let g = graph();
    for (name, space) in [("one", "m@1"), ("same", "m@1"), ("other", "n@1")] {
        install(&g, name, space, &[2]);
    }
    let asked = |with: &str| format!("WITH ai.text.embed('tea', 'one') AS a, ai.text.embed('cup', '{with}') AS b ");
    for f in ["vector.similarity.cosine", "vector.similarity.euclidean"] {
        for used in [format!("RETURN {f}(a, b) AS s"), format!("WITH a, b WHERE {f}(a, b) > 0.5 RETURN 1 AS s")] {
            let said = run(&g, &(asked("other") + &used)).expect_err("vectors of two spaces were compared").to_string();
            assert!(said.contains("`m@1`") && said.contains("`n@1`") && said.contains(f), "{used}: {said}");
            assert_eq!(run(&g, &(asked("same") + &used)).expect("of one space").rows.len(), 1, "{used}");
        }
        // Of these nothing is known.
        for b in ["[1.0, 1.0]", "toFloatList(b)", "null"] {
            assert_eq!(run(&g, &(asked("other") + &format!("RETURN {f}(a, {b}) AS s"))).expect("it answers").rows.len(), 1);
        }
    }
}

#[test]
fn one_batch_is_of_one_length_whenever_its_vectors_were_answered() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let g = graph();
    let batch = "WITH ai.text.embed('tea', 'p') AS a CALL ai.text.embedBatch(['tea', 'cup'], 'p') YIELD vector \
                 RETURN a, vector";
    install(&g, "p", "m@1", &[3]);
    assert_eq!(run(&g, batch).expect("of one length").rows.len(), 2);
    let model = install(&g, "p", "m@1", &[3, 2]);
    let said = run(&g, batch).expect_err("a batch of vectors of two lengths").to_string();
    assert!(said.contains("of 3 coordinates") && said.contains("of 2"), "{said}");
    assert_eq!(model.texts.load(SeqCst), 2, "the premise: `tea` was answered before the batch");
}

#[test]
fn a_hybrid_search_in_another_space_sends_nothing() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let g = graph();
    install(&g, "same", "m@1", &[2]);
    let other = install(&g, "other", "n@1", &[2]);
    for src in [
        "CREATE VECTOR INDEX places FOR (p:Place) ON p.v OPTIONS {indexConfig: {`engram.space`: 'm@1'}}",
        "CREATE (:Place {v: [1.0, 1.0]})",
    ] {
        run(&g, src).unwrap_or_else(|e| panic!("{src}: {e}"));
    }
    let one = |provider: &str| format!("{{index: 'places', k: 1, query: ai.text.embed('tea', '{provider}')}}");
    let search = |vector: String| {
        format!("CALL engram.search.hybrid({{sources: [{{name: 's', vector: {vector}}}]}}) YIELD node RETURN node")
    };
    for vector in [one("other"), format!("[{}, {}]", one("same"), one("other"))] {
        let said = run(&g, &search(vector)).expect_err("a vector of another space was searched with").to_string();
        assert!(said.contains("holds vectors of space `m@1`") && said.contains("embedded in `n@1`"), "{said}");
    }
    assert_eq!(other.calls.load(SeqCst), 0, "a text was sent for a hybrid search that is refused");
    assert_eq!(run(&g, &search(one("same"))).expect("its own space").rows.len(), 1);
}

/// The process's three figures, put back when dropped.
struct Pool((u64, u64, u64));

impl Pool {
    fn of(pool: u64) -> Pool {
        let swap = |of: &std::sync::atomic::AtomicU64, n| of.swap(n, Ordering::Relaxed);
        Pool((swap(&MEMORY_MAX_MB, 1000), swap(&STATEMENT_POOL, pool), swap(&STATEMENT_SHARE_FLOOR, pool)))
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
fn once_the_length_is_known_no_more_is_asked_for_than_there_is_room_for() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let g = graph();
    let model = install(&g, "p", "m@1", &[4096]);
    let _pool = Pool::of(8 << 20);
    let batch = |n: u32| {
        format!("CALL ai.text.embedBatch([i IN range(1, {n}) | toString(i)], 'p') YIELD index RETURN count(index)")
    };
    assert_eq!(run(&g, &batch(2)).expect("THE CONTROL: two are within the share").rows.len(), 1);
    // A thousand are 16 MiB, and nobody said so ahead.
    let refused = run(&g, &batch(1000)).expect_err("past its share");
    assert!(matches!(refused, RunError::StatementMemory { .. }), "not refused past its share by name: {refused}");
    let asked = model.texts.load(SeqCst) - 2;
    assert!(asked < 500, "vectors were asked for past the share: of {asked} texts");
}

/// Its second call finds it down; counts the texts of each.
#[derive(Default)]
struct DownOnce(Mutex<Vec<usize>>);

impl Embedder for DownOnce {
    fn embed(&self, texts: &[String], _space: Option<&str>) -> Result<Embedded, EmbedError> {
        let mut calls = self.0.lock().expect("the calls");
        calls.push(texts.len());
        if calls.len() == 2 {
            return Err(EmbedError::Unavailable("down".into()));
        }
        Ok(Embedded { space: "m@1".into(), vectors: vec![vec![1.0, 0.0]; texts.len()] })
    }
}

#[test]
fn what_came_back_is_kept_though_a_later_part_fails() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let g = graph();
    let model = Arc::new(DownOnce::default());
    g.set_embedder("p", Some(model.clone()));
    let batch = "CALL ai.text.embedBatch([i IN range(1, 300) | toString(i)], 'p') YIELD index RETURN count(index)";
    // Both runs are one statement's.
    let _again = across_runs();
    let said = run(&g, batch).expect_err("its second part was not answered").to_string();
    assert!(said.contains("down"), "{said}");
    assert_eq!(run(&g, batch).expect("it is back").rows, [[Value::Int(300)]]);
    let calls = model.0.lock().expect("the calls").clone();
    assert_eq!(calls, [256, 44, 44], "what was answered before a failure was asked for again");
}
