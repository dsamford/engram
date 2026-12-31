//! WITHIN ONE STATEMENT A TEXT IS SENT TO A PROVIDER ONCE: a later row that
//! wants its vector, and a run again of a statement that lost a race, are
//! answered from what it answered before. The next statement asks again, and so
//! does another space; and an error is asked again too.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any};
use engram_graph::embed::{EmbedError, Embedded, Embedder, across_runs};
use engram_graph::{Graph, QueryResult, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// Notes what it is asked, answers another vector each time, and fails while
/// told to.
#[derive(Default)]
struct Notes {
    asked: Mutex<Vec<Vec<String>>>,
    down: AtomicBool,
}

impl Notes {
    fn taken(&self) -> Vec<Vec<String>> {
        std::mem::take(&mut *self.asked.lock().expect("the list"))
    }
}

impl Embedder for Notes {
    fn embed(&self, texts: &[String], space: Option<&str>) -> Result<Embedded, EmbedError> {
        let mut asked = self.asked.lock().expect("the list");
        asked.push(texts.to_vec());
        if self.down.load(Ordering::SeqCst) {
            return Err(EmbedError::Unavailable("down".into()));
        }
        let vectors = vec![vec![asked.len() as f32]; texts.len()];
        Ok(Embedded { space: space.unwrap_or("s@1").to_string(), vectors })
    }
}

fn graph(p: &Arc<Notes>) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_embedder("p", Some(Arc::clone(p) as Arc<dyn Embedder>));
    g
}

fn run(g: &Graph, src: &str) -> Result<QueryResult, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new())
}

#[test]
fn a_text_of_many_rows_is_asked_for_once_a_statement() {
    let p = Arc::new(Notes::default());
    let g = graph(&p);
    let rows = run(&g, "UNWIND ['a', 'b', 'a', 'a'] AS t RETURN ai.text.embed(t, 'p')").expect("answered").rows;
    assert_eq!(p.taken(), [["a"], ["b"]], "a text was sent again for a later row");
    assert!(rows[0] == rows[2] && rows[0] == rows[3] && rows[0] != rows[1], "{rows:?}");

    // In one batch too, each at its own place.
    let batch = "CALL ai.text.embedBatch(['a', 'b', 'a'], 'p') YIELD index, vector RETURN index, vector";
    let rows = run(&g, batch).expect("answered").rows;
    assert_eq!(p.taken(), [vec!["a", "b"]], "the next statement asks again, for each text once");
    assert_eq!(rows.iter().map(|r| r[0].clone()).collect::<Vec<_>>(), [Value::Int(0), Value::Int(1), Value::Int(2)]);

    run(&g, "RETURN ai.text.embed('a', 'p'), ai.text.embed('a', 'p', {space: 't@1'})").expect("answered");
    assert_eq!(p.taken(), [["a"], ["a"]], "one space's vector was taken for another's");
}

#[test]
fn a_statement_run_again_is_answered_what_it_was_and_the_next_asks_again() {
    let p = Arc::new(Notes::default());
    let g = graph(&p);
    let once = "RETURN ai.text.embed('a', 'p')";
    {
        let _again = across_runs();
        let first = run(&g, once).expect("the first run").rows;
        assert_eq!(run(&g, once).expect("run again").rows, first, "a run again was answered another vector");
        // A failure is no answer: it is asked for again.
        p.down.store(true, Ordering::SeqCst);
        let e = run(&g, "RETURN ai.text.embed('b', 'p')").expect_err("the provider is down");
        assert!(e.to_string().contains("down"), "{e}");
        p.down.store(false, Ordering::SeqCst);
        run(&g, "RETURN ai.text.embed('a', 'p'), ai.text.embed('b', 'p')").expect("it is back");
    }
    assert_eq!(p.taken(), [["a"], ["b"], ["b"]], "a statement run again sent its text again");
    run(&g, once).expect("another statement");
    assert_eq!(p.taken(), [["a"]], "what one statement was answered outlived it");
}
