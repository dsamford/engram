#![allow(clippy::disallowed_methods)]
//! The O(1) counts are kept in the engine's count store, which a commit moves
//! when it records what it changed: after the store has made its rows
//! visible. A read between the two saw the commit's rows, and a count read
//! there answered from the store as it stood before them — below rows the
//! same session had just read, and under a bookmark that names the commit.
//! The count fast path now waits, bounded, for every writer whose rows are
//! visible to record what it changed, and past the bound declines to the
//! general path, which counts the rows.
//!
//! The window is held open by the commit-window hook
//! (`Graph::set_commit_window_hook_for_test`), which runs inside the commit
//! between its rows becoming visible and the graph noting it, where a reader
//! on another worker lands. Held there until the reader is done, the commit
//! outlasts the wait, and the count is the general path's. What the wait
//! costs a count under a steady stream of commits, and how often it outlasts
//! its bound there, is measured by `a_count_under_writes_cost`.

use std::collections::BTreeMap;
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let parsed = parse_statement(q).map_err(|e| e.to_string())?;
    run_query(g, &parsed, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn ok(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run(g, q).unwrap_or_else(|e| panic!("{q}: {e}"))
}

fn int(rows: &[Vec<Value>]) -> i64 {
    match rows {
        [row] => match row.as_slice() {
            [Value::Int(n)] => *n,
            other => panic!("not one integer: {other:?}"),
        },
        other => panic!("not one row: {other:?}"),
    }
}

/// What one reader on another worker reads inside a commit's window: each
/// `(rows read, count)` pair, the rows first.
type Seen = Vec<(usize, i64)>;

/// Commit `write` through a transaction with the window held open, and read
/// each `(rows, count)` pair of statements there, on another thread whose
/// count fast path answers while the commit publishes when `arm` is set.
fn read_in_the_window(g: &Arc<Graph>, write: &str, pairs: &[(&str, &str)], arm: bool) -> (u64, u64, Seen) {
    let (ask, asked) = channel::<()>();
    let (tell, told) = channel::<Seen>();
    let window = Arc::new(Mutex::new(None));
    std::thread::scope(|scope| {
        let reader = {
            let g = Arc::clone(g);
            scope.spawn(move || {
                asked.recv().expect("asked to read");
                let seen = engram_graph::levers::with_count_while_publishing(arm, || {
                    pairs
                        .iter()
                        .map(|(rows, count)| (ok(&g, rows).len(), int(&ok(&g, count))))
                        .collect()
                });
                tell.send(seen).expect("told");
            })
        };
        let (ask, told, held) = (Mutex::new(ask), Mutex::new(told), Arc::clone(&window));
        g.set_commit_window_hook_for_test(Some(Arc::new(move |g: &Graph, ts: u64| {
            let noted = g.commit_point();
            ask.lock().expect("ask").send(()).expect("asked");
            let seen = told.lock().expect("told").recv().expect("the reads");
            *held.lock().expect("held") = Some((ts, noted, seen));
        })));
        let txn = g.open_txn();
        let (txn, r) = g.with_txn(txn, || run(g, write));
        r.unwrap_or_else(|e| panic!("{write}: {e}"));
        g.commit_owned(txn).expect("the commit");
        reader.join().expect("the reader");
    });
    let taken = window.lock().expect("held").take();
    taken.expect("the commit opened its window")
}

/// The shapes the fast path answers, each beside a read of its rows.
const PAIRS: [(&str, &str); 4] = [
    ("MATCH (d:Doc) RETURN d.v AS v", "MATCH (d:Doc) RETURN count(d) AS n"),
    ("MATCH (n) RETURN n", "MATCH (n) RETURN count(*) AS n"),
    ("MATCH ()-[r]->() RETURN r", "MATCH ()-[r]->() RETURN count(r) AS n"),
    ("MATCH (:Doc)-[r:MIGRATES_TO]->(:Doc) RETURN r", "MATCH (:Doc)-[r:MIGRATES_TO]->(:Doc) RETURN count(r) AS n"),
];

const WRITE: &str = "MATCH (a:Doc {v: 2}) CREATE (a)-[:MIGRATES_TO]->(:Doc {v: 3})";

fn two_docs() -> Arc<Graph> {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    ok(&g, "CREATE (:Doc {v: 1})-[:MIGRATES_TO]->(:Doc {v: 2})");
    // Warm: the counts are kept, and answered without a walk.
    assert_eq!(int(&ok(&g, "MATCH (d:Doc) RETURN count(d) AS n")), 2);
    assert_eq!(int(&ok(&g, "MATCH (n) RETURN count(*) AS n")), 2);
    assert_eq!(int(&ok(&g, "MATCH ()-[r]->() RETURN count(r) AS n")), 1);
    g
}

#[test]
fn a_count_never_answers_below_rows_the_same_session_has_just_read() {
    let g = two_docs();
    let (ts, noted, seen) = read_in_the_window(&g, WRITE, &PAIRS, false);
    assert!(noted < ts, "the graph had already noted the commit, so this proves nothing");
    let read_rows: Vec<usize> = seen.iter().map(|(rows, _)| *rows).collect();
    assert_eq!(read_rows, vec![3, 3, 2, 2], "the reads in the window did not see the commit's rows");
    for ((rows, count), (_, q)) in seen.iter().zip(&PAIRS) {
        assert!(
            *count >= *rows as i64,
            "`{q}` answered {count}, below the {rows} rows the same session had just read"
        );
    }
    // And once the commit is recorded, the counts are answered from the
    // count store again.
    assert_eq!(int(&ok(&g, "MATCH (d:Doc) RETURN count(d) AS n")), 3);
}

/// The canary: the fast path answering from the count store while the commit
/// publishes, as it did before it declined there, answers below the rows.
#[test]
fn the_count_store_read_in_a_commits_window_answers_below_its_rows() {
    let g = two_docs();
    let (_, _, seen) = read_in_the_window(&g, WRITE, &PAIRS, true);
    assert!(
        seen.iter().any(|(rows, count)| *count < *rows as i64),
        "no count answered below its rows with the fast path answering in the window: {seen:?}"
    );
}

/// The same lag answered a label's first nodes as absent: a seek or a
/// seek's count over a label the count store holds no member of answers
/// empty without looking (Fix 95), and in the window of the commit that
/// made the label's first node it answered none, though the reader had just
/// read it.
#[test]
fn a_labels_first_node_is_not_answered_absent_once_it_has_been_read() {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let index = parse_any("CREATE INDEX fresh_k FOR (n:Fresh) ON (n.k)").expect("parses");
    run_stmt(&g, &index, BTreeMap::new()).expect("the index");
    ok(&g, "CREATE (:Doc {v: 1})");
    assert_eq!(int(&ok(&g, "MATCH (n:Fresh {k: 1}) RETURN count(n) AS n")), 0);
    let pairs = [("MATCH (n:Fresh) RETURN n.k AS k", "MATCH (n:Fresh {k: 1}) RETURN count(n) AS n")];
    let (_, _, seen) = read_in_the_window(&g, "CREATE (:Fresh {k: 1})", &pairs, false);
    let [(rows, count)] = seen[..] else { panic!("{seen:?}") };
    assert_eq!(rows, 1, "the read in the window did not see the label's first node");
    assert!(count >= 1, "the seek's count answered {count}, below the node the same session had just read");
}
