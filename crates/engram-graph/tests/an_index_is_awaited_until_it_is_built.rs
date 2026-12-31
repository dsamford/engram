#![allow(clippy::disallowed_methods)] // Threads and waits of the test's own.
//! `db.awaitIndex` returns once the index it names is built: a full-text index a start left for after the server listens
//! is waited for, within the time given and under the statement's own stop; any other is there at once.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const WAITED: &str = "interp.awaitIndex waited for an index";
/// Long enough for a statement on another thread to begin its wait, and to hear its stop.
const A_WHILE: Duration = Duration::from_millis(500);

/// What a statement answered, its columns with it; or its refusal, by its code where it has one.
type Answer = Result<(Vec<String>, Vec<Vec<Value>>), String>;

/// Its answer, and how often it waited.
fn asked(g: &Graph, src: &str, flag: Option<Arc<AtomicBool>>) -> (Answer, u64) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (r, counted) =
        engram_observe::with_counters(|| engram_graph::with_cancel(flag, || run_stmt(g, &stmt, BTreeMap::new())));
    let answer = r.map(|r| (r.columns, r.rows)).map_err(|e| match e {
        RunError::Graph(GraphError::SchemaRefused(r)) => format!("{}: {}", r.code.status(), r.message),
        RunError::Cancelled => "stopped".to_string(),
        e => e.to_string(),
    });
    (answer, counted.get(WAITED).copied().unwrap_or(0))
}

fn run(g: &Graph, src: &str) -> Answer {
    asked(g, src, None).0
}

fn nothing() -> Answer {
    Ok((Vec::new(), Vec::new()))
}

/// Twenty `:Leaf`s with a text and a full-text index over it, which a start has left for later.
fn left_for_later() -> Arc<Graph> {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    run(&g, "CREATE FULLTEXT INDEX leaves FOR (l:Leaf) ON EACH [l.text]").expect("an index");
    run(&g, "UNWIND range(1, 20) AS k CREATE (:Leaf {k: k, text: 'lantern ' + toString(k)})").expect("leaves");
    g.set_fulltext_after_listening(true);
    g
}

/// An answer, how often it waited, and whether the index was built when it came.
type Told = (Answer, u64, bool);

/// Ask on another thread while the index is in its build. With a `flag`, the statement is stopped before the build goes
/// on.
fn while_it_is_built(src: &'static str, flag: Option<Arc<AtomicBool>>) -> Told {
    let g = left_for_later();
    let waiting: Arc<Mutex<Option<JoinHandle<Told>>>> = Arc::default();
    let (asker, handed) = (Arc::clone(&g), Arc::clone(&waiting));
    engram_graph::set_build_members_read_hook_for_test(Some(Box::new(move |_: &Graph| {
        let its = flag.clone();
        *handed.lock().expect("the handle") = Some(std::thread::spawn(move || {
            let (answer, waited) = asked(&asker, src, its);
            (answer, waited, asker.fulltext_index_stats("leaves").is_some())
        }));
        std::thread::sleep(A_WHILE);
        if let Some(flag) = flag {
            flag.store(true, Ordering::SeqCst);
            std::thread::sleep(A_WHILE);
        }
    })));
    let done = g.warm_fulltext_after_listening();
    engram_graph::set_build_members_read_hook_for_test(None);
    assert_eq!(done.built, 1, "the premise: the index was built: {done:?}");
    let asked = waiting.lock().expect("the handle").take().expect("it was asked");
    asked.join().expect("the asker")
}

#[test]
fn an_index_in_its_build_is_waited_for() {
    let (answer, waited, built) = while_it_is_built("CALL db.awaitIndex('leaves')", None);
    assert_eq!(answer, nothing(), "it yields nothing");
    assert!(built, "it answered before the index was built");
    assert_eq!(waited, 1, "it did not wait");
}

/// Before the build's turn has come, too.
#[test]
fn the_time_given_is_kept() {
    let g = left_for_later();
    for (seconds, waits) in [(0, 0), (-5, 0), (1, 1)] {
        let (answer, waited) = asked(&g, &format!("CALL db.awaitIndex('leaves', {seconds})"), None);
        let want = format!(
            "Neo.ClientError.Procedure.ProcedureTimedOut: Index on 'leaves' did not come online within {seconds} SECONDS"
        );
        assert_eq!(answer, Err(want), "{seconds} s");
        assert_eq!(waited, waits, "{seconds} s");
    }
    assert_eq!(g.warm_fulltext_after_listening().built, 1);
    assert_eq!(asked(&g, "CALL db.awaitIndex('leaves', 0)", None), (nothing(), 0), "built, it is there at once");
}

#[test]
fn a_wait_hears_its_stop() {
    let flag = Arc::new(AtomicBool::new(false));
    let (answer, waited, built) = while_it_is_built("CALL db.awaitIndex('leaves', 300)", Some(flag));
    assert_eq!(answer, Err("stopped".to_string()));
    assert_eq!(waited, 1, "it did not wait");
    assert!(!built, "it was stopped, and waited on until the index was built");
}

/// Nothing builds these but who first reads them, or they were built where they were declared.
#[test]
fn every_other_index_is_there_at_once() {
    let g = left_for_later();
    assert_eq!(g.warm_fulltext_after_listening().built, 1);
    for src in [
        "CREATE INDEX heights FOR (l:Leaf) ON (l.height)",
        "CREATE POINT INDEX places FOR (l:Leaf) ON (l.place)",
        "CREATE TEXT INDEX words FOR (l:Leaf) ON (l.text)",
        "CREATE VECTOR INDEX shapes FOR (l:Leaf) ON (l.shape)",
        "CREATE CONSTRAINT one_k FOR (l:Leaf) REQUIRE l.k IS UNIQUE",
        // After the start's own were built: its first question builds it.
        "CREATE FULLTEXT INDEX later FOR (l:Leaf) ON EACH [l.note]",
    ] {
        run(&g, src).unwrap_or_else(|e| panic!("`{src}`: {e}"));
    }
    for name in ["heights", "places", "words", "shapes", "one_k", "later"] {
        assert_eq!(asked(&g, &format!("CALL db.awaitIndex('{name}', 0)"), None), (nothing(), 0), "{name}");
    }
}

#[test]
fn a_name_no_index_has_is_refused_with_neo4js_code() {
    let g = left_for_later();
    run(&g, "CREATE CONSTRAINT there FOR (l:Leaf) REQUIRE l.k IS NOT NULL").expect("a constraint with no index");
    for name in ["nobody_has_it", "there"] {
        let want = format!("Neo.ClientError.Schema.IndexNotFound: No such index '{name}'");
        assert_eq!(run(&g, &format!("CALL db.awaitIndex('{name}')")), Err(want));
    }
    for (src, says) in [
        ("CALL db.awaitIndex(1)", "the index's name must be a string"),
        ("CALL db.awaitIndex('leaves', null)", "a whole number of seconds"),
        ("CALL db.awaitIndex('leaves', 'soon')", "a whole number of seconds"),
        ("CALL db.awaitIndex()", "takes 1 to 2 arguments"),
    ] {
        let e = run(&g, src).expect_err(src);
        assert!(e.contains(says), "`{src}`: {e}");
    }
}

/// It gives no column, and what comes before it goes on.
#[test]
fn the_rows_go_on_behind_it() {
    let g = left_for_later();
    assert_eq!(g.warm_fulltext_after_listening().built, 1);
    let src = "UNWIND ['leaves', 'leaves'] AS name CALL db.awaitIndex(name, toInteger('5')) RETURN name";
    let leaf = || vec![Value::Str("leaves".into())];
    assert_eq!(run(&g, src), Ok((vec!["name".to_string()], vec![leaf(), leaf()])));
}
