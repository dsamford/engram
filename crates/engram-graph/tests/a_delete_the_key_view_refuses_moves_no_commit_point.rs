//! A direct delete the statement's key view refuses (remediation plan
//! NEW-1) writes nothing, and the store allocates no commit for it. The graph
//! moved its commit point to the store's clock all the same: a point that is
//! no commit of this graph's, which every tenant's work moves, so the
//! graph's next bookmark named the server-wide clock, and its caches were
//! thrown away for a commit that never happened.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::{KeyView, Store, with_key_view};

const MINE: (Realm, Namespace) = (Realm(1), Namespace(1));
const THEIRS: (Realm, Namespace) = (Realm(2), Namespace(2));

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let parsed = parse_statement(q).map_err(|e| e.to_string())?;
    run_query(g, &parsed, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn ok(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run(g, q).unwrap_or_else(|e| panic!("{q}: {e}"))
}

#[test]
fn a_direct_delete_the_key_view_refuses_leaves_the_graphs_commit_point_and_next_bookmark_unchanged() {
    let store = Store::new();
    let mine = Graph::new(store.clone(), MINE.0, MINE.1);
    let theirs = Graph::new(store.clone(), THEIRS.0, THEIRS.1);
    ok(&mine, "CREATE (:Doc {v: 1})");
    // Warm, so a commit counted would be seen to retire what it holds.
    assert_eq!(ok(&mine, "MATCH (d:Doc) RETURN count(d) AS n"), vec![vec![Value::Int(1)]]);
    let (point, seq, bookmark) = (mine.commit_point(), mine.commit_seq(), mine.visible_point());
    assert_eq!(bookmark, point, "nothing of mine is in flight");
    // Another tenant's work moves the store's clock past my point.
    for i in 0..5 {
        ok(&theirs, &format!("CREATE (:Other {{i: {i}}})"));
    }
    assert!(store.now_ts() > point, "the store's clock did not move past my point");

    // A statement whose view reads my graph and writes only theirs: its
    // delete of my node is refused through the view, outside any transaction.
    let view = KeyView::statement(THEIRS, &[MINE]);
    let refused = with_key_view(view, || run(&mine, "MATCH (d:Doc) DELETE d"));
    let e = refused.expect_err("a delete outside the view's writes was answered");
    assert!(e.contains("outside the statement's key view"), "refused, but not by the view: {e}");

    assert_eq!(mine.commit_point(), point, "a refused delete moved the graph's commit point");
    assert_eq!(mine.commit_seq(), seq, "a refused delete was counted as a commit of the graph");
    assert_eq!(mine.visible_point(), bookmark, "a refused delete moved the point the next bookmark names");
    assert_eq!(ok(&mine, "MATCH (d:Doc) RETURN d.v AS v"), vec![vec![Value::Int(1)]], "the node is still there");
    assert_eq!(ok(&mine, "MATCH (d:Doc) RETURN count(d) AS n"), vec![vec![Value::Int(1)]], "and counted");
}
