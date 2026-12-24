//! `randomUUID()` (ledger L-2191): a version 4 UUID from the operating
//! system's random source, a new one on every call and every row, as Neo4j's.
//!
//! An application takes a node's write lock with `SET n.cinderBloom =
//! randomUUID()` before its guard reads post-lock state (
//! ``, `acquireWriteLock`), about 45 write statements. Engram
//! refused the call (`UnknownFunction`), so every one of them failed on the
//! shadow's follower, and the rows they write diverged from Neo4j's unseen. A
//! value computed once and reused, by a fold or a hoist out of a loop, would
//! make two attempts stamp the same lock.

use std::collections::{BTreeMap, BTreeSet};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn rows(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{q}`: {e}")).rows
}

fn text(v: &Value) -> String {
    match v {
        Value::Str(s) => s.clone(),
        other => panic!("a string, got {other:?}"),
    }
}

/// `xxxxxxxx-xxxx-4xxx-Vxxx-xxxxxxxxxxxx`, lower-case hex, V one of 8, 9, a, b.
fn assert_v4(u: &str) {
    let b = u.as_bytes();
    assert_eq!(b.len(), 36, "{u}");
    for (i, c) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            assert_eq!(*c, b'-', "{u}");
        } else {
            assert!(c.is_ascii_digit() || (b'a'..=b'f').contains(c), "{u}");
        }
    }
    assert_eq!(b[14], b'4', "version 4: {u}");
    assert!(matches!(b[19], b'8' | b'9' | b'a' | b'b'), "the RFC 9562 variant: {u}");
}

#[test]
fn a_call_answers_a_version_4_uuid() {
    let g = graph();
    let r = rows(&g, "RETURN randomUUID() AS u");
    assert_eq!(r.len(), 1);
    assert_v4(&text(&r[0][0]));
}

#[test]
fn every_call_and_every_row_gets_one_of_its_own() {
    let g = graph();
    let r = rows(&g, "UNWIND range(1, 2000) AS i RETURN randomUUID() AS a, randomUUID() AS b");
    assert_eq!(r.len(), 2000);
    let all: BTreeSet<String> = r.iter().flat_map(|row| row.iter().map(text)).collect();
    assert_eq!(all.len(), 4000, "4,000 calls, 4,000 values");
    all.iter().for_each(|u| assert_v4(u));
}

#[test]
fn a_projection_calls_it_where_it_stands() {
    let g = graph();
    // Inside the loop: once per row, never hoisted out of it.
    let r = rows(&g, "UNWIND range(1, 50) AS i WITH i, randomUUID() AS u RETURN count(DISTINCT u) AS n");
    assert_eq!(r, vec![vec![Value::Int(50)]]);
    // Before the loop: once, and every row sees that one.
    let r = rows(&g, "WITH randomUUID() AS u UNWIND range(1, 3) AS i RETURN u");
    assert_eq!(r.len(), 3);
    assert!(r.iter().all(|row| row[0] == r[0][0]), "{r:?}");
}

#[test]
fn a_guarded_write_stamps_a_new_lock_on_every_attempt() {
    let g = graph();
    rows(&g, "UNWIND range(1, 100) AS i CREATE (:WorkItem {id: i, status: 'open'})");
    let guarded = "MATCH (w:WorkItem {id: 1}) SET w.cinderBloom = randomUUID() WITH w \
                   WHERE w.status = 'open' SET w.status = 'claimed' RETURN w.cinderBloom AS lock, w.status AS status";
    let won = rows(&g, guarded);
    assert_eq!(won.len(), 1, "the first attempt passes its guard");
    assert_eq!(won[0][1], Value::Str("claimed".into()));
    let first = text(&won[0][0]);
    assert_v4(&first);
    // The second is refused by its guard, and still takes the lock anew.
    assert!(rows(&g, guarded).is_empty(), "the guard refuses a claimed item");
    let second = text(&rows(&g, "MATCH (w:WorkItem {id: 1}) RETURN w.cinderBloom")[0][0]);
    assert_v4(&second);
    assert_ne!(first, second, "a refused attempt stamps a new lock too");
    // Many nodes in one statement: each its own, and what is stored is what
    // was returned.
    let stamped = rows(&g, "MATCH (w:WorkItem) SET w.cinderBloom = randomUUID() RETURN w.id AS id, w.cinderBloom AS lock");
    assert_eq!(stamped.len(), 100);
    let locks: BTreeSet<String> = stamped.iter().map(|row| text(&row[1])).collect();
    assert_eq!(locks.len(), 100, "100 nodes, 100 locks");
    let stored: BTreeSet<String> =
        rows(&g, "MATCH (w:WorkItem) RETURN w.cinderBloom").iter().map(|row| text(&row[0])).collect();
    assert_eq!(stored, locks);
}

#[test]
fn the_column_walk_and_the_general_path_both_call_it_per_row() {
    let g = graph();
    rows(&g, "UNWIND range(1, 300) AS i CREATE (:Item {id: i})");
    for columnar in [true, false] {
        g.set_columnar_scans(columnar);
        let r = rows(&g, "MATCH (n:Item) RETURN n.id AS id, randomUUID() AS u ORDER BY id");
        let distinct: BTreeSet<String> = r.iter().map(|row| text(&row[1])).collect();
        assert_eq!(distinct.len(), 300, "columnar {columnar}");
    }
    g.set_columnar_scans(true);
}

#[test]
fn an_argument_is_refused_by_its_arity_not_as_an_unknown_function() {
    let g = graph();
    let stmt = parse_any("RETURN randomUUID(1)").expect("parses");
    let err = run_stmt(&g, &stmt, BTreeMap::new()).expect_err("randomUUID takes no argument").to_string();
    assert!(err.contains("takes 0 argument(s)"), "{err}");
    assert!(!err.to_lowercase().contains("unknown function"), "{err}");
}
