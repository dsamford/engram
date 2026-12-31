//! AN INDEX OVER RELATIONSHIPS HOLDS THEIR VALUES IN THE CLEAR, so it goes from memory with all else
//! that does: at a shred of its realm or a drop of its namespace, at an ENCRYPT of the property and at
//! a DROP INDEX; and one that was being made as the shred came is kept by nothing.
#![allow(clippy::disallowed_methods)]

use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt, set_index_build_race_hook_for_test};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const ASK: &str = "MATCH ()-[r:SENT {code: 5}]->() RETURN r.k AS k ORDER BY k";
const SOUGHT: &str = "interp.relationships sought by a declared index";

fn run(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let s = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    engram_observe::with_counters(|| run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows)
}

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE INDEX sent_code FOR ()-[r:SENT]-() ON (r.code)");
    run(&g, "CREATE (a:From), (b:To) WITH a, b UNWIND range(1, 2000) AS i CREATE (a)-[:SENT {k: i, code: i % 500}]->(b)");
    g
}

#[test]
fn a_shred_and_a_drop_leave_nothing_of_it() {
    let g = graph();
    let (rows, c) = run(&g, ASK);
    assert_eq!((rows.len(), c.contains_key(SOUGHT)), (4, true), "the premise: by the index");
    assert_eq!(g.index_snapshots_over_for_test("code"), 1, "the premise: it is held");
    g.forget_all_cached();
    assert_eq!(g.index_snapshots_over_for_test("code"), 0, "a shred left the index and its values in memory");

    assert_eq!(run(&g, ASK).0, rows);
    assert_eq!(g.index_snapshots_over_for_test("code"), 1, "the premise: it is held");
    run(&g, "DROP INDEX sent_code");
    assert_eq!(g.index_snapshots_over_for_test("code"), 0, "a DROP INDEX left it in memory");
}

/// THE SHRED LANDS WHILE A STATEMENT MAKES THE INDEX, after the statement took its place in the cache
/// and before it read a value. Nothing keeps what was made then: the statement asks for the index twice,
/// as it is planned and as it is matched, and the second time it is not there and is made again, no key
/// being gone here.
#[test]
fn one_in_the_making_as_the_shred_comes_is_kept_by_nothing() {
    let g = graph();
    let came = Rc::new(Cell::new(false));
    let told = Rc::clone(&came);
    set_index_build_race_hook_for_test(Some(Box::new(move |g: &Graph| {
        told.set(true);
        g.forget_all_cached();
    })));
    let (rows, c) = run(&g, "MATCH ()-[r:SENT {code: 5}]->() SET r.seen = 1 RETURN r.k AS k");
    set_index_build_race_hook_for_test(None);
    assert_eq!((came.get(), rows.len(), c.contains_key(SOUGHT)), (true, 4, true), "the premise: the shred came as it was made");
    assert_eq!(c.get("graph.relationship index built"), Some(&2), "an index in the making was kept past the shred");
    // No shred in it, it is made once and found by the second ask.
    g.forget_all_cached();
    let (_, c) = run(&g, "MATCH ()-[r:SENT {code: 5}]->() SET r.seen = 2");
    assert_eq!(c.get("graph.relationship index built"), Some(&1), "the control");
}
