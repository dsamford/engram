//! A graph marked as going keeps nothing of what its last statements read, and takes no
//! write: a statement that hears its stop late leaves nothing behind. Every other graph of
//! the store goes on as it was.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::going::{What, begins};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SERVED: &str = "graph.property column served";
const ASK: &str = "MATCH ()-[r:SENT {code: 5}]->() RETURN r.k AS k ORDER BY k";
const SUM: &str = "MATCH (a:From) RETURN sum(a.p) AS s";

fn run(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let s = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    engram_observe::with_counters(|| {
        run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
    })
}

fn graph(store: &Store, ns: u32) -> Graph {
    let g = Graph::new(store.clone(), Realm(1), Namespace(ns));
    run(&g, "CREATE INDEX sent_code FOR ()-[r:SENT]-() ON (r.code)");
    run(&g, "UNWIND range(1, 2000) AS i CREATE (:From {p: 1})-[:SENT {k: i, code: i % 500}]->(:To)");
    g
}

/// What `g` keeps once two statements have read it twice: an index over relationships, and
/// whether a column is answered from.
fn kept(g: &Graph) -> (usize, bool) {
    let once = run(g, SUM).0;
    let (twice, counted) = run(g, SUM);
    assert_eq!(once, twice);
    assert_eq!(run(g, ASK).0.len(), 4);
    (g.index_snapshots_over_for_test("code"), counted.contains_key(SERVED))
}

#[test]
fn it_keeps_nothing_and_takes_no_write_and_its_neighbour_does_both() {
    let store = Store::new();
    let (gone, stays) = (graph(&store, 1), graph(&store, 2));
    let _going = begins(&store, What::Graph(Realm(1), Namespace(1)));
    gone.forget_all_cached();

    assert_eq!(kept(&gone), (0, false), "a graph that goes keeps what a statement read of it");
    assert_eq!(kept(&stays), (1, true), "the premise: another graph keeps both");

    let write = parse_any("CREATE (:From)").expect("parse");
    let mut taken = Vec::new();
    for g in [&gone, &stays] {
        g.begin_txn().expect("begin");
        run_stmt(g, &write, BTreeMap::new()).expect("a write is buffered");
        taken.push(g.commit_txn().is_ok());
        taken.push(g.snapshot_pin("late", 60_000, 0).is_ok());
    }
    assert_eq!(taken, [false, false, true, true], "a commit, and a pin, of the graph that goes and of its neighbour");
}
