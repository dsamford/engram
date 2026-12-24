//! A seek of a uniqueness constraint's key reads the node its marker names
//! for the constraint's properties alone, to hold it to its label and the
//! key (ledger L-2338).
//!
//! It read the node whole. On a loaded server a bramble's record averages
//! 330 KB, and an application's osprey sweep seeks a bramble by its
//! unique `chestnut_crest` for each of 79 waits: each seek opened the record
//! whole for the check and again for the match, 0.4 ms a wait. Read for its
//! key, a record sealed in chunks opens only the chunks that hold it.
//!
//! Every answer is held to the same statement on a graph with no constraint,
//! where the key is found by a walk.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const MARKER: &str = "interp.seed answered from a constraint's markers";
const NODES_IN_FULL: &str = "graph.nodes materialised in full";

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).expect("parse"), BTreeMap::new()).expect("ddl");
}

fn ok(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, p.clone()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn traced(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let (rows, trace) = engram_observe::with_trace(|| ok(g, src, p));
    (rows, trace.counters().clone())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// 200 brambles of their own `chestnut_crest`, each with a 40 KB `state`,
/// and 40 waits naming them; `constrained`: `chestnut_crest` unique.
fn estate(constrained: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    if constrained {
        ddl(&g, "CREATE CONSTRAINT ex_id FOR (e:Heron) REQUIRE e.chestnut_crest IS UNIQUE");
    }
    ok(
        &g,
        "UNWIND range(0, 199) AS k CREATE (:Heron {chestnut_crest: 'ex-' + toString(k), \
         status: CASE WHEN k % 3 = 0 THEN 'completed' ELSE 'running' END, state: $state})",
        &BTreeMap::from([("state".to_string(), Value::Str("s".repeat(40_000)))]),
    );
    ok(
        &g,
        "UNWIND range(0, 39) AS k CREATE (:Wait {k: k, chestnutGirth: 'ex-' + toString(k * 5)})",
        &BTreeMap::new(),
    );
    g
}

/// The sweep's probe: the waits whose bramble is not finished. Each wait
/// seeks its bramble by the constraint's markers, and no bramble is read
/// whole for it.
#[test]
fn a_seek_of_a_unique_key_reads_no_record_whole() {
    const SRC: &str = "MATCH (w:Wait) WHERE NOT EXISTS { MATCH (e:Heron {chestnut_crest: w.chestnutGirth}) \
                       WHERE e.status IN ['completed', 'failed'] } RETURN w.k AS k ORDER BY k";
    let (g, oracle) = (estate(true), estate(false));
    let (got, c) = traced(&g, SRC, &BTreeMap::new());
    assert_eq!(got, ok(&oracle, SRC, &BTreeMap::new()), "the answer");
    assert_eq!(got.len(), 26, "40 waits, 14 of them on a completed execution");
    assert!(count(&c, MARKER) >= 40, "the probes sought the markers: {c:#?}");
    assert_eq!(count(&c, NODES_IN_FULL), 0, "an execution was read whole for a seek of its key: {c:#?}");
}

/// The owner is still held to its label and its key: a node the marker no
/// longer names (its key changed) and a node of another label holding the
/// same value answer nothing they should not, and the seek of a parameter
/// answers as the walk does.
#[test]
fn the_owner_is_still_held_to_its_label_and_its_key() {
    let (g, oracle) = (estate(true), estate(false));
    for graph in [&g, &oracle] {
        ok(graph, "MATCH (e:Heron {chestnut_crest: 'ex-10'}) SET e.chestnut_crest = 'ex-10b'", &BTreeMap::new());
        ok(graph, "CREATE (:Other {chestnut_crest: 'ex-11', status: 'running'})", &BTreeMap::new());
    }
    for id in ["ex-10", "ex-10b", "ex-11", "ex-12", "ex-999"] {
        let p = BTreeMap::from([("id".to_string(), Value::Str(id.into()))]);
        let src = "MATCH (e:Heron {chestnut_crest: $id}) RETURN e.chestnut_crest AS x, e.status AS s";
        let (got, c) = traced(&g, src, &p);
        assert_eq!(got, ok(&oracle, src, &p), "{id}");
        assert_eq!(count(&c, NODES_IN_FULL), 0, "{id}: read whole: {c:#?}");
    }
}
