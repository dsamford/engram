// Real threads: writers in flight while readers catch the index up are what
// is under test.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! Readers catch a range index up while writers are still committing: a
//! catch-up's stamp is fenced below the writers in flight, so the next
//! catch-up sees again the entries the last one applied, and an entry can be
//! recorded after a later write's. The keyed catch-up must name, for each
//! node, exactly the pair the index holds, or carry the node by body.
//!
//! A test of its own, in a process of its own: the counters it reads are
//! process-wide.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

use engram_cypher::Value;
use engram_graph::counters::{RANGE_KEYED_CATCH_UPS_REDONE, RANGE_NODES_CARRIED_BY_KEY};
use engram_graph::{Graph, GraphError, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// Run `src` as one transaction, retried while it loses a race.
fn txn(g: &Graph, src: &str, params: &BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    let q = engram_cypher::parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    loop {
        let open = g.open_txn();
        let (open, answered) = g.with_txn(open, || run_query(g, &q, params.clone()));
        let rows = match answered {
            Ok(answer) => answer.rows,
            Err(e) => {
                g.rollback_owned(open);
                if e.to_string().contains("conflict") {
                    continue;
                }
                panic!("run `{src}`: {e}");
            }
        };
        match g.commit_owned(open) {
            Ok(()) => return rows,
            Err(GraphError::TxnConflict) => continue,
            Err(e) => panic!("commit `{src}`: {e}"),
        }
    }
}

const SCOPES: [Option<&str>; 2] = [Some("Person"), None];

#[test]
fn readers_catching_up_beside_writers_in_flight_name_every_held_pair_or_carry_it_by_body() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let rows = txn(
        &g,
        "UNWIND range(0, 99) AS i CREATE (n:Person {id: i}) RETURN id(n)",
        &BTreeMap::new(),
    );
    let nodes: Vec<i64> = rows
        .iter()
        .map(|r| match r[0] {
            Value::Int(i) => i,
            ref other => panic!("not an id: {other:?}"),
        })
        .collect();
    for scope in SCOPES {
        let (rows, built) = g.range_index_rows_and_a_build_for_test("id", scope).expect("built");
        assert_eq!(rows, built);
    }
    let redone_at_start = RANGE_KEYED_CATCH_UPS_REDONE.load(Ordering::Relaxed);
    let by_key_at_start = RANGE_NODES_CARRIED_BY_KEY.load(Ordering::Relaxed);
    let writing = AtomicBool::new(true);
    std::thread::scope(|s| {
        let writers: Vec<_> = (0..4u64)
            .map(|w| {
                let g = &g;
                let nodes = &nodes;
                s.spawn(move || {
                    let mut x: u64 = 0x9E37_79B9_7F4A_7C15 ^ (w + 1);
                    let mut next = |n: u64| {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        x % n
                    };
                    for _ in 0..300 {
                        // Few nodes, so writers meet on the same one.
                        let n = nodes[next(16) as usize];
                        let params: BTreeMap<String, Value> = [
                            ("n".to_string(), Value::Int(n)),
                            ("v".to_string(), Value::Int(next(50) as i64)),
                        ]
                        .into();
                        let src = match next(8) {
                            0 => "MATCH (n) WHERE id(n) = $n REMOVE n.id",
                            1 => "MATCH (n) WHERE id(n) = $n SET n:Person",
                            2 => "MATCH (n) WHERE id(n) = $n REMOVE n:Person",
                            3 => "CREATE (:Person {id: $v})",
                            4 if next(8) == 0 => "MATCH (n) WHERE id(n) = $n DETACH DELETE n",
                            _ => "MATCH (n) WHERE id(n) = $n SET n.id = $v",
                        };
                        txn(g, src, &params);
                    }
                })
            })
            .collect();
        for _ in 0..2 {
            let g = &g;
            let writing = &writing;
            s.spawn(move || {
                while writing.load(Ordering::Relaxed) {
                    for scope in SCOPES {
                        let _ = g.range_index_len_for_test("id", scope);
                    }
                }
            });
        }
        for w in writers {
            w.join().expect("a writer");
        }
        writing.store(false, Ordering::Relaxed);
    });
    for scope in SCOPES {
        let (rows, built) = g.range_index_rows_and_a_build_for_test("id", scope).expect("built");
        assert_eq!(rows, built, "the {scope:?} index differs from a build");
    }
    assert!(
        RANGE_NODES_CARRIED_BY_KEY.load(Ordering::Relaxed) > by_key_at_start,
        "no node was carried by key"
    );
    assert_eq!(
        RANGE_KEYED_CATCH_UPS_REDONE.load(Ordering::Relaxed),
        redone_at_start,
        "the index declined a keyed catch-up: an old key was wrong"
    );
}
