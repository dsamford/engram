//! A range index carries a committed transaction's writes forward BY KEY:
//! for each node the property log names, the catch-up hands the index the
//! pair it holds and the pair it should hold, and the index withdraws the one
//! and adds the other (`Graph::range_index_delta`). Carried by body instead,
//! the index's next fold walks its whole base to find what the node held.
//!
//! Every assertion here compares a caught-up index with a build from the
//! store, read by read, and reads the reader's own trace, never a
//! process-wide counter, so the tests run beside one another.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::collections::BTreeMap;

use engram_cypher::Value;
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// Run `src` as one transaction and commit it.
fn txn(g: &Graph, src: &str, params: &[(&str, Value)]) -> Vec<Vec<Value>> {
    let q = engram_cypher::parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let params: BTreeMap<String, Value> = params.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
    let open = g.open_txn();
    let (open, answered) = g.with_txn(open, || run_query(g, &q, params));
    let rows = answered.unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows;
    g.commit_owned(open).expect("commit");
    rows
}

fn id_of(row: &[Value]) -> u64 {
    match row.first() {
        Some(Value::Int(i)) => *i as u64,
        other => panic!("not a node id: {other:?}"),
    }
}

/// The three indexes over `id`: Person's, Message's, and the partition's.
const SCOPES: [Option<&str>; 3] = [Some("Person"), Some("Message"), None];

fn assert_each_index_is_a_build(g: &Graph, when: &str) {
    assert_these_indexes_are_builds(g, &SCOPES, when);
}

fn assert_these_indexes_are_builds(g: &Graph, scopes: &[Option<&str>], when: &str) {
    for &scope in scopes {
        let (rows, built) = g
            .range_index_rows_and_a_build_for_test("id", scope)
            .expect("the index exists");
        assert_eq!(rows, built, "the {scope:?} index differs from a build {when}");
    }
}

fn counted(trace: &engram_observe::Trace, what: &str) -> u64 {
    trace.counters().get(what).copied().unwrap_or(0)
}

#[test]
fn a_transactions_writes_are_carried_by_key_and_each_index_stays_what_a_build_holds() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let mut nodes: Vec<u64> = Vec::new();
    for label in ["Person", "Message", "Other"] {
        let rows = txn(
            &g,
            &format!("UNWIND range(0, 199) AS i CREATE (n:{label} {{id: i}}) RETURN id(n)"),
            &[],
        );
        nodes.extend(rows.iter().map(|r| id_of(r)));
    }
    assert_each_index_is_a_build(&g, "once built");

    let (_, trace) = engram_observe::with_trace(|| {
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        for round in 0..400 {
            let v = Value::Int(next(1_000) as i64);
            let at = nodes[next(nodes.len() as u64) as usize];
            let n = Value::Int(at as i64);
            match next(9) {
                0 => {
                    let label = if next(2) == 0 { "Person" } else { "Message" };
                    let rows = txn(&g, &format!("CREATE (n:{label} {{id: $v}}) RETURN id(n)"), &[("v", v)]);
                    nodes.push(id_of(&rows[0]));
                }
                1 | 2 => {
                    txn(&g, "MATCH (n) WHERE id(n) = $n SET n.id = $v", &[("n", n), ("v", v)]);
                }
                3 => {
                    txn(&g, "MATCH (n) WHERE id(n) = $n REMOVE n.id", &[("n", n)]);
                }
                4 => {
                    txn(&g, "MATCH (n) WHERE id(n) = $n DETACH DELETE n", &[("n", n)]);
                    nodes.retain(|&m| m != at);
                }
                5 => {
                    txn(&g, "MATCH (n) WHERE id(n) = $n SET n:Person", &[("n", n)]);
                }
                6 => {
                    txn(&g, "MATCH (n) WHERE id(n) = $n REMOVE n:Person", &[("n", n)]);
                }
                7 => {
                    // Another class of key: a string sorts after every integer.
                    txn(&g, "MATCH (n) WHERE id(n) = $n SET n.id = toString($v)", &[("n", n), ("v", v)]);
                }
                _ => {
                    // Two writes to one node in one transaction: one stamp.
                    txn(
                        &g,
                        "MATCH (n) WHERE id(n) = $n SET n.id = $v SET n.id = $v + 1",
                        &[("n", n), ("v", v)],
                    );
                }
            }
            // Caught up after one write, or after several.
            if next(3) == 0 {
                assert_each_index_is_a_build(&g, &format!("after round {round}"));
            }
        }
        assert_each_index_is_a_build(&g, "at the end");
    });
    assert!(
        counted(&trace, "graph.range index nodes carried by key") > 0,
        "no node was carried by key"
    );
    assert_eq!(
        counted(&trace, "graph.range index nodes carried by body"),
        0,
        "a transaction's write was carried by body: its old key went unproven"
    );
    assert_eq!(
        counted(&trace, "graph.range index keyed catch-up redone by body"),
        0,
        "the index declined a keyed catch-up: an old key was wrong"
    );
    assert_eq!(
        counted(&trace, "graph.range index builds"),
        0,
        "an index was rebuilt rather than caught up"
    );
}

#[test]
fn a_direct_write_is_carried_by_key_a_bulk_write_by_body_and_the_index_stays_what_a_build_holds() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let rows = txn(&g, "UNWIND range(0, 99) AS i CREATE (n:Person {id: i}) RETURN id(n)", &[]);
    let nodes: Vec<u64> = rows.iter().map(|r| id_of(r)).collect();
    let scopes = [Some("Person"), None];
    assert_these_indexes_are_builds(&g, &scopes, "once built");
    // A direct write outside a transaction changes its node in a transaction
    // of its own (ledger L-2182), whose commit vouches for the version it
    // replaced.
    let (_, trace) = engram_observe::with_trace(|| {
        for (i, &n) in nodes.iter().enumerate().take(20) {
            g.set_prop(true, n, "id", &Value::Int(1_000 + i as i64)).expect("set");
        }
        assert_these_indexes_are_builds(&g, &scopes, "after direct writes");
    });
    assert!(counted(&trace, "graph.range index nodes carried by key") > 0);
    assert_eq!(counted(&trace, "graph.range index nodes carried by body"), 0);
    // A bulk ingest's write is serialised against other such writes, not
    // against a transaction's commit, so it cannot vouch for the version it
    // replaced.
    g.set_bulk_ingest(true).expect("bulk ingest");
    let (_, trace) = engram_observe::with_trace(|| {
        for (i, &n) in nodes.iter().enumerate().skip(20).take(20) {
            g.set_prop(true, n, "id", &Value::Int(2_000 + i as i64)).expect("set");
        }
        assert_these_indexes_are_builds(&g, &scopes, "after bulk writes");
    });
    assert!(counted(&trace, "graph.range index nodes carried by body") > 0);
    assert_eq!(counted(&trace, "graph.range index keyed catch-up redone by body"), 0);
}

#[test]
fn a_write_over_a_commit_still_recording_is_carried_by_body_and_the_later_write_wins() {
    // The first commit is visible and not yet logged when a second
    // transaction writes the same node over it and a reader catches the
    // indexes up: the second write's old key names a version whose entry
    // the log does not hold yet, so the node goes by body. The first
    // entry is then recorded after the second's, stamped above it, and
    // the second write, the later, must still be what the index holds.
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let rows = txn(&g, "UNWIND range(0, 49) AS i CREATE (n:Person {id: i}) RETURN id(n)", &[]);
    let target = id_of(&rows[0]) as i64;
    let scopes = [Some("Person"), None];
    assert_these_indexes_are_builds(&g, &scopes, "once built");
    for first in ["SET n.id = 1000", "REMOVE n.id"] {
        let (_, trace) = engram_observe::with_trace(|| {
            g.set_commit_record_hook_for_test(Some(std::sync::Arc::new(move |g: &Graph| {
                txn(g, "MATCH (n) WHERE id(n) = $n SET n.id = 2000", &[("n", Value::Int(target))]);
                for scope in [Some("Person"), None] {
                    let _ = g.range_index_len_for_test("id", scope);
                }
            })));
            txn(&g, &format!("MATCH (n) WHERE id(n) = $n {first}"), &[("n", Value::Int(target))]);
            assert_these_indexes_are_builds(&g, &scopes, &format!("after `{first}` was logged last"));
        });
        assert!(
            counted(&trace, "graph.range index nodes carried by body") > 0,
            "the write over `{first}` was not carried by body"
        );
        assert_eq!(
            counted(&trace, "graph.range index keyed catch-up redone by body"),
            0,
            "the index declined a keyed catch-up after `{first}`: an old key was wrong"
        );
    }
}
