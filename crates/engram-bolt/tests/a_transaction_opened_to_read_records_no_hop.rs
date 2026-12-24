#![allow(clippy::disallowed_methods)]
//! A transaction opened in read access mode records no hop's range (ledger
//! L-2321).
//!
//! With precision locking on, a transaction records the relationships each of
//! its hops walked, so that one committed meanwhile refuses its commit
//! (ledger L-2285), and while it records the fast counts and existence probes
//! stand aside for the matcher. A transaction opened with `mode: "r"` is
//! refused every write, so it never validates: it records nothing, and its
//! statements keep their lanes. One opened to write records as before.

use std::collections::BTreeMap;

use engram_bolt::{BoltServer, Decoder, Pack};
use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const RECORDED: &str = "graph.a transaction recorded a hop's range from a node it expanded";
const STOOD_ASIDE: &str = "interp.a lane that skips a node's expansion stood aside for a transaction recording its hops";

/// An older driver's handshake, 5.0 first: its HELLO carries the
/// credential, so a session is ready after it.
const HANDSHAKE_5_0: [u8; 20] = [0x60, 0x60, 0xB0, 0x17, 0, 0, 0, 5, 0, 2, 4, 4, 0, 0, 0, 3, 0, 0, 0, 0];

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encodes");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

/// The reply messages' tags, in order.
fn tags(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut at = 0usize;
    let mut payload = Vec::new();
    while at + 2 <= bytes.len() {
        let size = u16::from_be_bytes(bytes[at..at + 2].try_into().expect("2")) as usize;
        at += 2;
        if size == 0 {
            if !payload.is_empty() {
                let mut d = Decoder::new(&payload);
                let Pack::Struct { tag, .. } = d.decode().expect("reply decodes") else {
                    panic!("reply was not a structure");
                };
                out.push(tag);
                payload.clear();
            }
            continue;
        }
        payload.extend_from_slice(&bytes[at..at + size]);
        at += size;
    }
    out
}

fn session() -> BoltServer {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let q = parse_statement("CREATE (a:A {k: 1})-[:T]->(:M), (:B {k: 1})").expect("parses");
    run_query(&g, &q, BTreeMap::new()).expect("the estate");
    g.set_precision_locking(true);
    let mut s = BoltServer::new(g);
    s.feed(&HANDSHAKE_5_0).expect("5.0 negotiated");
    let hello = s.feed(&msg(0x01, vec![map(&[("user_agent", Value::Str("l2321".into()))])])).expect("hello");
    assert_eq!(tags(&hello), vec![0x70], "HELLO succeeded");
    s
}

/// One statement in a transaction opened in `mode`, rolled back: the counters
/// its RUN and PULL fired.
fn in_a_transaction(s: &mut BoltServer, mode: &str, statement: &str) -> BTreeMap<String, u64> {
    let begun = s.feed(&msg(0x11, vec![map(&[("mode", Value::Str(mode.into()))])])).expect("begin");
    assert_eq!(tags(&begun), vec![0x70], "BEGIN in mode {mode}");
    let (replied, c) = engram_observe::with_counters(|| {
        let mut bytes = msg(0x10, vec![Pack::Value(Value::Str(statement.into())), map(&[]), map(&[])]);
        bytes.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
        s.feed(&bytes).expect("run and pull")
    });
    assert!(!tags(&replied).contains(&0x7F), "mode {mode}: `{statement}` failed");
    let rolled = s.feed(&msg(0x13, vec![])).expect("rollback");
    assert_eq!(tags(&rolled), vec![0x70], "ROLLBACK in mode {mode}");
    c.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

#[test]
fn a_transaction_opened_to_read_records_no_hop_and_one_opened_to_write_does() {
    let mut s = session();
    for statement in [
        "MATCH (a:A {k: 1}) RETURN EXISTS { (a)-[:T]->(:B) } AS b",
        "MATCH (a:A {k: 1}) RETURN COUNT { (a)-[:T]->() } AS n",
        "MATCH (a:A {k: 1})-[:T]->(m) RETURN count(m) AS n",
    ] {
        let read = in_a_transaction(&mut s, "r", statement);
        assert_eq!(count(&read, RECORDED), 0, "read mode, `{statement}`: {read:#?}");
        assert_eq!(count(&read, STOOD_ASIDE), 0, "read mode, `{statement}`: {read:#?}");
        let write = in_a_transaction(&mut s, "w", statement);
        assert!(count(&write, RECORDED) >= 1, "write mode, `{statement}`: {write:#?}");
    }
}
