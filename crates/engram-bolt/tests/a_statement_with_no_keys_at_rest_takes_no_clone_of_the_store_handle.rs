//! A statement on a store with no encryption at rest writes none of the
//! store's shared counts to resolve its keys (ledger L-1461). A statement's
//! keys are resolved before it touches the store (remediation plan M26), and
//! the session found the store's encryption at rest by cloning the store's
//! handle (`Graph::shared_store`): an increment and a decrement of a count
//! every worker's statements write, though with no keys at rest there is
//! nothing to resolve. The graph lends its store's encryption at rest
//! instead, and a statement reads through the loan.
//!
//! In process, through the session's own `feed`: no server is started, and
//! nothing reaches a socket. Read, written and committed, the statements run
//! under a trace whose counter of the store's handles cloned through the
//! graph must stay at nothing.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_bolt::{BoltServer, Decoder, Pack};
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;
const HELLO: u8 = 0x01;
const LOGON: u8 = 0x6A;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;
const BEGIN: u8 = 0x11;
const COMMIT: u8 = 0x12;

/// The 6.x driver's handshake: manifest v1, then the pick of 6.0.
const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, // magic
    0x00, 0x00, 0x01, 0xFF, // manifest v1
    0x00, 0x08, 0x08, 0x05, // 5.8 back to 5.0
    0x00, 0x02, 0x04, 0x04, // 4.4 back to 4.2
    0x00, 0x00, 0x00, 0x03, // 3.0
];
const PICK_6_0: [u8; 5] = [0x00, 0x00, 0x00, 0x06, 0x00];

/// The counter of the store's handles cloned through the graph.
const CLONED: &str = "graph.store handles cloned through the graph";

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encodes");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn empty_map() -> Pack {
    Pack::Value(Value::Map(BTreeMap::new()))
}

/// Every reply's tag in `bytes`.
fn tags(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut at, mut payload) = (0usize, Vec::new());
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

fn session(g: &Arc<Graph>) -> BoltServer {
    let mut s = BoltServer::shared(Arc::clone(g));
    s.feed(&DRIVER_HANDSHAKE).expect("handshake");
    s.feed(&PICK_6_0).expect("pick");
    for tag in [HELLO, LOGON] {
        let r = tags(&s.feed(&msg(tag, vec![empty_map()])).expect("feed"));
        assert_eq!(r[0], SUCCESS, "{tag:#x} succeeds: {r:?}");
    }
    s
}

/// How many of the store's handles `trace` saw cloned through the graph.
fn cloned(trace: &engram_observe::Trace) -> u64 {
    trace.counters().get(CLONED).copied().unwrap_or(0)
}

/// RUN `q` and PULL all of it, every reply a success or a record.
fn run(s: &mut BoltServer, q: &str) {
    let mut bytes = msg(RUN, vec![Pack::Value(Value::Str(q.into())), empty_map(), empty_map()]);
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    bytes.extend(msg(PULL, vec![Pack::Value(Value::Map(pull))]));
    let r = tags(&s.feed(&bytes).expect("run+pull"));
    assert!(r.iter().all(|t| *t == SUCCESS || *t == RECORD), "{q}: {r:?}");
}

#[test]
fn a_statement_with_no_keys_at_rest_takes_no_clone_of_the_store_handle() {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    assert!(g.shared_store().at_rest().is_none(), "the store keeps keys at rest");
    let mut s = session(&g);
    let ((), trace) = engram_observe::with_trace(|| {
        // A read, an autocommit write, and an explicit transaction's write
        // and its COMMIT.
        run(&mut s, "RETURN 1 AS one");
        run(&mut s, "CREATE (:N {i: 1})");
        run(&mut s, "MATCH (n:N) RETURN n.i AS i");
        let begun = tags(&s.feed(&msg(BEGIN, vec![empty_map()])).expect("begin"));
        assert_eq!(begun, vec![SUCCESS]);
        run(&mut s, "CREATE (:N {i: 2})");
        let committed = tags(&s.feed(&msg(COMMIT, vec![])).expect("commit"));
        assert_eq!(committed, vec![SUCCESS]);
    });
    assert_eq!(
        cloned(&trace),
        0,
        "statements on a store with no keys at rest cloned its shared handle to resolve keys there are none of"
    );
    // The counter counts: a handle cloned through the graph is seen.
    let (_, seen) = engram_observe::with_trace(|| g.shared_store());
    assert_eq!(cloned(&seen), 1, "a handle cloned through the graph was not counted");
}
