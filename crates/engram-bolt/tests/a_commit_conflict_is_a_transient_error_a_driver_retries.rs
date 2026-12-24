//! An explicit transaction that loses an optimistic race at COMMIT is reported
//! as `Neo.TransientError.Transaction.Outdated`, classified TRANSIENT_ERROR.
//!
//! Every official driver's managed transaction (`execute_write`,
//! `executeWrite`, `ExecuteWriteAsync`, …) retries a `TransientError` and
//! nothing else. The conflict used to be reported as
//! `Neo.ClientError.Transaction.TransactionCommitFailed`, so a driver gave up
//! on the first conflict and the application saw a failure for exactly the
//! case retrying is for: the losing transaction published NOTHING, so running
//! the same work again from a fresh snapshot is correct.
//!
//! The test drives two sessions over one graph through the wire, as two
//! driver connections would: both update one node inside explicit
//! transactions, the first to commit wins, and the second's COMMIT must carry
//! the retryable code — and must have published nothing.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_bolt::{BoltServer, Decoder, Pack};
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;
const FAILURE: u8 = 0x7F;
const HELLO: u8 = 0x01;
const LOGON: u8 = 0x6A;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;
const BEGIN: u8 = 0x11;
const COMMIT: u8 = 0x12;
const RESET: u8 = 0x0F;

/// The 6.x driver's handshake: manifest v1, then the pick of 6.0.
const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, // magic
    0x00, 0x00, 0x01, 0xFF, // manifest v1
    0x00, 0x08, 0x08, 0x05, // 5.8 back to 5.0
    0x00, 0x02, 0x04, 0x04, // 4.4 back to 4.2
    0x00, 0x00, 0x00, 0x03, // 3.0
];
const PICK_6_0: [u8; 5] = [0x00, 0x00, 0x00, 0x06, 0x00];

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

/// Every reply in `bytes`, as (tag, fields).
fn replies(bytes: &[u8]) -> Vec<(u8, Vec<Pack>)> {
    let mut out = Vec::new();
    let (mut at, mut payload) = (0usize, Vec::new());
    while at + 2 <= bytes.len() {
        let size = u16::from_be_bytes(bytes[at..at + 2].try_into().expect("2")) as usize;
        at += 2;
        if size == 0 {
            if !payload.is_empty() {
                let mut d = Decoder::new(&payload);
                let Pack::Struct { tag, fields } = d.decode().expect("reply decodes") else {
                    panic!("reply was not a structure");
                };
                out.push((tag, fields));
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
        let r = replies(&s.feed(&msg(tag, vec![empty_map()])).expect("feed"));
        assert_eq!(r[0].0, SUCCESS, "{tag:#x} succeeds: {r:?}");
    }
    s
}

fn ctl(s: &mut BoltServer, tag: u8) -> Vec<(u8, Vec<Pack>)> {
    replies(&s.feed(&msg(tag, vec![empty_map()])).expect("feed"))
}

fn run(s: &mut BoltServer, q: &str) -> Vec<(u8, Vec<Pack>)> {
    let mut bytes = msg(
        RUN,
        vec![Pack::Value(Value::Str(q.into())), empty_map(), empty_map()],
    );
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    bytes.extend(msg(PULL, vec![Pack::Value(Value::Map(pull))]));
    replies(&s.feed(&bytes).expect("run+pull"))
}

fn ok(r: &[(u8, Vec<Pack>)], what: &str) {
    assert!(r.iter().all(|(t, _)| *t == SUCCESS || *t == RECORD), "{what}: {r:?}");
}

fn meta(fields: &[Pack]) -> &BTreeMap<String, Value> {
    let Some(Pack::Value(Value::Map(m))) = fields.first() else {
        panic!("a metadata map");
    };
    m
}

fn str_at<'a>(m: &'a BTreeMap<String, Value>, k: &str) -> &'a str {
    match m.get(k) {
        Some(Value::Str(s)) => s,
        other => panic!("`{k}` is not a string: {other:?}"),
    }
}

fn value_of(s: &mut BoltServer) -> Value {
    let r = run(s, "MATCH (n:Counter {k: 1}) RETURN n.v AS v");
    let (_, fields) = r.iter().find(|(t, _)| *t == RECORD).expect("a record");
    let Some(Pack::Value(Value::List(row))) = fields.first() else {
        panic!("a record row");
    };
    row[0].clone()
}

#[test]
fn the_loser_of_a_commit_race_is_told_to_retry_and_published_nothing() {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let mut a = session(&g);
    let mut b = session(&g);
    ok(&run(&mut a, "CREATE (:Counter {k: 1, v: 0})"), "seed");

    // Both open transactions on the same snapshot and write the same node.
    ok(&ctl(&mut a, BEGIN), "A BEGIN");
    ok(&ctl(&mut b, BEGIN), "B BEGIN");
    ok(&run(&mut a, "MATCH (n:Counter {k: 1}) SET n.v = 1"), "A writes");
    ok(&run(&mut b, "MATCH (n:Counter {k: 1}) SET n.v = 2"), "B writes");

    // First committer wins.
    ok(&ctl(&mut b, COMMIT), "B COMMIT");

    // The loser's COMMIT is a FAILURE a driver retries.
    let r = ctl(&mut a, COMMIT);
    assert_eq!(r[0].0, FAILURE, "A's COMMIT must fail: {r:?}");
    let m = meta(&r[0].1);
    assert_eq!(str_at(m, "neo4j_code"), "Neo.TransientError.Transaction.Outdated");
    assert_eq!(str_at(m, "code"), "Neo.TransientError.Transaction.Outdated");
    let Some(Value::Map(diag)) = m.get("diagnostic_record") else {
        panic!("a 6.0 FAILURE carries a diagnostic record: {m:?}");
    };
    assert_eq!(str_at(diag, "_classification"), "TRANSIENT_ERROR");
    assert!(str_at(m, "message").contains("retry"), "{m:?}");

    // And it published nothing: the winner's value stands.
    ok(&ctl(&mut a, RESET), "A RESET");
    assert_eq!(value_of(&mut a), Value::Int(2));

    // Retrying the same work in a new transaction succeeds, which is what a
    // driver's managed transaction does on its own.
    ok(&ctl(&mut a, BEGIN), "A BEGIN again");
    ok(&run(&mut a, "MATCH (n:Counter {k: 1}) SET n.v = 1"), "A writes again");
    ok(&ctl(&mut a, COMMIT), "A COMMIT again");
    assert_eq!(value_of(&mut b), Value::Int(1));
}

#[test]
fn a_commit_with_no_race_still_succeeds() {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let mut a = session(&g);
    ok(&ctl(&mut a, BEGIN), "BEGIN");
    ok(&run(&mut a, "CREATE (:Counter {k: 1, v: 7})"), "create");
    ok(&ctl(&mut a, COMMIT), "COMMIT");
    assert_eq!(value_of(&mut a), Value::Int(7));
}
