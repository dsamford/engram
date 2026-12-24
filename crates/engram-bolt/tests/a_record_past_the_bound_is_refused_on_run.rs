//! A write whose record would pass the store's bound answers FAILURE at RUN
//! with `Neo.ClientError.Statement.ExecutionFailed`, a client error a driver
//! does not retry, and never at COMMIT: in autocommit, and in an explicit
//! transaction, which then answers as after any failed statement, its COMMIT
//! ignored until a RESET, nothing of it published (ledger L-2402). The bound
//! runs at 1 MiB through the store's lever, and the value is built by the
//! statement, so no message carries it.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_bolt::{BoltServer, Decoder, Pack};
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;
const IGNORED: u8 = 0x7E;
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

const MIB: usize = 1 << 20;

/// A string of 2 MiB, built by the statement: twenty-one doublings of one
/// character.
const PAST: &str = "CREATE (:Big {s: reduce(s = 'x', i IN range(1, 21) | s + s)})";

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

/// A graph over a store whose bound is lowered to 1 MiB, and a session on it.
fn session() -> (Arc<Graph>, BoltServer) {
    let store = Store::new();
    store.set_max_record_bytes(MIB);
    let g = Arc::new(Graph::new(store, Realm(1), Namespace(1)));
    let mut s = BoltServer::shared(Arc::clone(&g));
    s.feed(&DRIVER_HANDSHAKE).expect("handshake");
    s.feed(&PICK_6_0).expect("pick");
    for tag in [HELLO, LOGON] {
        let r = replies(&s.feed(&msg(tag, vec![empty_map()])).expect("feed"));
        assert_eq!(r[0].0, SUCCESS, "{tag:#x} succeeds: {r:?}");
    }
    (g, s)
}

fn ctl(s: &mut BoltServer, tag: u8) -> Vec<(u8, Vec<Pack>)> {
    replies(&s.feed(&msg(tag, vec![empty_map()])).expect("feed"))
}

/// RUN `q` alone: its reply, before any PULL.
fn run_only(s: &mut BoltServer, q: &str) -> Vec<(u8, Vec<Pack>)> {
    let bytes = msg(RUN, vec![Pack::Value(Value::Str(q.into())), empty_map(), empty_map()]);
    replies(&s.feed(&bytes).expect("run"))
}

fn run(s: &mut BoltServer, q: &str) -> Vec<(u8, Vec<Pack>)> {
    let mut bytes = msg(RUN, vec![Pack::Value(Value::Str(q.into())), empty_map(), empty_map()]);
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    bytes.extend(msg(PULL, vec![Pack::Value(Value::Map(pull))]));
    replies(&s.feed(&bytes).expect("run+pull"))
}

fn ok(r: &[(u8, Vec<Pack>)], what: &str) {
    assert!(!r.is_empty() && r.iter().all(|(t, _)| *t == SUCCESS || *t == RECORD), "{what}: {r:?}");
}

fn str_at<'a>(m: &'a BTreeMap<String, Value>, k: &str) -> &'a str {
    match m.get(k) {
        Some(Value::Str(s)) => s,
        other => panic!("`{k}` is not a string: {other:?}"),
    }
}

/// The reply to RUN alone, which must be its FAILURE: its code, its
/// classification and its message.
fn refused_on_run(r: &[(u8, Vec<Pack>)], what: &str) -> (String, String, String) {
    let [(FAILURE, fields)] = r else {
        panic!("{what}: RUN answers one FAILURE: {r:?}");
    };
    let Some(Pack::Value(Value::Map(m))) = fields.first() else {
        panic!("a FAILURE carries a metadata map");
    };
    assert_eq!(str_at(m, "neo4j_code"), str_at(m, "code"), "one code under both names");
    let Some(Value::Map(diag)) = m.get("diagnostic_record") else {
        panic!("a 6.0 FAILURE carries a diagnostic record: {m:?}");
    };
    (
        str_at(m, "code").to_string(),
        str_at(diag, "_classification").to_string(),
        str_at(m, "message").to_string(),
    )
}

fn bigs(s: &mut BoltServer) -> i64 {
    let r = run(s, "MATCH (n:Big) RETURN count(n)");
    let (_, fields) = r.iter().find(|(t, _)| *t == RECORD).unwrap_or_else(|| panic!("a record: {r:?}"));
    let Some(Pack::Value(Value::List(row))) = fields.first() else {
        panic!("a record row");
    };
    match row[0] {
        Value::Int(n) => n,
        ref other => panic!("{other:?}"),
    }
}

fn is_execution_failed(code: &str, class: &str, message: &str) {
    assert_eq!(code, "Neo.ClientError.Statement.ExecutionFailed");
    assert_eq!(class, "CLIENT_ERROR");
    assert!(message.contains("past the store's bound"), "names the bound: {message}");
}

#[test]
fn an_autocommit_write_past_the_bound_is_execution_failed_on_run() {
    let (_g, mut s) = session();
    let (code, class, message) = refused_on_run(&run_only(&mut s, PAST), "the write past the bound");
    is_execution_failed(&code, &class, &message);
    ok(&ctl(&mut s, RESET), "RESET");
    assert_eq!(bigs(&mut s), 0, "nothing was written");
    ok(&run(&mut s, "CREATE (:Big {s: 'x'})"), "a write within the bound");
    assert_eq!(bigs(&mut s), 1);
}

#[test]
fn a_write_past_the_bound_in_an_explicit_transaction_is_execution_failed_on_run_and_fails_the_transaction() {
    let (_g, mut s) = session();
    ok(&ctl(&mut s, BEGIN), "BEGIN");
    ok(&run(&mut s, "CREATE (:Big {s: 'within'})"), "a write within the bound, first");
    let (code, class, message) = refused_on_run(&run_only(&mut s, PAST), "the write past the bound");
    is_execution_failed(&code, &class, &message);
    // As after any failed statement: the transaction's COMMIT is ignored
    // until a RESET, which ends it, and nothing of it is published.
    let commit = ctl(&mut s, COMMIT);
    assert!(matches!(commit.as_slice(), [(IGNORED, _)]), "COMMIT after the failure: {commit:?}");
    ok(&ctl(&mut s, RESET), "RESET");
    assert_eq!(bigs(&mut s), 0, "nothing of the transaction was published");
}
