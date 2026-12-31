//! The rows a client sends to be written are not looked through for nodes: the server says of
//! each statement that its parameters are a client's.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_bolt::{BoltServer, Pack};
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_store::Store;

const HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, // magic
    0x00, 0x00, 0x01, 0xFF, // manifest v1
    0x00, 0x08, 0x08, 0x05, // 5.8 back to 5.0
    0x00, 0x02, 0x04, 0x04, // 4.4 back to 4.2
    0x00, 0x00, 0x00, 0x03, // 3.0
];
const PICK_6_0: [u8; 5] = [0x00, 0x00, 0x00, 0x06, 0x00];
const HELLO: u8 = 0x01;
const LOGON: u8 = 0x6A;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encodes");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(entries: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(entries.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

#[test]
fn a_clients_rows_are_written_without_a_look_through_them() {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let mut s = BoltServer::shared(Arc::clone(&g));
    s.feed(&HANDSHAKE).expect("handshake");
    s.feed(&PICK_6_0).expect("pick");
    for tag in [HELLO, LOGON] {
        s.feed(&msg(tag, vec![map(&[])])).expect("fed");
    }
    let row = |i: i64| {
        let row = BTreeMap::from([("id".to_string(), Value::Int(i)), ("a".to_string(), Value::Int(i + 1))]);
        Value::Map(row)
    };
    let rows = Value::List((0..20).map(row).collect::<Vec<_>>().into());
    let write = "UNWIND $rows AS row MERGE (n:L {id: row.id}) SET n.a = row.a";
    let mut bytes = msg(RUN, vec![Pack::Value(Value::Str(write.into())), map(&[("rows", rows)]), map(&[])]);
    bytes.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    let (fed, c) = engram_observe::with_counters(|| s.feed(&bytes));
    fed.expect("fed");
    let q = engram_cypher::parse_statement("MATCH (n:L) RETURN count(n.a) AS c").expect("parses");
    let made = engram_graph::run_query(&g, &q, BTreeMap::new()).expect("counted").rows;
    assert_eq!(made, [[Value::Int(20)]], "the fixture: the rows were not written");
    let looked = c.get("interp.a value was looked through for what its statement wrote").copied().unwrap_or(0);
    assert_eq!(looked, 0, "a client's rows were looked through for nodes");
}
