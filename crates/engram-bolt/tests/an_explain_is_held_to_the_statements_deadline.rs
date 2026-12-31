//! An EXPLAIN, and the description a PROFILE begins with, are registered as a
//! running statement is: ended by its deadline, and answered as one (ledger
//! L-2762). The deadline is on the registry's clock, which the test moves.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_bolt::{BoltServer, Decoder, Pack, StatementRegistry};
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect()))
}

/// The first reply in `bytes`: its tag, and a FAILURE's code.
fn reply(bytes: &[u8]) -> (u8, Option<String>) {
    let size = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    let Ok(Pack::Struct { tag, fields }) = Decoder::new(&bytes[2..2 + size]).decode() else {
        panic!("no message in {bytes:?}");
    };
    let code = fields.into_iter().next().and_then(|f| f.into_value().ok()).and_then(|v| match v {
        Value::Map(m) => match m.get("code") {
            Some(Value::Str(c)) => Some(c.clone()),
            _ => None,
        },
        _ => None,
    });
    (tag, code)
}

/// What `query` is answered with in a transaction of 100 ms, once `passed`
/// ms of it have gone.
fn after(passed: u64, query: &str) -> (u8, Option<String>) {
    let clock = Arc::new(AtomicU64::new(1_000_000));
    let c = Arc::clone(&clock);
    let mut s = BoltServer::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    s.set_statements(Arc::new(StatementRegistry::new(0, Arc::new(move || c.load(Ordering::Relaxed)))));
    s.feed(&[0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).expect("handshake");
    assert_eq!(reply(&s.feed(&msg(0x01, vec![map(&[])])).expect("hello")).0, 0x70, "HELLO");
    assert_eq!(reply(&s.feed(&msg(0x6A, vec![map(&[("scheme", Value::Str("none".into()))])])).expect("logon")).0, 0x70, "LOGON");
    assert_eq!(reply(&s.feed(&msg(0x11, vec![map(&[("tx_timeout", Value::Int(100))])])).expect("begin")).0, 0x70, "BEGIN");
    clock.fetch_add(passed, Ordering::Relaxed);
    reply(&s.feed(&msg(0x10, vec![Pack::Value(Value::Str(query.into())), map(&[]), map(&[])])).expect("run"))
}

#[test]
fn an_explain_past_its_deadline_is_stopped() {
    for query in ["EXPLAIN MATCH (n:L) RETURN n", "PROFILE MATCH (n:L) RETURN n"] {
        assert_eq!(after(10, query).0, 0x70, "`{query}` within its deadline");
        let (tag, code) = after(1_000, query);
        assert_eq!(tag, 0x7F, "`{query}` past its deadline was answered");
        let code = code.expect("a failure's code");
        assert!(code.contains("TransactionTimedOut"), "`{query}`: {code}");
    }
}
