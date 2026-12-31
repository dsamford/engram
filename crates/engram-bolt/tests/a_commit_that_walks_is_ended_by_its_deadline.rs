//! A COMMIT that reads the store for what was changed beside its transaction
//! (ledger L-2773) is registered as a running statement is: its transaction's
//! deadline ends it, and it answers so with nothing published.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_bolt::{BoltServer, Decoder, Pack, StatementRegistry};
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{Store, StoredValue};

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

#[test]
fn a_commit_that_walks_is_ended_by_its_transactions_deadline() {
    for stands in [true, false] {
        let store = Store::new();
        store.set_commit_window_capacity(10);
        let clock = Arc::new(AtomicU64::new(1_000_000));
        let c = Arc::clone(&clock);
        let statements = Arc::new(StatementRegistry::new(0, Arc::new(move || c.load(Ordering::Relaxed))));
        let graph = Graph::new(store.clone(), Realm(1), Namespace(1));
        graph.set_precision_locking(true);
        let mut s = BoltServer::new(graph);
        s.set_statements(Arc::clone(&statements));
        s.feed(&[0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).expect("handshake");
        let run = |q: &str| msg(0x10, vec![Pack::Value(Value::Str(q.into())), map(&[]), map(&[])]);
        let pull = || msg(0x3F, vec![map(&[("n", Value::Int(-1))])]);
        for (what, bytes) in [
            ("HELLO", msg(0x01, vec![map(&[])])),
            ("LOGON", msg(0x6A, vec![map(&[("scheme", Value::Str("none".into()))])])),
            ("BEGIN", msg(0x11, vec![map(&[("tx_timeout", Value::Int(100))])])),
            ("RUN", run("MERGE (n:Left {key: 7}) RETURN n.key")),
        ] {
            assert_eq!(reply(&s.feed(&bytes).expect("fed")).0, 0x70, "{what}");
        }
        s.feed(&pull()).expect("pulled");
        // Another tenant's rows, past the window.
        let far = KeyPrefix {
            realm: Realm(2),
            namespace: Namespace(1),
            kind: Kind::KV,
            partition: Partition(0),
        };
        for i in 0..50u32 {
            store.put(&far, &i.to_be_bytes(), StoredValue::Plain(vec![1])).expect("put");
        }
        // The deadline passes as the commit walks, and the watchdog sweeps.
        if !stands {
            let (time, watchdog) = (Arc::clone(&clock), Arc::clone(&statements));
            store.set_span_window_hook(Some(Arc::new(move || {
                let now = time.fetch_add(1_000, Ordering::Relaxed) + 1_000;
                watchdog.sweep(now, now, None);
            })));
        }
        let (tag, code) = reply(&s.feed(&msg(0x12, vec![])).expect("commit"));
        store.set_span_window_hook(None);
        if stands {
            assert_eq!(tag, 0x70, "a COMMIT within its deadline: {code:?}");
        } else {
            assert_eq!(tag, 0x7F, "a COMMIT past its deadline was answered");
            let code = code.expect("a failure's code");
            assert!(code.contains("TransactionTimedOut"), "{code}");
        }
        let there = Graph::new(store, Realm(1), Namespace(1));
        let read = engram_cypher::parse_statement("MATCH (n:Left {key: 7}) RETURN n.key").expect("parse");
        let rows = engram_graph::run_query(&there, &read, Default::default()).expect("read").rows.len();
        assert_eq!(rows, usize::from(stands), "what it wrote stands exactly where it committed");
    }
}
