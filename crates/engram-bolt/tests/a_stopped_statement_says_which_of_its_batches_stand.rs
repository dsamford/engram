#![allow(clippy::disallowed_methods)]
//! A STATEMENT STOPPED ONCE BATCHES OF ITS `CALL { .. } IN TRANSACTIONS` HAVE
//! COMMITTED SAYS THAT THEY STAND, how many and for how many rows, and that
//! running it again writes them again. It doesn't advise to, and its code is one
//! no driver runs again, whatever stopped it. One that left nothing is answered
//! as it is without batches.
//!
//! The stop comes from inside the statement, by the MERGE race hook: one row of
//! the third batch merges a node, and the stop is given as it does.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_bolt::{BoltServer, Decoder, Pack, StatementRegistry, StopReason};
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_store::Store;

const CONNECTION: u64 = 7;

/// A hundred rows in batches of ten; the twenty-fifth merges.
const BATCHES: &str = "UNWIND range(1, 100) AS i CALL { WITH i CREATE (:N {i: i}) WITH i WHERE i = 25 \
                       MERGE (:Halt {k: i}) } IN TRANSACTIONS OF 10 ROWS";
/// The same rows, written in one transaction.
const AT_ONCE: &str = "UNWIND range(1, 100) AS i CALL { WITH i CREATE (:N {i: i}) WITH i WHERE i = 25 \
                       MERGE (:Halt {k: i}) }";

const TERMINATED: &str = "Neo.ClientError.Transaction.Terminated";
const TIMED_OUT: &str = "Neo.ClientError.Transaction.TransactionTimedOut";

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

/// The first reply in `bytes`: its tag, and a FAILURE's code and message.
fn reply(bytes: &[u8]) -> (u8, String, String) {
    let size = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    let Ok(Pack::Struct { tag, fields }) = Decoder::new(&bytes[2..2 + size]).decode() else {
        panic!("no message in {bytes:?}");
    };
    let said: BTreeMap<String, Value> = match fields.into_iter().next().map(Pack::into_value) {
        Some(Ok(Value::Map(m))) => m,
        other => panic!("no metadata: {other:?}"),
    };
    let of = |key: &str| match said.get(key) {
        Some(Value::Str(s)) => s.clone(),
        _ => String::new(),
    };
    (tag, of("code"), of("message"))
}

/// `q` on a server of its own, stopped for `why` as its twenty-fifth row
/// merges: the code and message it is answered with, and how many of its nodes
/// stand.
fn stopped(q: &str, why: StopReason) -> (String, String, i64) {
    let graph = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let statements = Arc::new(StatementRegistry::new(0, Arc::new(|| 0)));
    let mut s = BoltServer::shared(Arc::clone(&graph));
    s.set_connection_id(CONNECTION);
    s.set_statements(Arc::clone(&statements));
    s.feed(&[0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).expect("handshake");
    for bytes in [msg(0x01, vec![map(&[])]), msg(0x6A, vec![map(&[("scheme", Value::Str("none".into()))])])] {
        assert_eq!(reply(&s.feed(&bytes).expect("fed")).0, 0x70);
    }
    graph.set_merge_race_hook_for_test(Some(Arc::new(move |_: &Graph| {
        assert!(statements.stop_on(CONNECTION, why), "the premise: it runs, and is stopped");
    })));
    let run = msg(0x10, vec![Pack::Value(Value::Str(q.into())), map(&[]), map(&[])]);
    let (tag, code, message) = reply(&s.feed(&run).expect("fed"));
    assert_eq!(tag, 0x7F, "it was stopped, and answered: {q}");
    let read = engram_cypher::parse_statement("MATCH (n:N) RETURN count(n)").expect("parse");
    let count = engram_graph::run_query(&graph, &read, BTreeMap::new()).expect("read").rows;
    let Value::Int(n) = count[0][0] else { panic!("a count: {count:?}") };
    (code, message, n)
}

#[test]
fn what_its_batches_wrote_is_said_to_stand() {
    for (why, code) in [
        (StopReason::Terminated, TERMINATED),
        (StopReason::Timeout, TIMED_OUT),
        (StopReason::Shutdown, TERMINATED),
        (StopReason::Expired, TERMINATED),
        (StopReason::Revoked, TERMINATED),
    ] {
        let (sent, message, stand) = stopped(BATCHES, why);
        assert!((20..100).contains(&stand), "the premise: some batches committed, and not all: {stand}");
        assert_eq!(sent, code, "a stopped statement whose batches stand has a code a driver may run again: {message}");
        assert!(!engram_bolt::server::a_driver_retries(&sent));
        let said = format!("{} batches of its CALL {{ ... }} IN TRANSACTIONS, of {stand} rows", stand / 10);
        assert!(message.contains(&said), "it does not say what stands, `{said}`: {message}");
        assert!(message.contains("run again as it is, it writes them again"), "{message}");
        assert!(!message.to_lowercase().contains("retry"), "it advises to run it again: {message}");
    }
}

#[test]
fn one_that_left_nothing_is_answered_as_ever() {
    for why in [StopReason::Terminated, StopReason::Timeout, StopReason::Shutdown] {
        let (code, message, stand) = stopped(AT_ONCE, why);
        assert_eq!(stand, 0, "a stopped statement left some");
        assert_eq!((code.as_str(), message.as_str()), why.failure(), "another answer, though nothing stands");
    }
}
