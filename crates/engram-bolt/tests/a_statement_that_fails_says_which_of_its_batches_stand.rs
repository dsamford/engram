//! A STATEMENT THAT FAILS ONCE BATCHES OF ITS `CALL { .. } IN TRANSACTIONS` HAVE
//! COMMITTED SAYS THAT THEY STAND, how many and for how many rows, and that
//! nothing it wrote after them does, whatever it failed by: its code is the
//! failure's own where no driver runs that again. One that left nothing is
//! told its failure alone.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_bolt::{BoltServer, Decoder, Pack, ResultLedger};
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_store::Store;

const BROKEN: &str = "Neo.ClientError.Schema.ConstraintValidationFailed";
const TOO_LARGE: &str = "Neo.ClientError.Statement.ExecutionFailed";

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

/// A session of a graph where a crate's number is its own, and 35 is taken.
/// The results it has not pulled may hold 64 KiB.
fn session() -> (BoltServer, Arc<Graph>) {
    let graph = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let mut s = BoltServer::shared(Arc::clone(&graph));
    s.set_result_ledger(ResultLedger::new(64 * 1024));
    s.feed(&[0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).expect("handshake");
    for bytes in [msg(0x01, vec![map(&[])]), msg(0x6A, vec![map(&[("scheme", Value::Str("none".into()))])])] {
        assert_eq!(reply(&s.feed(&bytes).expect("fed")).0, 0x70);
    }
    for q in ["CREATE CONSTRAINT one FOR (c:Crate) REQUIRE c.n IS UNIQUE", "CREATE (:Crate {n: 35})"] {
        assert_eq!(run(&mut s, q).0, 0x70, "{q}");
        assert_eq!(reply(&s.feed(&msg(0x3F, vec![map(&[("n", Value::Int(-1))])])).expect("fed")).0, 0x70, "{q}");
    }
    (s, graph)
}

fn run(s: &mut BoltServer, q: &str) -> (u8, String, String) {
    reply(&s.feed(&msg(0x10, vec![Pack::Value(Value::Str(q.into())), map(&[]), map(&[])])).expect("fed"))
}

fn count(graph: &Graph, label: &str) -> i64 {
    let read = engram_cypher::parse_statement(&format!("MATCH (n:{label}) RETURN count(n)")).expect("parse");
    let rows = engram_graph::run_query(graph, &read, BTreeMap::new()).expect("read").rows;
    let Value::Int(n) = rows[0][0] else { panic!("a count: {rows:?}") };
    n
}

/// What three batches of ten rows, and nothing after them, is told.
fn three_batches_alone_stand(message: &str) {
    let batches = "What 3 batches of its CALL { ... } IN TRANSACTIONS, of 30 rows, had committed by then stands";
    assert!(message.contains(batches), "it does not say that its batches stand: {message}");
    assert!(
        message.contains("and nothing it wrote after them does: run again as it is, it writes them again"),
        "it does not say that what came after its batches is gone: {message}"
    );
}

/// The fourth batch meets a number that is taken: three stand, and a client's
/// error stays one.
#[test]
fn one_that_breaks_a_constraint_says_so() {
    let (mut s, graph) = session();
    let q = "UNWIND range(1, 50) AS i CALL { WITH i CREATE (:Crate {n: i}) } IN TRANSACTIONS OF 10 ROWS";
    let (tag, code, message) = run(&mut s, q);
    assert_eq!((tag, code.as_str()), (0x7F, BROKEN), "{message}");
    assert_eq!(count(&graph, "Crate"), 31, "the premise: three batches of its five committed");
    three_batches_alone_stand(&message);
}

/// Its result is larger than may wait for a PULL, so its last commit is not
/// made: the batches stand, and what follows the CALL does not.
#[test]
fn one_whose_result_is_too_large_says_so() {
    let (mut s, graph) = session();
    let q = "UNWIND range(101, 130) AS i CALL { WITH i CREATE (:Crate {n: i}) } IN TRANSACTIONS OF 10 ROWS \
             WITH count(*) AS c CREATE (:After {n: c}) WITH c UNWIND range(1, 5000) AS k RETURN k, 'a row of text' AS t";
    let (tag, code, message) = run(&mut s, q);
    assert_eq!((tag, code.as_str()), (0x7F, TOO_LARGE), "{message}");
    assert!(message.contains("unpulled results"), "the premise: it was refused for its result: {message}");
    assert_eq!((count(&graph, "Crate"), count(&graph, "After")), (31, 0), "the premise: the batches alone stand");
    three_batches_alone_stand(&message);
}

/// With no batch committed there is nothing to say, though an earlier
/// statement of the session had some.
#[test]
fn one_that_left_nothing_is_told_its_failure_alone() {
    let (mut s, graph) = session();
    let batched = "UNWIND range(1, 50) AS i CALL { WITH i CREATE (:Crate {n: i}) } IN TRANSACTIONS OF 10 ROWS";
    assert_eq!(run(&mut s, batched).0, 0x7F);
    assert_eq!(reply(&s.feed(&msg(0x0F, vec![])).expect("fed")).0, 0x70, "RESET");
    for q in [
        "CREATE (:Crate {n: 60}) CREATE (:Crate {n: 35})",
        "UNWIND range(31, 50) AS i CALL { WITH i CREATE (:Crate {n: i}) } IN TRANSACTIONS OF 10 ROWS",
    ] {
        let (tag, code, message) = run(&mut s, q);
        assert_eq!((tag, code.as_str()), (0x7F, BROKEN), "{q}: {message}");
        assert_eq!(count(&graph, "Crate"), 31, "the premise: it left nothing: {q}");
        assert!(!message.contains("stand"), "it says that something stands, and nothing does: {q}: {message}");
        assert_eq!(reply(&s.feed(&msg(0x0F, vec![])).expect("fed")).0, 0x70, "RESET");
    }
}
