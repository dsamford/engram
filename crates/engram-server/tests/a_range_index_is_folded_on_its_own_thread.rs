// Real threads: the range-fold thread is what is under test.
#![allow(clippy::disallowed_methods)]
//! Range-index folds run on a thread of their own (`range-fold`), step after
//! step, and a close joins it. Every step is the thread's: the server marks
//! each graph where it configures it, so its maintenance pass takes none.
//!
//! A test of its own, in a process of its own: the counter it reads is
//! process-wide.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use engram_bolt::Pack;
use engram_cypher::Value;
use engram_graph::counters::{RANGE_FOLD_STEPS, RANGE_FOLD_THREAD_STEPS};
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

/// RUN `query` and PULL everything, as one send.
fn run(query: &str) -> Vec<u8> {
    let mut bytes = msg(0x10, vec![Pack::Value(Value::Str(query.into())), map(&[]), map(&[])]);
    bytes.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    bytes
}

#[test]
fn a_range_index_is_folded_on_its_own_thread_and_a_close_joins_it() {
    let steps_at_start = RANGE_FOLD_STEPS.load(Ordering::Relaxed);
    let thread_steps_at_start = RANGE_FOLD_THREAD_STEPS.load(Ordering::Relaxed);
    let host = Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        ServerConfig {
            workers: 1,
            // A small threshold, crossed by a few hundred writes.
            range_fold_at: 64,
            // No property columns: the seek goes through the index.
            prop_column_budget_mb: Some(0),
            maintenance_tick: Duration::from_millis(25),
            ..ServerConfig::default()
        },
        HostOptions {
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    )
    .expect("the host boots");
    let c = host.connect().expect("an in-process connection");
    let ask = |bytes: Vec<u8>| {
        c.send(bytes).expect("sent");
        c.recv_timeout(Duration::from_secs(60)).expect("answered")
    };
    for bytes in [
        DRIVER_HANDSHAKE.to_vec(),
        msg(0x01, vec![map(&[("user_agent", Value::Str("range-fold-thread-test/1".into()))])]),
        msg(0x6A, vec![map(&[("scheme", Value::Str("none".into()))])]),
    ] {
        assert!(!ask(bytes).is_empty());
    }
    ask(run("CREATE INDEX m_id FOR (n:Message) ON (n.id)"));
    ask(run("UNWIND range(500000, 500498) AS i CREATE (:Message {id: i})-[:HAS]->(:X)"));
    let seek = |id: i64| run(&format!("MATCH (m:Message {{id: {id}}})-[:HAS]->(x) RETURN x"));
    ask(seek(500_001));
    let before = RANGE_FOLD_THREAD_STEPS.load(Ordering::Relaxed);
    // Writes past the threshold, a seek after each batch to catch the index
    // up, until the thread has taken eight steps: eight folds, each one a
    // chance for a maintenance pass that stepped the graph to show it.
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut i = 0i64;
    while RANGE_FOLD_THREAD_STEPS.load(Ordering::Relaxed) < before + 8 {
        assert!(Instant::now() < deadline, "the range-fold thread took fewer than eight steps");
        let from = 1_000 + i * 100;
        ask(run(&format!(
            "UNWIND range({from}, {}) AS i CREATE (:Message {{id: i}})-[:HAS]->(:X)",
            from + 99
        )));
        ask(seek(from));
        i += 1;
        std::thread::sleep(Duration::from_millis(20));
    }
    let report = host.shutdown(Duration::from_secs(1));
    assert!(report.still_running.is_empty(), "{report:?}");
    // Every fold step the graph took, the thread took: none was the pass's.
    assert_eq!(
        RANGE_FOLD_STEPS.load(Ordering::Relaxed) - steps_at_start,
        RANGE_FOLD_THREAD_STEPS.load(Ordering::Relaxed) - thread_steps_at_start,
        "a maintenance pass took a fold step of a graph the thread folds"
    );
}
