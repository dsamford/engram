// Real threads: the adjacency-build thread is what is under test.
#![allow(clippy::disallowed_methods)]
//! Adjacency tables are built on a thread of their own (`adjacency-build`),
//! which readers ask instead of building on their query threads, and a close
//! joins it. Every table the server builds is the thread's.
//!
//! A test of its own, in a process of its own: the counters it reads are
//! process-wide.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use engram_bolt::Pack;
use engram_cypher::Value;
use engram_graph::counters::{ADJ_TABLES_ASKED_OF_THE_THREAD, ADJ_TABLES_BUILT, ADJ_TABLES_BUILT_ON_THREAD};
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

/// The RECORD messages of a reply, without the SUCCESS around them, whose
/// timings differ between two runs of one statement.
fn records(reply: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 2 <= reply.len() {
        let n = usize::from(u16::from_be_bytes([reply[at], reply[at + 1]]));
        at += 2;
        if n == 0 {
            continue;
        }
        let message = &reply[at..at + n];
        at += n;
        if message.get(1) == Some(&0x71) {
            out.push(message.to_vec());
        }
    }
    out
}

#[test]
fn an_adjacency_table_is_built_on_its_own_thread_and_a_close_joins_it() {
    let built_at_start = ADJ_TABLES_BUILT.load(Ordering::Relaxed);
    let thread_built_at_start = ADJ_TABLES_BUILT_ON_THREAD.load(Ordering::Relaxed);
    let asked_at_start = ADJ_TABLES_ASKED_OF_THE_THREAD.load(Ordering::Relaxed);
    let host = Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        ServerConfig {
            workers: 1,
            // A table is admitted on the first probe.
            degree_table_after: 0,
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
        msg(0x01, vec![map(&[("user_agent", Value::Str("adjacency-build-test/1".into()))])]),
        msg(0x6A, vec![map(&[("scheme", Value::Str("none".into()))])]),
    ] {
        assert!(!ask(bytes).is_empty());
    }
    ask(run("UNWIND range(1, 500) AS i CREATE (:A {i: i})-[:R]->(:B {i: i})"));
    // Anchored expansions, one start node a row: each probes the `R` table.
    let traverse = run("UNWIND range(1, 50) AS k MATCH (a:A {i: k})-[:R]->(b) RETURN k, b.i ORDER BY k");
    let first = ask(traverse.clone());
    let deadline = Instant::now() + Duration::from_secs(60);
    while ADJ_TABLES_BUILT_ON_THREAD.load(Ordering::Relaxed) == thread_built_at_start {
        assert!(Instant::now() < deadline, "the adjacency-build thread built nothing");
        std::thread::sleep(Duration::from_millis(10));
    }
    // Answered the same from the store and from the table.
    let rows = records(&first);
    assert_eq!(rows.len(), 50, "the traversal answered other than one row an anchor");
    assert_eq!(
        records(&ask(traverse)),
        rows,
        "the table the thread built answers otherwise than the store"
    );
    let report = host.shutdown(Duration::from_secs(1));
    assert!(report.still_running.is_empty(), "{report:?}");
    assert!(
        ADJ_TABLES_ASKED_OF_THE_THREAD.load(Ordering::Relaxed) > asked_at_start,
        "no reader asked the thread"
    );
    // Every table built was the thread's: no reader built one.
    assert_eq!(
        ADJ_TABLES_BUILT.load(Ordering::Relaxed) - built_at_start,
        ADJ_TABLES_BUILT_ON_THREAD.load(Ordering::Relaxed) - thread_built_at_start,
        "a reader built an adjacency table the thread was there to build"
    );
}
