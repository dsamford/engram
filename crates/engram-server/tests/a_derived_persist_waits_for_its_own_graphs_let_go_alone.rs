#![allow(clippy::disallowed_methods)]
//! A graph's derived sidecar persist waits out its own graph's let-go, not
//! every graph's (the review of ledger L-2064).
//!
//! A persist written while declared indexes the memory reclaim let go of
//! wait to be rebuilt holds the subset the reclaim left, so the settled
//! tick's persist waits while they do. It waited while ANY graph's did: the
//! count was the process's, and a restore is asked only once memory stays
//! under the restore line, below the reclaim's own target. One tenant's
//! index let go of, on a server that settled at its reclaim target, kept
//! every tenant's file from being written again; once a seal moved a sealed
//! set, the file on disk was refused at the next start, and that start
//! adopted nothing. Now each graph waits for its own let-go alone, and for a
//! bounded time.
//!
//! The server is configured as production is: TLS, no development profile.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use engram_bolt::Pack;
use engram_cypher::Value;
use engram_graph::{Graph, ReclaimRung};
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::counters::DERIVED_SIDECAR_ASKS;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::pki;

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

fn scratch(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("engram-persist-own-let-go-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("scratch dir");
    p
}

fn ok(g: &Graph, q: &str) {
    let stmt = engram_cypher::parse_any(q).expect("parse");
    engram_graph::run_stmt(g, &stmt, Default::default()).unwrap_or_else(|e| panic!("{q}: {e}"));
}

/// Two declared indexes over `:A`, built, then let go of as the memory
/// reclaim lets them go: every structure counted, hot or small.
///
/// The reclaim leaves an index a build holds or a reader has in hand, as it
/// must, and a served graph's own passes hold each for a moment (its refresh
/// after a seal among them), so one ask can find one of the two held: the
/// server's reclaim asks again at its next step, and so does this, for a
/// bounded time, until both have gone (ledger L-2267).
fn let_go_of_declared_indexes(g: &Graph) {
    let (small, hot) = (
        engram_graph::RECLAIM_SMALL_FLOOR.swap(0, Relaxed),
        engram_graph::RECLAIM_HOT_EPOCHS.swap(0, Relaxed),
    );
    let _ = g.warm();
    let began = Instant::now();
    let (mut gone, mut asks) = (g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX).structures, 1u32);
    while gone < 2 && began.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(2));
        gone += g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX).structures;
        asks += 1;
    }
    let took = began.elapsed();
    let left = g.reclaimable();
    engram_graph::RECLAIM_SMALL_FLOOR.store(small, Relaxed);
    engram_graph::RECLAIM_HOT_EPOCHS.store(hot, Relaxed);
    if asks > 1 {
        eprintln!("[test] the let-go of two declared indexes took {asks} asks of the reclaim over {took:?}");
    }
    assert_eq!(
        gone, 2,
        "the premise: both declared indexes are let go of ({asks} asks over {took:?}; what the reclaim could still \
         take: {left:?})"
    );
    assert_eq!(g.declared_let_go(), 2, "the premise: both wait to be rebuilt");
}

/// Whether the settled tick asks for a derived persist within `within`.
fn asks_within(within: Duration) -> bool {
    let before = DERIVED_SIDECAR_ASKS.load(Relaxed);
    let began = Instant::now();
    while began.elapsed() < within {
        if DERIVED_SIDECAR_ASKS.load(Relaxed) > before {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

/// ANOTHER GRAPH'S LET-GO HOLDS BACK NO PERSIST, AND A GRAPH'S OWN DOES UNTIL
/// IT IS REBUILT. Another graph in the process has its two declared indexes
/// let go of and never rebuilt; an idle paged server's settled tick still
/// asks for its own graph's persist. Once its own graph's declared indexes
/// are let go of, it asks for none while they wait; rebuilt, it asks again.
#[test]
fn another_graphs_let_go_holds_back_no_persist_and_a_graphs_own_does_until_rebuilt() {
    // Another graph, not the server's: its indexes let go of, never rebuilt.
    let other = Graph::new(Store::new(), Realm(7), Namespace(1));
    ok(&other, "UNWIND range(1, 2000) AS i CREATE (:A {k: i, j: i})");
    ok(&other, "CREATE INDEX a_k FOR (n:A) ON (n.k)");
    ok(&other, "CREATE INDEX a_j FOR (n:A) ON (n.j)");
    let_go_of_declared_indexes(&other);
    assert!(engram_graph::declared_let_go_pending() >= 2, "the premise: the process has let-go waiting");

    let dir = scratch("own");
    let paged = dir.join("paged");
    std::fs::create_dir_all(&paged).expect("paged dir");
    let store = Store::new();
    let served = store.clone();
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        workers: 1,
        maintenance_tick: Duration::from_millis(20),
        paged_dir: Some(paged),
        paged_spill_cache: Some(engram_store::paged::BlockCache::new(16 << 20)),
        // No range-index sidecars: their persist builds a declared index it
        // finds missing, and the let-go would end at the next settled tick,
        // its build forgetting it as it publishes (ledger L-2114), before the
        // window that waits while it is let go of.
        persist_indexes_at_seal: false,
        ..ServerConfig::default()
    };
    let host = Host::start(move || (served, Realm(1), Namespace(1)), cfg, HostOptions::default())
        .expect("the server boots");
    let c = host.connect().expect("an in-process connection");
    let ask = |bytes: Vec<u8>| {
        c.send(bytes).expect("sent");
        c.recv_timeout(Duration::from_secs(60)).expect("answered")
    };
    for bytes in [
        DRIVER_HANDSHAKE.to_vec(),
        msg(0x01, vec![map(&[("user_agent", Value::Str("persist-own-let-go-test/1".into()))])]),
        msg(0x6A, vec![map(&[("scheme", Value::Str("none".into()))])]),
    ] {
        assert!(!ask(bytes).is_empty());
    }
    for q in [
        "UNWIND range(1, 2000) AS i CREATE (:A {k: i, j: i})-[:R]->(:B {k: i})",
        "CREATE INDEX a_k FOR (n:A) ON (n.k)",
        "CREATE INDEX a_j FOR (n:A) ON (n.j)",
        "MATCH (a:A)-[:R]->(b:B) WHERE a.k < 10 RETURN count(b)",
    ] {
        ask(run(q));
    }
    // Idle, and another graph's let-go waiting: its own persist is asked.
    let asked_beside_another = asks_within(Duration::from_secs(10));
    // Its own declared indexes let go of: none asked while they wait.
    let g = host.graphs().into_iter().find(|g| g.coordinate() == (Realm(1), Namespace(1))).expect("the served graph");
    let_go_of_declared_indexes(&g);
    // A tick in flight may have read the graph before the let-go.
    std::thread::sleep(Duration::from_millis(100));
    let asked_while_its_own_wait = asks_within(Duration::from_secs(2));
    // Rebuilt, it is asked again.
    let rebuilt = g.restore_declared_let_go();
    let left = g.declared_let_go();
    let asked_once_rebuilt = asks_within(Duration::from_secs(10));
    drop(g);
    drop(c);
    let report = host.shutdown(Duration::from_secs(30));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(report.still_running.is_empty(), "the server did not stop: {report:?}");
    assert!(
        asked_beside_another,
        "an idle server's settled tick asked for no derived persist in 10 s while another graph's declared indexes \
         waited to be rebuilt"
    );
    assert!(
        !asked_while_its_own_wait,
        "the settled tick asked for the derived persist of a graph whose own declared indexes waited to be rebuilt"
    );
    assert_eq!(left, 0, "the premise: none of its declared indexes waits to be rebuilt any longer ({rebuilt} rebuilt)");
    assert!(asked_once_rebuilt, "the settled tick asked for no derived persist in 10 s once they were rebuilt");
    drop(other);
}
