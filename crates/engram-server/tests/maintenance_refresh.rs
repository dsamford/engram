#![allow(non_snake_case)]
#![allow(clippy::disallowed_methods)]
//! The maintenance thread's READER-INDEPENDENT publish, end to end over Bolt:
//! a write-only burst, no read, the tick — and the first read afterwards
//! finds its adjacency table current (`graph.adjacency tables built` does not
//! fire, nor does `repaired`), because the maintenance thread already ran
//! `Graph::refresh_stale_derived`. The canary runs the same burst with the
//! refresh OFF and the read pays.
//!
//! The engine's `counted!` traces are thread-local and the server's threads
//! install none, so the observation is the process-wide counters
//! (`engram_graph::counters`) read as deltas, and the server's own count of
//! its maintenance passes ([`Host::maintenance_passes`]) — which is why the
//! two tests here serialise on one lock, and each stops its server as it
//! ends: both servers live in this process, and one left running counted
//! into the other's window (ledger L-1730).
//!
//! [`Host::maintenance_passes`]: engram_server::host::Host::maintenance_passes

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use engram_graph::counters::{
    ADJ_TABLES_BUILT, ADJ_TABLES_REPAIRED, DERIVED_REFRESHED_BY_MAINTENANCE,
};
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_store::Store;
use engram_test_tls::{Client, pki};

/// Each test's server, stopped as its test ends.
#[path = "support/served.rs"]
mod served;

use served::{Served, serve_until_dropped};

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

const TICK: Duration = Duration::from_millis(150);

/// A server with authentication off and the harness's TLS, stopped when the
/// test drops it.
fn start(derived_refresh: bool) -> Served {
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let cfg = engram_server::ServerConfig {
        security: Some(Arc::new(sec)),
        workers: 1,
        derived_refresh,
        // Tick-driven only: the burst below is shorter than any sane
        // commit-count threshold, and the tick is what catches it.
        refresh_after_writes: 0,
        maintenance_tick: TICK,
        configure_graph: Some(std::sync::Arc::new(|g: &engram_graph::Graph| {
            // The first probe admits a table, so one read builds it.
            g.set_degree_table_after(0);
        })),
        ..engram_server::ServerConfig::default()
    };
    serve_until_dropped(|| (Store::new(), Realm(1), Namespace(1)), cfg)
}

fn connect(addr: &str) -> Client {
    for _ in 0..100 {
        if let Ok(c) = engram_test_tls::connect(addr) {
            return c;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("server never became reachable");
}

const PERSONS: u64 = 50;
const SEED: u64 = 200;
const BURST: u64 = 1_500;
const READ: &str = "MATCH (m:Message)-[:HAS_CREATOR]->(p:Person {id: 7}) RETURN m.id";

/// Seed persons and messages, and have one read build the HAS_CREATOR
/// table: on the server's adjacency-build thread, which the read asks.
fn seed(c: &mut Client) {
    for i in 0..PERSONS {
        c.run(&format!("CREATE (:Person {{id: {i}}})"))
            .expect("person");
    }
    for i in 0..SEED {
        c.run(&format!(
            "MATCH (p:Person {{id: {}}}) CREATE (:Message {{id: {i}}})-[:HAS_CREATOR]->(p)",
            i % PERSONS
        ))
        .expect("message");
    }
    let built = ADJ_TABLES_BUILT.load(Relaxed);
    assert_eq!(c.run(READ).expect("read"), SEED / PERSONS);
    let deadline = Instant::now() + Duration::from_secs(20);
    while ADJ_TABLES_BUILT.load(Relaxed) == built {
        assert!(
            Instant::now() < deadline,
            "the seeding read must have had the HAS_CREATOR table BUILT, or the test proves nothing"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Wait until `n` further maintenance passes of `served`'s own have
/// COMPLETED — the pass that started before the burst ended does not count,
/// so two are waited for.
fn wait_for_passes(served: &Served, n: u64) {
    let target = served.host.maintenance_passes() + n;
    let deadline = Instant::now() + Duration::from_secs(20);
    while served.host.maintenance_passes() < target {
        assert!(
            Instant::now() < deadline,
            "the maintenance thread never ticked"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn burst(c: &mut Client) {
    for i in 0..BURST {
        c.run(&format!(
            "MATCH (p:Person {{id: {}}}) CREATE (:Message {{id: {}}})-[:HAS_CREATOR]->(p)",
            i % PERSONS,
            SEED + i
        ))
        .expect("burst write");
    }
}

#[test]
fn after_a_write_only_burst_the_tick_refreshes_and_the_first_read_builds_nothing() {
    let _serial = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let served = start(true);
    let mut c = connect(&served.addr.to_string());
    seed(&mut c);
    // Quiescent before the burst, so the deltas below are the burst's alone.
    wait_for_passes(&served, 1);

    let refreshed_before = DERIVED_REFRESHED_BY_MAINTENANCE.load(Relaxed);
    burst(&mut c);
    wait_for_passes(&served, 2);
    assert!(
        DERIVED_REFRESHED_BY_MAINTENANCE.load(Relaxed) > refreshed_before,
        "the tick ran but refreshed nothing after a {BURST}-write burst"
    );

    // THE CLAIM: the first read after the burst finds the table current.
    let built = ADJ_TABLES_BUILT.load(Relaxed);
    let repaired = ADJ_TABLES_REPAIRED.load(Relaxed);
    assert_eq!(
        c.run(READ).expect("read"),
        (SEED + BURST) / PERSONS,
        "the read must see the burst"
    );
    assert_eq!(
        ADJ_TABLES_BUILT.load(Relaxed),
        built,
        "the first read after the burst BUILT an adjacency table — the refresh did not publish"
    );
    assert_eq!(
        ADJ_TABLES_REPAIRED.load(Relaxed),
        repaired,
        "the first read after the burst REPAIRED an adjacency table — the refresh left it stale"
    );
}

/// The canary: refresh OFF, the same burst and the same wait, and the first
/// read pays — it repairs or rebuilds the table itself.
#[test]
fn with_the_refresh_off_the_first_read_pays_for_the_burst() {
    let _serial = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let served = start(false);
    let mut c = connect(&served.addr.to_string());
    seed(&mut c);
    let refreshed_before = DERIVED_REFRESHED_BY_MAINTENANCE.load(Relaxed);
    burst(&mut c);
    // The maintenance thread still ticks (paged seals live there) but must
    // not refresh; give it the same window the claim above got.
    std::thread::sleep(TICK * 3);
    assert_eq!(
        DERIVED_REFRESHED_BY_MAINTENANCE.load(Relaxed),
        refreshed_before
    );

    let built = ADJ_TABLES_BUILT.load(Relaxed);
    let repaired = ADJ_TABLES_REPAIRED.load(Relaxed);
    assert_eq!(c.run(READ).expect("read"), (SEED + BURST) / PERSONS);
    assert!(
        ADJ_TABLES_BUILT.load(Relaxed) + ADJ_TABLES_REPAIRED.load(Relaxed) > built + repaired,
        "with the refresh off the read did no adjacency work — the claim above is not \
         testing the refresh"
    );
}
