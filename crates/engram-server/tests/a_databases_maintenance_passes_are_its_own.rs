// A real clock: the maintenance thread runs on its tick, and the test waits
// for passes it cannot drive itself.
#![allow(clippy::disallowed_methods)]
//! Each database counts its own maintenance passes.
//!
//! The process's count of refresh passes
//! (`engram_server_maintenance_refresh_runs_total`) adds up every database
//! the process runs, so in a test binary that runs databases side by side
//! "the count moved" says nothing about any one of them: a test waiting on
//! its own server's maintenance found its sidecars on disk to tell. A
//! database's own count is read from its host.

use std::time::{Duration, Instant};

use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;

/// A database whose derived-structure refresh runs, or does not, on a short
/// tick.
fn started(refresh: bool) -> Host {
    let cfg = ServerConfig {
        derived_refresh: refresh,
        maintenance_tick: Duration::from_millis(10),
        ..ServerConfig::default()
    };
    Host::start(|| (Store::new(), Realm(1), Namespace(1)), cfg, HostOptions::default()).expect("the database starts")
}

#[test]
fn a_databases_maintenance_passes_are_counted_as_its_own() {
    let busy = started(true);
    let idle = started(false);
    let deadline = Instant::now() + Duration::from_secs(20);
    while busy.maintenance_passes() < 3 {
        assert!(
            Instant::now() < deadline,
            "a database whose refresh runs on a 10 ms tick counted {} pass(es) of its own in 20 s",
            busy.maintenance_passes()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(idle.maintenance_passes(), 0, "a database whose refresh is off counted another database's passes");
    for host in [busy, idle] {
        let report = host.shutdown(Duration::from_secs(10));
        assert!(report.still_running.is_empty(), "{report:?}");
    }
}
