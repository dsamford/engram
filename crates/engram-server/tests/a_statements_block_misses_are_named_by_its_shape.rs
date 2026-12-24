#![allow(clippy::disallowed_methods)]
//! The block cache names the blocks a statement misses by the statement's
//! shape digest, the one `/statement-shapes` reports (ledger L-2503).
//!
//! A paged store whose block cache holds a sixteenth of what one statement
//! reads, served as production is: TLS, a memory ceiling governed, no
//! development profile; the ceiling names each statement, and its name's
//! digest is the one the record takes. The process's memory is read through
//! the governor's seam as a figure far under the ceiling. The
//! statement's sampled misses, on its own thread and its workers', are named
//! in the cache's hour by its digest and by no other, and the hour's line
//! carries the digest and the count alone.

use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::pki;

/// The block cache's budget: a sixteenth of the 16 MiB of text the fixture
/// writes.
const CACHE_BYTES: usize = 1 << 20;

/// The ceiling, 4 GiB, and the process's memory as the governor reads it,
/// 256 MiB: nothing is refused or reclaimed.
const CEILING_BYTES: u64 = 4 << 30;
fn read() -> Option<usize> {
    Some(256 << 20)
}

#[test]
fn a_statements_block_misses_are_named_by_its_shape() {
    let dir = std::env::temp_dir().join(format!("engram-block-returns-shape-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the paged directory");
    let (store, cache) = Store::open_paged_dir(&dir, CACHE_BYTES).expect("open paged");
    {
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        let mut params = std::collections::BTreeMap::new();
        params.insert("s".to_string(), Value::Str("f".repeat(4 << 10)));
        let stmt = engram_cypher::parse_any("UNWIND range(1, 4000) AS i CREATE (:Folio {k: i, s: $s})").expect("parse");
        engram_graph::run_stmt(&g, &stmt, params).expect("the fixture");
    }
    store.seal();
    store.spill_sealed_into_reporting(&dir, &cache).expect("spill");
    let mut cfg = ServerConfig {
        security: Some(Arc::new(
            SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses"),
        )),
        workers: 2,
        paged_dir: Some(dir.clone()),
        paged_spill_cache: Some(Arc::clone(&cache)),
        warm_caches: false,
        ..ServerConfig::default()
    };
    engram_server::govern_memory_reading(&mut cfg, Some(CEILING_BYTES), read);
    assert!(!cfg.memory_ceiling_unenforced && !cfg.memory_ceiling_off, "the ceiling is governed");
    let served = store.clone();
    let host = Host::start(
        move || (served, Realm(1), Namespace(1)),
        cfg,
        HostOptions {
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    )
    .expect("the server boots");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = host.serve(listener).expect("serve");
    let mut c = engram_test_tls::connect(addr).expect("connect");

    // The hour so far is the boot's: a fresh one begins here.
    let _ = cache.returns().hour_turned();
    let query = "MATCH (f:Folio) RETURN sum(size(f.s)) AS n";
    let rows = c.query(query).expect("a read of every folio");
    let hour = cache.returns().hour_turned();
    let d = engram_bolt::session::statement_digest(query);
    let digest = u64::from_be_bytes(d[..8].try_into().expect("eight bytes"));
    let line = hour.line();

    drop(c);
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
    let _ = std::fs::remove_dir_all(&dir);

    assert!(!rows.is_empty(), "the statement answered");
    let named: u64 = hour.misses_top.iter().filter(|(s, _)| *s == digest).map(|(_, n)| n).sum();
    assert!(named > 0, "the statement's sampled misses are named by its digest: {hour:?}");
    assert!(
        hour.misses_top.iter().all(|(s, _)| *s == digest) && hour.misses_other == 0,
        "no other shape missed: {hour:?}"
    );
    assert!(line.contains(&format!("{digest:016x} {named},")), "{line}");
    assert!(!line.contains("Folio") && !line.contains("size("), "the line carries no text: {line}");
}
