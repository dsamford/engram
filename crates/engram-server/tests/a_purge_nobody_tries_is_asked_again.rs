#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A PURGE WHOSE PASS ENDED IN A PANIC IS TRIED AGAIN BY THE SERVER ITSELF: with nobody asking for
//! another and no restart, once, and the figures say so. The first pause is a minute, and the test
//! takes that long. The compaction's thread panics as it hands its first bytes over, the first time
//! alone.

use std::cell::Cell;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::pki;

const AWAITING: &str = "engram_server_databases_awaiting_purge";
const OWED: &str = "engram_server_history_purge_owed_ms";
const FAILED: &str = "engram_server_history_purges_failed_total";
const AGAIN: &str = "engram_server_history_purges_asked_again_total";
const DONE: &str = "engram_server_history_purges_total";

/// What `metric` reads, as a scrape finds it.
fn read(metric: &str) -> u64 {
    engram_server::metrics::render(None)
        .lines()
        .find_map(|l| l.strip_prefix(metric)?.strip_prefix(' ')?.trim().parse().ok())
        .unwrap_or_else(|| panic!("no metric {metric}"))
}

fn wait_until(what: &str, within: Duration, done: impl Fn() -> bool) {
    let deadline = Instant::now() + within;
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// A folder of the test's own, gone with it.
struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_purge_whose_pass_panicked_is_done_by_the_second_try_and_there_is_no_third() {
    const SOON: Duration = Duration::from_secs(30);
    engram_bolt::server::serve_databases_for_test(true);
    let dir = Dir(std::env::temp_dir().join(format!("engram-purge-tried-again-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    std::fs::create_dir_all(&dir.0).expect("a folder");
    let store = Store::new();
    let served = store.clone();
    let security = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the configuration parses");
    let cfg = ServerConfig {
        security: Some(Arc::new(security)),
        maintenance_tick: Duration::from_millis(25),
        paged_dir: Some(dir.0.clone()),
        paged_spill_cache: Some(engram_store::paged::BlockCache::new(8 << 20)),
        ..ServerConfig::default()
    };
    assert!(cfg.background_compaction, "the premise: a compaction runs on a thread of its own");
    let host =
        Host::start(move || (served, Realm(1), Namespace(1)), cfg, HostOptions::default()).expect("the server boots");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = host.serve(listener).expect("serve");
    let mut c = engram_test_tls::connect(addr).expect("a session");
    c.query("CREATE DATABASE harbor").expect("made");
    c.query("USE harbor CREATE (:Crate)").expect("a node");

    // Each pass by its first write; the first of them panics there.
    let merges = Arc::new(AtomicU64::new(0));
    store.set_write_pacer(Some(Arc::new({
        let merges = Arc::clone(&merges);
        move |_: u64| {
            let merging = std::thread::current().name() == Some("engram-paged-compaction");
            if merging && merges.fetch_add(1, Ordering::SeqCst) == 0 {
                panic!("the test's own, in the first merge");
            }
        }
    })));
    c.query("DROP DATABASE harbor").expect("dropped");
    wait_until("the premise: no merge panicked", SOON, || merges.load(Ordering::SeqCst) == 1);
    assert_eq!((read(DONE), read(AWAITING)), (0, 1), "the premise: the purge is owed, and nobody has done it");

    let oldest = Cell::new(0);
    wait_until("a purge whose pass ended in a panic is tried by nobody", Duration::from_secs(150), || {
        oldest.set(oldest.get().max(read(OWED)));
        read(AGAIN) == 1
    });
    assert!(oldest.get() >= 50_000, "the age of a purge nobody tried did not grow: {} ms", oldest.get());
    wait_until("the second try did not do it", SOON, || read(DONE) == 1);
    wait_until("a dropped database waits though its purge is done", SOON, || read(AWAITING) == 0);
    wait_until("a purge that is done is still owed", SOON, || read(OWED) == 0);

    std::thread::sleep(Duration::from_secs(3));
    assert_eq!((read(AGAIN), read(DONE), read(FAILED)), (1, 1, 1), "a purge that was done was tried once more");

    store.set_write_pacer(None);
    drop(c);
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
}
