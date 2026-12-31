#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A PURGE THAT FAILS IS SEEN: the rows of a dropped database stay in the files for as long as no
//! purge gets done, and an operator finds that in the figures and in the log, by the number of the
//! database and never by its name, until the purge is done. The purge fails here because a folder
//! stands wherever its compaction would write.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::databases::Databases;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::pki;

const AWAITING: &str = "engram_server_databases_awaiting_purge";
const OWED: &str = "engram_server_history_purge_owed_ms";
const FAILED: &str = "engram_server_history_purges_failed_total";
const DONE: &str = "engram_server_history_purges_total";

/// What `metric` reads, as a scrape finds it.
fn read(metric: &str) -> u64 {
    engram_server::metrics::render(None)
        .lines()
        .find_map(|l| l.strip_prefix(metric)?.strip_prefix(' ')?.trim().parse().ok())
        .unwrap_or_else(|| panic!("no metric {metric}"))
}

fn wait_until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

struct Lines(Mutex<Vec<String>>);

impl engram_observe::log::LogSink for Lines {
    fn log(&self, _: engram_observe::log::Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

/// A folder of the test's own, gone with it.
struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Where a compaction of every segment writes, whichever number it draws.
fn in_the_way(paged: &Path) -> Vec<PathBuf> {
    (0..500).map(|n| paged.join(format!("seg-{n:020}-full.segtmp"))).collect()
}

#[test]
fn a_purge_that_fails_is_counted_says_why_and_leaves_what_waits_for_it_counted() {
    engram_bolt::server::serve_databases_for_test(true);
    let dir = Dir(std::env::temp_dir().join(format!("engram-purge-that-fails-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    let paged = dir.0.join("paged");
    std::fs::create_dir_all(&paged).expect("a folder");
    let blocked = in_the_way(&paged);
    for path in &blocked {
        std::fs::create_dir(path).expect("a folder in the way");
    }
    let lines = Arc::new(Lines(Mutex::new(Vec::new())));
    let was = engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>));

    let store = Store::new();
    let served = store.clone();
    let security = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the configuration parses");
    let cfg = ServerConfig {
        security: Some(Arc::new(security)),
        maintenance_tick: Duration::from_millis(25),
        paged_dir: Some(paged),
        paged_spill_cache: Some(engram_store::paged::BlockCache::new(8 << 20)),
        ..ServerConfig::default()
    };
    let host =
        Host::start(move || (served, Realm(1), Namespace(1)), cfg, HostOptions::default()).expect("the server boots");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = host.serve(listener).expect("serve");
    let mut c = engram_test_tls::connect(addr).expect("a session");

    c.query("CREATE DATABASE harbor").expect("made");
    c.query("USE harbor CREATE (:Crate)").expect("a node");
    let list = Databases::default();
    list.read(&store, None).expect("the list");
    let harbor = list.find(Realm(1), Namespace(1), "harbor").expect("listed").number;
    assert_eq!((read(AWAITING), read(FAILED), read(OWED)), (0, 0, 0), "the control: nothing waits yet");

    c.query("DROP DATABASE harbor").expect("dropped");
    wait_until("a try of a purge that failed is not counted", || read(FAILED) >= 2);
    assert_eq!(read(AWAITING), 1, "a dropped database counts as purged though its purge failed");
    wait_until("a purge that is owed has no age", || read(OWED) >= 1_000);
    assert_eq!(read(DONE), 0, "the control: no purge was done");
    let said = lines.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let failures: Vec<&String> =
        said.iter().filter(|l| l.contains("the history purge's pass did not finish")).collect();
    let whose = format!("database {} of realm 1", harbor.0);
    assert!(failures.len() >= 2, "a purge that failed has no line for each try: {said:?}");
    for line in &failures {
        assert!(line.contains("its segments were not written anew"), "it is not said why: {line}");
        assert!(line.contains(&whose), "it is not said whose rows stay: {line}");
        assert!(!line.contains("harbor"), "the log holds a tenant's name: {line}");
    }
    assert!(said.iter().any(|l| l.contains("paged compaction (a history purge) failed: ")), "the error is on no line: {said:?}");

    for path in &blocked {
        std::fs::remove_dir(path).expect("out of the way");
    }
    wait_until("a purge that can be done is not", || read(DONE) >= 1);
    wait_until("a dropped database waits though its purge is done", || read(AWAITING) == 0);
    wait_until("a purge that is done is still owed", || read(OWED) == 0);

    drop(c);
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
    engram_observe::log::set_sink(was);
}
