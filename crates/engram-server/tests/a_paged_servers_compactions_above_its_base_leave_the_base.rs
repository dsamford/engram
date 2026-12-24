#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A paged server's compactions above its base leave the base as it is
//! (ledger L-2143).
//!
//! Every paged compaction was a full one: the base and every segment sealed
//! after it merged into a new base, so each wrote the whole store. On
//! A loaded server two compactions in two hours wrote 27,167 and 27,168 MB to retire
//! 7,430 and 20,503 versions. With the young segments under
//! `--compact-fold-percent` of the base (25 by default), a compaction merges
//! them alone; the base's file stays the same file until they pass it.
//!
//! A server sealing often and compacting at three segments loads a base of
//! two thousand nodes, then writes a tenth as many again: the compactions of
//! that second load leave the base's file in place, and every node reads. A
//! fold at 0 percent is the control: the same second load rewrites the base.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::counters::PAGED_COMPACTIONS;
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_store::Store;
use engram_test_tls::{Client, pki};

/// The counters are process-wide, so the arms take turns.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn scratch(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("engram-tiers-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("scratch dir");
    p
}

/// A server, stopped when it is dropped.
struct Served {
    host: Host,
    handle: ServerHandle,
    port: u16,
}

impl Served {
    fn connect(&self) -> Client {
        engram_test_tls::connect(format!("127.0.0.1:{}", self.port)).expect("connect")
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        self.handle.shutdown(Duration::from_secs(10));
        let report = self.host.shutdown(Duration::from_secs(10));
        if !std::thread::panicking() {
            assert!(report.still_running.is_empty(), "the server did not stop: {report:?}");
        }
    }
}

/// A paged server in `dir` sealing every 64 versions and compacting at three
/// segments, folding at `fold_percent` (the default when `None`).
fn serve(dir: &Path, fold_percent: Option<u32>) -> Served {
    let cache = engram_store::paged::BlockCache::new(8 << 20);
    let mut cfg = ServerConfig {
        security: Some(Arc::new(
            SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses"),
        )),
        workers: 1,
        seal_after_versions: 64,
        compact_after_segments: 3,
        // Not by tombstone density: nothing here deletes.
        tombstone_ratio: 1.0,
        maintenance_tick: Duration::from_millis(25),
        paged_dir: Some(dir.to_path_buf()),
        paged_spill_cache: Some(cache),
        ..ServerConfig::default()
    };
    set_fold_percent(&mut cfg, fold_percent);
    let host = Host::start(
        move || (Store::new(), Realm(1), Namespace(1)),
        cfg,
        HostOptions {
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    )
    .expect("the server boots");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let handle = host.serve(listener).expect("serve");
    Served { host, handle, port }
}

/// `--compact-fold-percent`, where the build has it.
fn set_fold_percent(cfg: &mut ServerConfig, fold_percent: Option<u32>) {
    if let Some(p) = fold_percent {
        cfg.compact_fold_percent = p;
    }
}

/// The base: the full compaction's output in `dir`, by name.
fn bases(dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.ends_with("-full.seg"))
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

/// Wait up to `limit` for `done`.
fn within(what: &str, limit: Duration, done: impl Fn() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(began.elapsed() < limit, "{what}: not within {limit:?}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Wait until no compaction has been counted for half a second.
fn settled() {
    let mut last = PAGED_COMPACTIONS.load(Ordering::Relaxed);
    let mut since = Instant::now();
    let began = Instant::now();
    while since.elapsed() < Duration::from_millis(500) {
        assert!(began.elapsed() < Duration::from_secs(60), "the compactions did not settle");
        std::thread::sleep(Duration::from_millis(25));
        let now = PAGED_COMPACTIONS.load(Ordering::Relaxed);
        if now != last {
            (last, since) = (now, Instant::now());
        }
    }
}

fn count(c: &mut Client) -> i64 {
    let rows = c.query("MATCH (n:C) RETURN count(n)").expect("count");
    match rows.first() {
        Some(Value::List(row)) => match row.first() {
            Some(Value::Int(n)) => *n,
            other => panic!("the count: {other:?}"),
        },
        other => panic!("the count's row: {other:?}"),
    }
}

/// The base's file name before and after a second load of a tenth of the
/// first, and the compactions the second load made.
fn second_load(fold_percent: Option<u32>, tag: &str) -> (String, Vec<String>, u64, i64) {
    let dir = scratch(tag);
    let server = serve(&dir, fold_percent);
    let mut c = server.connect();
    c.run("UNWIND range(1, 2000) AS i CREATE (:C {k: i})").expect("the first load");
    for i in 0..40 {
        c.run(&format!("CREATE (:C {{k: {}}})", 10_000 + i)).expect("a write");
    }
    within("a base", Duration::from_secs(60), || !bases(&dir).is_empty());
    settled();
    let before = bases(&dir);
    assert_eq!(before.len(), 1, "the premise: one base: {before:?}");
    let compactions = PAGED_COMPACTIONS.load(Ordering::Relaxed);
    for i in 0..200 {
        c.run(&format!("CREATE (:C {{k: {}}})", 20_000 + i)).expect("a write of the second load");
    }
    settled();
    let made = PAGED_COMPACTIONS.load(Ordering::Relaxed) - compactions;
    let after = bases(&dir);
    let n = count(&mut c);
    drop(c);
    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
    (before[0].clone(), after, made, n)
}

#[test]
fn compactions_of_the_segments_above_the_base_leave_the_base() {
    let _serial = serial();
    let (base, after, made, n) = second_load(None, "tiered");
    assert!(made > 0, "the premise: the second load was compacted");
    assert_eq!(n, 2240, "the nodes read otherwise than written");
    assert_eq!(
        after,
        vec![base.clone()],
        "{made} compaction(s) of a second load a tenth of the first rewrote the base {base}"
    );
}

/// The control: folding at every compaction rewrites the base, so the test
/// above is not passing for want of a compaction.
#[test]
fn folding_at_every_compaction_rewrites_the_base() {
    let _serial = serial();
    let (base, after, made, n) = second_load(Some(0), "fold-always");
    assert!(made > 0, "the premise: the second load was compacted");
    assert_eq!(n, 2240, "the nodes read otherwise than written");
    assert!(!after.contains(&base), "a fold left the base {base} in place: {after:?}");
}
