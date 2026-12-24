//! The flusher, timed: every group-commit sync and every seal it runs is
//! counted with how long it took.
//!
//! Every commit's reply, and every reply in a batch with one, waits on the
//! flusher's sync. A slow one is a pause for every session at once, which no
//! per-statement figure shows, so the counters are what an operator reads to
//! tell a storage pause from a slow statement. This proves they move, and
//! move with the work: a sync timed for every sync the flusher ran, a seal
//! counted for every seal, and the longest no shorter than the average.
//!
//! The server runs IN-PROCESS so the process-wide counters are readable.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::counters::{
    FLUSHER_SEAL_MAX_MICROS, FLUSHER_SEAL_MICROS, FLUSHER_SEALS, FLUSHER_SYNC_MAX_MICROS,
    FLUSHER_SYNC_MICROS,
};
use engram_store::Store;
use engram_test_tls::pki;

fn scratch(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("engram-flusher-timed-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("scratch dir");
    p
}

/// A server over `dir`'s log, configured with `cfg` and, as a deployment's
/// is, with the harness's TLS (authentication off).
fn serve(dir: &std::path::Path, cfg: ServerConfig) -> u16 {
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        ..cfg
    };
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let wal = dir.join("engram.wal");
    std::thread::spawn(move || {
        let _ = engram_server::run_server_with_config(
            listener,
            move || {
                let s = Store::open_wal(&wal).expect("open wal");
                (s, Realm(1), Namespace(1))
            },
            cfg,
        );
    });
    for _ in 0..100 {
        std::thread::sleep(Duration::from_millis(20));
        if engram_test_tls::connect(format!("127.0.0.1:{port}")).is_ok() {
            return port;
        }
    }
    panic!("in-process server did not come up");
}

#[test]
fn every_sync_and_every_seal_the_flusher_runs_is_timed() {
    let dir = scratch("timed");
    // A seal every 64 versions, so a few dozen writes seal several times.
    let port = serve(
        &dir,
        ServerConfig {
            group_commit: true,
            workers: 1,
            seal_after_versions: 64,
            ..ServerConfig::default()
        },
    );
    let mut c = engram_test_tls::connect(format!("127.0.0.1:{port}")).expect("connect");
    let (micros0, seals0, seal_micros0) = (
        FLUSHER_SYNC_MICROS.load(Ordering::Relaxed),
        FLUSHER_SEALS.load(Ordering::Relaxed),
        FLUSHER_SEAL_MICROS.load(Ordering::Relaxed),
    );
    let fsyncs0 = engram_log::FSYNCS.load(Ordering::Relaxed);
    for i in 0..60u64 {
        c.run(&format!("CREATE (:Entry {{n: {i}, body: 'x'}})")).expect("write");
    }
    let synced = engram_log::FSYNCS.load(Ordering::Relaxed) - fsyncs0;
    let micros = FLUSHER_SYNC_MICROS.load(Ordering::Relaxed) - micros0;
    let seals = FLUSHER_SEALS.load(Ordering::Relaxed) - seals0;
    let seal_micros = FLUSHER_SEAL_MICROS.load(Ordering::Relaxed) - seal_micros0;
    assert!(synced >= 60, "one client's 60 writes cost {synced} fsync(s)");
    // A time that did not move at all is a sync that was not timed.
    assert!(micros > 0, "{synced} fsync(s) timed at {micros} µs in all");
    assert!(seals >= 2, "60 writes at a seal every 64 versions sealed {seals} time(s)");
    let longest = FLUSHER_SYNC_MAX_MICROS.load(Ordering::Relaxed);
    assert!(
        longest > 0 && longest >= micros / synced,
        "the longest sync ({longest} µs) is no shorter than the average ({} µs)",
        micros / synced
    );
    assert!(
        FLUSHER_SEAL_MAX_MICROS.load(Ordering::Relaxed) >= seal_micros / seals.max(1),
        "the longest seal is no shorter than the average"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
