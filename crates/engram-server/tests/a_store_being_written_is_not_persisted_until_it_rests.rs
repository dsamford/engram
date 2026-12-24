//! A graph's derived-sidecar re-stamp is not STARTED while that graph is
//! being written, and is once it rests.
//!
//! # What this guards
//!
//! `Graph::persist_derived_now` serialises every published base to one file,
//! gigabytes on a large graph, at the background write rate, and stops at the
//! first row of the graph's own that is committed while it runs. The maintenance
//! thread's gate was that the sealed set had not moved since its last wake,
//! which is true of most wakes between two seals of a store under a write
//! load. So under load the file was started on each of them and never kept.
//! Measured on the bench (2026-10-02, SF3 and SF10, eight stress profiles):
//! a steady 64 MB/s of it for the whole of every run, on the volume the
//! write-ahead log shares, with every commit's sync queued behind it.
//!
//! The gate is now each graph's own, settled AND idle: its sealed set unmoved,
//! and its own commit sequence (`Graph::commit_seq`) where the tick before it
//! left it, on a tick nothing asked for. The fixture writes one graph, so here
//! the store and the graph are the same, and this file proves the busy half: a
//! graph writing itself is held back. That a neighbour's commits do not hold a
//! graph back is `a_neighbours_commits_leave_this_graph_idle` in the server's
//! lib tests.
//!
//! # Why it is a file of its own
//!
//! It reads process-wide counters, and a server started by another test in
//! the same process would move them. One server, one process.
//!
//! # The conditions it was started under
//!
//! Both must hold for the old gate to have started a write, and the fixture
//! holds both for three seconds:
//!
//! * NO SEAL lands (the default 65,536 versions a seal is far above what the
//!   writer reaches), so the sealed set is the same at every wake: settled;
//! * the writes leave every PUBLISHED base current — they create nodes of a
//!   label nothing has read — so no base is stale and the persist would not
//!   decline for that.
//!
//! The tick is long against a statement (half a second against about a
//! millisecond), so a writer that does not pause for a tick is never idle.
//! Compaction is off: a compaction persists the bases it emits by a path of
//! its own, and this is about the tick's.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use engram_graph::counters::{DERIVED_SIDECAR_WRITES_ABANDONED, DERIVED_SIDECAR_WRITES_STARTED};
use engram_server::config::SecurityConfig;
use engram_server::counters::DERIVED_SIDECAR_ASKS;
use engram_key::{Namespace, Realm};
use engram_store::Store;
use engram_test_tls::pki;

fn scratch(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("engram-dsbusy-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("scratch dir");
    p
}

/// A paged server, with authentication off and the harness's TLS.
fn serve(dir: &std::path::Path) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let paged = dir.join("paged");
    std::fs::create_dir_all(&paged).expect("paged dir");
    let cache = engram_store::paged::BlockCache::new(8 << 20);
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let cfg = engram_server::ServerConfig {
        security: Some(Arc::new(sec)),
        workers: 1,
        compact_after_segments: usize::MAX,
        maintenance_tick: Duration::from_millis(500),
        paged_dir: Some(paged),
        paged_spill_cache: Some(cache),
        ..engram_server::ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = engram_server::run_server_with_config(
            listener,
            || (Store::new(), Realm(1), Namespace(1)),
            cfg,
        );
    });
    for _ in 0..200 {
        std::thread::sleep(Duration::from_millis(20));
        if engram_test_tls::connect(format!("127.0.0.1:{port}")).is_ok() {
            return port;
        }
    }
    panic!("server never came up");
}

fn sidecars(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir.join("paged"))
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| e.path().extension().is_some_and(|x| x == "dsc"))
                .count()
        })
        .unwrap_or(0)
}

#[test]
fn a_store_being_written_is_not_persisted_until_it_rests() {
    let dir = scratch("busy");
    let port = serve(&dir);
    let mut c = engram_test_tls::connect(format!("127.0.0.1:{port}")).expect("connect");
    // A derived structure to persist: the membership of P, published by a
    // read and current from then on, since nothing below writes a P.
    for i in 0..50 {
        c.run(&format!("CREATE (:P {{k: {i}}})")).expect("create");
    }
    c.run("MATCH (n:P {k: 1}) RETURN n").expect("read");
    // Keep writing for several ticks: nodes of another label, so the commit
    // clock moves at every statement and every published base stays current.
    let started0 = DERIVED_SIDECAR_WRITES_STARTED.load(Ordering::Relaxed);
    let asks0 = DERIVED_SIDECAR_ASKS.load(Ordering::Relaxed);
    let until = std::time::Instant::now() + Duration::from_secs(3);
    let mut i = 0;
    while std::time::Instant::now() < until {
        c.run(&format!("CREATE (:Q {{k: {i}}})")).expect("create");
        i += 1;
    }
    let started_writing = DERIVED_SIDECAR_WRITES_STARTED.load(Ordering::Relaxed) - started0;
    let asked_writing = DERIVED_SIDECAR_ASKS.load(Ordering::Relaxed) - asks0;
    // Now rest: two ticks with nothing committed, and the file is written.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while sidecars(&dir) == 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    let wrote = sidecars(&dir) > 0;
    let started = DERIVED_SIDECAR_WRITES_STARTED.load(Ordering::Relaxed) - started0;
    let abandoned = DERIVED_SIDECAR_WRITES_ABANDONED.load(Ordering::Relaxed);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        asked_writing, 0,
        "the re-stamp was asked for {asked_writing} time(s) while the store was being written \
         ({i} statements over three seconds, a tick every half second)"
    );
    assert_eq!(
        started_writing, 0,
        "the sidecar was started {started_writing} time(s) while the store was being written \
         ({i} statements over three seconds): each one is written to be thrown away"
    );
    assert!(wrote, "a store at rest is persisted");
    assert!(started >= 1, "and by a write that was started once it rested");
    assert_eq!(abandoned, 0, "nothing was started that was not kept");
}
