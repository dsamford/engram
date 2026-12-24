#![allow(clippy::disallowed_methods)]
//! A paged store that takes no writes persists the declared range indexes
//! its warm built, once, and its next start adopts them (ledger L-1958).
//!
//! A loaded server is loaded, then served read-only: its tail is empty from its
//! first tick, so the persist that needed a QUIESCENT tick (a non-empty tail
//! unchanged across two) never ran. The settled tick's persist for an idle
//! store did not persist what the warm had built either: it wrote one file
//! per declared PROPERTY, a partition-wide index, which it built first by a
//! scan of every node carrying the property — on a loaded server, 7.97M nodes and
//! hundreds of declared properties, hours of scans on the maintenance thread
//! and every declared property's partition-wide index loaded into memory at
//! the next open, while the label-scoped indexes the warm built and the
//! seeks use were never written. Every start paid the full warm, about an
//! hour there.
//!
//! Now the settled tick of an idle store writes each declared label-scoped
//! index to a sidecar of its own — the one the warm built, and never one over
//! every node carrying the property — once for the graph's sealed set,
//! whether or not the tail is empty, and the next start serves each from
//! disk.

use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_store::Store;
use engram_test_tls::pki;

fn scratch(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("engram-idle-range-sidecar-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(p.join("paged")).expect("scratch dir");
    p
}

/// A paged server over `dir/paged`, its tick a fifth of a second, persisting
/// its declared range indexes or not.
struct Served {
    host: Host,
    handle: ServerHandle,
    addr: SocketAddr,
    /// The store the server serves, shared: what its tail holds.
    store: Store,
}

impl Served {
    fn start(dir: &Path, persist_indexes: bool) -> Served {
        let paged = dir.join("paged");
        let (store, cache) = Store::open_paged_dir(&paged, 8 << 20).expect("open paged");
        let shared = store.clone();
        let cfg = ServerConfig {
            security: Some(Arc::new(
                SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses"),
            )),
            workers: 2,
            compact_after_segments: usize::MAX,
            maintenance_tick: Duration::from_millis(200),
            paged_dir: Some(paged),
            paged_spill_cache: Some(cache),
            persist_indexes_at_seal: persist_indexes,
            ..ServerConfig::default()
        };
        let host = Host::start(
            move || (store, Realm(1), Namespace(1)),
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
        Served {
            host,
            handle,
            addr,
            store: shared,
        }
    }

    fn stop(self) {
        self.handle.shutdown(Duration::from_secs(10));
        let report = self.host.shutdown(Duration::from_secs(10));
        assert!(report.still_running.is_empty(), "{report:?}");
    }
}

/// The range-index sidecars in `dir/paged`, by name.
fn sidecars(dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(dir.join("paged"))
        .expect("read the directory")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("idx-") && n.ends_with(".idx"))
        .collect();
    out.sort();
    out
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(Instant::now() < deadline, "{what} within 30 s");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The one test in this file: the index builds it counts are the process's.
#[test]
fn an_idle_store_with_an_empty_tail_persists_its_built_declared_range_indexes_and_the_next_boot_adopts_them() {
    let dir = scratch("idle");
    // A store loaded and checkpointed — every row sealed and spilled, the
    // tail empty — by a server that persisted no range index. `:Q` carries
    // the indexed property as well, so the partition's index is not the
    // label's.
    let loader = Served::start(&dir, false);
    let mut c = engram_test_tls::connect(loader.addr).expect("connect");
    c.run("CREATE INDEX p_k FOR (n:P) ON (n.k)").expect("the index");
    c.run("UNWIND range(1, 200) AS i CREATE (:P {k: i})").expect("rows of the label");
    c.run("UNWIND range(1, 2000) AS i CREATE (:Q {k: i})").expect("rows of another label");
    c.run("CALL engram.checkpoint()").expect("a checkpoint: the tail sealed and spilled");
    drop(c);
    loader.stop();
    assert!(sidecars(&dir).is_empty(), "the premise: no range index persisted yet: {:?}", sidecars(&dir));

    // Served again and never written: the warm builds the declared index,
    // and an idle tick persists it, though the tail is empty.
    let builds = engram_store::INDEX_BUILDS.load(Relaxed);
    let idle = Served::start(&dir, true);
    let warmed = engram_store::INDEX_BUILDS.load(Relaxed) - builds;
    assert_eq!(warmed, 1, "the warm builds the one declared label-scoped index");
    // THE PREMISE, PINNED: the tail is empty, before the wait and after it.
    // A boot that wrote a row would have its next tick quiescent — a
    // non-empty tail unchanged — and the file would come from the quiescent
    // persist, which this test is not about.
    assert_eq!(idle.store.tail_versions(), 0, "the premise: the restarted server's tail is empty");
    wait_until("an idle tick persisting the declared range index, with the tail empty", || !sidecars(&dir).is_empty());
    assert_eq!(
        idle.store.tail_versions(),
        0,
        "the tail held a row when the file was written: it may have come from a quiescent tick, not a settled one"
    );
    let first = sidecars(&dir);
    let written_at = |name: &str| std::fs::metadata(dir.join("paged").join(name)).and_then(|m| m.modified()).ok();
    let stamps: Vec<_> = first.iter().map(|n| written_at(n)).collect();
    // Three more idle ticks: the file is written once for the sealed set,
    // not on every tick that finds the store idle.
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(
        first.iter().map(|n| written_at(n)).collect::<Vec<_>>(),
        stamps,
        "an idle tick wrote the declared index's sidecar again over the same sealed set"
    );
    let persisted = engram_store::INDEX_BUILDS.load(Relaxed) - builds;
    assert_eq!(
        persisted, warmed,
        "the idle persist built {} index(es) the warm had not: it wrote a partition-wide index ({:?}) built by a \
         scan of every node carrying the property, not the label-scoped index the warm built",
        persisted - warmed,
        sidecars(&dir)
    );
    let mut c = engram_test_tls::connect(idle.addr).expect("connect");
    let r = c.run("MATCH (n:P {k: 7}) RETURN n.k").expect("a read");
    assert_eq!(r, 1, "the idle server answers");
    drop(c);
    idle.stop();
    let written = sidecars(&dir);
    assert_eq!(written.len(), 1, "one sidecar, the declared index's: {written:?}");

    // The next start adopts it: its warm takes the index from disk and builds
    // nothing, and the server answers.
    let builds = engram_store::INDEX_BUILDS.load(Relaxed);
    let next = Served::start(&dir, true);
    let mut c = engram_test_tls::connect(next.addr).expect("connect");
    let r = c.run("MATCH (n:P {k: 7}) RETURN n.k").expect("a read");
    assert_eq!(r, 1, "the restarted server answers");
    assert_eq!(
        engram_store::INDEX_BUILDS.load(Relaxed) - builds,
        0,
        "the next start rebuilt the declared index it had persisted"
    );
    drop(c);
    next.stop();
    let _ = std::fs::remove_dir_all(&dir);
}
