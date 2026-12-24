#![allow(clippy::disallowed_methods)]
//! A checkpoint over half the memory ceiling still persists the derived bases
//! (ledger L-2208).
//!
//! The checkpoint a server's preStop takes skipped its whole derived drain —
//! the refresh, the warm and the persist — when the memory the platform holds
//! against the process was over half the ceiling. A loaded server runs above it (at
//! build 1041, 31.7 GB resident, 16 GB of it the block cache), so no stop
//! left a file, and every restart rebuilt every derived structure, about 46
//! minutes of degraded service. The refresh and the warm build, and keep the
//! rule; the persist writes what is built, one base at a time within the room
//! left below the ceiling, and runs at every checkpoint.
//!
//! The process's memory is read through the governor's seam, a figure the
//! test sets over half the ceiling and under its reclaim line. The settled
//! tick is an hour away, so the checkpoint is the only persist. The server is
//! configured as production is: TLS, a ceiling governed, no development
//! profile.

use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::pki;

const MIB: u64 = 1024 * 1024;
/// The ceiling: 64 MiB, its reclaim line 51.2 MiB.
const CEILING_MB: u64 = 64;
/// What the process holds: over half the ceiling, under its reclaim line.
const HELD_MB: u64 = 40;

/// The process's memory as the governor's reader reads it.
static HELD: AtomicU64 = AtomicU64::new(0);

fn read() -> Option<usize> {
    usize::try_from(HELD.load(Relaxed)).ok()
}

/// The derived sidecars in the paged directory `dir`.
fn sidecars(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir).map_or(0, |rd| {
        rd.filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|x| x == "dsc"))
            .count()
    })
}

/// Wait up to `limit` for `done`, failing the test by `what` if it never
/// comes.
fn within(what: &str, limit: Duration, done: impl Fn() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(began.elapsed() < limit, "{what}: not within {limit:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_checkpoint_over_half_the_memory_ceiling_persists_the_derived_bases() {
    let dir = std::env::temp_dir().join(format!("engram-stop-persist-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the paged directory");
    let (store, cache) = Store::open_paged_dir(&dir, 8 << 20).expect("open paged");
    {
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        let src = "UNWIND range(1, 2000) AS i CREATE (:Hop {k: i})-[:R]->(:End {k: i})";
        let stmt = engram_cypher::parse_any(src).expect("parse");
        engram_graph::run_stmt(&g, &stmt, Default::default()).unwrap_or_else(|e| panic!("{src}: {e}"));
    }
    store.seal();
    store.spill_sealed_into_reporting(&dir, &cache).expect("spill");
    HELD.store(HELD_MB * MIB + MIB / 2, Relaxed);
    let mut cfg = ServerConfig {
        security: Some(Arc::new(
            SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses"),
        )),
        workers: 2,
        // No settled tick within the test: the checkpoint is the only persist.
        maintenance_tick: Duration::from_secs(3600),
        paged_dir: Some(dir.clone()),
        paged_spill_cache: Some(Arc::clone(&cache)),
        warm_caches: false,
        ..ServerConfig::default()
    };
    engram_server::govern_memory_reading(&mut cfg, Some(CEILING_MB * MIB), read);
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
    let g = host
        .graphs()
        .into_iter()
        .find(|g| g.coordinate() == (Realm(1), Namespace(1)))
        .expect("the served graph");
    g.set_degree_table_after(0);
    within("the governor's sample to read the figure set", Duration::from_secs(10), || {
        engram_graph::interp::MEMORY_RSS_MB.load(Relaxed) == HELD_MB
    });
    assert!(
        !engram_server::derived_drain_has_headroom(HELD_MB, CEILING_MB),
        "the premise: over half the ceiling, the checkpoint's refresh and warm are skipped"
    );
    // A hop out of one `:Hop`, read through the graph's adjacency table as a
    // traversal reads it, under a statement's view of the graph: the table is
    // built for it, and the label's membership with it.
    let view = || engram_store::KeyView::statement((Realm(1), Namespace(1)), &[]);
    let start = engram_store::with_key_view(view(), || {
        g.members(Some("Hop")).expect("the members").to_arc_vec().first().copied()
    })
    .expect("the fixture: a `:Hop`");
    let hops = engram_store::with_key_view(view(), || g.adjacent_slim(start, engram_graph::Dir::Out, &None).len());
    assert_eq!(hops, 1, "the fixture: one edge out of the `:Hop`");
    within("the adjacency table the hop asked for", Duration::from_secs(30), || {
        g.memory_report().adjacency_tables > 0
    });
    assert_eq!(sidecars(&dir), 0, "the premise: no sidecar before the checkpoint");
    let mut c = engram_test_tls::connect(addr).expect("connect");
    c.query("CALL engram.checkpoint() YIELD spilled RETURN spilled").expect("the checkpoint");
    let written = sidecars(&dir);

    HELD.store(0, Relaxed);
    drop(c);
    drop(g);
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
    drop((store, cache));
    // The next start adopts what the checkpoint persisted.
    let (store, _cache) = Store::open_paged_dir(&dir, 8 << 20).expect("reopen");
    let adopted = Graph::new(store.clone(), Realm(1), Namespace(1)).adopt_derived_sidecar(&dir);
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(written, 1, "a checkpoint over half the memory ceiling persisted no derived sidecar");
    assert!(adopted >= 2, "the next start adopted {adopted} base(s), not the membership and the table");
}
