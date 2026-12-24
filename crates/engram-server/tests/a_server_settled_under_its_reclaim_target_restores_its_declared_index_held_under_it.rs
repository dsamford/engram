#![allow(clippy::disallowed_methods)]
//! A server whose memory settles between the restore line (70% of its
//! ceiling) and its reclaim's target (75%) restores the cold declared indexes
//! its reclaim let go of, their builds held under that target, and takes no
//! reclaim step for them (ledger L-2109 and its re-review).
//!
//! The restore was asked only once memory had stayed at or under the restore
//! line for five seconds, so a server that settled at its reclaim's target
//! kept the cold declared indexes it let go of for as long as it stayed
//! there, their seeks scanning. Now a wake asks for them back while memory
//! settles in the band, and the maintenance thread holds the restore's builds
//! under the target: built up to the low-water mark (80%), as a restore at the
//! restore line builds, they would take the process back to the line the
//! reclaim starts at, and what it let go of would go again.
//!
//! Here the process's memory is read through the governor's seam as a base
//! the test sets plus what the statements' meters, the results held for their
//! clients and the open transactions hold. The server is configured as
//! production is: TLS, a ceiling governed, no development profile.

use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use engram_cypher::Value;
use engram_graph::{Graph, ReclaimRung};
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::pki;

const MIB: u64 = 1024 * 1024;
/// The ceiling: 1 GiB. Its restore line is 716.8 MiB, its reclaim target 768
/// MiB and its reclaim line (the low-water mark) 819.2 MiB.
const CEILING_MB: u64 = 1024;

/// The process's memory, as the governor's reader sums it: a base the test
/// sets, and what statements, held results and open transactions hold.
static BASE: AtomicU64 = AtomicU64::new(0);

fn read() -> Option<usize> {
    let held = BASE.load(Relaxed)
        + engram_graph::stmt_memory::statement_bytes()
        + engram_graph::stmt_memory::result_bytes()
        + engram_graph::stmt_memory::transaction_bytes();
    usize::try_from(held).ok()
}

/// A server governed as production is: TLS, no development profile, a
/// ceiling governed through the test's reader, and a maintenance thread that
/// wakes every 50 ms. Its host, the address it serves and its listener's
/// handle.
fn serve() -> (Host, std::net::SocketAddr, engram_server::host::ServerHandle) {
    let mut cfg = ServerConfig {
        security: Some(std::sync::Arc::new(
            SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses"),
        )),
        workers: 2,
        maintenance_tick: Duration::from_millis(50),
        ..ServerConfig::default()
    };
    engram_server::govern_memory_reading(&mut cfg, Some(CEILING_MB * MIB), read);
    assert!(!cfg.memory_ceiling_unenforced && !cfg.memory_ceiling_off, "the ceiling is governed");
    let host = Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        cfg,
        HostOptions {
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    )
    .expect("the server boots");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = host.serve(listener).expect("serve");
    (host, addr, handle)
}

/// Hold the process's memory at `mib` MiB by its base, and wait until the
/// governor's sample reads it and the reclaim has woken on it a few times.
fn settle_at(mib: u64) {
    BASE.store(mib * MIB, Relaxed);
    let began = Instant::now();
    while engram_graph::interp::MEMORY_RSS_MB.load(Relaxed) != mib && began.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(300));
}

/// Let go of `g`'s declared index as the reclaim lets one go: every
/// structure counted, hot or small.
///
/// The reclaim leaves an index a build holds or a reader has in hand, and a
/// served graph's own passes hold it for a moment, so one ask can find it
/// held: the server's reclaim asks again at its next step, and so does this,
/// for a bounded time, until it has gone (ledger L-2267).
fn let_go(g: &Graph) {
    let (small, hot) = (
        engram_graph::RECLAIM_SMALL_FLOOR.swap(0, Relaxed),
        engram_graph::RECLAIM_HOT_EPOCHS.swap(0, Relaxed),
    );
    let began = Instant::now();
    let (mut gone, mut asks) = (g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX).structures, 1u32);
    while gone < 1 && began.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(2));
        gone += g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX).structures;
        asks += 1;
    }
    let took = began.elapsed();
    let left = g.reclaimable();
    engram_graph::RECLAIM_SMALL_FLOOR.store(small, Relaxed);
    engram_graph::RECLAIM_HOT_EPOCHS.store(hot, Relaxed);
    if asks > 1 {
        eprintln!("[test] the let-go of the declared index took {asks} asks of the reclaim over {took:?}");
    }
    assert_eq!(
        gone, 1,
        "the premise: the declared index is let go of ({asks} asks over {took:?}; what the reclaim could still take: \
         {left:?})"
    );
    assert_eq!(g.declared_let_go(), 1, "the premise: it waits to be rebuilt");
}

/// Wait up to `within` for `done`: whether it came.
fn within(within: Duration, done: impl Fn() -> bool) -> bool {
    let began = Instant::now();
    while !done() {
        if began.elapsed() > within {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

/// A SERVER SETTLED AT 72% OF ITS CEILING RESTORES ITS COLD DECLARED INDEX
/// WITHIN A BOUNDED TIME AND TAKES NO RECLAIM STEP FOR IT; A HAIR UNDER ITS
/// RECLAIM TARGET IT BUILDS NONE THAT WOULD PASS THE TARGET. A declared index
/// over a hundred thousand members, whose build reserves about 14 MB, is let
/// go of as the reclaim lets one go while the server is held at 72% of its
/// ceiling, under its reclaim target and over its restore line: it is rebuilt
/// within thirty seconds, and no reclaim step is taken. Let go of again with
/// the server held a mebibyte under the target, its rebuild, which would take
/// the process past the target, is tried and declined, and the index stays
/// let go of; held under the low-water mark instead, as a restore at the
/// restore line holds its builds, it would be built.
#[test]
fn a_server_settled_under_its_reclaim_target_restores_its_cold_declared_index_held_under_it() {
    let (host, addr, handle) = serve();
    let mut c = engram_test_tls::connect(addr).expect("connect");
    c.query("UNWIND range(1, 100000) AS i CREATE (:Cold {k: i})").expect("the fixture's nodes");
    c.query("CREATE INDEX cold_k FOR (n:Cold) ON (n.k)").expect("the declared index");
    assert_eq!(
        c.query("MATCH (n:Cold {k: 7}) RETURN n.k").expect("a seek"),
        vec![Value::List(vec![Value::Int(7)].into())]
    );
    let g = host.graphs().into_iter().find(|g| g.coordinate() == (Realm(1), Namespace(1))).expect("the served graph");
    let held = g.memory_report().range_index_bytes as u64;
    let steps = engram_server::counters::MEMORY_RECLAIM_STEPS.load(Relaxed);
    let restored_before = engram_graph::counters::DECLARED_INDEXES_RESTORED.load(Relaxed);

    // At 72% of the ceiling, under the reclaim target, over the restore line.
    settle_at(CEILING_MB * 72 / 100);
    let_go(&g);
    let restored = within(Duration::from_secs(30), || g.declared_let_go() == 0);
    // The build forgets the let-go as it publishes, and the restore counts
    // what it rebuilt once that build has returned: the count is waited
    // for, for a bounded time, not read the instant the let-go reads none.
    // One rebuilt by another way is never counted, and still fails below
    // (ledger L-2267).
    within(Duration::from_secs(5), || engram_graph::counters::DECLARED_INDEXES_RESTORED.load(Relaxed) > restored_before);
    let restores = engram_graph::counters::DECLARED_INDEXES_RESTORED.load(Relaxed) - restored_before;

    // A mebibyte under the reclaim target: the rebuild would pass it.
    settle_at(CEILING_MB * 75 / 100 - 1);
    let declined_before = engram_graph::build_budget::builds_in_flight().declined;
    let_go(&g);
    let tried = within(Duration::from_secs(30), || {
        engram_graph::build_budget::builds_in_flight().declined > declined_before || g.declared_let_go() == 0
    });
    let left = g.declared_let_go();
    let stepped = engram_server::counters::MEMORY_RECLAIM_STEPS.load(Relaxed) - steps;

    BASE.store(0, Relaxed);
    let seek = c.query("MATCH (n:Cold {k: 11}) RETURN n.k");
    drop(c);
    drop(g);
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
    assert!(held > 0, "the fixture: the declared index held nothing");
    assert!(
        restored,
        "a server settled at 72% of its ceiling did not restore its cold declared index ({held} bytes) within 30 s"
    );
    assert!(restores >= 1, "the fixture: the declared index went back by another way than its restore");
    assert_eq!(
        left, 1,
        "a server a mebibyte under its reclaim target rebuilt a cold declared index whose build took it past the \
         target: the restore's builds were held under the low-water mark, not the target"
    );
    assert!(tried, "the fixture: no restore of the declared index was tried a mebibyte under the target in 30 s");
    assert_eq!(stepped, 0, "the server took {stepped} reclaim step(s) while settled under its reclaim target");
    assert_eq!(seek.expect("the seek after"), vec![Value::List(vec![Value::Int(11)].into())]);
}
