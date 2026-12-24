#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! The derived sidecar a start owes under the memory pressure its warm met
//! is written by the maintenance thread once the pressure is over, and again
//! with the bases built since, and the start's debt is cleared (ledger L-2064,
//! ledger L-2654).
//!
//! A start that adopted a file named for the segment files its open found,
//! and then sealed what it replayed, owes the file for the set it stands on,
//! which the maintenance thread writes once the server answers; a process
//! killed before it is written leaves the file the start adopted, which the
//! next start adopts over the older set it names. Under the pressure its warm
//! met, the file holds what the warm left, and the start owes a rewrite of
//! it. The maintenance thread writes it once the reclaim is at rest and the
//! graph idle and a base is published past the file, and owes nothing after;
//! a calm tick that finds nothing published past it holds the debt, where it
//! was dropped, and the bases readers built after it waited for the settled
//! tick's growth interval.
//!
//! Here the process's memory is read through the governor's seam as a base
//! the test sets, and the warm runs past the reclaim line (80% of the
//! ceiling), where no adjacency table is built and the reclaim is at work.
//! Once memory is back under the line and the reclaim at rest, calm ticks
//! pass, then a reader's hop over TLS builds the table the warm did not: the
//! start's file is written again, once, and a start of the directory as a
//! kill would leave it adopts the table. The
//! server is configured as production is: TLS, no development profile. The
//! governor is the process's: this file holds one test.

use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_store::Store;
use engram_test_tls::pki;

const MIB: u64 = 1024 * 1024;

/// The ceiling: 1 GiB. Its reclaim line is 819.2 MiB.
const CEILING_MB: u64 = 1024;

/// The process's memory, as the governor's reader reads it.
static BASE: AtomicU64 = AtomicU64::new(0);

fn read() -> Option<usize> {
    usize::try_from(BASE.load(Relaxed)).ok()
}

fn scratch(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("engram-start-owed-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("scratch dir");
    p
}

fn stmt(g: &engram_graph::Graph, src: &str) {
    let q = engram_cypher::parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || engram_graph::run_query(g, &q, std::collections::BTreeMap::new()));
    match r {
        Ok(_) => g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}")),
        Err(e) => {
            g.rollback_owned(txn);
            panic!("run {src}: {e:?}");
        }
    }
}

/// Every file of `from`, copied into `to`: a directory as a kill left it.
fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).expect("mkdir");
    for e in std::fs::read_dir(from).expect("read_dir") {
        let e = e.expect("entry");
        let target = to.join(e.file_name());
        if e.file_type().expect("file type").is_dir() {
            copy_dir(&e.path(), &target);
        } else {
            std::fs::copy(e.path(), &target).expect("copy");
        }
    }
}

/// A paged directory at `paged`, as an unclean stop leaves it: the default
/// graph's nodes and relationships in segment files, a derived sidecar a
/// compaction persisted holding their label's membership and no adjacency
/// table, and a commit the log alone holds, never sealed.
fn an_unclean_stop_after_a_sidecar(paged: &std::path::Path) {
    let wal = paged.join("engram.wal");
    let (store, cache) = Store::open_paged_dir_with_wal(paged, 8 << 20, &wal).expect("open");
    let g = Arc::new(engram_graph::Graph::new(store.clone(), Realm(1), Namespace(1)));
    for i in 0..8i64 {
        stmt(&g, &format!("CREATE (:P {{id: {i}}})-[:R]->(:P {{id: {}}})", 100 + i));
        if i % 4 == 3 {
            store.seal();
            let (_, upto) = store.spill_sealed_into_reporting(paged, &cache).expect("spill");
            if let Some(upto) = upto {
                store.checkpoint_wal(upto).expect("checkpoint the log");
            }
        }
    }
    let _ = g.members(Some("P")).expect("the membership of P");
    engram_graph::compact_paged_emitting(&[Arc::clone(&g)], &store, paged, &cache).expect("compaction");
    stmt(&g, "CREATE (:P {id: 8})");
    store.sync_pending().expect("the commit is durable in the log");
    // Killed: nothing sealed, spilled or checkpointed since.
}

/// A server over the paged directory `dir`, governed through the test's
/// reader, its maintenance tick short, authentication off and the harness's
/// TLS; its store opened by the caller.
fn paged_config(dir: &std::path::Path, cache: Arc<engram_store::paged::BlockCache>) -> engram_server::ServerConfig {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        let mut first = engram_server::ServerConfig::default();
        engram_server::govern_memory_reading(&mut first, Some(CEILING_MB * MIB), read);
        assert!(!first.memory_ceiling_unenforced && !first.memory_ceiling_off, "the ceiling is governed");
    });
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    engram_server::ServerConfig {
        security: Some(Arc::new(sec)),
        workers: 1,
        paged_dir: Some(dir.to_path_buf()),
        paged_spill_cache: Some(cache),
        maintenance_tick: Duration::from_millis(200),
        memory_ceiling_off: false,
        memory_ceiling_unenforced: false,
        ..engram_server::ServerConfig::default()
    }
}

/// The server's log lines, as a sink takes them.
#[derive(Default)]
struct Lines(Mutex<Vec<String>>);

impl engram_observe::log::LogSink for Lines {
    fn log(&self, _level: engram_observe::log::Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

/// Puts the sink the test replaced back, however the test ends.
struct SinkGuard(Option<Option<Arc<dyn engram_observe::log::LogSink>>>);

impl Drop for SinkGuard {
    fn drop(&mut self) {
        if let Some(was) = self.0.take() {
            engram_observe::log::set_sink(was);
        }
    }
}

/// A start of `store` with `cfg`, and what its boot counted.
fn started(
    store: Store,
    cfg: engram_server::ServerConfig,
) -> (std::collections::BTreeMap<String, u64>, engram_server::host::Host) {
    use engram_server::host::{Host, HostOptions};
    // The boot runs on this thread, so what it counts is counted here.
    let (started, boot) =
        engram_observe::with_trace(|| Host::start(move || (store, Realm(1), Namespace(1)), cfg, HostOptions::default()));
    (boot.counters().clone(), started.unwrap_or_else(|e| panic!("the start refused to serve: {e}")))
}

/// Wait up to `secs` seconds for `done`.
fn within(secs: u64, done: impl Fn() -> bool) -> bool {
    let began = std::time::Instant::now();
    while !done() {
        if began.elapsed() > Duration::from_secs(secs) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    true
}

/// The line the maintenance thread writes when it writes a start's file again.
const REWRITTEN: &str = "derived bases persisted again for the sealed set the start stood on";

/// A START'S SIDECAR OWED UNDER THE PRESSURE ITS WARM MET IS WRITTEN AGAIN
/// ONCE THE PRESSURE IS OVER, WITH THE BASES BUILT SINCE, ONCE. The start
/// adopts the file by the segment files its open found and seals what it
/// replayed; its warm runs past the reclaim line, builds no adjacency table,
/// and the start owes its file, and a rewrite after it. Memory back under
/// the line, the reclaim comes to rest, the maintenance thread writes the
/// file, and calm, idle ticks pass with nothing published past it; then a
/// reader's hop builds the table, and the maintenance thread writes the file
/// again, once, its debt cleared.
/// A start of the directory as a kill leaves it adopts the table. The debt
/// was dropped at the first calm tick that found nothing published past the
/// file, and the table waited for the settled tick, which writes a sealed
/// set's growth once within its interval, the start's file naming the set
/// already: the start after a kill adopted none.
#[test]
fn a_starts_sidecar_written_under_pressure_is_written_again_with_what_was_built_once_the_pressure_is_over() {
    let dir = scratch("owed");
    let paged = dir.join("paged");
    std::fs::create_dir_all(&paged).expect("the paged directory");
    an_unclean_stop_after_a_sidecar(&paged);
    let lines = Arc::new(Lines::default());
    let sink = SinkGuard(Some(engram_observe::log::set_sink(Some(
        Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>
    ))));
    let said = || lines.0.lock().unwrap_or_else(|e| e.into_inner()).clone();

    let killed = dir.join("killed");
    let (rewritten, rewrites, owed_at_start) = {
        let (store, cache) =
            Store::open_paged_dir_with_wal(&paged, 8 << 20, &paged.join("engram.wal")).expect("reopen");
        assert!(store.records_replayed_at_open() > 0, "the premise: the start replays the commit");
        let cfg = paged_config(&paged, cache);
        // Past the reclaim line through the warm, as the governor samples it:
        // no adjacency table is built, and the reclaim is at work, as its
        // wakes say it to every build.
        BASE.store(CEILING_MB * MIB * 85 / 100, Relaxed);
        assert!(
            within(10, || engram_graph::interp::MEMORY_RSS_MB.load(Relaxed) >= CEILING_MB * 85 / 100),
            "the premise: the governor sampled the process past the reclaim line"
        );
        engram_graph::build_budget::RECLAIM_ACTIVE.store(true, Relaxed);
        let steps = engram_server::counters::MEMORY_RECLAIM_STEPS.load(Relaxed);
        let (_, host) = started(store, cfg);
        let owed_at_start = said().iter().any(|l| {
            l.contains("derived bases owed for the sealed set this start stands on")
                && l.contains("and again once a base is published past them")
        });
        // A step taken past the line: the reclaim is at work, as its wakes say
        // for five seconds after its last step.
        assert!(
            within(10, || engram_server::counters::MEMORY_RECLAIM_STEPS.load(Relaxed) > steps),
            "the premise: the server's reclaim took no step past the reclaim line"
        );
        // Back under the reclaim line, the reclaim comes to rest five seconds
        // after its last step, and calm, idle ticks pass with nothing
        // published past the start's file: the debt is held, not dropped.
        BASE.store(CEILING_MB * MIB * 78 / 100, Relaxed);
        assert!(
            within(10, || engram_graph::interp::MEMORY_RSS_MB.load(Relaxed) < CEILING_MB * 80 / 100),
            "the premise: the governor sampled the process back under the reclaim line"
        );
        assert!(
            within(15, || !engram_graph::build_budget::RECLAIM_ACTIVE.load(Relaxed)),
            "the premise: the reclaim came to rest"
        );
        let asks = engram_server::counters::DERIVED_SIDECAR_ASKS.load(Relaxed);
        assert!(
            within(10, || engram_server::counters::DERIVED_SIDECAR_ASKS.load(Relaxed) >= asks + 3),
            "the premise: calm, idle ticks passed"
        );
        // A reader's hop builds the table the warm did not.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = host.serve(listener).expect("serve");
        let mut c = engram_test_tls::connect(addr).expect("connect");
        // A table is built for hops once its type has been probed a thousand
        // times (`DEGREE_TABLE_AFTER`): the reader hops until it is.
        let g = host.graphs().into_iter().find(|g| g.coordinate() == (Realm(1), Namespace(1))).expect("the graph");
        let mut hops = 0;
        while g.memory_report().adjacency_tables == 0 && hops < 1_000 {
            let hop = c.query("MATCH (a:P)-[:R]->(b:P) RETURN count(b) AS n").expect("the reader's hop");
            assert_eq!(hop, vec![engram_cypher::Value::List(vec![engram_cypher::Value::Int(8)].into())], "the hop");
            hops += 1;
        }
        assert!(g.memory_report().adjacency_tables > 0, "the premise: {hops} hops built no adjacency table");
        drop((g, c));
        let rewritten = within(20, || said().iter().any(|l| l.contains(REWRITTEN)));
        // A few more ticks: a debt cleared writes no more.
        std::thread::sleep(Duration::from_secs(2));
        let rewrites = said().iter().filter(|l| l.contains(REWRITTEN)).count();
        copy_dir(&paged, &killed);
        handle.shutdown(Duration::from_secs(5));
        let _ = host.shutdown(Duration::from_secs(5));
        BASE.store(0, Relaxed);
        (rewritten, rewrites, owed_at_start)
    };

    let (store, cache) =
        Store::open_paged_dir_with_wal(&killed, 8 << 20, &killed.join("engram.wal")).expect("reopen the copy");
    let (counters, host) = started(store, paged_config(&killed, cache));
    let _ = host.shutdown(Duration::from_secs(5));
    drop(sink);
    let _ = std::fs::remove_dir_all(&dir);
    let all = said().join("\n");
    assert!(owed_at_start, "the premise: the start owed its file under pressure, and a rewrite after it:\n{all}");
    assert!(rewritten, "the start's file was not written again once the pressure was over:\n{all}");
    assert_eq!(rewrites, 1, "the start's file was written again {rewrites} times: its debt was not cleared");
    assert!(
        counters.get("graph.adjacency tables adopted from disk").copied().unwrap_or(0) > 0,
        "a start of the directory as a kill left it adopted no adjacency table, the one a reader built once the \
         pressure was over: {counters:?}"
    );
}
