#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A checkpoint over half the memory ceiling repairs the adjacency tables its
//! readers left behind their epoch before it persists them, and the next
//! start keeps both directions with no walk (ledger L-2523).
//!
//! Relationships written and only the out direction read since leave the in
//! direction's tables behind their epoch. The checkpoint, where it skips the
//! refresh and the warm for want of headroom, brings them current from their
//! change logs (`Graph::repair_derived_for_stop`), says so on its line, and
//! persists every table; the start adopts them all, and its warm walks
//! neither direction and says so on its line.
//!
//! The process's memory is read through the governor's seam, a figure the
//! test sets over half the ceiling and under its reclaim line once the first
//! start's warm has built the tables. The settled tick is an hour away and
//! no count of writes asks for a refresh, so nothing but the readers and the
//! checkpoint touches a table. The server is configured as a deployment is:
//! TLS, a ceiling governed, no development profile. The governor is the
//! process's: this file holds one test.

use std::net::TcpListener;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_cypher::Value;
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
/// What the process holds at the checkpoint: over half the ceiling, under
/// its reclaim line with the block cache counted at its cap.
const HELD_MB: u64 = 36;

/// The process's memory as the governor's reader reads it.
static HELD: AtomicU64 = AtomicU64::new(0);

fn read() -> Option<usize> {
    usize::try_from(HELD.load(Relaxed)).ok()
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

/// A server over the paged directory `dir` and its block cache `cache`,
/// governed through the test's reader, authentication off and the harness's
/// TLS, warming at its start, its settled tick an hour away and no refresh
/// asked by a count of writes.
fn config(dir: &std::path::Path, cache: Arc<engram_store::paged::BlockCache>) -> ServerConfig {
    static GOVERNED: std::sync::Once = std::sync::Once::new();
    GOVERNED.call_once(|| {
        let mut first = ServerConfig::default();
        engram_server::govern_memory_reading(&mut first, Some(CEILING_MB * MIB), read);
        assert!(!first.memory_ceiling_unenforced && !first.memory_ceiling_off, "the ceiling is governed");
    });
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    ServerConfig {
        security: Some(Arc::new(sec)),
        workers: 2,
        maintenance_tick: Duration::from_secs(3600),
        refresh_after_writes: 0,
        paged_dir: Some(dir.to_path_buf()),
        paged_spill_cache: Some(cache),
        warm_caches: true,
        memory_ceiling_off: false,
        memory_ceiling_unenforced: false,
        ..ServerConfig::default()
    }
}

/// A start of `store` with `cfg`, and what its boot counted.
fn started(store: Store, cfg: ServerConfig) -> (std::collections::BTreeMap<String, u64>, Host) {
    // The boot runs on this thread, so what it counts is counted here.
    let (host, boot) = engram_observe::with_trace(|| {
        Host::start(
            move || (store, Realm(1), Namespace(1)),
            cfg,
            HostOptions {
                stop_poll: Duration::from_millis(25),
                ..HostOptions::default()
            },
        )
    });
    (boot.counters().clone(), host.unwrap_or_else(|e| panic!("the start refused to serve: {e}")))
}

/// The served graph of `host`.
/// `f` under the served graph's maintenance view: the store refuses a read
/// with no key view once its boot has completed, and the test reads the
/// graph directly beside the server.
fn viewed<R>(f: impl FnOnce() -> R) -> R {
    engram_store::with_key_view(engram_store::MaintenanceView::graph(Realm(1), Namespace(1)), f)
}

fn graph(host: &Host) -> Arc<Graph> {
    host.graphs()
        .into_iter()
        .find(|g| g.coordinate() == (Realm(1), Namespace(1)))
        .expect("the served graph")
}

/// One integer a row, as a reply holds them.
fn ints(ks: &[i64]) -> Vec<Value> {
    ks.iter().map(|&k| Value::List(vec![Value::Int(k)].into())).collect()
}

/// The `:Pallet`s that hold `:Item` 2, read from the in direction.
const HOLDERS_OF_TWO: &str = "MATCH (i:Item {k: 2})<-[:HOLDS]-(p:Pallet) RETURN p.k ORDER BY p.k";

/// The `:Item`s `:Pallet` 1 holds, read from the out direction alone: the
/// start anchored, the far end bound by nothing, so no plan reads the in
/// direction.
const HELD_BY_ONE: &str = "MATCH (p:Pallet {k: 1})-[:HOLDS]->(i) RETURN i.k ORDER BY i.k LIMIT 10";

/// Every node `:Pallet` 1 reaches, read from the out direction alone.
const REACHED_BY_ONE: &str = "MATCH (p:Pallet {k: 1})-->(i) RETURN i.k ORDER BY i.k LIMIT 10";

/// The number a line says before `what`, the last run of digits ahead of it.
fn said_before(line: &str, what: &str) -> Option<u64> {
    let head = &line[..line.find(what)?];
    let digits: String = head.chars().rev().take_while(char::is_ascii_digit).collect();
    digits.chars().rev().collect::<String>().parse().ok()
}

/// THE CASE. A start warms every table: the untyped one and `HOLDS`', each
/// direction. Five `HOLDS` are written from `:Pallet` 1 and only the out
/// direction is read; the in direction's tables are left behind their epoch.
/// Over half the ceiling, `CALL engram.checkpoint()` skips the refresh and
/// the warm, repairs the in direction's tables from their change logs, says
/// what it repaired and that it left nothing behind, and persists every
/// table. The next start adopts them, and its warm keeps both directions
/// with no walk and builds nothing, as its line says; both directions answer
/// the writes.
#[test]
fn a_checkpoint_without_headroom_repairs_the_side_its_readers_left_and_the_restart_walks_neither() {
    let dir = std::env::temp_dir().join(format!("engram-stop-repair-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the paged directory");
    let (store, cache) = Store::open_paged_dir(&dir, 8 << 20).expect("open paged");
    {
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        let src = "UNWIND range(1, 200) AS i CREATE (:Pallet {k: i})-[:HOLDS]->(:Item {k: i})";
        let stmt = engram_cypher::parse_any(src).expect("parse");
        engram_graph::run_stmt(&g, &stmt, Default::default()).unwrap_or_else(|e| panic!("{src}: {e}"));
    }
    store.seal();
    store.spill_sealed_into_reporting(&dir, &cache).expect("spill");
    let lines = Arc::new(Lines::default());
    let sink = SinkGuard(Some(engram_observe::log::set_sink(Some(
        Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>
    ))));
    let said = || lines.0.lock().unwrap_or_else(|e| e.into_inner()).clone();

    // The first start: its warm builds every table, under no memory figure.
    HELD.store(0, Relaxed);
    let (_, host) = started(store.clone(), config(&dir, Arc::clone(&cache)));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = host.serve(listener).expect("serve");
    let g = graph(&host);
    g.set_degree_table_after(0);
    let holds = viewed(|| g.type_tokens_peek(&["HOLDS".to_string()]));
    assert!(matches!(&holds, Some(t) if !t.is_empty()), "the premise: `HOLDS` is minted");
    for tag in [b'O', b'I'] {
        for types in [None, holds.clone()] {
            assert_eq!(
                viewed(|| g.adj_table_current_for_test(tag, &types)),
                Some(true),
                "the premise: the start's warm built the {} table of {types:?}",
                tag as char
            );
        }
    }

    // Five `HOLDS` written, and only the out direction read.
    let mut c = engram_test_tls::connect(addr).expect("connect");
    c.query("MATCH (p:Pallet {k: 1}), (i:Item) WHERE i.k >= 2 AND i.k <= 6 CREATE (p)-[:HOLDS]->(i)")
        .expect("the writes");
    assert_eq!(c.query(HELD_BY_ONE).expect("the out direction's read"), ints(&[1, 2, 3, 4, 5, 6]));
    assert_eq!(c.query(REACHED_BY_ONE).expect("the out direction's read"), ints(&[1, 2, 3, 4, 5, 6]));
    for types in [None, holds.clone()] {
        assert_eq!(
            viewed(|| g.adj_table_current_for_test(b'I', &types)),
            Some(false),
            "the premise: the in direction's table of {types:?} is behind its epoch"
        );
    }

    // Over half the ceiling, as the governor samples it.
    HELD.store(HELD_MB * MIB + MIB / 2, Relaxed);
    within("the governor's sample to read the figure set", Duration::from_secs(10), || {
        engram_graph::interp::MEMORY_RSS_MB.load(Relaxed) == HELD_MB
    });
    assert!(
        !engram_server::derived_drain_has_headroom(HELD_MB, CEILING_MB),
        "the premise: over half the ceiling, the checkpoint's refresh and warm are skipped"
    );
    let mark = said().len();
    c.query("CALL engram.checkpoint() YIELD spilled RETURN spilled").expect("the checkpoint");
    let at_checkpoint = said()[mark..].to_vec();
    for tag in [b'O', b'I'] {
        for types in [None, holds.clone()] {
            assert_eq!(
                viewed(|| g.adj_table_current_for_test(tag, &types)),
                Some(true),
                "the checkpoint left the {} table of {types:?} behind its epoch",
                tag as char
            );
        }
    }

    HELD.store(0, Relaxed);
    drop(c);
    drop(g);
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
    drop((store, cache));

    // The next start, over what the checkpoint left.
    let (store, cache) = Store::open_paged_dir(&dir, 8 << 20).expect("reopen");
    let mark = said().len();
    let kept_before = engram_graph::counters::WARM_ADOPTED_DIRECTIONS.load(Relaxed);
    let (boot, host) = started(store.clone(), config(&dir, Arc::clone(&cache)));
    let kept = engram_graph::counters::WARM_ADOPTED_DIRECTIONS.load(Relaxed) - kept_before;
    let at_start = said()[mark..].to_vec();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = host.serve(listener).expect("serve");
    let mut c = engram_test_tls::connect(addr).expect("connect");
    let out = c.query(HELD_BY_ONE).expect("the out direction's read");
    let into = c.query(HOLDERS_OF_TWO).expect("the in direction's read");
    drop(c);
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
    drop((store, cache));
    drop(sink);
    let _ = std::fs::remove_dir_all(&dir);

    let all = at_checkpoint.join("\n");
    assert!(
        at_checkpoint.iter().any(|l| l.contains("derived refresh and warm SKIPPED")),
        "the checkpoint did not take its branch without headroom:\n{all}"
    );
    let line = at_checkpoint
        .iter()
        .find(|l| l.contains("[engram-server] checkpoint in "))
        .unwrap_or_else(|| panic!("the checkpoint said no line:\n{all}"));
    let repaired = said_before(line, " adjacency table(s) repaired")
        .unwrap_or_else(|| panic!("the checkpoint's line does not say its stop repair: {line}"));
    assert!(line.contains("; stop repair: "), "the checkpoint's line does not say its stop repair: {line}");
    assert!(repaired >= 2, "the in direction's two tables were not repaired: {line}");
    assert!(
        line.contains(
            "left behind: 0 past their log's floor, 0 past the node ceiling, 0 by cost, 0 otherwise, 0 not reached"
        ),
        "the stop repair left a table behind: {line}"
    );
    assert!(!line.contains(", stopped at "), "the stop repair stopped: {line}");
    assert!(line.contains("derived bases persisted=true (0 left out)"), "the checkpoint left a base out: {line}");

    let all = at_start.join("\n");
    let warmed = at_start
        .iter()
        .find(|l| l.contains("[engram-server] warmed in "))
        .unwrap_or_else(|| panic!("the next start said no warm line:\n{all}"));
    assert!(
        warmed.contains("adjacency out 2 kept, 0 repaired, 0 retracted and 0 rebuilt in ")
            && warmed.contains("adjacency in 2 kept, 0 repaired, 0 retracted and 0 rebuilt in "),
        "the next start's warm did not keep both directions' tables as adopted: {warmed}"
    );
    // The two directions' own part of the line: the counts' part says how
    // many labels were walked.
    let directions = warmed
        .find("adjacency out ")
        .and_then(|at| warmed[at..].find(", property columns").map(|to| &warmed[at..at + to]))
        .unwrap_or_else(|| panic!("the warm's line does not hold its directions' part: {warmed}"));
    assert!(!directions.contains("walk"), "the next start's warm walked a direction: {warmed}");
    assert!(warmed.contains(", 0 adjacency table(s) holding "), "the next start's warm built a table: {warmed}");
    assert_eq!(kept, 2, "the next start's warm did not keep both directions: {warmed}");
    assert!(
        boot.get("graph.adjacency tables adopted from disk").copied().unwrap_or(0) >= 4,
        "the next start adopted fewer than the four tables: {boot:?}"
    );
    assert_eq!(out, ints(&[1, 2, 3, 4, 5, 6]), "the out direction answers otherwise after the start");
    assert_eq!(into, ints(&[1, 2]), "the in direction answers otherwise after the start");
}
