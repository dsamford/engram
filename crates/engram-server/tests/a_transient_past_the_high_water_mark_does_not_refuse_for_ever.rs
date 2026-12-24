#![allow(clippy::disallowed_methods)]
//! A transient past the memory ceiling's high-water mark does not leave the
//! server refusing every statement for ever (ledger L-1976).
//!
//! The governor refused new statements at 90% of the ceiling and admitted
//! them again only at 80% or below. Nothing the process held fell — the
//! block cache at its budget, adjacency, memberships, declared indexes never
//! let go of — so on the benchmark machine, at a loaded server's shape, one transient past
//! the high-water mark left an idle server refusing every statement at
//! 19,945 of 21,800 MiB for as long as it ran. Here the same shape is made
//! at small scale: a paged store whose declared range and composite indexes
//! the boot warms, the process's memory read through a seam as a base, a
//! transient, the block cache's resident bytes, less what the engine let go
//! of. The server is configured as production is: TLS, a ceiling governed,
//! no development profile.
//!
//! Every test here drives the one governor the process has (it is started
//! once, and runs for the life of the process) and the statics its reader
//! sums, so they take one lock and run one at a time.

use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_store::Store;
use engram_store::paged::BlockCache;
use engram_test_tls::pki;

const MIB: u64 = 1024 * 1024;
/// The ceiling: 200 MiB. Its low-water mark is 160 MiB, its high-water
/// mark 180 MiB.
const CEILING_MB: u64 = 200;
/// The block cache's budget, and the floor its target is lowered to.
const CACHE_BYTES: usize = 32 << 20;
const CACHE_FLOOR: usize = 8 << 20;
/// Nodes of each of the two labels: an integer index over one holds
/// 1,152,000 bytes (48 an entry, its body in it: ledger L-2392), over the
/// reclaim's 1 MiB small floor.
const ROWS: i64 = 24_000;

/// The process's memory, as the governor's reader sums it: a base the test
/// sets, a transient on top of it, the block cache's resident bytes, less
/// what the engine let go of since the test began.
static BASE: AtomicU64 = AtomicU64::new(0);
static TRANSIENT: AtomicU64 = AtomicU64::new(0);
static RECLAIMED_FROM: AtomicU64 = AtomicU64::new(0);
static CACHE: Mutex<Option<Arc<BlockCache>>> = Mutex::new(None);

/// One test at a time: the governor and its statics are the process's.
static SERIAL: Mutex<()> = Mutex::new(());

/// What the engine let go of under memory pressure, every graph's rung
/// together: the block cache's is in its resident bytes.
fn engine_reclaimed() -> u64 {
    use engram_server::counters as c;
    [
        &c::MEMORY_RECLAIMED_UNDECLARED_INDEX_BYTES,
        &c::MEMORY_RECLAIMED_COLUMN_BYTES,
        &c::MEMORY_RECLAIMED_ADJACENCY_BYTES,
        &c::MEMORY_RECLAIMED_MEMBERSHIP_BYTES,
        &c::MEMORY_RECLAIMED_DECLARED_INDEX_BYTES,
    ]
    .iter()
    .map(|c| c.load(Relaxed))
    .sum()
}

/// The governor's reader.
fn read() -> Option<usize> {
    let cache = CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map_or(0, |c| c.resident_bytes() as u64);
    let held = BASE.load(Relaxed) + TRANSIENT.load(Relaxed) + cache;
    let let_go = engine_reclaimed().saturating_sub(RECLAIMED_FROM.load(Relaxed));
    usize::try_from(held.saturating_sub(let_go)).ok()
}

/// The governor, started once for the process through the boot's own seam,
/// and the configuration it leaves behind for a server it governs.
fn governed(cfg: &mut ServerConfig) {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        let mut first = ServerConfig::default();
        engram_server::govern_memory_reading(&mut first, Some(CEILING_MB * MIB), read);
        assert!(!first.memory_ceiling_unenforced && !first.memory_ceiling_off, "the ceiling is governed");
    });
    cfg.memory_ceiling_off = false;
    cfg.memory_ceiling_unenforced = false;
}

/// What the reader reads now, in bytes.
fn reading() -> u64 {
    read().map_or(0, |b| b as u64)
}

/// Set the base so the reader reads `pct` percent of the ceiling now.
fn settle_at(pct: u64) {
    TRANSIENT.store(0, Relaxed);
    let want = CEILING_MB * MIB * pct / 100;
    let others = reading().saturating_sub(BASE.load(Relaxed));
    BASE.store(want.saturating_sub(others), Relaxed);
}

/// A paged server over a store of two labels with declared range and
/// composite indexes, which its boot warms, governed by the ceiling.
struct Served {
    host: Host,
    handle: ServerHandle,
    addr: SocketAddr,
    dir: PathBuf,
    /// The store it serves, every tenant's.
    store: Store,
}

impl Served {
    /// A server over a fresh paged directory of `:A` and `:B` nodes with
    /// declared range and composite indexes.
    fn start(tag: &str) -> Served {
        Served::start_declaring(tag, true)
    }

    /// [`Served::start`], declaring the composite indexes only when
    /// `composites` says so.
    fn start_declaring(tag: &str, composites: bool) -> Served {
        Served::start_with(tag, composites, CACHE_BYTES, true)
    }

    /// [`Served::start_declaring`], the block cache's budget `cache_bytes`,
    /// and the boot's warm left to the test when `warm` is false.
    fn start_with(tag: &str, composites: bool, cache_bytes: usize, warm: bool) -> Served {
        let dir = fresh_dir(tag);
        let (store, cache) = Store::open_paged_dir(&dir, cache_bytes).expect("open paged");
        populate(&engram_graph::Graph::new(store.clone(), Realm(1), Namespace(1)), composites);
        store.seal();
        store.spill_sealed_into_reporting(&dir, &cache).expect("spill");
        Served::boot_warming(dir, store, cache, warm)
    }
}

/// A fresh paged directory for `tag`'s server.
fn fresh_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("engram-transient-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the paged directory");
    dir
}

/// Write into `g` the `:A` and `:B` nodes every server here serves, with
/// declared range indexes over `k`, and declared composites when
/// `composites` says so.
fn populate(g: &engram_graph::Graph, composites: bool) {
    let mut stmts = vec![
        format!(
            "UNWIND range(1, {ROWS}) AS i CREATE (:A {{k: i, name: 'a-' + toString(i % 500), kind: 'k' + \
             toString(i % 7)}})-[:R]->(:B {{k: i, name: 'b-' + toString(i % 500), kind: 'k' + toString(i % 3)}})"
        ),
        "CREATE INDEX a_k FOR (n:A) ON (n.k)".to_string(),
        "CREATE INDEX b_k FOR (n:B) ON (n.k)".to_string(),
    ];
    if composites {
        stmts.push("CREATE INDEX a_name_kind FOR (n:A) ON (n.name, n.kind)".to_string());
        stmts.push("CREATE INDEX b_name_kind FOR (n:B) ON (n.name, n.kind)".to_string());
    }
    for src in stmts {
        let stmt = engram_cypher::parse_any(&src).expect("parse");
        engram_graph::run_stmt(g, &stmt, Default::default()).unwrap_or_else(|e| panic!("{src}: {e}"));
    }
}

impl Served {
    /// A server over the paged directory `dir` as it stands — a restart:
    /// the store opened again, so it loads the sidecars a server wrote there.
    fn restart(dir: PathBuf) -> Served {
        let (store, cache) = Store::open_paged_dir(&dir, CACHE_BYTES).expect("open paged again");
        Served::boot(dir, store, cache)
    }

    /// Boot a governed server over `store`, `dir`'s, with `cache` its block
    /// cache, whose floor is lowered to this test's.
    fn boot(dir: PathBuf, store: Store, cache: Arc<BlockCache>) -> Served {
        Served::boot_warming(dir, store, cache, true)
    }

    /// [`Served::boot`], the boot's warm left to the test when `warm` is
    /// false.
    fn boot_warming(dir: PathBuf, store: Store, cache: Arc<BlockCache>, warm: bool) -> Served {
        cache.set_floor_bytes_for_test(CACHE_FLOOR);
        *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&cache));
        let mut cfg = ServerConfig {
            security: Some(Arc::new(
                SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses"),
            )),
            workers: 2,
            maintenance_tick: Duration::from_millis(250),
            paged_dir: Some(dir.clone()),
            paged_spill_cache: Some(cache),
            warm_caches: warm,
            ..ServerConfig::default()
        };
        governed(&mut cfg);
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
        Served {
            host,
            handle,
            addr,
            dir,
            store,
        }
    }

    fn stop(self) {
        let dir = self.stop_keeping_the_directory();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Stop the server and let go of its store, keeping its directory for a
    /// restart.
    fn stop_keeping_the_directory(self) -> PathBuf {
        self.handle.shutdown(Duration::from_secs(10));
        let _ = self.host.shutdown(Duration::from_secs(10));
        *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.dir
    }

    /// The graph the server serves at realm 1, namespace 1.
    fn graph(&self) -> Arc<engram_graph::Graph> {
        self.host
            .graphs()
            .into_iter()
            .find(|g| g.coordinate() == (Realm(1), Namespace(1)))
            .expect("the served graph")
    }
}

/// The statements whose answers must not move: a declared range index's
/// seek, a declared composite's, a hop, and a count over a label.
const ASKED: [&str; 4] = [
    "MATCH (n:A {k: 777}) RETURN n.name",
    "MATCH (n:B {name: 'b-31', kind: 'k1'}) RETURN count(n)",
    "MATCH (a:A)-[:R]->(b:B) WHERE a.k < 20 RETURN count(b)",
    "MATCH (n:B) WHERE n.k % 97 = 0 RETURN count(n)",
];

/// Every statement's rows, or the first refusal.
fn answers(c: &mut engram_test_tls::Client) -> Result<Vec<Vec<engram_cypher::Value>>, String> {
    ASKED.iter().map(|q| c.query(q).map_err(|e| e.to_string())).collect()
}

/// Back to an open governor between tests: nothing past the low-water mark,
/// and the build budget's process-wide flags lowered (ledger L-2091). A
/// server's memory reclaim sets `BUILD_STOP` and `RECLAIM_ACTIVE` at each of
/// its wakes, and a test that stops its server under pressure leaves them
/// as its reclaim last set them, with no reclaim running to lower them: the
/// next test's fixture, building its declared indexes in this process before
/// its server starts, was told to stop for "the server is short of memory",
/// persisted none, and failed for a reason no step of its own had — in
/// whichever order the tests ran.
fn calm() {
    BASE.store(0, Relaxed);
    TRANSIENT.store(0, Relaxed);
    engram_graph::build_budget::BUILD_STOP.store(false, Relaxed);
    engram_graph::build_budget::RECLAIM_ACTIVE.store(false, Relaxed);
    let deadline = Instant::now() + Duration::from_secs(10);
    while engram_graph::interp::MEMORY_CEILING_REACHED.load(Relaxed) || engram_graph::interp::MEMORY_NARROWED.load(Relaxed)
    {
        assert!(Instant::now() < deadline, "the governor did not open with nothing held");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// THE POD'S CASE, SMALL. An idle server settled at 85% of its ceiling; a
/// transient takes it past the high-water mark for half a second, and a
/// statement is refused. Under the two-mark rule the server then refused
/// every statement for as long as it ran: nothing it held fell, and 85% is
/// above the mark it admits again at. Now it admits again within five
/// seconds of the transient, by memory reclaimed under the low-water mark or
/// by narrowed admission, and every answer is the one it gave before.
#[test]
fn an_idle_server_left_between_the_marks_by_a_transient_admits_again_within_five_seconds() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    calm();
    let served = Served::start("between");
    let mut c = engram_test_tls::connect(served.addr).expect("connect");
    let before = answers(&mut c).expect("the answers before any pressure");
    RECLAIMED_FROM.store(engine_reclaimed(), Relaxed);
    settle_at(85);
    std::thread::sleep(Duration::from_millis(300));
    // The transient: past the high-water mark, wherever the reclaim has
    // brought the base since.
    TRANSIENT.store((CEILING_MB * MIB * 96 / 100).saturating_sub(reading()), Relaxed);
    let began = Instant::now();
    let refused = loop {
        match answers(&mut c) {
            Err(e) => break e,
            Ok(_) if began.elapsed() < Duration::from_millis(450) => std::thread::sleep(Duration::from_millis(20)),
            Ok(_) => panic!("no statement was refused while memory was past the high-water mark"),
        }
    };
    assert!(
        refused.contains("Neo.TransientError.General.MemoryPoolOutOfMemoryError"),
        "the transient's refusal is the memory ceiling's: {refused}"
    );
    std::thread::sleep(Duration::from_millis(500).saturating_sub(began.elapsed()));
    TRANSIENT.store(0, Relaxed);
    let ended = Instant::now();
    let after = loop {
        match answers(&mut c) {
            Ok(rows) => break rows,
            Err(_) if ended.elapsed() < Duration::from_secs(10) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => panic!(
                "still refused 10 s after the transient, at {} MiB of {CEILING_MB} MiB: {e}",
                reading() / MIB
            ),
        }
    };
    let took = ended.elapsed();
    assert!(took <= Duration::from_secs(5), "admitted again only {took:?} after the transient ended");
    assert_eq!(after, before, "an answer moved under the memory reclaim");
    drop(c);
    calm();
    served.stop();
}

/// The statements over the range-indexed properties alone, for a store that
/// declares no composite.
const ASKED_RANGE: [&str; 3] = [
    "MATCH (n:A {k: 777}) RETURN n.name",
    "MATCH (n:B) WHERE n.k > 19990 RETURN n.k ORDER BY n.k",
    "MATCH (a:A)-[:R]->(b:B) WHERE a.k < 20 RETURN count(b)",
];

/// [`answers`] for [`ASKED_RANGE`].
fn range_answers(c: &mut engram_test_tls::Client) -> Result<Vec<Vec<engram_cypher::Value>>, String> {
    ASKED_RANGE.iter().map(|q| c.query(q).map_err(|e| e.to_string())).collect()
}

/// THE SHAPE: A SERVER THAT ADOPTED ITS DECLARED INDEXES AND WRITES
/// NOTHING. The first boot persists each declared index's sidecar on its
/// idle settled tick; the second, over the same directory, adopts them and
/// commits nothing. Each slot then shares its index with the copy the store
/// loaded, so the reclaim counted no declared index under any rung, and a
/// server held past its low-water mark with nothing else to take let go of
/// none of them: it said nothing was left and stayed narrowed. Now the last
/// rung lets go of them with the store's copies, the memory they held
/// falls, every answer is the same, and once the pressure has gone they are
/// rebuilt.
#[test]
fn a_restarted_server_that_writes_nothing_lets_go_of_the_declared_indexes_it_adopted() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    calm();
    // The answers asked before the pressure seek both indexes, and a
    // structure a statement sought in the last thirty seconds is kept while
    // anything else is left (ledger L-2055): the let-go this test asks for is
    // of indexes nothing seeks, so the window is closed for it.
    let _cold = NothingHot::now();
    let first = Served::start_declaring("adopted", false);
    let began = Instant::now();
    while engram_store::scoped_index_sidecars(&first.dir, Realm(1), Namespace(1)).len() < 2 {
        assert!(began.elapsed() < Duration::from_secs(60), "the first boot persisted no declared index in 60 s");
        std::thread::sleep(Duration::from_millis(100));
    }
    let served = Served::restart(first.stop_keeping_the_directory());
    let g = served.graph();
    let held = g.memory_report();
    assert_eq!(held.range_indexes, 2, "the premise: both declared indexes are held: {held:?}");
    let r = g.reclaimable();
    let mut c = engram_test_tls::connect(served.addr).expect("connect");
    let before = range_answers(&mut c).expect("the answers before any pressure");
    let (let_go, restored) = (
        engram_graph::counters::DECLARED_INDEXES_LET_GO_UNDER_PRESSURE.load(Relaxed),
        engram_graph::counters::DECLARED_INDEXES_RESTORED.load(Relaxed),
    );
    RECLAIMED_FROM.store(engine_reclaimed(), Relaxed);
    settle_at(99);
    let pressed = Instant::now();
    while engram_graph::counters::DECLARED_INDEXES_LET_GO_UNDER_PRESSURE.load(Relaxed) < let_go + 2 {
        if pressed.elapsed() > Duration::from_secs(10) {
            panic!(
                "10 s past the low-water mark with nothing else to take, {} of the 2 adopted declared indexes let go \
                 of; the graph counted {r:?} before the pressure, and holds {:?}",
                engram_graph::counters::DECLARED_INDEXES_LET_GO_UNDER_PRESSURE.load(Relaxed) - let_go,
                g.memory_report()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let after = g.memory_report();
    assert!(
        after.range_index_bytes < held.range_index_bytes && after.range_indexes == 0,
        "the adopted declared indexes are let go of and still held: {held:?} then {after:?}"
    );
    // Admitted again, narrowed, the seeks scanning: the same answers.
    let answered = loop {
        match range_answers(&mut c) {
            Ok(rows) => break rows,
            Err(_) if pressed.elapsed() < Duration::from_secs(15) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => panic!("no statement admitted 15 s into the pressure: {e}"),
        }
    };
    assert_eq!(answered, before, "an answer moved once the adopted declared indexes were let go of");
    // The pressure gone: they are rebuilt, and answer alike.
    settle_at(50);
    let gone = Instant::now();
    while engram_graph::counters::DECLARED_INDEXES_RESTORED.load(Relaxed) < restored + 2 {
        assert!(gone.elapsed() < Duration::from_secs(30), "30 s under the restore line, and not both rebuilt");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(g.memory_report().range_indexes, 2, "the declared indexes let go of are held again");
    assert_eq!(range_answers(&mut c).expect("answers once rebuilt"), before, "an answer moved once rebuilt");
    drop(c);
    drop(g);
    calm();
    served.stop();
}

/// No structure counts as sought recently while it is held: the reclaim's
/// window of thirty seconds closed, put back when dropped.
struct NothingHot(u32);

impl NothingHot {
    fn now() -> NothingHot {
        NothingHot(engram_graph::RECLAIM_HOT_EPOCHS.swap(0, Relaxed))
    }
}

impl Drop for NothingHot {
    fn drop(&mut self) {
        engram_graph::RECLAIM_HOT_EPOCHS.store(self.0, Relaxed);
    }
}

/// Every line the log is handed while it is installed.
struct Lines(Mutex<Vec<String>>);

impl engram_observe::log::LogSink for Lines {
    fn log(&self, _level: engram_observe::log::Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

/// The memory reclaim's restore of the block cache, hastened for the test
/// whose claim is where the restore ends, and its real pace put back when
/// dropped (ledger L-2077): a quiet of 30 wakes (three seconds) after the
/// last reclaim step, then a 16th of the budget a second. The unit tests of
/// the real pace (`memory_reclaim`'s own) keep it.
struct RestorePace;

impl RestorePace {
    fn hastened() -> RestorePace {
        engram_graph::interp::set_restore_pace_for_test(30, 16);
        RestorePace
    }
}

impl Drop for RestorePace {
    fn drop(&mut self) {
        engram_graph::interp::set_restore_pace_for_test(0, 0);
    }
}

/// NOTHING LEFT TO RECLAIM, AND STILL ANSWERING. Memory so far past the
/// high-water mark that the reclaim lets go of everything the engine holds
/// for speed, declared indexes too, and memory still does not come down:
/// refusing would refuse for ever. Within five seconds the governor narrows
/// admission and says so, and the statements answer as before, the declared
/// indexes' seeks scanning. Once memory falls under the restore line the
/// declared indexes let go of are rebuilt and the block cache's target
/// returns to its budget.
#[test]
fn with_nothing_left_to_reclaim_the_server_narrows_and_still_answers() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let _pace = RestorePace::hastened();
    let lines = Arc::new(Lines(Mutex::new(Vec::new())));
    let was = engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>));
    calm();
    let served = Served::start("exhausted");
    let mut c = engram_test_tls::connect(served.addr).expect("connect");
    let before = answers(&mut c).expect("the answers before any pressure");
    RECLAIMED_FROM.store(engine_reclaimed(), Relaxed);
    let (narrowed, let_go, restored) = (
        engram_graph::interp::MEMORY_NARROWED_ENTRIES.load(Relaxed),
        engram_graph::counters::DECLARED_INDEXES_LET_GO_UNDER_PRESSURE.load(Relaxed),
        engram_graph::counters::DECLARED_INDEXES_RESTORED.load(Relaxed),
    );
    settle_at(99);
    let pressed = Instant::now();
    let mut answered = None;
    while pressed.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(100));
        if engram_graph::interp::MEMORY_NARROWED.load(Relaxed) {
            if let Ok(rows) = answers(&mut c) {
                answered = Some((rows, pressed.elapsed()));
                break;
            }
        }
    }
    let Some((rows, took)) = answered else {
        engram_observe::log::set_sink(was);
        panic!(
            "no statement admitted 10 s into memory nothing reclaimed brings down, at {} MiB of {CEILING_MB} MiB",
            reading() / MIB
        );
    };
    assert!(took <= Duration::from_secs(5), "admission narrowed only {took:?} after the pressure began");
    assert_eq!(rows, before, "an answer moved once everything held for speed was let go of");
    assert!(
        engram_graph::counters::DECLARED_INDEXES_LET_GO_UNDER_PRESSURE.load(Relaxed) > let_go,
        "the reclaim never reached the declared indexes"
    );
    assert!(engram_graph::interp::MEMORY_NARROWED_ENTRIES.load(Relaxed) > narrowed, "the narrowing is counted");
    // The pressure gone: the declared indexes let go of are rebuilt, and the
    // block cache's target returns to its budget — after a quiet, then a step
    // a second (ledger L-2055): here three seconds and a 16th of the budget
    // (`RestorePace`), so from its floor of a quarter in about fifteen
    // seconds, where the real thirty seconds and 64th took the file to two
    // minutes. The patience below is the real pace's.
    settle_at(50);
    let gone = Instant::now();
    let cache = CACHE.lock().unwrap_or_else(|e| e.into_inner()).clone().expect("the cache");
    while engram_graph::counters::DECLARED_INDEXES_RESTORED.load(Relaxed) == restored
        || cache.target_bytes() < cache.budget_bytes()
    {
        let rebuilt = engram_graph::counters::DECLARED_INDEXES_RESTORED.load(Relaxed) > restored;
        if gone.elapsed() > Duration::from_secs(if rebuilt { 120 } else { 30 }) {
            engram_observe::log::set_sink(was);
            panic!(
                "{:?} under the restore line and {} declared index(es) rebuilt, the cache's target {} of {} bytes",
                gone.elapsed(),
                engram_graph::counters::DECLARED_INDEXES_RESTORED.load(Relaxed) - restored,
                cache.target_bytes(),
                cache.budget_bytes()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(answers(&mut c).expect("answers once restored"), before, "an answer moved once restored");
    engram_observe::log::set_sink(was);
    let said = std::mem::take(&mut *lines.0.lock().unwrap_or_else(|e| e.into_inner()));
    assert!(
        said.iter().any(|l| l.contains("admitting one statement per tenant at a time")),
        "the narrowing is not said in the log:\n{}",
        said.join("\n")
    );
    assert!(
        said.iter().any(|l| l.contains("memory reclaim step #")),
        "no reclaim step is said in the log:\n{}",
        said.join("\n")
    );
    drop(c);
    calm();
    served.stop();
}

/// THE FIXTURE BUILDS ITS DECLARED INDEXES AFTER A SERVER STOPPED UNDER
/// PRESSURE (ledger L-2091). The build budget's process-wide flags are left
/// as the stopped server's reclaim last set them — builds told to stop, the
/// reclaim at work — and a fixture building its declared indexes in this
/// process before its own server starts was stopped for "the server is
/// short of memory" and persisted none: the files' tests failed by the order
/// they ran in. Each test's calm lowers them, and the fixture's indexes are
/// built and persisted.
#[test]
fn a_fixture_after_a_server_stopped_under_pressure_builds_its_declared_indexes() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    // As a server stopped under pressure leaves them.
    engram_graph::build_budget::BUILD_STOP.store(true, Relaxed);
    engram_graph::build_budget::RECLAIM_ACTIVE.store(true, Relaxed);
    calm();
    let dir = fresh_dir("after-pressure");
    let (store, cache) = Store::open_paged_dir(&dir, CACHE_BYTES).expect("open paged");
    populate(&engram_graph::Graph::new(store.clone(), Realm(1), Namespace(1)), false);
    store.seal();
    store.spill_sealed_into_reporting(&dir, &cache).expect("spill");
    let g = engram_graph::Graph::new(store.clone(), Realm(1), Namespace(1));
    let _ = g.warm();
    g.persist_indexes_behind(&dir).expect("persist the declared indexes");
    let persisted = engram_store::scoped_index_sidecars(&dir, Realm(1), Namespace(1)).len();
    drop((g, store, cache));
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(persisted, 2, "the fixture: realm 1's two declared indexes are persisted");
}

/// A SERVER STOPPED UNDER PRESSURE LEAVES NO BUILD TOLD TO STOP (the review
/// of L-2091). Its memory reclaim sets the build budget's process-wide flags
/// at each of its wakes — builds told to stop, the reclaim at work, the
/// background work that builds held — and its thread ended with them as its
/// last wake left them: every build in the process after it was told the
/// server was short of memory, and only the tests' own calm lowered them. A
/// server stopped at 99% of its ceiling leaves them lowered once its reclaim
/// has ended, with nothing but the memory reading calmed.
#[test]
fn a_server_stopped_under_pressure_leaves_no_build_told_to_stop() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    calm();
    let served = Served::start("stopped-pressed");
    RECLAIMED_FROM.store(engine_reclaimed(), Relaxed);
    settle_at(99);
    let pressed = Instant::now();
    // At work: a step taken, memory not back under the restore line. (The
    // builds' stop is raised only while memory rises past 95%, and the step
    // brings it down.)
    while !engram_graph::build_budget::RECLAIM_ACTIVE.load(Relaxed) {
        if pressed.elapsed() > Duration::from_secs(10) {
            calm();
            panic!("the premise: 10 s at 99% of the ceiling, and the reclaim is not at work");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    served.stop();
    // The memory reading calmed alone: the flags are the stopped reclaim's.
    BASE.store(0, Relaxed);
    TRANSIENT.store(0, Relaxed);
    let stopped = Instant::now();
    let left = loop {
        let left = (
            engram_graph::build_budget::BUILD_STOP.load(Relaxed),
            engram_graph::build_budget::RECLAIM_ACTIVE.load(Relaxed),
        );
        if left == (false, false) || stopped.elapsed() > Duration::from_secs(5) {
            break left;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    calm();
    assert_eq!(
        left,
        (false, false),
        "5 s after a server stopped under pressure, (builds told to stop, the reclaim at work) are as its reclaim's \
         last wake left them"
    );
}

/// THE INDEX COPIES OF A TENANT WHOSE GRAPH IS NOT OPEN. A paged store loads
/// every tenant's declared-index sidecars when it opens, whether or not a
/// session ever opens that tenant's graph. The reclaim counted, and let go
/// of, the copies no slot holds only for the graphs the server held open,
/// so those of a tenant not opened since the boot, or of one whose graph
/// the server let go of past its cap of graphs held, served no seek and
/// fell under no rung: at thousands of tenants (owner item 48), most of
/// what the engine held for speed alone, while the reclaim said nothing was
/// left to give back. Here the store holds two tenants' sidecars and the
/// server opens one: past the low-water mark, the other's copies are let go
/// of at the undeclared rung and counted there, and its files stay for the
/// next open.
#[test]
fn the_index_copies_the_store_loaded_for_a_tenant_whose_graph_is_not_open_are_given_back_under_pressure() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    calm();
    let unopened = (Realm(2), Namespace(1));
    let dir = fresh_dir("unopened");
    {
        let (store, cache) = Store::open_paged_dir(&dir, CACHE_BYTES).expect("open paged");
        for r in [1, 2] {
            populate(&engram_graph::Graph::new(store.clone(), Realm(r), Namespace(1)), false);
        }
        store.seal();
        store.spill_sealed_into_reporting(&dir, &cache).expect("spill");
        for r in [1, 2] {
            let g = engram_graph::Graph::new(store.clone(), Realm(r), Namespace(1));
            let _ = g.warm();
            g.persist_indexes_behind(&dir).expect("persist the declared indexes");
            assert_eq!(
                engram_store::scoped_index_sidecars(&dir, Realm(r), Namespace(1)).len(),
                2,
                "the fixture: realm {r}'s two declared indexes are persisted"
            );
        }
    }
    let served = Served::restart(dir);
    assert!(
        served.host.graphs().iter().all(|g| g.coordinate() != unopened),
        "the premise: realm 2's graph is not open"
    );
    let copies = served.store.persisted_unheld(unopened.0, unopened.1);
    let bytes: u64 = copies.iter().map(|(_, _, b)| *b).sum();
    assert_eq!(copies.len(), 2, "the premise: the store loaded realm 2's two declared indexes, and nothing holds them");
    let undeclared = engram_server::counters::MEMORY_RECLAIMED_UNDECLARED_INDEX_BYTES.load(Relaxed);
    RECLAIMED_FROM.store(engine_reclaimed(), Relaxed);
    settle_at(99);
    let pressed = Instant::now();
    loop {
        let left = served.store.persisted_unheld(unopened.0, unopened.1);
        if left.is_empty() {
            break;
        }
        if pressed.elapsed() > Duration::from_secs(10) {
            calm();
            panic!(
                "10 s past the low-water mark, the store still holds {} of the index copies it loaded for realm 2, \
                 whose graph is not open ({} of {bytes} bytes): the reclaim reached only the graphs held open",
                left.len(),
                left.iter().map(|(_, _, b)| *b).sum::<u64>()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let counted = engram_server::counters::MEMORY_RECLAIMED_UNDECLARED_INDEX_BYTES.load(Relaxed) - undeclared;
    assert!(
        counted >= bytes,
        "realm 2's copies, {bytes} bytes, are counted with the undeclared indexes: {counted} bytes were"
    );
    assert_eq!(
        engram_store::scoped_index_sidecars(&served.dir, unopened.0, unopened.1).len(),
        2,
        "realm 2's sidecar files stay, for the next open"
    );
    calm();
    served.stop();
}

/// The block cache's budget for a store far smaller than it: more than the
/// ceiling itself.
const LARGE_CACHE_BYTES: usize = 256 << 20;

/// A BLOCK CACHE LARGER THAN ITS STORE. A build counts the room the block
/// cache will take before it reaches its target (ledger L-1975), but a cache
/// fills only with the blocks its store holds: one whose budget is more
/// than the store's every block decoded never fills, and the room past them
/// is memory the process will never hold. Counted, it stayed counted for
/// the life of the process — a 4 GiB container running the default 4 GiB
/// cache over a 1 GB store declined every index and adjacency table at a
/// third of its ceiling, seeks scanning and hops walking, and nothing
/// lowered the cache's target, since memory never reached the mark the
/// reclaim starts at. Here a 256 MiB cache, more than the 200 MiB ceiling,
/// serves a store of a few MiB with the process at 20% of the ceiling: the
/// warm builds both declared indexes, and a hop its adjacency table, with
/// nothing declined.
#[test]
fn a_block_cache_larger_than_its_store_is_not_counted_room_its_store_cannot_fill() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    calm();
    let served = Served::start_with("small-store", false, LARGE_CACHE_BYTES, false);
    let g = served.graph();
    settle_at(20);
    // Two samples: the governor has published the cache's room beside the
    // reading.
    std::thread::sleep(Duration::from_millis(300));
    let room_mb = engram_graph::interp::MEMORY_CACHE_ROOM_MB.load(Relaxed);
    let (declined, adj_declined) = (
        engram_graph::builds_in_flight().declined,
        engram_graph::counters::ADJ_TABLES_DECLINED_UNDER_PRESSURE.load(Relaxed),
    );
    let _ = g.warm();
    let mut c = engram_test_tls::connect(served.addr).expect("connect");
    let answered = range_answers(&mut c);
    let held = g.memory_report();
    let on_disk: u64 = std::fs::read_dir(&served.dir)
        .expect("the paged directory")
        .filter_map(|e| e.ok()?.metadata().ok())
        .map(|m| m.len())
        .sum();
    let said = format!(
        "the process at {} MiB of {CEILING_MB} MiB (the low-water mark {} MiB), the block cache's room counted at \
         {room_mb} MiB of its {} MiB budget, over a store of {} MiB on disk; {} declared index(es) held",
        reading() / MIB,
        CEILING_MB * 80 / 100,
        LARGE_CACHE_BYTES as u64 / MIB,
        on_disk.div_ceil(MIB),
        held.range_indexes
    );
    let (declined_now, adj_declined_now) = (
        engram_graph::builds_in_flight().declined,
        engram_graph::counters::ADJ_TABLES_DECLINED_UNDER_PRESSURE.load(Relaxed),
    );
    drop(c);
    drop(g);
    calm();
    served.stop();
    answered.expect("the statements answer");
    assert_eq!(declined_now, declined, "the warm declined index builds far under the low-water mark: {said}");
    assert_eq!(
        adj_declined_now, adj_declined,
        "an adjacency table was declined far under the low-water mark: {said}"
    );
    assert!(held.range_indexes >= 2, "the declared indexes are not held: {said}");
}
