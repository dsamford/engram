//! §5.5's decision, made measurable — and the cheap alternative it is decided
//! against.
//!
//! # What §5.5 was scheduled to guard against
//!
//! §5.2 emits the derived bases from a compaction, and §5.3 stops the
//! maintenance pass rebuilding them. So the compaction rate IS the refresh
//! rate, and the plan named the risk: *"if Phase 4's tiering makes full
//! compactions rare, the CSR goes stale, the overlay grows and the rebuild
//! returns — which would quietly undo 5.3 and 5.4 together."* The answer on the
//! table was a multi-level CSR (6 days, and it changes `AdjTable::slice`'s
//! arity at every hop site). The plan also fixed the rule in advance, so it
//! could not be re-litigated later:
//!
//! > **if a 30-minute paged SF1 soak shows `ADJ_TABLES_BUILT > 0` or full
//! > compactions at less than one per soak, build 5.5.**
//!
//! # Half the rule is answered by construction
//!
//! "Full compactions at less than one per soak" presupposes a tiering that can
//! choose a PARTIAL merge. The paged compactor cannot: `compact_paged_observed`
//! merges the entire sealed set and has no partial mode, and its own test pins
//! that a compaction leaves exactly one segment. So there is no full:partial
//! ratio to measure — every paged compaction is full, and the risk of a partial
//! merge emitting a partial CSR is structurally absent rather than merely
//! unlikely.
//!
//! What remains is a RATE: does compaction happen often enough. Both existing
//! triggers — segment count and tombstone density — are proportional to write
//! volume, so a store that writes lightly is exactly the store whose bases go
//! unrefreshed. That is what the cadence floor addresses, and it is the "cheap
//! alternative to try before spending the 6 d" the plan named.
//!
//! # What this file does NOT establish
//!
//! Whether the floor is *needed* on a real corpus. That is a 30-minute paged
//! SF1 soak on the benchmark machine, and no number in this programme has been taken
//! from the pod yet. This file makes the rule's inputs measurable and proves
//! the mechanism works; the decision itself is a pod measurement and is
//! recorded as outstanding rather than assumed either way.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::counters::{PAGED_COMPACTIONS, PAGED_COMPACTIONS_BY_CADENCE};
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_store::Store;
use engram_test_tls::{Client, pki};

/// Authentication off and the harness's TLS: every server here is configured
/// as a deployment's is.
fn security() -> Option<Arc<SecurityConfig>> {
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    Some(Arc::new(sec))
}

/// The counters are process-wide, so the arms must not run concurrently.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn scratch(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("engram-cadence-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("scratch dir");
    p
}

/// A server an arm started, stopped when it is dropped: the arm's window ends
/// with it. The counters are the process's, so a server left running after
/// its arm counted what it went on doing in every window after it — with its
/// directory removed under it, a compaction every tick (ledger L-1624).
struct Served {
    host: Host,
    handle: ServerHandle,
    port: u16,
}

impl Served {
    fn start(store: Store, cfg: ServerConfig) -> Served {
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
        let port = listener.local_addr().expect("addr").port();
        let handle = host.serve(listener).expect("serve");
        Served { host, handle, port }
    }

    fn connect(&self) -> Client {
        engram_test_tls::connect(format!("127.0.0.1:{}", self.port)).expect("connect")
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        self.handle.shutdown(Duration::from_secs(10));
        let report = self.host.shutdown(Duration::from_secs(10));
        if !std::thread::panicking() {
            assert!(report.still_running.is_empty(), "an arm's server did not stop: {report:?}");
        }
    }
}

/// A PAGED server — the mode the cadence governs. A resident store compacts on
/// its own schedule and is not what §5.2 emits from.
fn serve_paged(dir: &std::path::Path, interval: Option<Duration>) -> Served {
    let paged = dir.join("paged");
    std::fs::create_dir_all(&paged).expect("paged dir");
    let cache = engram_store::paged::BlockCache::new(8 << 20);
    let cfg = ServerConfig {
        security: security(),
        workers: 1,
        // Seal often, so segments accumulate and there is something to merge.
        seal_after_versions: 64,
        // NEVER by count: the count trigger would mask the cadence entirely,
        // and a floor that only fires when another trigger would have fired
        // anyway is a floor that measures nothing.
        compact_after_segments: usize::MAX,
        // NEVER by tombstone density either, for the same reason.
        tombstone_ratio: 1.0,
        maintenance_tick: Duration::from_millis(25),
        compact_max_interval: interval,
        paged_dir: Some(paged),
        paged_spill_cache: Some(cache),
        ..ServerConfig::default()
    };
    Served::start(Store::new(), cfg)
}

fn write_some(c: &mut Client, n: u64) {
    for i in 0..n {
        c.run(&format!("CREATE (:C {{k: {i}}})")).expect("create");
    }
}

/// An arm's server is stopped when its arm ends, so nothing it does is
/// counted in the next arm's window. The counters are the process's, and a
/// server left running after its arm — its directory removed under it —
/// went on compacting into the windows of the arms after it: under a loaded
/// host 26 compactions were counted where none were expected, and 17
/// (ledger L-1624).
#[test]
fn an_arms_server_compacts_nothing_once_its_arm_has_ended() {
    let _serial = serial();
    let dir = scratch("ended");
    {
        // Ended the moment its last write is answered, as a loaded host's
        // arm ends with its server's maintenance still behind.
        let server = serve_paged(&dir, Some(Duration::from_millis(1)));
        let mut c = server.connect();
        write_some(&mut c, 400);
    }
    let _ = std::fs::remove_dir_all(&dir);
    let ended = PAGED_COMPACTIONS.load(Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(1500));
    let after = PAGED_COMPACTIONS.load(Ordering::Relaxed) - ended;
    assert_eq!(after, 0, "{after} compaction(s) were counted after the arm whose server made them had ended");
}

/// THE MECHANISM AND ITS CONTROL, as a pair.
///
/// With both volume triggers disabled, a store that keeps writing must still
/// reach a compacted state on the cadence — and must NOT on the arm without
/// one. The control is what makes the first half mean anything: without it,
/// "compaction happened" could be any trigger at all.
#[test]
fn the_cadence_floor_compacts_a_store_neither_volume_trigger_asks_about() {
    let _serial = serial();

    // ── The arm WITHOUT a floor: no trigger can fire, so nothing compacts.
    let dir_off = scratch("off");
    let before_off = PAGED_COMPACTIONS.load(Ordering::Relaxed);
    {
        let server = serve_paged(&dir_off, None);
        let mut c = server.connect();
        write_some(&mut c, 400);
        std::thread::sleep(Duration::from_millis(600));
    }
    let off = PAGED_COMPACTIONS.load(Ordering::Relaxed) - before_off;
    assert_eq!(
        off, 0,
        "with the count and density triggers both disabled and no floor, \
         NOTHING may compact — if this fires, the arm below proves nothing \
         about the cadence"
    );
    let _ = std::fs::remove_dir_all(&dir_off);

    // ── The arm WITH a floor: the same workload reaches a compacted state.
    let dir_on = scratch("on");
    let before_on = PAGED_COMPACTIONS.load(Ordering::Relaxed);
    let before_cad = PAGED_COMPACTIONS_BY_CADENCE.load(Ordering::Relaxed);
    {
        let server = serve_paged(&dir_on, Some(Duration::from_millis(1)));
        let mut c = server.connect();
        write_some(&mut c, 400);
        std::thread::sleep(Duration::from_millis(600));
    }
    let on = PAGED_COMPACTIONS.load(Ordering::Relaxed) - before_on;
    let by_cadence = PAGED_COMPACTIONS_BY_CADENCE.load(Ordering::Relaxed) - before_cad;
    let _ = std::fs::remove_dir_all(&dir_on);

    eprintln!(
        "[cadence] paged compactions: {on} with a floor ({by_cadence} attributed \
         to the cadence), {off} without one"
    );
    assert!(
        on > 0,
        "a store writing steadily with a cadence floor must reach a compacted \
         state even when no volume trigger asks: {on}"
    );
    assert_eq!(
        on, by_cadence,
        "and every one of them must be ATTRIBUTED to the cadence — with both \
         volume triggers disabled, a compaction credited elsewhere means the \
         attribution is wrong and the counter cannot decide the rule"
    );
}

/// The floor does NOT compact a store with one segment.
///
/// A floor that fires regardless would rewrite a single segment to itself on a
/// timer for the life of the process — pure write amplification against a store
/// that is already compacted, and exactly the policy the resident path's
/// count-only scheduling was criticised for.
#[test]
fn the_floor_does_not_rewrite_an_already_compacted_store() {
    let _serial = serial();
    let dir = scratch("single");
    let before = PAGED_COMPACTIONS.load(Ordering::Relaxed);
    {
        // No writes at all: nothing is ever sealed, so the sealed set stays
        // at or below one segment however long the floor waits.
        let _server = serve_paged(&dir, Some(Duration::from_millis(1)));
        std::thread::sleep(Duration::from_millis(500));
    }
    let n = PAGED_COMPACTIONS.load(Ordering::Relaxed) - before;
    let _ = std::fs::remove_dir_all(&dir);
    eprintln!("[cadence] compactions on an idle single-segment store: {n}");
    assert_eq!(
        n, 0,
        "the floor must not rewrite a store that is already one segment: {n}"
    );
}

/// The floor reaches a store that NEVER writes.
///
/// The compaction block ran only behind a seal, and a seal needs a non-empty
/// tail: a paged store opened from disk with several segments and only ever
/// READ -- the platform's mirror -- never re-entered it, so `--compact-every`
/// was inert on exactly the store it was added for (13 sealed segments for the
/// life of every process, every prefix walk on the k-way owned-range path;
/// 2026-09-04). The directory is prepared WITHOUT a server so no write ever
/// reaches the served store; the control arm (no floor) proves that nothing
/// else compacts it.
#[test]
fn the_floor_reaches_a_store_that_never_writes() {
    let _serial = serial();

    // A multi-segment paged directory, made directly: rows, several seals,
    // spilled to disk, the resident store dropped.
    fn prepare(dir: &std::path::Path) -> usize {
        let paged = dir.join("paged");
        std::fs::create_dir_all(&paged).expect("paged dir");
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        for round in 0..4u64 {
            for i in 0..50u64 {
                let q = engram_cypher::parse_statement(&format!(
                    "CREATE (:C {{k: {}}})",
                    round * 100 + i
                ))
                .expect("parse");
                engram_graph::run_query(&g, &q, Default::default()).expect("create");
            }
            g.shared_store().seal().expect("seal");
        }
        let cache = engram_store::paged::BlockCache::new(8 << 20);
        let n = g
            .shared_store()
            .spill_sealed_into(&paged, &cache)
            .expect("spill");
        assert!(
            n > 1,
            "the fixture must hold several sealed segments, spilled {n}"
        );
        n
    }

    fn serve_readonly(dir: &std::path::Path, interval: Option<Duration>) -> Served {
        let paged = dir.join("paged");
        let (store, cache) = Store::open_paged_dir(&paged, 8 << 20).expect("open paged dir");
        assert!(
            store.segment_count() > 1,
            "reopened with {} segment(s)",
            store.segment_count()
        );
        let cfg = ServerConfig {
            security: security(),
            workers: 1,
            seal_after_versions: 64,
            compact_after_segments: usize::MAX,
            tombstone_ratio: 1.0,
            maintenance_tick: Duration::from_millis(25),
            compact_max_interval: interval,
            paged_dir: Some(paged),
            paged_spill_cache: Some(cache),
            ..ServerConfig::default()
        };
        Served::start(store, cfg)
    }

    // Control: no floor, no writes -> nothing may compact.
    let dir_off = scratch("ro-off");
    prepare(&dir_off);
    let before_off = PAGED_COMPACTIONS.load(Ordering::Relaxed);
    let server = serve_readonly(&dir_off, None);
    std::thread::sleep(Duration::from_millis(800));
    drop(server);
    let off = PAGED_COMPACTIONS.load(Ordering::Relaxed) - before_off;
    assert_eq!(
        off, 0,
        "a read-only multi-segment store with no floor must not compact ({off})"
    );

    // The floor: the same store, only ever read, compacts on an idle tick —
    // waited for, not given a fixed window, so a loaded host's late tick is
    // not read as the floor never firing.
    let dir_on = scratch("ro-on");
    prepare(&dir_on);
    let before_on = PAGED_COMPACTIONS.load(Ordering::Relaxed);
    let before_cad = PAGED_COMPACTIONS_BY_CADENCE.load(Ordering::Relaxed);
    let server = serve_readonly(&dir_on, Some(Duration::from_millis(100)));
    let deadline = Instant::now() + Duration::from_secs(30);
    while PAGED_COMPACTIONS.load(Ordering::Relaxed) == before_on && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(server);
    let on = PAGED_COMPACTIONS.load(Ordering::Relaxed) - before_on;
    let by_cadence = PAGED_COMPACTIONS_BY_CADENCE.load(Ordering::Relaxed) - before_cad;
    eprintln!(
        "[cadence] read-only store: {on} compaction(s) with a floor ({by_cadence} by cadence), {off} without"
    );
    assert!(
        on > 0,
        "a read-only multi-segment store with a floor must be compacted on an idle tick: {on}"
    );
    assert_eq!(
        on, by_cadence,
        "and attributed to the cadence -- no volume trigger can fire on a store that never writes"
    );
    let _ = std::fs::remove_dir_all(&dir_off);
    let _ = std::fs::remove_dir_all(&dir_on);
}

/// A RESTART COUNTS THE CADENCE FROM THE STORE'S LAST COMPACTION (batch 3p,
/// D1).
///
/// The floor's last compaction was this process's alone, `None` at every
/// start, and `None` counted as overdue: every restart of a multi-segment
/// store compacted at its first tick, however lately the store had been
/// compacted. On a loaded server each restart ran a full compaction of 13 to 15
/// minutes into its warm. A store compacted a moment ago, with segments
/// sealed since, is reopened under an hour's floor and is not compacted; the
/// control, the same store under a floor shorter than its compaction's age,
/// is.
#[test]
fn a_restart_counts_the_cadence_from_the_stores_last_compaction() {
    let _serial = serial();

    // A store fully compacted, then written and sealed twice more: its
    // directory holds the compaction's `-full` output and two segments
    // above it.
    fn prepare(dir: &std::path::Path) {
        let paged = dir.join("paged");
        std::fs::create_dir_all(&paged).expect("paged dir");
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let cache = engram_store::paged::BlockCache::new(8 << 20);
        let write = |from: u64| {
            for i in 0..50u64 {
                let q = engram_cypher::parse_statement(&format!("CREATE (:C {{k: {}}})", from + i)).expect("parse");
                engram_graph::run_query(&g, &q, Default::default()).expect("create");
            }
            g.shared_store().seal().expect("seal");
        };
        for round in 0..3u64 {
            write(round * 100);
        }
        g.shared_store().spill_sealed_into(&paged, &cache).expect("spill");
        g.shared_store().compact_paged_to_dir(&paged, &cache).expect("compact");
        for round in 3..5u64 {
            write(round * 100);
        }
        g.shared_store().spill_sealed_into(&paged, &cache).expect("spill");
        let full = std::fs::read_dir(&paged)
            .expect("list")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with("-full.seg"))
            .count();
        assert_eq!(full, 1, "the fixture: the compaction's output is in the directory");
    }

    // An hour's floor, the store compacted a moment ago: no compaction in
    // sixty ticks.
    let dir = scratch("restart");
    prepare(&dir);
    let before = PAGED_COMPACTIONS.load(Ordering::Relaxed);
    let server = reopen_under_floor(&dir, Duration::from_secs(3600));
    std::thread::sleep(Duration::from_millis(1500));
    drop(server);
    let restarted = PAGED_COMPACTIONS.load(Ordering::Relaxed) - before;
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        restarted, 0,
        "a store compacted a moment ago was compacted {restarted} time(s) at its restart under an hour's floor"
    );

    // The control: a floor shorter than the compaction's age is overdue.
    let dir = scratch("restart-due");
    prepare(&dir);
    std::thread::sleep(Duration::from_millis(400));
    let before = PAGED_COMPACTIONS.load(Ordering::Relaxed);
    let before_cad = PAGED_COMPACTIONS_BY_CADENCE.load(Ordering::Relaxed);
    let server = reopen_under_floor(&dir, Duration::from_millis(200));
    let deadline = Instant::now() + Duration::from_secs(30);
    while PAGED_COMPACTIONS.load(Ordering::Relaxed) == before && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(server);
    let due = PAGED_COMPACTIONS.load(Ordering::Relaxed) - before;
    let by_cadence = PAGED_COMPACTIONS_BY_CADENCE.load(Ordering::Relaxed) - before_cad;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(due > 0, "the control: a store compacted longer ago than its floor was not compacted");
    assert_eq!(due, by_cadence, "the control's compaction is the cadence's");
}

/// The paged store under `dir` reopened and served under a cadence floor of
/// `interval`, with no other trigger: the segment count never asks, nor do
/// tombstones.
fn reopen_under_floor(dir: &std::path::Path, interval: Duration) -> Served {
    let paged = dir.join("paged");
    let (store, cache) = Store::open_paged_dir(&paged, 8 << 20).expect("open paged dir");
    assert!(store.segment_count() > 1, "the fixture: reopened with {} segment(s)", store.segment_count());
    let cfg = ServerConfig {
        security: security(),
        workers: 1,
        seal_after_versions: 64,
        compact_after_segments: usize::MAX,
        tombstone_ratio: 1.0,
        maintenance_tick: Duration::from_millis(25),
        compact_max_interval: Some(interval),
        paged_dir: Some(paged),
        paged_spill_cache: Some(cache),
        ..ServerConfig::default()
    };
    Served::start(store, cfg)
}

/// The files in `paged` whose names `keep` accepts.
fn files_named(paged: &std::path::Path, keep: impl Fn(&str) -> bool) -> Vec<PathBuf> {
    std::fs::read_dir(paged)
        .expect("list")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_str().is_some_and(&keep))
        .map(|e| e.path())
        .collect()
}

/// Set `path`'s modification time `by` into the past, as a file written then.
fn set_back(path: &std::path::Path, by: Duration) {
    let then = std::time::SystemTime::now() - by;
    std::fs::File::options()
        .write(true)
        .open(path)
        .expect("open, to set its time")
        .set_modified(then)
        .expect("set its time");
}

/// A RESTART COUNTS THE CADENCE FROM A YOUNG MERGE AS FROM A FOLD (the
/// security session's finding, 2026-12-06).
///
/// The restart read only the newest `-full` file. So a store folded longer
/// ago than its floor, and young-merged since, was compacted at the first
/// tick after its restart, though its last compaction had only just run. On
/// A loaded server that put a 636 s fold on the end of a warm, 2 h 47 min after a
/// young merge, under a 4 h floor.
///
/// The test: a store folded two hours ago (its output's time set back), then
/// young-merged a moment ago, with a segment spilled since. Reopened under an
/// hour's floor, it is not compacted. The control is the same store with the
/// young merge's output set back two hours too. Reopened under the same
/// floor, it is compacted, by the cadence: the spill's fresh `seg-<seq>.seg`
/// does not count as a compaction.
#[test]
fn a_restart_counts_the_cadence_from_a_young_merge_as_from_a_fold() {
    let _serial = serial();
    const LONG_AGO: Duration = Duration::from_secs(2 * 3600);

    // A store folded, then two segments sealed and young-merged, then one
    // more sealed and spilled above the merge's output. Its directory ends
    // holding the fold's `-full` file, the merge's `-young-` file and the
    // spill's segment, with the fold's time set two hours back. Returns the
    // young merge's output.
    fn prepare(dir: &std::path::Path) -> PathBuf {
        let paged = dir.join("paged");
        std::fs::create_dir_all(&paged).expect("paged dir");
        {
            let g = Graph::new(Store::new(), Realm(1), Namespace(1));
            let cache = engram_store::paged::BlockCache::new(8 << 20);
            let write = |from: u64| {
                for i in 0..50u64 {
                    let q = engram_cypher::parse_statement(&format!("CREATE (:C {{k: {}}})", from + i)).expect("parse");
                    engram_graph::run_query(&g, &q, Default::default()).expect("create");
                }
                g.shared_store().seal().expect("seal");
            };
            for round in 0..3u64 {
                write(round * 100);
            }
            g.shared_store().spill_sealed_into(&paged, &cache).expect("spill");
            g.shared_store().compact_paged_to_dir(&paged, &cache).expect("fold");
            for round in 3..5u64 {
                write(round * 100);
            }
            g.shared_store().spill_sealed_into(&paged, &cache).expect("spill");
            let merged = g.shared_store().compact_paged_young(&paged, &cache).expect("young merge");
            assert!(merged.is_some(), "the fixture: the young merge ran");
            write(500);
            g.shared_store().spill_sealed_into(&paged, &cache).expect("spill");
        }
        let full = files_named(&paged, |n| n.ends_with("-full.seg"));
        let young = files_named(&paged, |n| n.contains("-young-") && n.ends_with(".seg"));
        let spilled = files_named(&paged, |n| {
            n.starts_with("seg-") && n.ends_with(".seg") && !n.ends_with("-full.seg") && !n.contains("-young-")
        });
        assert_eq!(full.len(), 1, "the fixture: the fold's output is in the directory: {full:?}");
        assert_eq!(young.len(), 1, "the fixture: the young merge's output is in the directory: {young:?}");
        assert!(!spilled.is_empty(), "the fixture: a spilled segment is above the merge");
        set_back(&full[0], LONG_AGO);
        young[0].clone()
    }

    // An hour's floor; the fold two hours old, the young merge a moment
    // old: no compaction in sixty ticks. `Served::start` returns once the
    // boot has adopted the sidecar and ended its warm: `Host::start` runs
    // the boot, which opens both gates before it returns. So every one of
    // the sixty ticks could start a compaction the floor asked for.
    let dir = scratch("restart-young");
    prepare(&dir);
    let before = PAGED_COMPACTIONS.load(Ordering::Relaxed);
    let server = reopen_under_floor(&dir, Duration::from_secs(3600));
    std::thread::sleep(Duration::from_millis(1500));
    drop(server);
    let restarted = PAGED_COMPACTIONS.load(Ordering::Relaxed) - before;
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        restarted, 0,
        "a store young-merged a moment ago, folded two hours ago, was compacted {restarted} time(s) at its \
         restart under an hour's floor"
    );

    // The control: the young merge two hours old as well. The fresh spill
    // alone does not hold the floor off.
    let dir = scratch("restart-young-due");
    let young = prepare(&dir);
    set_back(&young, LONG_AGO);
    let before = PAGED_COMPACTIONS.load(Ordering::Relaxed);
    let before_cad = PAGED_COMPACTIONS_BY_CADENCE.load(Ordering::Relaxed);
    let server = reopen_under_floor(&dir, Duration::from_secs(3600));
    let deadline = Instant::now() + Duration::from_secs(30);
    while PAGED_COMPACTIONS.load(Ordering::Relaxed) == before && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(server);
    let due = PAGED_COMPACTIONS.load(Ordering::Relaxed) - before;
    let by_cadence = PAGED_COMPACTIONS_BY_CADENCE.load(Ordering::Relaxed) - before_cad;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        due > 0,
        "the control: a store whose last compaction is two hours old, with a fresh spill, was not compacted \
         under an hour's floor"
    );
    assert_eq!(due, by_cadence, "the control's compaction is the cadence's");
}

/// A multi-segment paged directory under `dir`: rows in four seals, spilled
/// to disk, the resident store dropped. How many segments it holds.
fn four_spilled_segments(dir: &std::path::Path) -> usize {
    let paged = dir.join("paged");
    std::fs::create_dir_all(&paged).expect("paged dir");
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for round in 0..4u64 {
        for i in 0..50u64 {
            let q = engram_cypher::parse_statement(&format!("CREATE (:C {{k: {}}})", round * 100 + i)).expect("parse");
            engram_graph::run_query(&g, &q, Default::default()).expect("create");
        }
        g.shared_store().seal().expect("seal");
    }
    let cache = engram_store::paged::BlockCache::new(8 << 20);
    g.shared_store().spill_sealed_into(&paged, &cache).expect("spill")
}

/// The log, held at the boot's line saying its warm has ended — before the
/// boot tells the maintenance thread so — for `hold`, as a long warm holds
/// it: `held` says the line came, and `during` how many paged compactions
/// started while it was held. Every other line is dropped while the sink is
/// installed.
struct HeldAtTheWarm {
    hold: Duration,
    held: Arc<std::sync::atomic::AtomicBool>,
    during: Arc<std::sync::atomic::AtomicU64>,
}

impl engram_observe::log::LogSink for HeldAtTheWarm {
    fn log(&self, _: engram_observe::log::Level, line: &str) {
        if !line.contains("[engram-server] warmed in ") {
            return;
        }
        self.held.store(true, Ordering::SeqCst);
        let before = PAGED_COMPACTIONS.load(Ordering::SeqCst);
        std::thread::sleep(self.hold);
        self.during.store(PAGED_COMPACTIONS.load(Ordering::SeqCst) - before, Ordering::SeqCst);
    }
}

/// NO PAGED COMPACTION STARTS DURING THE BOOT'S WARM, AND ONE STARTS AT THE
/// FIRST TICK AFTER IT (batch 3p, D1). On a loaded server every restart ran a full
/// compaction of 13 to 15 minutes into its warm, holding the warm's reads
/// behind its rewrite. A store of four segments past `compact_after_segments
/// = 2` and a cadence floor overdue at every tick, its boot held for a
/// second at the end of its warm with the maintenance thread ticking every
/// 10 ms: no compaction starts while the boot is held, by the segment count
/// or the floor, and one starts once the boot has said its warm is over.
#[test]
fn no_paged_compaction_starts_during_the_boots_warm_and_one_starts_after_it() {
    let _serial = serial();
    let dir = scratch("warm-gate");
    let segments = four_spilled_segments(&dir);
    assert!(segments > 2, "the fixture: {segments} segment(s), not past a count of 2");
    let paged = dir.join("paged");
    let (store, cache) = Store::open_paged_dir(&paged, 8 << 20).expect("open paged dir");
    let cfg = ServerConfig {
        security: security(),
        workers: 1,
        compact_after_segments: 2,
        // Overdue at every tick, beside a segment count that is past too.
        compact_max_interval: Some(Duration::from_millis(1)),
        maintenance_tick: Duration::from_millis(10),
        paged_dir: Some(paged),
        paged_spill_cache: Some(cache),
        ..ServerConfig::default()
    };
    let held = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let during = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let sink = Arc::new(HeldAtTheWarm {
        hold: Duration::from_secs(1),
        held: Arc::clone(&held),
        during: Arc::clone(&during),
    });
    let before_sink = engram_observe::log::set_sink(Some(sink as Arc<dyn engram_observe::log::LogSink>));
    let before = PAGED_COMPACTIONS.load(Ordering::SeqCst);
    let server = Served::start(store, cfg);
    engram_observe::log::set_sink(before_sink);
    let deadline = Instant::now() + Duration::from_secs(30);
    while PAGED_COMPACTIONS.load(Ordering::SeqCst) == before && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let after = PAGED_COMPACTIONS.load(Ordering::SeqCst) - before;
    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(held.load(Ordering::SeqCst), "the premise: the boot never said its warm had ended");
    assert_eq!(
        during.load(Ordering::SeqCst),
        0,
        "a paged compaction started while the boot's warm held it, past a segment count of 2"
    );
    assert!(after > 0, "no paged compaction started once the warm was over, with the segment count past its trigger");
}

/// THE SEGMENT COUNT REACHES A STORE THAT NEVER WRITES, with no floor set: what
/// a load left is merged though nothing is written after it.
///
/// Twelve segments made without a server, then served and only left alone. With
/// `compact_after` 8 they are merged; with none to reach they are as they were,
/// so it is the count that asked. And merged ones are left alone: one
/// compaction, not one a tick.
#[test]
fn the_segment_count_reaches_a_store_that_never_writes() {
    let _serial = serial();
    const LEFT: usize = 12;

    /// How many segments a store of twelve comes to under `compact_after`, and
    /// how many compactions it took.
    fn left_alone(tag: &str, compact_after: usize) -> (usize, u64) {
        let dir = scratch(tag);
        let paged = dir.join("paged");
        std::fs::create_dir_all(&paged).expect("paged dir");
        {
            let g = Graph::new(Store::new(), Realm(1), Namespace(1));
            for round in 0..LEFT {
                let q = engram_cypher::parse_statement(&format!("UNWIND range(1, 50) AS i CREATE (:C {{k: {round} * 100 + i}})"))
                    .expect("parse");
                engram_graph::run_query(&g, &q, Default::default()).expect("create");
                g.shared_store().seal().expect("seal");
            }
            let cache = engram_store::paged::BlockCache::new(8 << 20);
            g.shared_store().spill_sealed_into(&paged, &cache).expect("spill");
        }
        let (store, cache) = Store::open_paged_dir(&paged, 8 << 20).expect("open paged dir");
        assert_eq!(store.segment_count(), LEFT, "the segments the load left");
        let cfg = ServerConfig {
            security: security(),
            workers: 1,
            compact_after_segments: compact_after,
            tombstone_ratio: 1.0,
            maintenance_tick: Duration::from_millis(25),
            compact_max_interval: None,
            paged_dir: Some(paged),
            paged_spill_cache: Some(cache),
            ..ServerConfig::default()
        };
        let before = PAGED_COMPACTIONS.load(Ordering::Relaxed);
        let seen = store.clone();
        let server = Served::start(store, cfg);
        let began = Instant::now();
        while seen.segment_count() == LEFT && compact_after <= LEFT && began.elapsed() < Duration::from_secs(60) {
            std::thread::sleep(Duration::from_millis(25));
        }
        // Long enough for many ticks more.
        std::thread::sleep(Duration::from_millis(1_000));
        let segments = seen.segment_count();
        let compactions = PAGED_COMPACTIONS.load(Ordering::Relaxed) - before;
        drop(server);
        drop(seen);
        let _ = std::fs::remove_dir_all(&dir);
        (segments, compactions)
    }

    // A start may commit of its own, and its small tail be sealed beside what
    // the load left: one segment more, in either arm.
    let (segments, compactions) = left_alone("count-off", usize::MAX);
    assert!(segments >= LEFT && compactions == 0, "the control: with no count to reach nothing is merged");
    let (segments, compactions) = left_alone("count-on", 8);
    assert!(segments <= 2, "a store that is only read kept the segments its load left: {segments}");
    assert_eq!(compactions, 1, "a merged store that is only read was merged again");
}
