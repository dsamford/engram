//! What a paged store at rest does with the merge its segment count asks for
//! where the merge can't be made, and where it is cut short.
//!
//! Nothing is ever written to these stores once they are served, so no write
//! asks for anything: the maintenance tick alone does.

// Real threads and a real clock: ticks, a wait that doubles and a stop beside a
// running merge are what is under test.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::counters::{COMPACTIONS_DECLINED_FOR_ROOM, PAGED_COMPACTIONS};
use engram_server::host::{Host, HostOptions};
use engram_store::{COMPACTION_PACED_BYTES, Store};

/// The segments the load leaves, and how many ask for a merge.
const LEFT: usize = 12;
const COUNT: usize = 8;
/// The maintenance tick.
const TICK: Duration = Duration::from_millis(25);

/// The counters, the free-space reader and the log sink are the process's: the
/// tests take turns.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// A directory of a test's own, removed with it.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("engram-idle-merge-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the scratch directory");
        Scratch(dir)
    }

    fn at(&self, name: &str) -> PathBuf {
        let dir = self.0.join(name);
        std::fs::create_dir_all(&dir).expect("a directory in it");
        dir
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn ask(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = engram_cypher::parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    engram_graph::run_query(g, &q, Default::default()).unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows
}

/// `dir` as a load leaves it: twelve segments of `rows` nodes, each with a
/// property of `wide` characters.
fn as_a_load_leaves_it(dir: &Path, rows: usize, wide: usize) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let pad = "x".repeat(wide);
    for round in 0..LEFT {
        ask(&g, &format!("UNWIND range(1, {rows}) AS i CREATE (:C {{k: {round} * 100000 + i, pad: '{pad}'}})"));
        g.shared_store().seal().expect("seal");
    }
    let cache = engram_store::paged::BlockCache::new(8 << 20);
    let spilled = g.shared_store().spill_sealed_into(dir, &cache).expect("spill");
    assert_eq!(spilled, LEFT, "the segments the load left");
}

/// The store in `dir`, with no server: how many segments it has, and what it
/// answers.
fn read(dir: &Path) -> (usize, Vec<Vec<Value>>) {
    let (store, _cache) = Store::open_paged_dir(dir, 8 << 20).expect("open the paged directory");
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let answer = ask(&g, "MATCH (n:C) RETURN count(n), sum(n.k), min(n.k), max(n.k), sum(size(n.pad))");
    (store.segment_count(), answer)
}

/// The store in `dir` served, its merges held to `pace` MB a second, and a
/// handle to see its segments by.
fn serve(dir: &Path, pace: u32) -> (Host, Store) {
    let (store, cache) = Store::open_paged_dir(dir, 8 << 20).expect("open the paged directory");
    let seen = store.clone();
    let cfg = ServerConfig {
        workers: 1,
        compact_after_segments: COUNT,
        tombstone_ratio: 1.0,
        maintenance_tick: TICK,
        background_write_mb_per_sec: pace,
        paged_dir: Some(dir.to_path_buf()),
        paged_spill_cache: Some(cache),
        ..ServerConfig::default()
    };
    let options = HostOptions { stop_poll: TICK, ..HostOptions::default() };
    let host = Host::start(move || (store, Realm(1), Namespace(1)), cfg, options).expect("the server boots");
    (host, seen)
}

fn wait_for(what: &str, within: Duration, done: impl Fn() -> bool) {
    let until = Instant::now() + within;
    while !done() {
        assert!(Instant::now() < until, "{what} did not happen within {within:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn stop(host: Host) {
    let report = host.shutdown(Duration::from_secs(10));
    assert!(report.still_running.is_empty(), "the server did not stop: {report:?}");
}

/// Every line said while it is installed.
struct Lines(Mutex<Vec<String>>);

impl engram_observe::log::LogSink for Lines {
    fn log(&self, _: engram_observe::log::Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

/// A MERGE ITS VOLUME HAS NO ROOM FOR IS DECLINED, SAID, AND NOT ASKED AT EVERY
/// TICK, on a store nothing is written to: each decline waits twice as long as
/// the one before. Sixty ticks hold a handful of them. With room again the merge
/// is made, still without a write.
#[test]
fn an_idle_stores_merge_without_room_is_said_and_waits() {
    let _serial = serial();
    let scratch = Scratch::new("room");
    let dir = scratch.at("store");
    as_a_load_leaves_it(&dir, 50, 10);
    let before = read(&dir);
    let lines = Arc::new(Lines(Mutex::new(Vec::new())));
    engram_store::set_volume_free_space_for_test(Some(|_| Ok(1 << 20)));
    let sink = engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>));
    let started = PAGED_COMPACTIONS.load(Ordering::Relaxed);
    let declined = COMPACTIONS_DECLINED_FOR_ROOM.load(Ordering::Relaxed);

    let (host, seen) = serve(&dir, 0);
    wait_for("a decline", Duration::from_secs(60), || COMPACTIONS_DECLINED_FOR_ROOM.load(Ordering::Relaxed) > declined);
    let from = COMPACTIONS_DECLINED_FOR_ROOM.load(Ordering::Relaxed);
    std::thread::sleep(TICK * 60);
    let in_sixty_ticks = COMPACTIONS_DECLINED_FOR_ROOM.load(Ordering::Relaxed) - from;
    let begun = PAGED_COMPACTIONS.load(Ordering::Relaxed) - started;
    let segments = seen.segment_count();
    let said = lines.0.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|l| l.contains("paged compaction declined")).count();

    engram_store::set_volume_free_space_for_test(Some(|_| Ok(1 << 40)));
    let until = Instant::now() + Duration::from_secs(60);
    while seen.segment_count() >= LEFT && Instant::now() < until {
        std::thread::sleep(TICK);
    }
    let merged = seen.segment_count();
    drop(seen);
    // Put back before anything is asserted: they are the process's.
    engram_observe::log::set_sink(sink);
    engram_store::set_volume_free_space_for_test(None);
    stop(host);

    assert_eq!(begun, 0, "a merge with no room for it was begun");
    assert!(segments >= LEFT, "the segments went though no merge had room: {segments}");
    assert!(said >= 1, "a merge declined for room was not said");
    assert!(in_sixty_ticks <= 8, "{in_sixty_ticks} declines in sixty ticks: an idle store asked again with no wait");
    assert!(merged <= 2, "the volume had room again, and the idle store kept its {merged} segments");
    assert_eq!(read(&dir).1, before.1, "the merged store answers otherwise");
}

/// A MERGE CUT SHORT LEAVES THE STORE AS IT WAS. An idle store's merge is held to
/// a pace that takes it seconds, and while it writes:
///
/// * the directory is copied, which is what a kill at that moment leaves. The
///   copy has every segment and answers as before, what the merge had written so
///   far is let go of, and served again it is merged to its end;
/// * the server is stopped. It stops, and its directory answers as before,
///   whether the merge came to its end in the stop or not.
#[test]
fn a_stop_or_a_kill_in_an_idle_stores_merge_loses_nothing() {
    let _serial = serial();
    /// Written by the merge before it is cut: well inside it.
    const WRITTEN: u64 = 1_000_000;
    let scratch = Scratch::new("cut");
    let (dir, killed) = (scratch.at("store"), scratch.at("killed"));
    // About ten megabytes, which a megabyte a second takes ten seconds for.
    as_a_load_leaves_it(&dir, 3_000, 250);
    let before = read(&dir);
    assert_eq!(before.0, LEFT, "the premise");

    let paced = COMPACTION_PACED_BYTES.load(Ordering::Relaxed);
    let (host, seen) = serve(&dir, 1);
    wait_for("the merge under way", Duration::from_secs(60), || {
        COMPACTION_PACED_BYTES.load(Ordering::Relaxed) >= paced + WRITTEN
    });
    for file in std::fs::read_dir(&dir).expect("the directory").flatten() {
        let name = file.file_name();
        if name.to_string_lossy().starts_with("seg-") {
            std::fs::copy(file.path(), killed.join(&name)).expect("a segment file copied");
        }
    }
    assert!(seen.segment_count() >= LEFT, "the premise: the merge ended before the directory was copied");
    drop(seen);
    let unfinished = |dir: &Path| {
        std::fs::read_dir(dir)
            .expect("the directory")
            .flatten()
            .filter(|f| f.path().extension().is_some_and(|x| x == "segtmp"))
            .count()
    };
    assert_eq!(unfinished(&killed), 1, "the premise: the copy holds what the merge had written so far");
    stop(host);
    assert_eq!(read(&dir).1, before.1, "after a stop in the merge the store answers otherwise");

    let after = read(&killed);
    assert!(after.0 >= LEFT, "a kill in the merge took segments: {} are left", after.0);
    assert_eq!(after.1, before.1, "after a kill in the merge the store answers otherwise");
    assert_eq!(unfinished(&killed), 0, "the next open left what the cut merge had written");
    let (host, seen) = serve(&killed, 0);
    wait_for("the merge the next start makes", Duration::from_secs(60), || seen.segment_count() < COUNT);
    drop(seen);
    stop(host);
    assert_eq!(read(&killed).1, before.1, "after the next start's merge the store answers otherwise");
}
