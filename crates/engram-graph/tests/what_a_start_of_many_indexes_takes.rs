#![allow(clippy::disallowed_methods)]
//! What a start takes that finds no file of its range indexes, the way it builds
//! them against one after another: a measurement, over a made-up store of many
//! labels with several indexes each, of all sizes, wide records among them, their
//! nodes mixed as they were written. Each way in a process of its own, over a
//! block cache far smaller than the store.
//!
//! ```text
//! cargo test --release -p engram-graph --test what_a_start_of_many_indexes_takes -- --ignored --nocapture
//! ```
//!
//! `ENGRAM_WARM_NODES` is how many nodes (400,000), `ENGRAM_WARM_CACHE_MB` the
//! block cache (64), `ENGRAM_WARM_DIR` where the store is (the system's temporary
//! directory: a memory file system there waits for no disk). THE PASS LINES: each
//! index is the same, byte for byte, and the time at most a quarter. The peak of
//! memory is told.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use engram_cypher::parse_any;
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

#[path = "support/morsel_exec.rs"]
mod morsel_exec;

const LABELS: usize = 99;
const PROPS: [&str; 4] = ["owner", "at", "kind", "size"];
const DIR: &str = "ENGRAM_WARM_CHILD_DIR";
const WAY: &str = "ENGRAM_WARM_CHILD_WAY";

fn number(name: &str, or: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(or)
}

fn open(dir: &Path) -> (Store, std::sync::Arc<engram_store::paged::BlockCache>) {
    Graph::give_the_store_its_keys();
    let cache = number("ENGRAM_WARM_CACHE_MB", 64) << 20;
    Store::open_paged_dir_with_wal(dir, cache, &dir.join("engram.wal")).expect("open the directory")
}

fn run(g: &Graph, q: &str) {
    let s = parse_any(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e}"));
}

/// The store: each batch holds nodes of every label, more of the first ones, and
/// every fifth label's records carry a text of some thousand characters.
fn load(dir: &Path, nodes: usize) {
    let (store, cache) = open(dir);
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let weights: Vec<usize> = (0..LABELS).map(|l| 1 + 200 / (l + 1)).collect();
    let all: usize = weights.iter().sum();
    let long = "a long text nobody seeks by ".repeat(120);
    const BATCHES: usize = 20;
    for batch in 0..BATCHES {
        for (l, weight) in weights.iter().enumerate() {
            let n = (nodes * weight / all / BATCHES).max(1);
            let wide = if l % 5 == 0 { format!(", body: '{long}'") } else { String::new() };
            run(
                &g,
                &format!(
                    "UNWIND range(1, {n}) AS i CREATE (:L{l} {{owner: 'owner-' + toString(i % 97), at: i * 7919 + {batch}, \
                     kind: CASE i % 3 WHEN 0 THEN 'a' WHEN 1 THEN true ELSE null END, size: toFloat(i) / 7{wide}}})"
                ),
            );
        }
        store.seal();
        store.spill_sealed_into_reporting(dir, &cache).expect("spill");
    }
    for l in 0..LABELS {
        for p in PROPS {
            run(&g, &format!("CREATE INDEX l{l}_{p} FOR (n:L{l}) ON (n.{p})"));
        }
    }
    store.sync_pending().expect("durable");
}

/// The peak of this process's memory, in MB, where the platform says.
fn peak_mb() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap_or_default();
    line.split_whitespace().nth(1).and_then(|kb| kb.parse::<u64>().ok()).unwrap_or(0) / 1024
}

/// The child: one start, `WAY` the way its indexes are built.
#[test]
fn a_start_of_its_own() {
    let (Ok(dir), Ok(way)) = (std::env::var(DIR), std::env::var(WAY)) else {
        return;
    };
    let (store, _cache) = open(Path::new(&dir));
    let g = Graph::new(store, Realm(1), Namespace(1));
    g.set_warm_by_label_for_test(way != "one after another");
    if way == "side by side" {
        let width = std::thread::available_parallelism().map_or(1, usize::from);
        g.set_exec(Some(std::sync::Arc::new(morsel_exec::TestExec(width))));
    }
    let before = engram_store::PAGED_PREADS.load(std::sync::atomic::Ordering::Relaxed);
    let began = Instant::now();
    let clock = || u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX);
    let warmed = g.warm_timed(&clock);
    let peak = peak_mb();
    let read = engram_store::PAGED_PREADS.load(std::sync::atomic::Ordering::Relaxed) - before;
    assert_eq!(warmed.phases.range_built, LABELS * PROPS.len(), "{way}");
    let mut sums = blake3::Hasher::new();
    for l in 0..LABELS {
        for p in PROPS {
            let index = g.range_index_for_test(p, Some(&format!("L{l}"))).expect("the index");
            let sum = blake3::hash(&index.to_bytes());
            println!("SUM L{l}.{p} {}", sum.to_hex());
            sums.update(sum.as_bytes());
        }
    }
    println!("TOOK {} ms, peak {peak} MB, {read} blocks read, all {}", warmed.phases.range_ms, sums.finalize().to_hex());
}

/// One start `way`: its indexes' sums, and how long the indexes took.
fn start(dir: &Path, way: &str) -> (Vec<String>, u64) {
    let out = Command::new(std::env::current_exe().expect("this binary"))
        .args(["--exact", "a_start_of_its_own", "--nocapture", "--test-threads", "1"])
        .env(DIR, dir)
        .env(WAY, way)
        .output()
        .expect("run the start");
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{way}: {said}\n{}", String::from_utf8_lossy(&out.stderr));
    let took = said.lines().find_map(|l| l.split_once("TOOK ").map(|(_, t)| t.to_string())).expect("its figures");
    println!("{way}: {took}");
    let ms = took.split_whitespace().next().and_then(|n| n.parse().ok()).expect("milliseconds");
    (said.lines().filter_map(|l| l.split_once("SUM ").map(|(_, s)| s.to_string())).collect(), ms)
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_a_start_of_many_indexes_takes() {
    let at = std::env::var("ENGRAM_WARM_DIR").map_or_else(|_| std::env::temp_dir(), PathBuf::from);
    let dir = at.join(format!("engram-start-of-many-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("the directory");
    load(&dir, number("ENGRAM_WARM_NODES", 400_000));
    // The first reads what the system has not cached, and is not counted.
    start(&dir, "one after another");
    let (mut best_alone, mut best) = (u64::MAX, u64::MAX);
    for _ in 0..3 {
        let (alone, ms) = start(&dir, "one after another");
        best_alone = best_alone.min(ms);
        for way in ["a label at a time", "side by side"] {
            let (sums, ms) = start(&dir, way);
            assert_eq!(alone.len(), LABELS * PROPS.len());
            assert_eq!(sums, alone, "{way}: an index is another than the one built alone");
            best = best.min(ms);
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    println!("one after another {best_alone} ms, the best of the others {best} ms");
    assert!(best * 4 <= best_alone, "more than a quarter of the time of one after another: {best} ms of {best_alone} ms");
}
