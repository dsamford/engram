#![allow(clippy::disallowed_methods)]
//! A derived build is judged against what the process WILL hold, not only
//! what it held at the governor's last sample (ledger L-1975).
//!
//! The build budget held each build to the memory the governor last sampled
//! plus the reservations in flight. A build stops being reserved once it
//! publishes, and the next sample, up to 100 ms later, is the first to show
//! what it published; meanwhile the next build was judged as if the first
//! held nothing. And the paged store's block cache, filling as the builds
//! read records, was not counted at all. On the benchmark machine, at a loaded server's
//! shape, the warm settled at 89% of the ceiling with not one build
//! declined: past the low-water mark, where one transient past the
//! high-water mark had the governor refuse every statement.
//!
//! Now a build counts, beside the sample, what was published since it
//! (`MEMORY_PUBLISHED_SINCE_SAMPLE`, which the governor takes back as it
//! samples) and the room the block cache will take before it reaches its
//! target, its budget unless memory pressure lowered it
//! (`MEMORY_CACHE_ROOM_MB`, which the governor publishes with its sample).
//! The server's warm under such a ceiling is
//! `a_warm_declines_builds_before_the_settled_figure_reaches_the_low_water_mark`
//! in engram-server.
//!
//! The ceiling and the sampled memory are the process's, so every test here
//! sets them under one lock and puts them back.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_statement};
use engram_graph::interp::{MEMORY_CACHE_ROOM_MB, MEMORY_MAX_MB, MEMORY_PUBLISHED_SINCE_SAMPLE, MEMORY_RSS_MB};
use engram_graph::{Graph, builds_in_flight, run_query};
use engram_key::{Namespace, Realm};
use engram_observe::log::{Level, LogSink};
use engram_store::Store;

/// Rows of each label: a build over one reserves about 2.5 MiB.
const ROWS: i64 = 25_000;
/// The ceiling every test sets, in MiB, and its low-water mark, the line
/// builds are held to.
const CEILING_MB: u64 = 1000;
const BUILD_LINE_MB: u64 = 800;
const MIB: u64 = 1024 * 1024;

static CEILING: Mutex<()> = Mutex::new(());

/// The process's ceiling, sampled memory and the figures beside the sample,
/// set for one test and put back when it ends.
struct Ceiling {
    _held: std::sync::MutexGuard<'static, ()>,
    was: (u64, u64, u64, u64),
}

impl Ceiling {
    fn new() -> Ceiling {
        let held = CEILING.lock().unwrap_or_else(|e| e.into_inner());
        let was = (
            MEMORY_MAX_MB.load(Relaxed),
            MEMORY_RSS_MB.load(Relaxed),
            MEMORY_CACHE_ROOM_MB.load(Relaxed),
            MEMORY_PUBLISHED_SINCE_SAMPLE.load(Relaxed),
        );
        MEMORY_MAX_MB.store(CEILING_MB, Relaxed);
        let c = Ceiling { _held: held, was };
        c.sample(0);
        c
    }

    /// The governor's sample, as it takes one: what was published since the
    /// last is in this one.
    fn sample(&self, mb: u64) {
        MEMORY_PUBLISHED_SINCE_SAMPLE.store(0, Relaxed);
        MEMORY_RSS_MB.store(mb, Relaxed);
    }
}

impl Drop for Ceiling {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.was.0, Relaxed);
        MEMORY_RSS_MB.store(self.was.1, Relaxed);
        MEMORY_CACHE_ROOM_MB.store(self.was.2, Relaxed);
        MEMORY_PUBLISHED_SINCE_SAMPLE.store(self.was.3, Relaxed);
    }
}

/// Every line the log is handed while it is installed.
struct Lines(Mutex<Vec<String>>);

impl LogSink for Lines {
    fn log(&self, _level: Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

fn logged<R>(f: impl FnOnce() -> R) -> (R, Vec<String>) {
    let lines = Arc::new(Lines(Mutex::new(Vec::new())));
    let was = engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn LogSink>));
    let out = f();
    engram_observe::log::set_sink(was);
    let lines = std::mem::take(&mut *lines.0.lock().unwrap_or_else(|e| e.into_inner()));
    (out, lines)
}

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

/// `ROWS` nodes of `:A` and of `:B`, each with an integer `k`, and the
/// declared index over each.
fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for label in ["A", "B"] {
        rows(&g, &format!("UNWIND range(1, {ROWS}) AS i CREATE (:{label} {{k: i}})"));
        let ddl = engram_cypher::parse_any(&format!("CREATE INDEX {label}_k FOR (n:{label}) ON (n.k)")).expect("parse");
        engram_graph::run_stmt(&g, &ddl, BTreeMap::new()).expect("declare the index");
    }
    g
}

/// The seek a `(n:<label> {k: 5})` lookup makes: `Some` from an index, `None`
/// when the statement must scan.
fn seek(g: &Graph, label: &str) -> Option<Vec<u64>> {
    g.index_probe_eq_scoped("k", &Value::Int(5), None, Some(label)).expect("a seek")
}

/// What a build over one label reserves, and a fifth over: its rows at the
/// build's peak, 96 bytes one of an integer key.
const RESERVED: u64 = ROWS as u64 * 116;

/// TWO SEQUENTIAL BUILDS, A STATIC SAMPLE. The first is built and published;
/// the governor has not sampled since, so its sample does not show it. The
/// second fits beside the sample alone, and not beside the sample and what
/// the first published: it is declined, named once, and its seek scans and
/// answers alike. Judged by the sample alone, both were built, and the
/// process settled past the line both were held to.
#[test]
fn a_build_published_since_the_last_sample_counts_against_the_next() {
    let ceiling = Ceiling::new();
    let g = corpus();
    ceiling.sample(0);
    assert_eq!(seek(&g, "A").map(|ids| ids.len()), Some(1), "the fixture: the first build fits");
    let published = MEMORY_PUBLISHED_SINCE_SAMPLE.load(Relaxed);
    let held = g.memory_report().range_index_bytes as u64;
    assert!(
        published >= held && held > 0,
        "the first build published {held} bytes and {published} were counted as published since the sample"
    );
    // The governor's last sample, taken before the first build published:
    // room for the second build's reservation and half of what the first
    // published, no more.
    // In whole MiB, as the governor samples: rounded down, so the room is
    // never more than that.
    let room = RESERVED + held / 2;
    MEMORY_RSS_MB.store(BUILD_LINE_MB - room / MIB, Relaxed);
    assert!(
        (BUILD_LINE_MB * MIB).saturating_sub(MEMORY_RSS_MB.load(Relaxed) * MIB) >= RESERVED,
        "the fixture: the second build fits beside the sample alone"
    );
    let declined_before = builds_in_flight().declined;
    let (second, lines) = logged(|| seek(&g, "B"));
    assert!(
        second.is_none(),
        "the second build was started beside a sample that does not show the {held} bytes the first published: \
         the process would settle past the line both were held to"
    );
    assert_eq!(builds_in_flight().declined, declined_before + 1, "the declined build is counted");
    let named: Vec<&String> = lines.iter().filter(|l| l.contains("did not build the range index over (:B).k")).collect();
    assert_eq!(named.len(), 1, "a declared index's first decline is named once: {lines:?}");
    assert_eq!(rows(&g, "MATCH (n:B {k: 5}) RETURN n.k"), vec![vec![Value::Int(5)]], "the seek scans and answers alike");
    // The governor's next sample shows what the first build published, and
    // the second still does not fit: what was counted was what is held.
    ceiling.sample(MEMORY_RSS_MB.load(Relaxed) + held.div_ceil(MIB));
    assert!(seek(&g, "B").is_none(), "the next sample shows the first index, and the second still does not fit");
    // Room made: it is built.
    ceiling.sample(0);
    assert_eq!(seek(&g, "B").map(|ids| ids.len()), Some(1), "with room, the declined index is built");
    drop(ceiling);
}

/// THE BLOCK CACHE WILL FILL TO ITS TARGET. A build that fits beside the
/// sample, and not beside the sample and the room the cache will take before
/// it reaches its target, is declined: the warm read records into a cache
/// that went on filling after every build was admitted. Once the cache holds
/// its target there is no such room, and the build fits.
#[test]
fn a_build_counts_the_room_the_block_cache_will_take_up_to_its_target() {
    let ceiling = Ceiling::new();
    let g = corpus();
    let room = RESERVED + 2 * MIB;
    ceiling.sample(BUILD_LINE_MB - room.div_ceil(MIB));
    // The cache will take 4 MiB more before it reaches its target.
    MEMORY_CACHE_ROOM_MB.store(4, Relaxed);
    let declined_before = builds_in_flight().declined;
    assert!(
        seek(&g, "A").is_none(),
        "a build that fits only while the block cache takes none of the room it will take to its target was started"
    );
    assert_eq!(builds_in_flight().declined, declined_before + 1, "the declined build is counted");
    assert_eq!(rows(&g, "MATCH (n:A {k: 5}) RETURN n.k"), vec![vec![Value::Int(5)]], "the seek scans and answers alike");
    // The cache at its target: no room left to take, and the build fits.
    MEMORY_CACHE_ROOM_MB.store(0, Relaxed);
    assert_eq!(seek(&g, "A").map(|ids| ids.len()), Some(1), "with the cache at its target, the build fits");
    drop(ceiling);
}

/// A label with ten nodes, `k` on each, its index declared: a build over it
/// reserves a few kilobytes, a SMALL build (ledger L-2055).
fn ten(g: &Graph, label: &str) {
    rows(g, &format!("UNWIND range(1, 10) AS i CREATE (:{label} {{k: i}})"));
    let ddl = engram_cypher::parse_any(&format!("CREATE INDEX {label}_k FOR (n:{label}) ON (n.k)")).expect("parse");
    engram_graph::run_stmt(g, &ddl, BTreeMap::new()).expect("declare the index");
}

/// Reserve `bytes` in flight, as builds of other graphs would, put back
/// when dropped.
struct InFlight(u64, &'static std::sync::atomic::AtomicU64);

impl InFlight {
    fn of(bytes: u64, at: &'static std::sync::atomic::AtomicU64) -> InFlight {
        at.fetch_add(bytes, Relaxed);
        InFlight(bytes, at)
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.1.fetch_sub(self.0, Relaxed);
    }
}

/// A BUILD UNDER THE SMALL FLOOR IS ADMITTED PAST THE HIGH-WATER MARK
/// BESIDE A LARGE RESERVATION (ledger L-2055). On a loaded server a rebuild of a
/// 0 MB declared index was declined as past the low-water mark beside a
/// 1,094 MB reservation of a build in flight, and its point poll scanned
/// its label, a gigabyte a call. A build of a megabyte or less reads what
/// the scan it replaces reads and holds at most a megabyte more: at 92% of
/// the ceiling, a gigabyte reserved beside it, it is built.
#[test]
fn a_build_under_the_small_floor_is_admitted_past_the_high_water_mark_beside_a_large_reservation() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ten(&g, "C");
    let ceiling = Ceiling::new();
    ceiling.sample(CEILING_MB * 92 / 100);
    let _reserved = InFlight::of(1 << 30, &engram_graph::build_budget::DERIVED_BUILD_BYTES_RESERVED);
    assert!(seek(&g, "C").is_some(), "a build of a few kilobytes was declined past the low-water mark");
}

/// SMALL BUILDS PAST THEIR CAP TOGETHER ARE DECLINED: 64 MiB of small
/// builds in flight, the next is judged as any build is, and past the
/// low-water mark it is declined; at 97% of the ceiling or more, so is any
/// small build.
#[test]
fn small_builds_past_their_cap_together_are_declined() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ten(&g, "C");
    ten(&g, "E");
    let ceiling = Ceiling::new();
    ceiling.sample(CEILING_MB * 92 / 100);
    {
        let _small = InFlight::of(64 << 20, &engram_graph::build_budget::SMALL_BUILD_BYTES_RESERVED);
        assert!(seek(&g, "C").is_none(), "a small build past the small builds' cap was built past the low-water mark");
    }
    ceiling.sample(CEILING_MB * 97 / 100);
    assert!(seek(&g, "E").is_none(), "a small build was built at 97% of the ceiling");
}

/// AN UNDECLARED BUILD IS DECLINED WHILE THE RECLAIM IS ACTIVE (ledger
/// L-2055): built for speed alone, the reclaim would let it go again. With
/// room for every build, an undeclared index over 25,000 rows is declined
/// while the server says its reclaim is at work, and built once it is not;
/// a declared one is built either way.
#[test]
fn an_undeclared_build_is_declined_while_the_reclaim_is_active() {
    let g = corpus();
    rows(&g, &format!("UNWIND range(1, {ROWS}) AS i CREATE (:D {{k: i}})"));
    let _ceiling = Ceiling::new();
    let was = engram_graph::build_budget::RECLAIM_ACTIVE.swap(true, Relaxed);
    let undeclared = seek(&g, "D");
    let declared = seek(&g, "A");
    engram_graph::build_budget::RECLAIM_ACTIVE.store(false, Relaxed);
    let after = seek(&g, "D");
    engram_graph::build_budget::RECLAIM_ACTIVE.store(was, Relaxed);
    assert!(undeclared.is_none(), "an undeclared build was made while the reclaim was at work");
    assert!(declared.is_some(), "a declared build was declined while the reclaim was at work");
    assert!(after.is_some(), "the undeclared build was declined once the reclaim was done");
}
