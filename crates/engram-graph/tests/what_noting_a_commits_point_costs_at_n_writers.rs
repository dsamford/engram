#![allow(clippy::disallowed_methods)]
//! What noting a commit's point costs a write, at one writer of a graph and
//! at many (ledger L-1116; remediation plan G9).
//!
//! A bookmark names the latest of its graph's commits a read could have
//! seen ([`Graph::visible_point`]), so every commit of a graph is entered
//! among its unnoted commits as the store allocates it, before any of its
//! rows can be visible, and noted once they are: one `fetch_max` and a short
//! section of the graph's latch of unnoted commits at each end (an insert,
//! then a trim), on every commit of the graph, a bulk-ingest row put
//! included. Alone that measured about 31 ns a commit on one thread. Many
//! writers of one graph share the latch's cache line, beside the commit word
//! RP6 budgets, and none of it had been measured under them.
//!
//! Noting cannot be switched off safely: a commit not entered could be
//! visible before a bookmark names it. So there is no arm without it, and
//! the measure is the one posture at 1, 2, 4, 8, 16 and 32 writers of one
//! graph (`ENGRAM_MEASURE_WRITERS` sets others), in two parts:
//!
//! - **the noting alone**, here: each writer noting commits as a commit does
//!   and doing nothing else ([`levers::note_a_commit`]), its timestamps drawn
//!   from one counter so the writers' commits interleave as concurrent ones
//!   do — the contended cost of the two sections and the two maxima;
//! - **the commits** — row puts, short transactions of two nodes, and
//!   bulk-ingest loads of 2,000 pairs, a commit for every row put — timed by
//!   `notingcost` (engram-bench, `engram_bench::noting`), the commits a load
//!   made reported beside it.
//!
//! # Why the commits are timed elsewhere
//!
//! The noting alone is reached only through the measurement levers, which
//! the hygiene gate holds to this crate's own tests, and this crate's test
//! binaries are built with its test features (`race-hooks-for-test`,
//! `misroute-for-test` and `commit-word-levers`, its own `[dev-dependencies]`
//! entry). In this binary a `Graph` carries the race hooks' fields, and every
//! commit reads the commit-window and commit-record hooks' flags and the
//! commit word's lever, which no serving build has: commits timed here would
//! be a test build's, slower by those reads, on the side of the budget's
//! ratio that a slower figure flatters. engram-bench enables none of them,
//! so `notingcost`'s commits are a serving build's. The noting alone cannot
//! be timed there: its figure is this test build's, labelled so where it is
//! printed, its `Graph` laid out with the hooks' fields among the latch and
//! the two words it contends on.
//!
//! The suite checks here what only this crate's tests can read: that the
//! statements `notingcost` times leave none of their commits unnoted
//! ([`levers::unnoted_commits`]), from four writers at once, and that the
//! check refuses a commit allocated and not yet noted.
//!
//! Each figure is the wall time per writer's note, and the notes a second
//! across the writers; seven samples (`ENGRAM_MEASURE_SAMPLES` sets
//! another), each on a graph of its own; medians with their ranges. Every
//! sample checks that its notes left none unnoted and the point at the
//! latest of them. A breach of the expectation (the noting alone a small part
//! of a commit at every writer count) goes to the owner with its design: a
//! lock-free per-graph slot array, a mutex for its overflow.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`.

// THE ALLOCATOR THE SERVER RUNS ON. The benchmark machine runs this measurement
// built for musl, whose system allocator is a single arena: concurrent
// allocation serialises on its lock and multi-GB churn collapses it
// (engram-server's Cargo.toml), so a figure taken on it would not be the
// server's. musl-only, as in `engram-server`; `build-v12-pod.sh` refuses a
// measurement binary built without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::Instant;

use engram_cypher::{Value, parse_any, stmt::Stmt};
use engram_graph::{Graph, levers, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SAMPLES: usize = 7;
const WRITERS: [usize; 6] = [1, 2, 4, 8, 16, 32];

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(7), Namespace(1))
}

fn parse(q: &str) -> Stmt {
    parse_any(q).expect("parses")
}

fn props(pairs: &[(&str, Value)]) -> BTreeMap<String, Value> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

fn samples() -> usize {
    std::env::var("ENGRAM_MEASURE_SAMPLES").ok().and_then(|s| s.parse().ok()).filter(|n| *n > 0).unwrap_or(SAMPLES)
}

fn writer_counts() -> Vec<usize> {
    std::env::var("ENGRAM_MEASURE_WRITERS")
        .ok()
        .map(|s| s.split(',').filter_map(|n| n.trim().parse().ok()).filter(|n| *n > 0).collect::<Vec<usize>>())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| WRITERS.to_vec())
}

/// One shape: its name, its operations a writer, the fewest commits one of
/// them makes, and its work: writer `w` of `writers` on `g`, making `n`.
/// The commit shapes are the statements `notingcost` times
/// (`engram_bench::noting`), written the same way.
struct Shape {
    name: &'static str,
    per_writer: usize,
    least_commits: u64,
    work: fn(&Graph, usize, usize, &AtomicU64),
}

fn row_puts(g: &Graph, w: usize, n: usize, _: &AtomicU64) {
    for i in 0..n as i64 {
        let id = (w as i64) << 32 | i;
        g.create_node(&["N".into()], &props(&[("i", Value::Int(id))])).expect("node");
    }
}

fn short_transactions(g: &Graph, w: usize, n: usize, _: &AtomicU64) {
    for i in 0..n as i64 {
        let id = (w as i64) << 32 | i;
        g.begin_txn().expect("begin");
        g.create_node(&["T".into()], &props(&[("i", Value::Int(id))])).expect("node");
        g.create_node(&["T".into()], &props(&[("i", Value::Int(-id))])).expect("node");
        g.commit_txn().expect("commit");
    }
}

/// The pairs one bulk load writes.
const PAIRS: usize = 2_000;

fn bulk_ingest(g: &Graph, w: usize, n: usize, _: &AtomicU64) {
    let q = parse(&format!("UNWIND range(1, {PAIRS}) AS i CREATE (:B {{w: {w}, i: i}})-[:R {{w: i}}]->(:C {{i: i}})"));
    for _ in 0..n {
        std::hint::black_box(run_stmt(g, &q, BTreeMap::new()).expect("a bulk load"));
    }
}

fn noting_alone(g: &Graph, _: usize, n: usize, ts: &AtomicU64) {
    for _ in 0..n {
        levers::note_a_commit(g, ts.fetch_add(1, Ordering::Relaxed) + 1);
    }
}

/// A row put and a transaction are one commit each; a bulk load commits
/// every row put, so at least one a pair.
static SHAPES: [Shape; 4] = [
    Shape { name: "row puts", per_writer: 2_000, least_commits: 1, work: row_puts },
    Shape { name: "short transactions", per_writer: 1_000, least_commits: 1, work: short_transactions },
    Shape { name: "bulk-ingest loads of 2,000 pairs", per_writer: 1, least_commits: PAIRS as u64, work: bulk_ingest },
    Shape { name: "the noting alone", per_writer: 100_000, least_commits: 0, work: noting_alone },
];

/// What a sample left: the wall time per writer's operation in
/// nanoseconds, and why its graph is not as every noted commit leaves one,
/// if it is not.
fn sample(shape: &Shape, writers: usize, per_writer: usize) -> (f64, Option<String>) {
    let g = graph();
    if shape.name.starts_with("bulk") {
        g.set_bulk_ingest(true).expect("bulk on");
    }
    let seq_before = g.commit_seq();
    let ts = AtomicU64::new(g.commit_point());
    let start = Barrier::new(writers + 1);
    let wall = std::thread::scope(|s| {
        let hs: Vec<_> = (0..writers)
            .map(|w| {
                let (g, start, ts) = (&g, &start, &ts);
                s.spawn(move || {
                    start.wait();
                    (shape.work)(g, w, per_writer, ts);
                })
            })
            .collect();
        start.wait();
        let t = Instant::now();
        for h in hs {
            h.join().expect("a writer");
        }
        t.elapsed()
    });
    if shape.name.starts_with("bulk") {
        g.set_bulk_ingest(false).expect("bulk off");
    }
    (wall.as_nanos() as f64 / per_writer as f64, all_noted(&g, seq_before, shape, writers, per_writer))
}

/// Why `g`'s commits are not as noted commits leave them, or `None`: every
/// commit allocated was noted, the visible point is the noted one, and —
/// for the shapes that commit through the store — the sequence moved by the
/// commits the writers' operations make at least.
fn all_noted(g: &Graph, seq_before: u64, shape: &Shape, writers: usize, per_writer: usize) -> Option<String> {
    let unnoted = levers::unnoted_commits(g);
    if unnoted > 0 {
        return Some(format!("{unnoted} commit(s) were left unnoted"));
    }
    if g.visible_point() != g.commit_point() {
        return Some(format!("the visible point {} is not the noted point {}", g.visible_point(), g.commit_point()));
    }
    let moved = g.commit_seq() - seq_before;
    let made = (writers * per_writer) as u64;
    let committing = shape.least_commits > 0;
    if committing && moved < made * shape.least_commits {
        return Some(format!(
            "{moved} commit(s) published, where the writers' {made} operation(s) make {} at least",
            made * shape.least_commits
        ));
    }
    if !committing && g.commit_point() < made {
        return Some(format!("the noted point {} is below the {made} notes made", g.commit_point()));
    }
    None
}

/// Every commit of the statements `notingcost` times is noted, at every
/// shape and from many writers at once: none is left unnoted, the graph's
/// visible point is its noted point, and every commit published, a bulk load
/// one for each row put. And the noting alone, from many writers whose
/// timestamps interleave, leaves none unnoted and the point at the latest of
/// them. A sample that did not is refused by name, so a figure is only ever
/// a noted commit's.
#[test]
fn every_commit_the_noting_harness_times_is_noted() {
    for shape in &SHAPES {
        let per_writer = (shape.per_writer / 50).max(1);
        let (_, broken) = sample(shape, 4, per_writer);
        assert_eq!(broken, None, "{} at four writers", shape.name);
    }
    // One note on its own: nothing left unnoted, and the point the note's.
    let g = graph();
    let at = g.commit_point() + 5;
    levers::note_a_commit(&g, at);
    assert_eq!(levers::unnoted_commits(&g), 0);
    assert_eq!(g.commit_point(), at, "the noted point is the latest note");
}

/// The shape named `name`.
fn shape(name: &str) -> &'static Shape {
    SHAPES.iter().find(|s| s.name == name).unwrap_or_else(|| panic!("no shape named {name}"))
}

/// The check every sample passes refuses what it must. Inside a commit's
/// window — its rows visible and the graph not yet having noted it, where
/// `Graph::set_commit_window_hook_for_test` runs, as a reader on another
/// worker would land — the commit is allocated and unnoted, and the check
/// names it; once the commit has returned, the same check passes. Writers
/// that published fewer commits than they made, and notes that left the
/// point below them, are refused too. A check that could not refuse would
/// let a figure stand for commits nothing noted.
#[test]
fn a_commit_not_yet_noted_is_refused_by_name() {
    let g = graph();
    let seq_before = g.commit_seq();
    let inside: Arc<Mutex<Option<Option<String>>>> = Arc::default();
    {
        let inside = Arc::clone(&inside);
        g.set_commit_window_hook_for_test(Some(Arc::new(move |g: &Graph, _| {
            let why = all_noted(g, seq_before, shape("row puts"), 1, 1);
            *inside.lock().unwrap_or_else(|e| e.into_inner()) = Some(why);
        })));
    }
    g.create_node(&["N".into()], &props(&[("i", Value::Int(1))])).expect("node");
    let inside = inside.lock().unwrap_or_else(|e| e.into_inner()).take().expect("the hook ran inside the commit");
    let why = inside.expect("a commit allocated and not yet noted was not refused");
    assert!(why.contains("1 commit(s) were left unnoted"), "{why}");
    assert_eq!(all_noted(&g, seq_before, shape("row puts"), 1, 1), None, "the commit, noted");
    // Writers said to have made one operation more than the commits published.
    let moved = g.commit_seq() - seq_before;
    let more = usize::try_from(moved).expect("commits") + 1;
    let why = all_noted(&g, seq_before, shape("row puts"), 1, more).expect("fewer commits published than made");
    assert!(
        why.contains(&format!("{moved} commit(s) published, where the writers' {more} operation(s) make {more} at least")),
        "{why}"
    );
    // A bulk load that committed once, not each row put.
    let why = all_noted(&g, seq_before, shape("bulk-ingest loads of 2,000 pairs"), 1, 1).expect("one commit a load");
    assert!(why.contains("make 2000 at least"), "{why}");
    let past = usize::try_from(g.commit_point()).expect("a point") + 1;
    let why = all_noted(&g, seq_before, shape("the noting alone"), 1, past).expect("notes past the noted point");
    assert!(why.contains("is below the"), "{why}");
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_noting_a_commits_point_costs_at_n_writers() {
    let rounds = samples();
    let notes = shape("the noting alone");
    println!(
        "# what noting a commit's point costs at N writers of one graph, the noting alone: {rounds} samples; \
         build={} ({} CPUs); a TEST build, with engram-graph's test features (race-hooks-for-test, \
         misroute-for-test, commit-word-levers): its Graph carries the race hooks' fields. The commits it is \
         weighed against are notingcost's (engram-bench), a serving build's",
        if cfg!(debug_assertions) { "debug" } else { "release" },
        std::thread::available_parallelism().map_or(0, |n| n.get()),
    );
    println!("| writers | ns a writer's note (median [range]) | notes a second (median) |");
    println!("|---:|---|---:|");
    for writers in writer_counts() {
        let mut v = Vec::new();
        for r in 0..rounds {
            let (ns, broken) = sample(notes, writers, notes.per_writer);
            assert_eq!(broken, None, "{} at {writers} writers, sample {r}", notes.name);
            v.push(ns);
        }
        v.sort_by(|a, b| a.total_cmp(b));
        let (m, lo, hi) = (v[v.len() / 2], v[0], v[v.len() - 1]);
        let per_s = writers as f64 * 1e9 / m;
        println!("| {writers} | {m:.0} [{lo:.0} .. {hi:.0}] | {per_s:.0} |");
    }
}
