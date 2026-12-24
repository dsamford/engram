#![allow(clippy::disallowed_methods)]
//! What reading a read-only explicit transaction at its snapshot costs a
//! statement (L-1088), as same-binary measurements of its arms.
//!
//! A statement of an explicit transaction that has written nothing reads the
//! transaction's snapshot. While its graph stands as it did then
//! (`Graph::stands_at`), the graph answers, and the cost is the snapshot's
//! point taken at `BEGIN` (`Graph::open_txn_at`) and the graph asked twice
//! around the statement whether it still stands there. Once another session
//! has committed to the graph, the transaction reads a point-in-time view at
//! its snapshot (`Graph::view_at_snapshot`), which takes what its statements
//! read — a label's membership, a range index — from the graph, carried to the
//! snapshot over what changed since. A view with no graph to take them from
//! (`Graph::as_of`) builds them from the stored versions, as every view did
//! when the first figures below were taken.
//!
//! Measurements, not gates, each `#[ignore]`d. None runs on the development
//! machine (the owner's direction, 2026-10-19); where they run is the
//! owner's to place, and a figure from the benchmark machine is built for musl with
//! the server's allocator (below, and `measurements/pod/build-v12-pod.sh`).
//! Seven samples per arm by default (`ENGRAM_MEASURE_SAMPLES` sets another),
//! the arms rotating which goes first; medians with their ranges.
//!
//! # What reading at the snapshot costs a statement
//!
//! `what_reading_a_read_only_transaction_at_its_snapshot_costs`: a point read
//! by an indexed property, and a count over a range of it, on a graph of
//! `DOCS` documents, in four arms:
//!
//! - **read committed**: the statement on the graph in the transaction, as it
//!   ran before the snapshot was read (the newest committed versions);
//! - **at the snapshot, unmoved**: the snapshot's point taken, the graph
//!   asked whether it stands there before and after;
//! - **at the snapshot, moved, the view seeded**: another commit lands after
//!   `BEGIN` (untimed), and the statement reads the transaction's view at the
//!   snapshot, taken for it from the graph;
//! - **at the snapshot, moved, the view unseeded**: the same, through a view
//!   built from the stored versions (`Graph::as_of`, which has no graph to
//!   take its structures from) — the arm the first figures below were.
//!
//! `ENGRAM_MEASURE_DECLARED` declares that many more range indexes beside the
//! documents', on labels no document carries (none by default): the
//! catalogue of declared indexes a view takes from its graph or reads from
//! the store at its first statement, about 907 definitions on the production
//! mirror (ledger L-2002). Each traced view says which it did.
//!
//! # A traversal at the snapshot
//!
//! `what_a_traversal_in_a_read_only_transaction_costs`: on a graph of
//! `PEOPLE` people (`ENGRAM_MEASURE_PEOPLE` sets another number), each
//! knowing two others, three statements a traversal of many nodes reads —
//! the count of a hop (a degree per person), an expansion summing the far
//! ends, and the count of a relationship type — read committed, and moved,
//! on the transaction's view seeded from the graph and on one built from the
//! stored versions (a view takes its graph's adjacency tables, degrees and
//! relationship counts too, the second stage of L-1088's remedy). The moving
//! commit makes a relationship, so the adjacency moves. Each view arm traced
//! once after: the engine's counters it moved most, among them the tables
//! taken and built.
//!
//! # A view beside writers
//!
//! `what_a_view_beside_writers_costs`: the two view arms while 1 and 4
//! writer threads commit one-node transactions to the indexed label back to
//! back, beside the graph's maintenance pass and another session's read
//! every 100 ms (`ENGRAM_MEASURE_REFRESH_MS`), as a server runs them. Each
//! transaction waits for its graph to move past its snapshot,
//! then takes its view and runs the point read on it; timed from taking the
//! view to the read's answer. Reported per view: microseconds, the stored
//! versions read (`store.gets`), the structures taken from the graph and
//! built (`engram_view_structures_seeded_total`, `..._built_total`), and the
//! writers' commits a second.
//!
//! # What the views and the logs they keep hold
//!
//! `what_the_views_of_a_graphs_transactions_hold`: on a graph of documents
//! each citing two others, beside one writer of documents and one of
//! citations, as many transactions as the graph keeps views for
//! (`SNAPSHOT_VIEWS_MAX`), each having read its view once — the point read and
//! a traversal of every citation, so each view holds a membership, a range
//! index and an adjacency table — all held at once while the writers go on
//! and the graph reads and repairs its own. Reported: the process's resident
//! bytes before and while they are held (`/proc/self/statm`, so on Linux
//! only); the entries and bytes the graph's change logs hold for them, its
//! label, property and adjacency logs, beside what they hold with no
//! transaction open; and the adjacency entries the views hold, shared with
//! the graph's tables, of bases the graph has let go, and their own
//! (`Graph::view_adjacency_held`). The allocator keeps what it frees for
//! reuse, so run one arm a process for a clean resident figure:
//! `ENGRAM_MEASURE_ARM` = `seeded` or `unseeded`.
//!
//! # Many sessions beginning at once
//!
//! `what_beginning_on_many_sessions_costs`: 1, 4 and 16 threads beginning and
//! ending transactions on one graph at once, beside one writer. `BEGIN` takes
//! the graph's change-log pin, a map behind one lock per graph, and the end
//! lets it go, as a prune reads it; reported: nanoseconds per `BEGIN` and end
//! as it is, and as it was before the snapshot was read (`Graph::open_txn`
//! and the visible point).
//!
//! # Ten thousand tenants
//!
//! `what_ten_thousand_tenants_views_cost`: `ENGRAM_MEASURE_TENANTS` graphs
//! (10,000 by default, the owner's scale point) on one store, each of
//! `TENANT_DOCS` documents under an index, each with one read-only
//! transaction open and one writer thread committing to every graph in turn.
//! Each transaction reads its view once its graph has moved. Reported: what
//! a view costs at that scale, the share taken from its graph, the resident
//! bytes before the transactions, with every one open, and with every view
//! held, and the change logs' entries and bytes summed over the graphs.
//!
//! # The commands
//!
//! On a host the owner places it on, in release:
//! `cargo test --release -p engram-graph --test a_read_only_transaction_at_its_snapshot_cost -- --ignored --nocapture`
//! runs every measurement; a name after `--nocapture` runs one, for example
//! `what_ten_thousand_tenants_views_cost`. Built for the benchmark machine, the test
//! binary is the one `cargo test --release --target x86_64-unknown-linux-musl
//! -p engram-graph --test a_read_only_transaction_at_its_snapshot_cost
//! --no-run` names, run as `<binary> --ignored --nocapture --exact <name>`.
//!
//! # What they showed before the remedy (Windows, release, 2026-10-17)
//!
//! Taken before views took their structures from the graph and before
//! `BEGIN` stopped spinning. The figures after are owed (L-1088).
//!
//! An indexed point read on 100,000 documents: 17.5 us a transaction read
//! committed, 10.0 us at the snapshot unmoved, 288,566 us on a view (seven
//! samples); a count over a range of it 9.5 ms, 8.4 ms and 361.5 ms. The
//! view's counters, one moved point read traced: 100,006 store gets and
//! 100,009 keys encoded, one membership snapshot and one range index built —
//! the view read every document's stored version to build the label's
//! membership and the index, for one row. Beside one writer committing about
//! 160,000 one-node transactions a second, 98.9% of transactions read a view
//! (1.2% took their snapshot while the graph was publishing); beside four,
//! 100% (98.8%); beside one writing directly, 99.7% (1.7%); beside four,
//! 99.9% (91%). `BEGIN` took 1.1 us and 1.6 us beside one writer against
//! 0.12 us as it was, and 9.5 us and 10.3 us beside four against 0.20 us
//! and 0.32 us: the bounded spin, which beside four mostly ends with no
//! quiet instant found.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

// THE ALLOCATOR THE SERVER RUNS ON, for a run of this measurement built for
// musl, whose system allocator is a single arena: concurrent allocation
// serialises on its lock (engram-server's Cargo.toml), and the writers beside
// the transactions allocate on every commit, so a figure taken on it would not
// be the server's. musl-only, as in `engram-server`; `build-v12-pod.sh`
// refuses a measurement binary built without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use engram_cypher::{Value, parse_any, stmt::Stmt};
use engram_graph::{Graph, SNAPSHOT_VIEWS_MAX, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SAMPLES: usize = 7;
const DOCS: i64 = 100_000;
const TXNS: usize = 200;

fn samples() -> usize {
    env_usize("ENGRAM_MEASURE_SAMPLES", SAMPLES)
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|s| s.parse().ok()).filter(|n| *n > 0).unwrap_or(default)
}

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.total_cmp(b));
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

fn parse(q: &str) -> Stmt {
    parse_any(q).expect("parses")
}

fn docs() -> Graph {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    fill(&g, DOCS);
    for k in 0..env_usize("ENGRAM_MEASURE_DECLARED", 0) {
        let declare = format!("CREATE INDEX declared_{k} FOR (x:Declared{}) ON (x.p{k})", k % 64);
        run_stmt(&g, &parse(&declare), BTreeMap::new()).expect("a declared index");
    }
    g
}

/// `n` documents `(:Doc {i})`, `i` from 1, under a declared index on `i`.
fn fill(g: &Graph, n: i64) {
    run_stmt(g, &parse("CREATE INDEX doc_i FOR (d:Doc) ON (d.i)"), BTreeMap::new()).expect("index");
    let fill = parse(&format!("UNWIND range(1, {n}) AS i CREATE (:Doc {{i: i}})"));
    run_stmt(g, &fill, BTreeMap::new()).expect("filled");
}

/// The point read's parameters for document `i` of `docs`.
fn at_doc(i: usize, docs: i64) -> BTreeMap<String, Value> {
    [("i".to_string(), Value::Int((i as i64 * 7_919) % docs + 1))].into_iter().collect()
}

/// The process's resident bytes (`/proc/self/statm`'s second field, in
/// pages of 4 KiB, x86-64 Linux's), or `None` where there is no such file.
fn resident_bytes() -> Option<u64> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    Some(pages * 4_096)
}

/// `b` as MiB, or why there is no figure.
fn mib(b: Option<u64>) -> String {
    b.map_or_else(|| "(no /proc/self/statm here)".to_string(), |b| format!("{:.1} MiB", b as f64 / 1_048_576.0))
}

/// The difference between two resident figures, as MiB.
fn mib_delta(before: Option<u64>, after: Option<u64>) -> String {
    match (before, after) {
        (Some(b), Some(a)) => format!("{:+.1} MiB", (a as f64 - b as f64) / 1_048_576.0),
        _ => "(no /proc/self/statm here)".to_string(),
    }
}

/// What the graph's change logs hold, in a line.
fn logs_held(g: &Graph) -> String {
    let h = g.change_log_entries_held();
    format!(
        "label logs {} entries ({:.1} KiB), property logs {} entries ({:.1} KiB), adjacency logs {} entries ({:.1} KiB)",
        h.label_entries,
        h.label_bytes as f64 / 1_024.0,
        h.prop_entries,
        h.prop_bytes as f64 / 1_024.0,
        h.adj_entries,
        h.adj_bytes as f64 / 1_024.0
    )
}

/// The engine's own count of views' structures taken from their graph and
/// built from the stored versions, process-wide.
fn view_structures() -> (u64, u64) {
    (
        engram_graph::counters::VIEW_STRUCTURES_SEEDED.load(Ordering::Relaxed),
        engram_graph::counters::VIEW_STRUCTURES_BUILT.load(Ordering::Relaxed),
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Arm {
    ReadCommitted,
    Unmoved,
    Moved,
    MovedUnseeded,
}

/// `TXNS` transactions of one statement each in `arm`: microseconds per
/// transaction, the moving commits untimed.
fn sample(g: &Arc<Graph>, arm: Arm, q: &Stmt, want: &[Vec<Value>], round: usize) -> f64 {
    let mover = parse("CREATE (:Other {i: 1})");
    let mut timed = Duration::ZERO;
    for t in 0..TXNS {
        let params = at_doc(round * TXNS + t, DOCS);
        match arm {
            Arm::ReadCommitted => {
                let started = Instant::now();
                let txn = g.open_txn();
                let (txn, r) = g.with_txn(txn, || run_stmt(g, q, params));
                timed += started.elapsed();
                assert_eq!(r.expect("the read").rows.len(), want.len());
                g.rollback_owned(txn);
            }
            Arm::Unmoved => {
                let started = Instant::now();
                let (txn, at) = g.open_txn_at();
                assert!(g.stands_at(&at), "the graph moved in the unmoved arm");
                let (txn, r) = g.with_txn(txn, || run_stmt(g, q, params));
                assert!(g.stands_at(&at));
                timed += started.elapsed();
                assert_eq!(r.expect("the read").rows.len(), want.len());
                g.rollback_owned(txn);
            }
            Arm::Moved | Arm::MovedUnseeded => {
                let (txn, at) = g.open_txn_at();
                run_stmt(g, &mover, BTreeMap::new()).expect("another session's commit");
                let started = Instant::now();
                assert!(!g.stands_at(&at), "the graph did not move in the moved arm");
                let (view, hold) = if arm == Arm::Moved {
                    let (view, hold) = g.view_at_snapshot(&at).expect("the view");
                    (view, Some(hold))
                } else {
                    (g.as_of(at.ts).expect("the unseeded view"), None)
                };
                let (txn, r) = g.with_txn(txn, || run_stmt(&view, q, params));
                timed += started.elapsed();
                assert_eq!(r.expect("the read").rows.len(), want.len());
                drop((view, hold));
                g.rollback_owned(txn);
            }
        }
    }
    timed.as_secs_f64() * 1e6 / TXNS as f64
}

#[test]
#[ignore]
fn what_reading_a_read_only_transaction_at_its_snapshot_costs() {
    let n = samples();
    let g = Arc::new(docs());
    let arms = [
        (Arm::ReadCommitted, "read committed (before)"),
        (Arm::Unmoved, "at the snapshot, unmoved"),
        (Arm::Moved, "at the snapshot, moved (the view seeded from the graph)"),
        (Arm::MovedUnseeded, "at the snapshot, moved (the view built from the stored versions)"),
    ];
    for (shape, q, want) in [
        ("a point read by an indexed property", "MATCH (d:Doc {i: $i}) RETURN d.i AS i", vec![vec![Value::Int(0)]]),
        ("a count over a range of it", "MATCH (d:Doc) WHERE d.i >= $i AND d.i < $i + 100 RETURN count(d) AS n", vec![vec![Value::Int(0)]]),
    ] {
        let q = parse(q);
        let mut per: [Vec<f64>; 4] = Default::default();
        for round in 0..n {
            for k in 0..arms.len() {
                let a = (k + round) % arms.len();
                per[a].push(sample(&g, arms[a].0, &q, &want, round));
            }
        }
        for (a, (_, name)) in arms.iter().enumerate() {
            let (m, lo, hi) = median(per[a].clone());
            eprintln!("[L-1088] {shape}, {name}: {m:.1} us per transaction ({lo:.1}-{hi:.1})");
        }
        // Where a view's time goes: one moved transaction in each view arm,
        // traced, and the engine's counters it moved most — what the view
        // built, and from how many stored rows.
        for (seeded, arm) in [(true, "seeded"), (false, "unseeded")] {
            let (txn, at) = g.open_txn_at();
            run_stmt(&g, &parse("CREATE (:Other {i: 1})"), BTreeMap::new()).expect("another session's commit");
            let params = at_doc(4_241, DOCS);
            let (r, t) = engram_observe::with_trace(|| {
                if seeded {
                    let (view, _hold) = g.view_at_snapshot(&at).expect("the view");
                    g.with_txn(txn, || run_stmt(&view, &q, params))
                } else {
                    let view = g.as_of(at.ts).expect("the unseeded view");
                    g.with_txn(txn, || run_stmt(&view, &q, params))
                }
            });
            let (txn, r) = r;
            r.expect("the read");
            g.rollback_owned(txn);
            let mut moved: Vec<(&String, &u64)> = t.counters().iter().collect();
            moved.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
            for (name, n) in moved.into_iter().take(12) {
                eprintln!("[L-1088] {shape}, a {arm} view's counters: {n} {name}");
            }
            // Whether the view took its graph's catalogue of declared indexes
            // or read every `idx:` row and parsed each (ledger L-2002).
            let declared = 1 + env_usize("ENGRAM_MEASURE_DECLARED", 0);
            for name in [
                "graph.point-in-time view given its graph's declared-index catalogue",
                "graph.range index catalogue read from the store",
            ] {
                let n = t.counters().get(name).copied().unwrap_or(0);
                eprintln!("[L-2002] {shape}, a {arm} view, {declared} declared indexes: {n} {name}");
            }
        }
    }
}

const PEOPLE: i64 = 100_000;
/// Transactions a sample of a traversal arm: fewer than a point read's, as a
/// view built from the stored versions walks the graph for each.
const TRAVERSALS: usize = 20;

/// `people` people `(:P {i})`, `i` from 1, under an index on `i`, each
/// knowing two others.
fn people(people: i64) -> Graph {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    for q in [
        "CREATE INDEX p_i FOR (p:P) ON (p.i)".to_string(),
        format!("UNWIND range(1, {people}) AS i CREATE (:P {{i: i}})"),
        format!("UNWIND range(1, {people}) AS i MATCH (a:P {{i: i}}), (b:P {{i: i % {people} + 1}}) CREATE (a)-[:KNOWS]->(b)"),
        format!(
            "UNWIND range(1, {people}) AS i MATCH (a:P {{i: i}}), (b:P {{i: (i * 7) % {people} + 1}}) CREATE (a)-[:KNOWS]->(b)"
        ),
    ] {
        run_stmt(&g, &parse(&q), BTreeMap::new()).expect("the people");
    }
    g
}

/// `TRAVERSALS` transactions of one statement each in `arm`, the moving
/// commit a relationship made between two people, untimed: microseconds per
/// transaction.
fn traversal_sample(g: &Arc<Graph>, arm: Arm, q: &Stmt, people: i64, round: usize) -> f64 {
    let mut timed = Duration::ZERO;
    for t in 0..TRAVERSALS {
        let k = (round * TRAVERSALS + t) as i64;
        let mover = parse(&format!(
            "MATCH (a:P {{i: {}}}), (b:P {{i: {}}}) CREATE (a)-[:KNOWS]->(b)",
            (k * 7_919) % people + 1,
            (k * 104_729) % people + 1
        ));
        match arm {
            Arm::ReadCommitted | Arm::Unmoved => {
                let started = Instant::now();
                let txn = g.open_txn();
                let (txn, r) = g.with_txn(txn, || run_stmt(g, q, BTreeMap::new()));
                timed += started.elapsed();
                r.expect("the read");
                g.rollback_owned(txn);
            }
            Arm::Moved | Arm::MovedUnseeded => {
                let (txn, at) = g.open_txn_at();
                run_stmt(g, &mover, BTreeMap::new()).expect("another session's commit");
                let started = Instant::now();
                assert!(!g.stands_at(&at), "the graph did not move in the moved arm");
                let (view, hold) = if arm == Arm::Moved {
                    let (view, hold) = g.view_at_snapshot(&at).expect("the view");
                    (view, Some(hold))
                } else {
                    (g.as_of(at.ts).expect("the unseeded view"), None)
                };
                let (txn, r) = g.with_txn(txn, || run_stmt(&view, q, BTreeMap::new()));
                timed += started.elapsed();
                r.expect("the read");
                drop((view, hold));
                g.rollback_owned(txn);
            }
        }
    }
    timed.as_secs_f64() * 1e6 / TRAVERSALS as f64
}

#[test]
#[ignore]
fn what_a_traversal_in_a_read_only_transaction_costs() {
    let n = samples();
    let people_n = env_usize("ENGRAM_MEASURE_PEOPLE", PEOPLE as usize) as i64;
    let g = Arc::new(people(people_n));
    let arms = [
        (Arm::ReadCommitted, "read committed (before)"),
        (Arm::Moved, "at the snapshot, moved (the view seeded from the graph)"),
        (Arm::MovedUnseeded, "at the snapshot, moved (the view built from the stored versions)"),
    ];
    for (shape, q) in [
        ("the count of a hop", "MATCH (a:P)-[:KNOWS]->(b) RETURN count(*) AS n"),
        ("an expansion summing its far ends", "MATCH (a:P)-[:KNOWS]->(b) RETURN sum(b.i) AS s"),
        ("the count of a relationship type", "MATCH ()-[r:KNOWS]->() RETURN count(r) AS n"),
    ] {
        let q = parse(q);
        // The graph's own tables, built by a read of its own.
        run_stmt(&g, &q, BTreeMap::new()).expect("the graph's read");
        let mut per: [Vec<f64>; 3] = Default::default();
        for round in 0..n {
            for k in 0..arms.len() {
                let a = (k + round) % arms.len();
                per[a].push(traversal_sample(&g, arms[a].0, &q, people_n, round));
            }
        }
        for (a, (_, name)) in arms.iter().enumerate() {
            let (m, lo, hi) = median(per[a].clone());
            eprintln!("[L-1088] {shape}, {people_n} people, {name}: {m:.1} us per transaction ({lo:.1}-{hi:.1})");
        }
        for (seeded, arm) in [(true, "seeded"), (false, "unseeded")] {
            let (txn, at) = g.open_txn_at();
            let mover = parse("MATCH (a:P {i: 1}), (b:P {i: 2}) CREATE (a)-[:KNOWS]->(b)");
            run_stmt(&g, &mover, BTreeMap::new()).expect("another session's commit");
            let (r, t) = engram_observe::with_trace(|| {
                if seeded {
                    let (view, _hold) = g.view_at_snapshot(&at).expect("the view");
                    g.with_txn(txn, || run_stmt(&view, &q, BTreeMap::new()))
                } else {
                    let view = g.as_of(at.ts).expect("the unseeded view");
                    g.with_txn(txn, || run_stmt(&view, &q, BTreeMap::new()))
                }
            });
            let (txn, r) = r;
            r.expect("the read");
            g.rollback_owned(txn);
            let mut moved: Vec<(&String, &u64)> = t.counters().iter().collect();
            moved.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
            for (name, n) in moved.into_iter().take(12) {
                eprintln!("[L-1088] {shape}, a {arm} view's counters: {n} {name}");
            }
        }
    }
}

/// Writer threads beside the measured thread: each commits one-node
/// transactions to the indexed label back to back, documents past the ones
/// the reads look for, until `stop`. Counts its commits in `commits`.
///
/// And what a server runs beside them: its maintenance pass over the graph
/// (`Graph::refresh_stale_derived`) and another session's read through the
/// index, every `ENGRAM_MEASURE_REFRESH_MS` (100 by default; 0 runs
/// neither). With only views read, nothing else catches the graph's own
/// structures up, and a view would carry them over every commit since the
/// measurement began.
fn writers_beside<'s>(
    s: &'s std::thread::Scope<'s, '_>,
    g: &'s Arc<Graph>,
    writers: usize,
    stop: &'s AtomicBool,
    commits: &'s AtomicU64,
) {
    let tick_ms: u64 = std::env::var("ENGRAM_MEASURE_REFRESH_MS").ok().and_then(|s| s.parse().ok()).unwrap_or(100);
    if tick_ms > 0 {
        let g = Arc::clone(g);
        s.spawn(move || {
            let read = parse("MATCH (d:Doc {i: 1}) RETURN d.i AS i");
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(tick_ms));
                let _ = g.refresh_stale_derived();
                run_stmt(&g, &read, BTreeMap::new()).expect("another session's read");
            }
        });
    }
    for w in 0..writers {
        let g = Arc::clone(g);
        s.spawn(move || {
            let write = parse("CREATE (:Doc {i: $i})");
            let mut n = 0i64;
            while !stop.load(Ordering::Relaxed) {
                n += 1;
                let params: BTreeMap<String, Value> =
                    [("i".to_string(), Value::Int(DOCS * (2 + w as i64) + n))].into_iter().collect();
                let txn = g.open_txn();
                let (txn, r) = g.with_txn(txn, || run_stmt(&g, &write, params));
                r.expect("the write");
                g.commit_owned(txn).expect("the commit");
                commits.fetch_add(1, Ordering::Relaxed);
            }
        });
    }
}

/// What one sample of views beside writers saw, per view.
struct ViewsSample {
    us: f64,
    gets: f64,
    seeded: f64,
    built: f64,
    commits_a_second: f64,
}

/// `views` transactions on this thread beside `writers` writing threads,
/// each reading the point read on its view once the graph has moved: the
/// transaction's own view (`seeded`), or one built from the stored versions.
fn views_beside(g: &Arc<Graph>, writers: usize, seeded: bool, views: usize, round: usize) -> ViewsSample {
    let q = parse("MATCH (d:Doc {i: $i}) RETURN d.i AS i");
    let stop = AtomicBool::new(false);
    let commits = AtomicU64::new(0);
    std::thread::scope(|s| {
        let _stop = SetOnDrop(&stop);
        writers_beside(s, g, writers, &stop, &commits);
        let started = Instant::now();
        let mut timed = Duration::ZERO;
        let (seeded_before, built_before) = view_structures();
        let ((), t) = engram_observe::with_trace(|| {
            for v in 0..views {
                let (txn, at) = g.open_txn_at();
                while g.stands_at(&at) {
                    std::thread::yield_now();
                }
                let params = at_doc(round * views + v, DOCS);
                let t0 = Instant::now();
                let (view, hold) = if seeded {
                    let (view, hold) = g.view_at_snapshot(&at).expect("the view");
                    (view, Some(hold))
                } else {
                    (g.as_of(at.ts).expect("the unseeded view"), None)
                };
                let (txn, r) = g.with_txn(txn, || run_stmt(&view, &q, params));
                timed += t0.elapsed();
                assert_eq!(r.expect("the read").rows.len(), 1);
                drop((view, hold));
                g.rollback_owned(txn);
            }
        });
        let elapsed = started.elapsed();
        stop.store(true, Ordering::Relaxed);
        let (seeded_after, built_after) = view_structures();
        let gets = t.counters().get("store.gets").copied().unwrap_or(0);
        ViewsSample {
            us: timed.as_secs_f64() * 1e6 / views as f64,
            gets: gets as f64 / views as f64,
            seeded: (seeded_after - seeded_before) as f64 / views as f64,
            built: (built_after - built_before) as f64 / views as f64,
            commits_a_second: commits.load(Ordering::Relaxed) as f64 / elapsed.as_secs_f64(),
        }
    })
}

#[test]
#[ignore]
fn what_a_view_beside_writers_costs() {
    let n = samples();
    let views = env_usize("ENGRAM_MEASURE_VIEWS", 50);
    let g = Arc::new(docs());
    // The graph's own structures, built as a server's reads would have.
    run_stmt(&g, &parse("MATCH (d:Doc {i: 1}) RETURN d.i AS i"), BTreeMap::new()).expect("warm");
    for writers in [1, 4] {
        let mut per: [Vec<ViewsSample>; 2] = Default::default();
        for round in 0..n {
            let order: [usize; 2] = if round % 2 == 0 { [0, 1] } else { [1, 0] };
            for arm in order {
                per[arm].push(views_beside(&g, writers, arm == 0, views, round));
            }
        }
        for (arm, name) in ["the view seeded from the graph", "the view built from the stored versions"].iter().enumerate() {
            let col = |f: fn(&ViewsSample) -> f64| median(per[arm].iter().map(f).collect());
            let (us, uslo, ushi) = col(|s| s.us);
            let (gets, _, _) = col(|s| s.gets);
            let (seeded, _, _) = col(|s| s.seeded);
            let (built, _, _) = col(|s| s.built);
            let (c, clo, chi) = col(|s| s.commits_a_second);
            eprintln!(
                "[L-1088] beside {writers} writer(s), {name}: {us:.1} us per view ({uslo:.1}-{ushi:.1}); {gets:.1} stored \
                 versions read, {seeded:.2} structures taken from the graph and {built:.2} built a view; writers {c:.0} \
                 commits/s ({clo:.0}-{chi:.0})"
            );
        }
    }
}

/// Each document `(:Doc {i})` citing two others, as `people` knows them.
fn cite(g: &Graph, docs: i64) {
    for q in [
        format!("UNWIND range(1, {docs}) AS i MATCH (a:Doc {{i: i}}), (b:Doc {{i: i % {docs} + 1}}) CREATE (a)-[:MIGRATES_TO]->(b)"),
        format!(
            "UNWIND range(1, {docs}) AS i MATCH (a:Doc {{i: i}}), (b:Doc {{i: (i * 7) % {docs} + 1}}) CREATE (a)-[:MIGRATES_TO]->(b)"
        ),
    ] {
        run_stmt(g, &parse(&q), BTreeMap::new()).expect("the citations");
    }
}

#[test]
#[ignore]
fn what_the_views_of_a_graphs_transactions_hold() {
    let arm = std::env::var("ENGRAM_MEASURE_ARM").ok();
    let g = Arc::new(docs());
    cite(&g, DOCS);
    let q = parse("MATCH (d:Doc {i: $i}) RETURN d.i AS i");
    let traversal = parse("MATCH (d:Doc)-[:MIGRATES_TO]->(e) RETURN count(e) AS n");
    // The graph's own structures, built as a server's reads would have.
    run_stmt(&g, &q, at_doc(1, DOCS)).expect("warm");
    run_stmt(&g, &traversal, BTreeMap::new()).expect("warm");
    for (seeded, name) in [(false, "unseeded"), (true, "seeded")] {
        if arm.as_deref().is_some_and(|a| a != name) {
            continue;
        }
        let stop = AtomicBool::new(false);
        let commits = AtomicU64::new(0);
        std::thread::scope(|s| {
            let _stop = SetOnDrop(&stop);
            writers_beside(s, &g, 1, &stop, &commits);
            // And one writer of citations between the documents, so the
            // adjacency the views take moves beside them.
            let (cg, stop_c, commits_c) = (Arc::clone(&g), &stop, &commits);
            s.spawn(move || {
                let write = parse("MATCH (a:Doc {i: $a}), (b:Doc {i: $b}) CREATE (a)-[:MIGRATES_TO]->(b)");
                let mut n = 0i64;
                while !stop_c.load(Ordering::Relaxed) {
                    n += 1;
                    let params: BTreeMap<String, Value> = [
                        ("a".to_string(), Value::Int((n * 7_919) % DOCS + 1)),
                        ("b".to_string(), Value::Int((n * 104_729) % DOCS + 1)),
                    ]
                    .into_iter()
                    .collect();
                    let txn = cg.open_txn();
                    let (txn, r) = cg.with_txn(txn, || run_stmt(&cg, &write, params));
                    r.expect("the citation");
                    cg.commit_owned(txn).expect("the commit");
                    commits_c.fetch_add(1, Ordering::Relaxed);
                }
            });
            // A while of writing with no transaction open: what the logs hold
            // then is the graph's own.
            std::thread::sleep(Duration::from_millis(500));
            run_stmt(&g, &q, at_doc(1, DOCS)).expect("the graph read, its logs pruned");
            run_stmt(&g, &traversal, BTreeMap::new()).expect("the graph's traversal, its adjacency logs pruned");
            let alone = logs_held(&g);
            let before = resident_bytes();
            let txns: Vec<_> = (0..SNAPSHOT_VIEWS_MAX).map(|_| g.open_txn_at()).collect();
            while txns.iter().any(|(_, at)| g.stands_at(at)) {
                std::thread::yield_now();
            }
            let mut held = Vec::new();
            let mut open = Vec::new();
            for (v, (txn, at)) in txns.into_iter().enumerate() {
                let (view, hold) = if seeded {
                    let (view, hold) = g.view_at_snapshot(&at).expect("the view");
                    (view, Some(hold))
                } else {
                    (g.as_of(at.ts).expect("the unseeded view"), None)
                };
                let (txn, r) = g.with_txn(txn, || run_stmt(&view, &q, at_doc(v, DOCS)));
                assert_eq!(r.expect("the read").rows.len(), 1);
                let (txn, r) = g.with_txn(txn, || run_stmt(&view, &traversal, BTreeMap::new()));
                r.expect("the traversal");
                held.push((view, hold));
                open.push(txn);
            }
            // The writers go on while they are held, as the logs fill, and the
            // graph reads, repairing and folding its own structures past the
            // bases its views share.
            std::thread::sleep(Duration::from_millis(500));
            run_stmt(&g, &q, at_doc(2, DOCS)).expect("the graph read, its logs pruned behind the holds");
            run_stmt(&g, &traversal, BTreeMap::new()).expect("the graph's traversal");
            let during = resident_bytes();
            let holding = logs_held(&g);
            stop.store(true, Ordering::Relaxed);
            let tables = held.iter().map(|(view, _)| view.view_adjacency_held()).fold((0, 0, 0, 0), |a, h| {
                (a.0 + h.tables, a.1 + h.shared_entries, a.2 + h.let_go_entries, a.3 + h.own_entries)
            });
            eprintln!(
                "[L-1088] {SNAPSHOT_VIEWS_MAX} {name} views held at once beside a writer of documents and one of \
                 citations: resident {} before, {} held ({}); change logs with none open: {alone}; with them open: \
                 {holding}; the views' {} adjacency tables hold {} entries shared with the graph's, {} of bases the \
                 graph let go and {} of their own (16 bytes an entry)",
                mib(before),
                mib(during),
                mib_delta(before, during),
                tables.0,
                tables.1,
                tables.2,
                tables.3
            );
            drop(held);
            for txn in open {
                g.rollback_owned(txn);
            }
        });
    }
}

/// `threads` threads beginning and ending `each` transactions each on `g` at
/// once: as it is (`Graph::open_txn_at`, its change-log pin taken and let go)
/// or as it was (`Graph::open_txn` and the visible point). Nanoseconds per
/// `BEGIN` and end, over every thread.
fn begins_at_once(g: &Arc<Graph>, threads: usize, each: usize, before: bool) -> f64 {
    let go = AtomicBool::new(false);
    let total = AtomicU64::new(0);
    std::thread::scope(|s| {
        let _stop = SetOnDrop(&go);
        for _ in 0..threads {
            let (g, go, total) = (Arc::clone(g), &go, &total);
            s.spawn(move || {
                while !go.load(Ordering::Acquire) {
                    std::hint::spin_loop();
                }
                let t0 = Instant::now();
                for _ in 0..each {
                    if before {
                        let txn = g.open_txn();
                        std::hint::black_box(g.visible_point());
                        g.rollback_owned(txn);
                    } else {
                        let (txn, at) = g.open_txn_at();
                        std::hint::black_box(g.stands_at(&at));
                        g.rollback_owned(txn);
                    }
                }
                total.fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
            });
        }
        go.store(true, Ordering::Release);
    });
    total.load(Ordering::Relaxed) as f64 / (threads * each) as f64
}

#[test]
#[ignore]
fn what_beginning_on_many_sessions_costs() {
    let n = samples();
    let each = env_usize("ENGRAM_MEASURE_BEGINS", 20_000);
    let g = Arc::new(docs());
    for threads in [1, 4, 16] {
        let mut per = [Vec::new(), Vec::new()];
        let stop = AtomicBool::new(false);
        let commits = AtomicU64::new(0);
        std::thread::scope(|s| {
            let _stop = SetOnDrop(&stop);
            writers_beside(s, &g, 1, &stop, &commits);
            for round in 0..n {
                let order: [usize; 2] = if round % 2 == 0 { [0, 1] } else { [1, 0] };
                for arm in order {
                    per[arm].push(begins_at_once(&g, threads, each, arm == 1));
                }
            }
            stop.store(true, Ordering::Relaxed);
        });
        for (arm, name) in ["BEGIN and end at the snapshot", "BEGIN and end as it was (read committed)"].iter().enumerate() {
            let (m, lo, hi) = median(per[arm].clone());
            eprintln!("[L-1088] {threads} session(s) beginning at once beside 1 writer, {name}: {m:.0} ns ({lo:.0}-{hi:.0})");
        }
    }
}

/// Documents each tenant's graph holds at the ten-thousand-tenant point.
const TENANT_DOCS: i64 = 64;

#[test]
#[ignore]
fn what_ten_thousand_tenants_views_cost() {
    let tenants = env_usize("ENGRAM_MEASURE_TENANTS", 10_000);
    let store = Store::new();
    let start = resident_bytes();
    let t0 = Instant::now();
    let graphs: Vec<Arc<Graph>> = (0..tenants)
        .map(|t| {
            let g = Graph::new(store.clone(), Realm(7), Namespace(t as u32 + 1));
            fill(&g, TENANT_DOCS);
            // The graph's own structures, as its reads would build them.
            run_stmt(&g, &parse("MATCH (d:Doc {i: 1}) RETURN d.i AS i"), BTreeMap::new()).expect("warm");
            Arc::new(g)
        })
        .collect();
    eprintln!(
        "[L-1088] {tenants} tenants of {TENANT_DOCS} documents made in {:.1} s; resident {} ({} for them)",
        t0.elapsed().as_secs_f64(),
        mib(resident_bytes()),
        mib_delta(start, resident_bytes())
    );
    let before = resident_bytes();
    let txns: Vec<_> = graphs.iter().map(|g| g.open_txn_at()).collect();
    let stop = AtomicBool::new(false);
    let commits = AtomicU64::new(0);
    let q = parse("MATCH (d:Doc {i: $i}) RETURN d.i AS i");
    std::thread::scope(|s| {
        let _stop = SetOnDrop(&stop);
        // One writer, committing to every tenant's graph in turn.
        let (graphs, stop, commits) = (&graphs, &stop, &commits);
        s.spawn(move || {
            let write = parse("CREATE (:Doc {i: $i})");
            let mut n = 0i64;
            while !stop.load(Ordering::Relaxed) {
                for g in graphs {
                    n += 1;
                    let params: BTreeMap<String, Value> = [("i".to_string(), Value::Int(TENANT_DOCS + n))].into_iter().collect();
                    let txn = g.open_txn();
                    let (txn, r) = g.with_txn(txn, || run_stmt(g, &write, params));
                    r.expect("the write");
                    g.commit_owned(txn).expect("the commit");
                    commits.fetch_add(1, Ordering::Relaxed);
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                }
            }
        });
        let open = resident_bytes();
        let (seeded_before, built_before) = view_structures();
        let mut timed = Duration::ZERO;
        let mut views = Vec::with_capacity(tenants);
        let mut ended = Vec::with_capacity(tenants);
        let ((), t) = engram_observe::with_trace(|| {
            for (k, ((txn, at), g)) in txns.into_iter().zip(graphs.iter()).enumerate() {
                while g.stands_at(&at) {
                    std::thread::yield_now();
                }
                let params: BTreeMap<String, Value> = [("i".to_string(), Value::Int(k as i64 % TENANT_DOCS + 1))].into_iter().collect();
                let t1 = Instant::now();
                let (view, hold) = g.view_at_snapshot(&at).expect("the view");
                let (txn, r) = g.with_txn(txn, || run_stmt(&view, &q, params));
                timed += t1.elapsed();
                assert_eq!(r.expect("the read").rows.len(), 1);
                views.push((view, hold));
                ended.push(txn);
            }
        });
        let held = resident_bytes();
        stop.store(true, Ordering::Relaxed);
        let (seeded_after, built_after) = view_structures();
        let gets = t.counters().get("store.gets").copied().unwrap_or(0);
        let logs = graphs.iter().map(|g| g.change_log_entries_held()).fold((0, 0, 0, 0, 0, 0), |a, h| {
            (
                a.0 + h.label_entries,
                a.1 + h.label_bytes,
                a.2 + h.prop_entries,
                a.3 + h.prop_bytes,
                a.4 + h.adj_entries,
                a.5 + h.adj_bytes,
            )
        });
        eprintln!(
            "[L-1088] {tenants} tenants, one read-only transaction each beside one writer ({} commits): {:.1} us per \
             view, {:.1} stored versions read, {:.2} structures taken from the graph and {:.2} built a view",
            commits.load(Ordering::Relaxed),
            timed.as_secs_f64() * 1e6 / tenants as f64,
            gets as f64 / tenants as f64,
            (seeded_after - seeded_before) as f64 / tenants as f64,
            (built_after - built_before) as f64 / tenants as f64
        );
        eprintln!(
            "[L-1088] {tenants} tenants: resident {} before the transactions, {} with each open ({}), {} with each view \
             held ({}); change logs over every graph: label {} entries ({:.1} MiB), property {} entries ({:.1} MiB), \
             adjacency {} entries ({:.1} MiB)",
            mib(before),
            mib(open),
            mib_delta(before, open),
            mib(held),
            mib_delta(open, held),
            logs.0,
            logs.1 as f64 / 1_048_576.0,
            logs.2,
            logs.3 as f64 / 1_048_576.0,
            logs.4,
            logs.5 as f64 / 1_048_576.0
        );
        drop(views);
        for (txn, g) in ended.into_iter().zip(graphs.iter()) {
            g.rollback_owned(txn);
        }
    });
}

/// How the writers beside the transactions write.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Writing {
    /// One-node transactions, committed back to back.
    Transactions,
    /// One-node statements with no transaction.
    Direct,
}

/// What [`Graph::open_txn_at`] counts when every try found the graph
/// publishing.
const WHILE_PUBLISHING: &str = "graph.a transaction's snapshot was taken while its graph was publishing";

/// Transactions each sample begins.
const TRANSACTIONS: usize = 2_000;

/// One sample beside `writers` threads writing as `writing`: `TRANSACTIONS`
/// transactions begun on this thread, as it was (`before`) or as it is, each
/// running the point read on the graph. `BEGIN`'s nanoseconds, how many
/// snapshots were taken while the graph was publishing, how many
/// transactions read a view, and the writers' commits a second.
fn beside(g: &Arc<Graph>, writers: usize, writing: Writing, before: bool) -> (f64, u64, u64, f64) {
    let q = parse("MATCH (d:Doc {i: $i}) RETURN d.i AS i");
    let write = parse("CREATE (:Other {i: 1})");
    let stop = AtomicBool::new(false);
    let commits = AtomicU64::new(0);
    std::thread::scope(|s| {
        let _stop = SetOnDrop(&stop);
        for _ in 0..writers {
            let (g, write, stop, commits) = (Arc::clone(g), &write, &stop, &commits);
            s.spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match writing {
                        Writing::Transactions => {
                            let txn = g.open_txn();
                            let (txn, r) = g.with_txn(txn, || run_stmt(&g, write, BTreeMap::new()));
                            r.expect("the write");
                            g.commit_owned(txn).expect("the commit");
                        }
                        Writing::Direct => {
                            run_stmt(&g, write, BTreeMap::new()).expect("the write");
                        }
                    }
                    commits.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        let started = Instant::now();
        let mut begun = Duration::ZERO;
        let mut viewed = 0u64;
        let ((), t) = engram_observe::with_trace(|| {
            for n in 0..TRANSACTIONS {
                let params = at_doc(n, DOCS);
                let t0 = Instant::now();
                if before {
                    let txn = g.open_txn();
                    std::hint::black_box(g.visible_point());
                    begun += t0.elapsed();
                    let (txn, r) = g.with_txn(txn, || run_stmt(g, &q, params));
                    assert_eq!(r.expect("the read").rows.len(), 1);
                    g.rollback_owned(txn);
                } else {
                    let (txn, at) = g.open_txn_at();
                    begun += t0.elapsed();
                    let stood = g.stands_at(&at);
                    let (txn, r) = g.with_txn(txn, || run_stmt(g, &q, params));
                    assert_eq!(r.expect("the read").rows.len(), 1);
                    if !(stood && g.stands_at(&at)) {
                        viewed += 1;
                    }
                    g.rollback_owned(txn);
                }
            }
        });
        let elapsed = started.elapsed();
        stop.store(true, Ordering::Relaxed);
        let publishing = t.counters().get(WHILE_PUBLISHING).copied().unwrap_or(0);
        (
            begun.as_nanos() as f64 / TRANSACTIONS as f64,
            publishing,
            viewed,
            commits.load(Ordering::Relaxed) as f64 / elapsed.as_secs_f64(),
        )
    })
}

#[test]
#[ignore]
fn what_beginning_beside_writers_costs() {
    let n = samples();
    let g = Arc::new(docs());
    for (shape, writers, writing) in [
        ("1 writer committing one-node transactions", 1, Writing::Transactions),
        ("4 writers committing one-node transactions", 4, Writing::Transactions),
        ("1 writer writing directly", 1, Writing::Direct),
        ("4 writers writing directly", 4, Writing::Direct),
    ] {
        let mut begin = [Vec::new(), Vec::new()];
        let mut publishing = Vec::new();
        let mut viewed = Vec::new();
        let mut rate = [Vec::new(), Vec::new()];
        for round in 0..n {
            let order: [usize; 2] = if round % 2 == 0 { [0, 1] } else { [1, 0] };
            for arm in order {
                let (ns, p, v, c) = beside(&g, writers, writing, arm == 0);
                begin[arm].push(ns);
                rate[arm].push(c);
                if arm == 1 {
                    publishing.push(p as f64 / TRANSACTIONS as f64 * 100.0);
                    viewed.push(v as f64 / TRANSACTIONS as f64 * 100.0);
                }
            }
        }
        for (arm, name) in ["BEGIN as it was (read committed)", "BEGIN at the snapshot"].iter().enumerate() {
            let (m, lo, hi) = median(begin[arm].clone());
            let (c, clo, chi) = median(rate[arm].clone());
            eprintln!(
                "[L-1088] {shape}, {name}: {m:.0} ns per BEGIN ({lo:.0}-{hi:.0}); writers {c:.0} commits/s ({clo:.0}-{chi:.0})"
            );
        }
        let (pm, plo, phi) = median(publishing);
        let (vm, vlo, vhi) = median(viewed);
        eprintln!(
            "[L-1088] {shape}: of {TRANSACTIONS} transactions a sample, {pm:.1}% ({plo:.1}-{phi:.1}) took their \
             snapshot while the graph was publishing, and {vm:.1}% ({vlo:.1}-{vhi:.1}) read a view from their first \
             statement"
        );
    }
}

/// Sets its flag when it drops, by a panic too: a scope joins its threads
/// before it returns, so a failed assertion in its body, with its threads
/// still waiting on the flag, was a hang with the assertion's message held.
struct SetOnDrop<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for SetOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}
