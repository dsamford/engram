#![allow(clippy::disallowed_methods)]
//! What it costs a count that the O(1) count fast path no longer answers
//! below rows its reader has just read (L-1113), as a same-binary A/B.
//!
//! The fast path answers `MATCH (d:Doc) RETURN count(d)` from the count
//! store, which a commit moves after its rows are visible. It first waits,
//! bounded, for every writer of its graph whose rows are visible to record
//! what it changed, and past the bound declines to the general path, which
//! counts the rows.
//!
//! The first design declined whenever one of the graph's commits was
//! publishing. A graph under a steady stream of commits has one publishing
//! most of the time: with that arm in place of the wait (Windows, release,
//! 2026-10-17) a count under four writers committing one-node transactions
//! took 1.73 ms (1.69-1.79) against 2.0 us answering at once, 1,953 of 2,000
//! counts declined to a walk of the label, and under four writing directly
//! 1.77 ms against 1.8 us, 1,980 declined. The wait replaced it; in the run
//! before, it took 36 us (25-132) against 4.6 us (3.2-6.5) under the
//! transactions, 1,851 counts waiting and none declining, 11 us (8.2-125)
//! against 3.6 us (3.0-4.1) under the direct writes, and nothing more on a
//! quiet graph. What a count waits for is the writers in flight below the
//! visible clock, each from its commit's start to the record of what it
//! changed.
//!
//! An instant with no commit publishing now answers the wait without the
//! write fence's lock, and threads count beside the writers too (the
//! review's question: does a lock every writer takes twice suffer from many
//! counting sessions). Under the four writers committing transactions
//! (Windows, release, 2026-10-17): one thread counting, 60 us a count
//! (33-173) against 3.9 us answering at once; four, 67 us (36-302) against
//! 4.4 us; sixteen, 84 us (31-497) against 6.2 us. The writers committed
//! 69,000, 63,000 and 63,000 a second beside the waiting counts, against
//! 75,000, 59,000 and 47,000 beside the counts answered at once: the waits
//! take nothing measurable from them. Under the direct writers, 10 us
//! (9.0-34) against 4.0 us; on a quiet graph, 1.9 us against 2.3 us.
//!
//! # The arms
//!
//! One binary, built with this crate's `commit-word-levers` (its own tests
//! always are), the lever pulled on the counting thread:
//!
//! - **waiting**: as every serving build counts;
//! - **answering**: the count store read at once
//!   ([`with_count_while_publishing`]), as the fast path did before — the
//!   unsound arm, whose count can be below rows its reader has just read.
//!
//! # The shapes
//!
//! A count of a label of `DOCS` nodes: on a quiet graph; under `WRITERS`
//! threads each committing one-node transactions of another label, back to
//! back (the shape a Bolt write takes, a serialisable autocommit commit);
//! and under as many threads writing directly (a statement run with no
//! transaction, whose write fence holds the graph publishing for the whole
//! write). Each sample counts `COUNTS` times on one thread and reports the
//! nanoseconds per count, and how many of its counts waited and how many the
//! fast path declined (from a traced run of the same sample). And under the
//! transactions with 4 and with 16 threads counting at once, each `COUNTS`
//! times: every count that waits takes the lock of the registry every writer
//! registers in twice (`Graph::settle_writers_visible_now`), so the writers'
//! commits a second are the figure that shows what many counting sessions
//! cost them; a count's nanoseconds are its thread's, over the sample's wall
//! time.
//!
//! # The rounds
//!
//! Seven samples per arm and shape by default (`ENGRAM_MEASURE_SAMPLES` sets
//! another), the two arms alternating which goes first; medians with their
//! ranges. A measurement, not a gate: run in release with
//! `cargo test --release -p engram-graph --test a_count_under_writes_cost -- --ignored --nocapture`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use engram_cypher::{Value, parse_any, stmt::Stmt};
use engram_graph::levers::with_count_while_publishing;
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SAMPLES: usize = 7;
const DOCS: i64 = 100_000;
const WRITERS: usize = 4;
const COUNTS: usize = 2_000;

/// What a count that waited counts.
const WAITED: &str = "graph.a read settled behind a writer whose rows are visible";

/// What the fast path counts when it declines.
const DECLINED: &str = "interp.count fast path declined: a writer whose rows are visible had not recorded them";

fn samples() -> usize {
    std::env::var("ENGRAM_MEASURE_SAMPLES").ok().and_then(|s| s.parse().ok()).filter(|n| *n > 0).unwrap_or(SAMPLES)
}

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.total_cmp(b));
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

fn parse(q: &str) -> Stmt {
    parse_any(q).expect("parses")
}

fn docs() -> Arc<Graph> {
    let g = Arc::new(Graph::new(Store::new(), Realm(7), Namespace(1)));
    let fill = parse(&format!("UNWIND range(1, {DOCS}) AS i CREATE (:Doc {{i: i}})"));
    run_stmt(&g, &fill, BTreeMap::new()).expect("filled");
    g
}

/// How the writers write, if there are any.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Writers {
    None,
    /// One-node transactions, committed back to back.
    Transactions,
    /// One-node statements with no transaction.
    Direct,
}

/// One sample: `COUNTS` counts on each of `counting` threads, `answering`
/// or not, with the writers running; nanoseconds per count on a counting
/// thread, how many of one thread's counts waited and how many the fast path
/// declined (traced), and the writers' commits per second.
fn sample(writers: Writers, counting: usize, answering: bool, traced: bool) -> (f64, (u64, u64), f64) {
    let g = docs();
    let count = parse("MATCH (d:Doc) RETURN count(d) AS n");
    let write = parse("CREATE (:Other {i: 1})");
    let stop = AtomicBool::new(false);
    let commits = AtomicU64::new(0);
    let counted = || {
        for _ in 0..COUNTS {
            let r = run_stmt(&g, &count, BTreeMap::new()).expect("the count");
            assert_eq!(r.rows, vec![vec![Value::Int(DOCS)]], "the count");
        }
    };
    std::thread::scope(|s| {
        let _stop = SetOnDrop(&stop);
        if writers != Writers::None {
            for _ in 0..WRITERS {
                let (g, write, stop, commits) = (Arc::clone(&g), &write, &stop, &commits);
                s.spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        match writers {
                            Writers::Transactions => {
                                let txn = g.open_txn();
                                let (txn, r) = g.with_txn(txn, || run_stmt(&g, write, BTreeMap::new()));
                                r.expect("the write");
                                g.commit_owned(txn).expect("the commit");
                            }
                            Writers::Direct => {
                                run_stmt(&g, write, BTreeMap::new()).expect("the write");
                            }
                            Writers::None => unreachable!(),
                        }
                        commits.fetch_add(1, Ordering::Relaxed);
                    }
                });
            }
        }
        let started = Instant::now();
        // The others count beside this thread, untraced.
        let others: Vec<_> = (1..counting)
            .map(|_| {
                let counted = &counted;
                s.spawn(move || with_count_while_publishing(answering, counted))
            })
            .collect();
        let seen = if traced {
            let ((), t) = engram_observe::with_trace(|| with_count_while_publishing(answering, counted));
            let c = |name: &str| t.counters().get(name).copied().unwrap_or(0);
            (c(WAITED), c(DECLINED))
        } else {
            with_count_while_publishing(answering, counted);
            (0, 0)
        };
        for o in others {
            o.join().expect("a counting thread");
        }
        let elapsed = started.elapsed();
        stop.store(true, Ordering::Relaxed);
        let per_count = elapsed.as_nanos() as f64 / COUNTS as f64;
        let per_second = commits.load(Ordering::Relaxed) as f64 / elapsed.as_secs_f64();
        (per_count, seen, per_second)
    })
}

#[test]
#[ignore]
fn what_waiting_for_the_writers_whose_rows_are_visible_costs_a_count() {
    let n = samples();
    for (shape, writers, counting) in [
        ("a quiet graph", Writers::None, 1),
        ("4 writers committing one-node transactions", Writers::Transactions, 1),
        ("4 writers writing directly", Writers::Direct, 1),
        ("4 writers committing one-node transactions, 4 threads counting", Writers::Transactions, 4),
        ("4 writers committing one-node transactions, 16 threads counting", Writers::Transactions, 16),
    ] {
        let mut per = [Vec::new(), Vec::new()];
        let mut rate = [Vec::new(), Vec::new()];
        for round in 0..n {
            let order: [usize; 2] = if round % 2 == 0 { [0, 1] } else { [1, 0] };
            for arm in order {
                let (ns, _, commits) = sample(writers, counting, arm == 1, false);
                per[arm].push(ns);
                rate[arm].push(commits);
            }
        }
        let seen: Vec<(u64, u64)> = (0..2).map(|arm| sample(writers, counting, arm == 1, true).1).collect();
        for (arm, name) in ["waiting (serving)", "answering at once (before)"].iter().enumerate() {
            let (m, lo, hi) = median(per[arm].clone());
            let (c, clo, chi) = median(rate[arm].clone());
            eprintln!(
                "[L-1113] {shape}, {name}: {m:.0} ns per count ({lo:.0}-{hi:.0}); in a traced sample \
                 {} of {COUNTS} counts waited and {} declined; writers {c:.0} commits/s ({clo:.0}-{chi:.0})",
                seen[arm].0, seen[arm].1
            );
        }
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
