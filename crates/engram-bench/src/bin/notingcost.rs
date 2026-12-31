#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! `notingcost` — what a write costs one graph at one writer and at many, in
//! the build that serves (ledger L-1116; remediation plan G9).
//!
//! Every commit of a graph notes its point, contended between the graph's
//! writers on one latch, and the budget is the noting alone a small part of a
//! commit at every writer count. engram-graph's
//! `what_noting_a_commits_point_costs_at_n_writers` times the noting alone,
//! in a test build that alone can reach it; this times the commits it is
//! weighed against, from engram-bench, whose engram-graph carries none of
//! that crate's test features: the `Graph` a serving build lays out, and
//! the commit path it runs (`engram_bench::noting` says why, and what a
//! sample is).
//!
//! # What it reports
//!
//! For each shape — row puts, short transactions of two nodes, bulk-ingest
//! loads of 2,000 pairs — at each writer count: the wall time per writer's
//! operation (the samples' median and range), the commits an operation made,
//! the wall time per writer's commit, and the commits a second across the
//! writers. `--samples` samples (7) at each writer count, each shape on a
//! fresh graph, the shapes in a rotating order.
//!
//! # A sample is quoted only if every commit it timed was noted
//!
//! Its graph's visible point is its noted point once the writers have ended,
//! and its commit sequence moved by at least the commits its operations
//! make, a bulk load's rows committed one by one. A sample without either is
//! NOT QUOTED, on stderr, with what it lacked; nothing is printed until every
//! sample has run, and a run with a sample not quoted prints no figure and
//! exits 2.
//!
//! ```text
//! notingcost [--writers 1,2,4,8,16,32] [--samples 7] [--row-puts 2000] [--transactions 1000]
//!            [--loads 1] [--timed]
//! ```
//!
//! `--timed` gives the engine a clock, as the server does: each commit's
//! publishing is then timed (`engram_commits_publishing_timed_total`). A run with
//! it beside a run without says what the timing costs a commit.
//!
//! A measurement: build it in release, for the bench host's musl
//! (`measurements/pod/build-v12-pod.sh`).

// THE ALLOCATOR THE SERVER RUNS ON. The engine runs in this process, so on
// musl, without the server's allocator, every writer's commit would be timed
// on musl's malloc, a single arena whose one lock every allocating thread
// queues on (engram-server's Cargo.toml). musl-only, as in `engram-server`.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use engram_bench::floor::median_range;
use engram_bench::noting::{self, Sample, Shape};

/// How a run is made.
struct Options {
    writers: Vec<usize>,
    samples: usize,
    row_puts: usize,
    transactions: usize,
    loads: usize,
}

impl Options {
    /// Each writer's operations of `shape` in a sample.
    fn ops(&self, shape: Shape) -> usize {
        match shape {
            Shape::RowPuts => self.row_puts,
            Shape::ShortTransactions => self.transactions,
            Shape::BulkIngest => self.loads,
        }
    }
}

/// The value after `name`, wherever it is.
fn flag(argv: &[String], name: &str) -> Option<String> {
    argv.iter().position(|a| a == name).and_then(|i| argv.get(i + 1)).cloned()
}

/// The number after `name`, at least one, or `default` without one; one that
/// is not is refused by name.
fn count(argv: &[String], name: &str, default: usize) -> Result<usize, String> {
    match flag(argv, name) {
        None => Ok(default),
        Some(v) => match v.trim().parse::<usize>() {
            Ok(n) if n > 0 => Ok(n),
            _ => Err(format!("{name} takes a number of one or more, not `{v}`")),
        },
    }
}

fn options(argv: &[String]) -> Result<Options, String> {
    let writers = match flag(argv, "--writers") {
        None => vec![1, 2, 4, 8, 16, 32],
        Some(v) => v
            .split(',')
            .map(|n| match n.trim().parse::<usize>() {
                Ok(n) if n > 0 => Ok(n),
                _ => Err(format!("--writers takes writer counts of one or more separated by commas, not `{v}`")),
            })
            .collect::<Result<_, _>>()?,
    };
    Ok(Options {
        writers,
        samples: count(argv, "--samples", 7)?,
        row_puts: count(argv, "--row-puts", 2_000)?,
        transactions: count(argv, "--transactions", 1_000)?,
        loads: count(argv, "--loads", 1)?,
    })
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let opts = match options(&argv) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("[notingcost] {e}");
            std::process::exit(2);
        }
    };
    let timed = argv.iter().any(|a| a == "--timed");
    if timed {
        let start = std::time::Instant::now();
        engram_graph::set_spent_clock(Box::new(move || start.elapsed().as_micros() as u64));
    }
    // Every sample first, and the figures only once all are quoted.
    let mut got: Vec<(usize, Shape, Vec<Sample>)> = Vec::new();
    let mut not_quoted = 0usize;
    for &writers in &opts.writers {
        let mut by_shape: Vec<Vec<Sample>> = vec![Vec::new(); Shape::ALL.len()];
        for r in 0..opts.samples {
            for k in 0..Shape::ALL.len() {
                let i = (k + r) % Shape::ALL.len();
                let shape = Shape::ALL[i];
                match noting::sample(shape, writers, opts.ops(shape)) {
                    Ok(s) => match noting::refused(&s) {
                        None => by_shape[i].push(s),
                        Some(why) => {
                            eprintln!("[notingcost] NOT QUOTED: {} at {writers} writer(s), sample {r}: {why}", shape.name());
                            not_quoted += 1;
                        }
                    },
                    Err(e) => {
                        eprintln!("[notingcost] {e}");
                        std::process::exit(2);
                    }
                }
            }
        }
        for (i, samples) in by_shape.into_iter().enumerate() {
            got.push((writers, Shape::ALL[i], samples));
        }
    }
    if not_quoted > 0 {
        eprintln!("[notingcost] {not_quoted} sample(s) were not quoted: this run proves nothing, and no figure is printed");
        std::process::exit(2);
    }
    println!(
        "# what a commit of one graph costs at N writers, the build that serves{}: {} sample(s), shapes rotating; build={} \
         ({} CPUs); the noting alone it is weighed against is engram-graph's what_noting_a_commits_point_costs_at_n_writers",
        if timed { ", each commit timed" } else { "" },
        opts.samples,
        if cfg!(debug_assertions) { "debug" } else { "release" },
        std::thread::available_parallelism().map_or(0, |n| n.get()),
    );
    println!(
        "| shape | writers | ns a writer's operation (median [range]) | commits an operation (median) | ns a writer's commit \
         (median [range]) | commits a second (median) |"
    );
    println!("|---|---:|---|---:|---|---:|");
    for (writers, shape, samples) in got {
        let of = |f: &dyn Fn(&Sample) -> f64| samples.iter().map(f).collect::<Vec<f64>>();
        let (op, op_lo, op_hi) = median_range(&of(&Sample::ns_an_op));
        let (commits, _, _) = median_range(&of(&Sample::commits_an_op));
        let (c, c_lo, c_hi) = median_range(&of(&Sample::ns_a_commit));
        let (per_s, _, _) = median_range(&of(&Sample::commits_a_second));
        println!(
            "| {} | {writers} | {op:.0} [{op_lo:.0} .. {op_hi:.0}] | {commits:.2} | {c:.0} [{c_lo:.0} .. {c_hi:.0}] | \
             {per_s:.0} |",
            shape.name()
        );
    }
}
