#![allow(clippy::disallowed_methods)]
//! What a change-feed read costs a session that withholds an encrypted
//! property, on a log kept whole (`--keep-full-log`) whose history a
//! compaction has passed (ledger L-1864's re-review, L-1923).
//!
//! On such a log a compaction retires against its full watermark, so the feed
//! reads a before-image the store no longer holds from the log, past its usual
//! look back of `CDC_PRIOR_SCAN` entries. It finds it in the graph's index of
//! its log by key: the first such read builds it, reading the graph's log
//! below its position once, its keys alone, a chunk of 4,096 entries a latch
//! hold, and each read after catches it up with what the log gained since.
//! Where the graph's share of the derived-index bytes has no room for the
//! index, a read takes the bounded pass instead: one pass for each chunk of
//! its walk that needs one, at most `CDC_WHOLE_LOG_SCAN` entries a query,
//! remembering only the keys it looks for, and refused past that. Whether
//! the index fits is found once: the reads after a decline take the pass at
//! once.
//!
//! The graph: a history of the graph's log entries below a position (nodes
//! created in commits of at most 10,000), then two creations and a write to
//! `secret` alone, and a compaction. A session without `DECRYPT` reads from
//! that position. Three arms, each over graphs of its own:
//!
//! - **The index**, a history past the bounded pass's budget, at the share
//!   the server sets a graph of a process with `ENGRAM_MEASURE_MEMORY_MB` of
//!   memory (8,192 by default) holding one tenant: the memory ceiling's
//!   low-water mark (`MEMORY_LOW_WATER_PCT` of it), which the server divides
//!   among the realms it holds and a realm's share among its graphs. The
//!   arm asserts the index fits it:
//!   - the first read, which builds the index, timed on its own, with the
//!     entries it read into the index, the before-images it found there, and
//!     what the index holds (`memory_report().range_index_bytes`, before and
//!     after) against the estimate it is charged by, 16 bytes a write and 128
//!     a key;
//!   - the next page, after another creation, a write to `secret` alone and
//!     a compaction: its time and the entries its catch-up read;
//!   - a read from the position once the index is caught up: the median of
//!     `ENGRAM_MEASURE_SAMPLES` reads (7 by default) with its range;
//!   - the index let go of, a first read again while another session commits
//!     a write at a time beside it: the read's time, and the commits' count,
//!     p50, p99 and max;
//!   - the index let go of, `ENGRAM_MEASURE_CONSUMERS` consumers (4 by
//!     default) reading from the position at once: each one's time and what
//!     it read into the index — they catch it up in turn, a step each, in
//!     the order they asked — and the slowest less the fastest, which is
//!     what a consumer waited on another's catch-up at most.
//! - **A share that holds part of the index**, half of it (sized by a read
//!   with no share set, then let go of), over a history within the pass's
//!   budget: the posture of a graph whose share is too small for its index
//!   (ledger L-1923's re-review). The first read, which reads the log into
//!   the index until the share declines it and then takes the pass, timed
//!   on its own, with the entries it read into the index and the declines;
//!   then the median and range of the reads after it, which take the pass
//!   at once, with what they read into the index (none) and the passes.
//! - **The bounded pass**, the graph's share set to one byte, so no index
//!   fits and none is begun: a history within the pass's budget, answered,
//!   and one past it, refused by name. Per history: the median and range of
//!   the samples, the entries read before the position and past the bound,
//!   and the passes.
//!
//! Each history is sized in the graph's log entries below the position, not
//! in nodes, and each arm's premise is asserted (ledger L-1926).
//!
//! A measurement, not a gate, `#[ignore]`d: none runs on the development
//! machine (the owner's direction, 2026-10-19). On the benchmark machine, in release,
//! built for musl with the server's allocator (below) by
//! `measurements/pod/build-v12-pod.sh`, which lists it, checks its heap and
//! puts it at `t/a_withheld_change_feed_read_of_a_log_kept_whole_cost`: run
//! as `t/a_withheld_change_feed_read_of_a_log_kept_whole_cost --ignored
//! --nocapture --exact what_a_withheld_views_query_of_a_log_kept_whole_costs`.
//!
//! No figure has been taken yet: it is owed to the benchmark machine.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

// THE ALLOCATOR THE SERVER RUNS ON, for a run of this measurement built for
// musl, whose system allocator is a single arena (engram-server's
// Cargo.toml): a figure taken on it would not be the server's. musl-only, as
// in `engram-server`; `build-v12-pod.sh` refuses a measurement binary built
// without it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::parse_statement;
use engram_graph::{
    CDC_PRIOR_SCAN, CDC_WHOLE_LOG_SCAN, ChangeEvent, ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph,
    GraphError, ReclaimRung, run_query,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

/// What the graph's index of its log is charged for each write it holds a
/// position of, and for each key it holds (the engine's estimate).
const BYTES_A_WRITE: u64 = 16;
const BYTES_A_KEY: u64 = 128;

/// Reads timed where a figure is a median.
fn samples() -> usize {
    std::env::var("ENGRAM_MEASURE_SAMPLES").ok().and_then(|s| s.parse().ok()).unwrap_or(7)
}

/// Consumers reading at once.
fn consumers() -> usize {
    std::env::var("ENGRAM_MEASURE_CONSUMERS").ok().and_then(|s| s.parse().ok()).unwrap_or(4)
}

/// The share of the derived-index bytes the server sets the graph of a
/// process with `ENGRAM_MEASURE_MEMORY_MB` of memory (8,192 by default)
/// holding one tenant: the ceiling's low-water mark, which a realm held alone
/// holds whole (engram-server's `derive_derived_index_bytes`).
fn servers_share() -> u64 {
    let mb: u64 = std::env::var("ENGRAM_MEASURE_MEMORY_MB").ok().and_then(|s| s.parse().ok()).unwrap_or(8_192);
    (mb << 20).saturating_mul(engram_graph::interp::MEMORY_LOW_WATER_PCT) / 100
}

fn grants(decrypt: &[&str]) -> ColumnGrants {
    ColumnGrants { decrypt: decrypt.iter().map(|s| s.to_string()).collect(), search: Default::default() }
}

/// `q`, a statement of its own run by a session holding `gr`.
fn run(g: &Graph, gr: &ColumnGrants, q: &str) {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    g.with_columns(gr, || run_query(g, &stmt, BTreeMap::new())).expect("keys").0.unwrap_or_else(|e| panic!("{q}: {e}"));
}

/// The feed after `from`, read by a session without DECRYPT, and what it
/// counted.
fn read(g: &Graph, from: &str) -> (Result<Vec<ChangeEvent>, GraphError>, BTreeMap<String, u64>) {
    let (out, trace) = engram_observe::with_trace(|| {
        g.with_columns(&grants(&[]), || g.cdc_query(from, &[], false, 100)).expect("keys").0
    });
    (out, trace.counters().clone())
}

fn counted(counters: &BTreeMap<String, u64>, name: &str) -> u64 {
    counters.get(name).copied().unwrap_or(0)
}

/// What a read answered, in a word.
fn answer(out: &Result<Vec<ChangeEvent>, GraphError>) -> String {
    match out {
        Ok(events) => format!("answered, {} events", events.len()),
        Err(e) => format!("refused: {e}"),
    }
}

/// A graph whose history a compaction has passed: what [`graph_with_history`]
/// answers.
struct Fixture {
    store: Store,
    g: Graph,
    /// The position the reads start from.
    from: String,
    /// The graph's log entries below it.
    below: u64,
    /// The nodes the history created.
    nodes: u64,
}

/// A graph sealed at rest with `secret` encrypted, `b` (whose `secret` is
/// written after the position) and a node `w` another session writes, a
/// history of at least `entries` of the graph's log entries, a position, and
/// after it two creations and a write to `secret` alone, compacted.
fn graph_with_history(entries: u64) -> Fixture {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    let g = Graph::new(store.clone(), Realm(7), Namespace(1));
    ring.provision(Realm(7), 1).expect("tenant key");
    let mut cat = ColumnCatalog::default();
    let k = ring.create_column_key(Realm(7), 1).expect("column key");
    cat.columns.insert(
        "secret".into(),
        ColumnDef { mode: Mode::Randomized, keys: vec![k], audit_reads: false, state: ColumnPhase::Active },
    );
    g.set_columns(cat).expect("columns");
    let none = grants(&[]);
    run(&g, &none, "CREATE (:P {name: 'b', secret: 1}), (:W {name: 'w', n: 0})");
    // Sized in the log's entries, which a node's creation writes more than
    // one of: commits of at most 10,000 nodes, the last sized to the entries
    // still wanted at what each node wrote so far.
    let mut nodes = 0u64;
    while store.log_len() < entries {
        let len = store.log_len();
        let per_node = len.checked_div(nodes).unwrap_or(1).max(1);
        let n = ((entries - len) / per_node).clamp(1, 10_000);
        run(&g, &none, &format!("UNWIND range(1, {n}) AS i CREATE (:Q {{i: i}})"));
        nodes += n;
    }
    let below = store.log_len();
    let from = g.cdc_current().expect("current");
    run(&g, &none, "CREATE (:P {name: 'd'}), (:P {name: 'e'})");
    run(&g, &none, "MATCH (b:P {name: 'b'}) SET b.secret = 2");
    store.seal();
    store.compact_all();
    assert_eq!(store.log_earliest(), 0, "the premise: the log was never released");
    Fixture { store, g, from, below, nodes }
}

/// The median, the lowest and the highest of `v`.
fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.total_cmp(b));
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

/// The `p`th percentile of `v`, sorted.
fn percentile(v: &[f64], p: f64) -> f64 {
    let at = ((v.len() as f64 - 1.0) * p).round() as usize;
    v[at.min(v.len() - 1)]
}

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e3
}

#[test]
#[ignore = "a measurement: run on the benchmark machine in release with --ignored --nocapture"]
fn what_a_withheld_views_query_of_a_log_kept_whole_costs() {
    let budget = (CDC_PRIOR_SCAN + CDC_WHOLE_LOG_SCAN) as u64;
    the_index(budget + 200_000);
    a_share_that_holds_part_of_the_index(budget - 100_000);
    for (arm, entries, answered) in [("within the budget", budget - 100_000, true), ("past the budget", budget + 200_000, false)]
    {
        the_bounded_pass(arm, entries, answered);
    }
}

/// The arm with the graph's index of its log (see the module documentation).
fn the_index(entries: u64) {
    let f = graph_with_history(entries);
    let Fixture { store, g, from, below, nodes } = &f;
    assert!(
        *below > (CDC_PRIOR_SCAN + CDC_WHOLE_LOG_SCAN) as u64,
        "the premise: the history ({below} entries) is past the bounded pass's budget"
    );
    let none = grants(&[]);
    let share = servers_share();
    // A write and a key for each node the history created, and for `b`, `w`.
    let estimate = (nodes + 2) * (BYTES_A_WRITE + BYTES_A_KEY);
    assert!(
        estimate * 2 < share,
        "the premise: the index ({estimate} bytes estimated) fits the server's share ({share} bytes) with room to spare"
    );
    g.set_derived_index_budget(share as usize);
    println!(
        "the index: {nodes} nodes, {below} of the graph's log entries below the position, a log of {} entries, at the \
         server's share of {} MiB",
        store.log_len(),
        share >> 20
    );

    // The first read: the build.
    let held_before = g.memory_report().range_index_bytes as u64;
    let t = Instant::now();
    let (out, c) = read(g, from);
    let build_ms = ms(t);
    let held = (g.memory_report().range_index_bytes as u64).saturating_sub(held_before);
    println!(
        "  first read (builds the index): {build_ms:.1} ms; {} entries read into the index, {} before-images found by \
         it, {} passes past the bound; the index holds {held} bytes against an estimate of {estimate} ({:.2}x); {}",
        counted(&c, "graph.cdc log entries read into the graph's index of its log"),
        counted(&c, "graph.cdc before-images found by the graph's index of its log"),
        counted(&c, "graph.cdc passes past the scan's bound, for a withheld view"),
        held as f64 / estimate.max(1) as f64,
        answer(&out),
    );
    let first = out.expect("the premise: the first read is answered from the index, past the pass's budget");
    assert!(held > 0, "the premise: the first read built the graph's index of its log");

    // The next page: what the log gained since, read into the index.
    let next = first.last().expect("an event").id.clone();
    run(g, &none, "CREATE (:P {name: 'f'})");
    run(g, &none, "MATCH (b:P {name: 'b'}) SET b.secret = 3");
    store.seal();
    store.compact_all();
    let t = Instant::now();
    let (out, c) = read(g, &next);
    println!(
        "  next page (catches the index up): {:.1} ms; {} entries read into the index, {} before-images found by it; {}",
        ms(t),
        counted(&c, "graph.cdc log entries read into the graph's index of its log"),
        counted(&c, "graph.cdc before-images found by the graph's index of its log"),
        answer(&out),
    );

    // Reads of the caught-up index.
    let mut times = Vec::new();
    for _ in 0..samples() {
        let t = Instant::now();
        let (out, _) = read(g, from);
        times.push(ms(t));
        out.expect("a read of the caught-up index");
    }
    let (m, lo, hi) = median(times);
    println!("  a read of the caught-up index: {m:.1} ms (range {lo:.1}-{hi:.1}, {} samples)", samples());

    // A first read again, while another session commits beside it.
    let _ = g.reclaim(ReclaimRung::UndeclaredIndexes, u64::MAX);
    let done = AtomicBool::new(false);
    let (read_ms, mut commits) = std::thread::scope(|s| {
        let writer = s.spawn(|| {
            let mut commits = Vec::new();
            while !done.load(Ordering::Acquire) {
                let t = Instant::now();
                run(g, &none, "MATCH (w:W {name: 'w'}) SET w.n = w.n + 1");
                commits.push(ms(t));
            }
            commits
        });
        let t = Instant::now();
        let (out, _) = read(g, from);
        let read_ms = ms(t);
        done.store(true, Ordering::Release);
        out.expect("the read beside the writer");
        (read_ms, writer.join().expect("the writer"))
    });
    commits.sort_by(|a, b| a.total_cmp(b));
    if commits.is_empty() {
        println!("  a first read beside a writer: {read_ms:.1} ms; the writer committed nothing in it");
    } else {
        println!(
            "  a first read beside a writer: {read_ms:.1} ms; {} commits beside it, p50 {:.2} ms, p99 {:.2} ms, max {:.2} ms",
            commits.len(),
            percentile(&commits, 0.50),
            percentile(&commits, 0.99),
            commits[commits.len() - 1],
        );
    }

    // Consumers' first reads at once.
    let _ = g.reclaim(ReclaimRung::UndeclaredIndexes, u64::MAX);
    let each: Vec<(f64, u64, String)> = std::thread::scope(|s| {
        let readers: Vec<_> = (0..consumers())
            .map(|_| {
                s.spawn(|| {
                    let t = Instant::now();
                    let (out, c) = read(g, from);
                    (ms(t), counted(&c, "graph.cdc log entries read into the graph's index of its log"), answer(&out))
                })
            })
            .collect();
        readers.into_iter().map(|r| r.join().expect("a consumer")).collect()
    });
    let times: Vec<f64> = each.iter().map(|(t, _, _)| *t).collect();
    let (fastest, slowest) = (times.iter().copied().fold(f64::MAX, f64::min), times.iter().copied().fold(0.0, f64::max));
    println!(
        "  {} consumers' first reads at once: {}; the slowest less the fastest {:.1} ms",
        each.len(),
        each.iter()
            .map(|(t, read, said)| format!("{t:.1} ms, {read} entries read into the index, {said}"))
            .collect::<Vec<_>>()
            .join("; "),
        slowest - fastest,
    );
}

/// The arm whose share holds part of the index: one read declined part way,
/// then the reads after it (see the module documentation).
fn a_share_that_holds_part_of_the_index(entries: u64) {
    let f = graph_with_history(entries);
    let Fixture { store, g, from, below, nodes } = &f;
    assert!(
        *below <= (CDC_PRIOR_SCAN + CDC_WHOLE_LOG_SCAN) as u64,
        "the premise: the history ({below} entries) is within the bounded pass's budget, so the pass answers"
    );
    // The index's size: read once with no share set, and let go of.
    let before = g.memory_report().range_index_bytes as u64;
    let (out, _) = read(g, from);
    out.expect("the premise: a read with no share set is answered from the index");
    let whole = (g.memory_report().range_index_bytes as u64).saturating_sub(before);
    let _ = g.reclaim(ReclaimRung::UndeclaredIndexes, u64::MAX);
    let held_before = g.memory_report().range_index_bytes as u64;
    let share = held_before + whole / 2;
    g.set_derived_index_budget(share as usize);
    let t = Instant::now();
    let (out, c) = read(g, from);
    let first_ms = ms(t);
    println!(
        "a share that holds part of the index: {nodes} nodes, {below} of the graph's log entries below the position, a \
         log of {} entries, a share of {} KiB, half the index's {} KiB",
        store.log_len(),
        share >> 10,
        whole >> 10,
    );
    assert_eq!(
        counted(&c, "graph.cdc index of the log not kept: it did not fit its graph's share or the memory ceiling"),
        1,
        "the premise: the share declined the first read's catch-up part way"
    );
    println!(
        "  first read (declined part way): {first_ms:.1} ms; {} entries read into the index, {} declined part way, {} \
         not begun, {} passes past the bound, {} entries read past the bound; {}",
        counted(&c, "graph.cdc log entries read into the graph's index of its log"),
        counted(&c, "graph.cdc index of the log not kept: it did not fit its graph's share or the memory ceiling"),
        counted(&c, "graph.cdc index of the log not read: the least it would hold does not fit its graph's share or the memory ceiling"),
        counted(&c, "graph.cdc passes past the scan's bound, for a withheld view"),
        counted(&c, "graph.cdc log entries read before the position past the scan's bound, for a withheld view"),
        answer(&out),
    );
    out.expect("the premise: the first read is answered by the pass");
    let mut times = Vec::new();
    let mut c = BTreeMap::new();
    for _ in 0..samples() {
        let t = Instant::now();
        let (out, counters) = read(g, from);
        times.push(ms(t));
        out.expect("a read after the decline");
        c = counters;
    }
    assert_eq!(
        counted(&c, "graph.cdc log entries read into the graph's index of its log"),
        0,
        "the premise: a read after the decline read nothing into the index"
    );
    let (m, lo, hi) = median(times);
    println!(
        "  a read after the decline: {m:.1} ms (range {lo:.1}-{hi:.1}, {} samples); {} entries read into the index, {} \
         declines remembered, {} passes past the bound, {} entries read past the bound",
        samples(),
        counted(&c, "graph.cdc log entries read into the graph's index of its log"),
        counted(&c, "graph.cdc index of the log not read again: no room for the whole of it has appeared since it did not fit"),
        counted(&c, "graph.cdc passes past the scan's bound, for a withheld view"),
        counted(&c, "graph.cdc log entries read before the position past the scan's bound, for a withheld view"),
    );
}

/// The arm with no room for the index: the bounded pass (see the module
/// documentation).
fn the_bounded_pass(arm: &str, entries: u64, answered: bool) {
    let f = graph_with_history(entries);
    let Fixture { store, g, from, below, nodes } = &f;
    let budget = (CDC_PRIOR_SCAN + CDC_WHOLE_LOG_SCAN) as u64;
    assert_eq!(
        *below <= budget,
        answered,
        "the premise of {arm}: the history ({below} entries) and the bounded pass's budget ({budget})"
    );
    g.set_derived_index_budget(1);
    let mut times = Vec::new();
    let (mut said, mut c) = (String::new(), BTreeMap::new());
    for _ in 0..samples() {
        let t = Instant::now();
        let (out, counters) = read(g, from);
        times.push(ms(t));
        assert_eq!(out.is_ok(), answered, "the premise of {arm}: {}", answer(&out));
        said = answer(&out);
        c = counters;
    }
    assert!(
        counted(&c, "graph.cdc log entries read into the graph's index of its log") <= 4_096,
        "the premise of {arm}: the graph's share held its index of its log"
    );
    let (m, lo, hi) = median(times);
    println!(
        "the bounded pass, {arm}: {nodes} nodes, {below} of the graph's log entries below the position, a log of {} \
         entries: {m:.1} ms (range {lo:.1}-{hi:.1}, {} samples); {} entries read before the position, {} past the \
         bound, {} passes; {said}",
        store.log_len(),
        samples(),
        counted(&c, "graph.cdc log entries read before the position"),
        counted(&c, "graph.cdc log entries read before the position past the scan's bound, for a withheld view"),
        counted(&c, "graph.cdc passes past the scan's bound, for a withheld view"),
    );
}
