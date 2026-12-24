#![allow(clippy::disallowed_methods)]
//! What the per-graph commit word costs a write (remediation plan §4, RP6),
//! as the same-binary A/B its recorded decision asks for.
//!
//! RP6 budgets "one increment per graph commit". M39's design needs three
//! atomic read-modify-writes per writing commit and per autocommitted row
//! put — the publishing count up, the point's maximum, the sequence up and
//! the count down in one step — and a direct write's fence adds and takes
//! away one more. In isolation that measured 12.4 ns against the plan's
//! 4.2 ns on one thread, and 290.9 ns against 72.5 ns with eight threads on
//! one graph's words and nothing between them. These arms measure it inside
//! the writes it is part of.
//!
//! # The arms
//!
//! One binary, built with this crate's `commit-word-levers` (its own tests
//! always are), the levers pulled per thread:
//!
//! - **serving**: every lever where a serving build has it;
//! - **one increment**: the commit word moved by the plan's one increment
//!   ([`CommitWord::OneIncrement`]) — no publishing count, no point;
//! - **no carrier**: the morsel executor handed out without the statement's
//!   holder of row-built projections — the `CarryStatement` `Arc` each
//!   `Graph::exec` makes, and the clone each morsel takes.
//!
//! Every graph has a width-4 executor installed that runs its morsels on
//! the calling thread, as the server's does for a step too short to call in
//! a helper, so whatever a write hands the executor is paid and nothing of a
//! thread start is.
//!
//! Arm identity is asserted in both directions, by counters, on every shape
//! before anything is timed: the serving arm's commits count
//! [`PUBLISHED`] and the one-increment arm's [`ONE_INCREMENT`], never the
//! other's; the serving arm's executors count [`CARRIED`] and the
//! no-carrier arm's [`NOT_CARRIED`]. Each writer of the eight-writer shapes
//! traces its own thread. [`the_rp6_arms_are_told_apart_by_their_counters`]
//! asserts the same in the ordinary suite, with what each arm does to the
//! word itself.
//!
//! # The shapes
//!
//! boltfloor's write statement (in process, its values as parameters); an
//! autocommitted `UNWIND ... CREATE`; a bulk-ingest load; autocommitted row
//! puts; short write transactions; and eight writers of one graph, by row
//! puts and by short transactions — the contended figure the decision says to
//! watch.
//!
//! # The rounds
//!
//! Seven samples per arm by default (`ENGRAM_MEASURE_SAMPLES` sets another),
//! the three arms in a rotating order, each sample on a graph of its own built
//! the same way before its clock starts; medians with their ranges.
//!
//! # The other build
//!
//! The +8 bytes RP6 also names — the sequence's word in every `Graph` — is a
//! size, so it is a second build: `--features graph-pad-for-measurement`
//! gives `Graph` eight bytes more. Each process prints its `Graph`'s size as
//! its build, and `twobuilds` (engram-bench) runs the two interleaved:
//!
//! ```text
//! cargo run --release -p engram-bench --bin twobuilds -- --feature graph-pad-for-measurement \
//!   --runs 5 -- test --release -p engram-graph --test what_the_commit_word_costs_a_write \
//!   -- --ignored --exact what_the_commit_word_costs_a_write --nocapture
//! ```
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
use std::sync::Barrier;
use std::time::Instant;

use engram_cypher::{Value, parse_any, stmt::Stmt};
use engram_graph::levers::{
    CARRIED, CommitWord, NOT_CARRIED, ONE_INCREMENT, PUBLISHED, with_commit_word, with_statement_carried,
};
use engram_graph::{Graph, ScopedExec, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SAMPLES: usize = 7;
const PERSONS: i64 = 10_000;
const WRITERS: usize = 8;

/// Width 4, every morsel on the calling thread, in order.
struct OnTheCaller;

impl ScopedExec for OnTheCaller {
    fn width(&self) -> usize {
        4
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        for i in 0..n {
            f(i);
        }
    }
}

/// One arm: how the commit word moves, and whether the executor carries the
/// statement.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Arm {
    name: &'static str,
    word: CommitWord,
    carried: bool,
}

const SERVING: Arm = Arm { name: "serving", word: CommitWord::Publishing, carried: true };
const ONE: Arm = Arm { name: "one increment", word: CommitWord::OneIncrement, carried: true };
const NO_CARRIER: Arm = Arm { name: "no carrier", word: CommitWord::Publishing, carried: false };
const ARMS: [Arm; 3] = [SERVING, ONE, NO_CARRIER];

impl Arm {
    /// Run `f` on this thread with the arm's levers pulled.
    fn pulled<R>(self, f: impl FnOnce() -> R) -> R {
        with_commit_word(self.word, || with_statement_carried(self.carried, f))
    }
}

/// This build, as its `Graph`'s size tells it.
fn build() -> String {
    format!("Graph of {} bytes", std::mem::size_of::<Graph>())
}

fn samples() -> usize {
    std::env::var("ENGRAM_MEASURE_SAMPLES").ok().and_then(|s| s.parse().ok()).filter(|n| *n > 0).unwrap_or(SAMPLES)
}

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.total_cmp(b));
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    g.set_exec(Some(std::sync::Arc::new(OnTheCaller)));
    g
}

fn parse(q: &str) -> Stmt {
    parse_any(q).expect("parses")
}

fn props(pairs: &[(&str, Value)]) -> BTreeMap<String, Value> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

fn run(g: &Graph, q: &Stmt, params: BTreeMap<String, Value>) {
    std::hint::black_box(run_stmt(g, q, params).expect("runs"));
}

/// `PERSONS` `:Person` nodes, their `id` indexed, as boltfloor's corpus has
/// them.
fn persons() -> Graph {
    let g = graph();
    run(&g, &parse("CREATE INDEX person_id FOR (p:Person) ON (p.id)"), BTreeMap::new());
    run(
        &g,
        &parse(&format!("UNWIND range(0, {}) AS i CREATE (:Person {{id: i, firstName: 'f', lastName: 'l'}})", PERSONS - 1)),
        BTreeMap::new(),
    );
    g
}

/// What one sample measured: the nanoseconds per operation, and the counters
/// its traced run fired (empty when it was timed).
type Measured = (f64, BTreeMap<String, u64>);

/// Time `work` on this thread with `arm` pulled, or run it under a trace.
fn on_this_thread(arm: Arm, traced: bool, ops: usize, work: impl FnOnce()) -> Measured {
    if traced {
        let ((), t) = engram_observe::with_trace(|| arm.pulled(work));
        return (0.0, t.counters().clone());
    }
    let t = Instant::now();
    arm.pulled(work);
    (t.elapsed().as_nanos() as f64 / ops as f64, BTreeMap::new())
}

/// `WRITERS` threads, each running `work` with `arm` pulled, started
/// together; the wall time per writer's operation, or the counters every
/// writer's trace fired.
fn writers(arm: Arm, traced: bool, ops_per_writer: usize, work: impl Fn(usize) + Sync) -> Measured {
    let start = Barrier::new(WRITERS + 1);
    let (wall, counters) = std::thread::scope(|s| {
        let handles: Vec<_> = (0..WRITERS)
            .map(|w| {
                let (start, work) = (&start, &work);
                s.spawn(move || {
                    start.wait();
                    if traced {
                        let ((), t) = engram_observe::with_trace(|| arm.pulled(|| work(w)));
                        t.counters().clone()
                    } else {
                        arm.pulled(|| work(w));
                        BTreeMap::new()
                    }
                })
            })
            .collect();
        start.wait();
        let t = Instant::now();
        let mut counters: BTreeMap<String, u64> = BTreeMap::new();
        for h in handles {
            for (k, v) in h.join().expect("a writer") {
                *counters.entry(k).or_insert(0) += v;
            }
        }
        (t.elapsed(), counters)
    });
    (wall.as_nanos() as f64 / ops_per_writer as f64, counters)
}

/// One shape: its name, the unit its figure is in, and one sample of it in
/// an arm, timed or traced.
struct Shape {
    name: &'static str,
    unit: &'static str,
    sample: fn(Arm, bool) -> Measured,
}

fn boltfloor_write(arm: Arm, traced: bool) -> Measured {
    // boltfloor's `node-create`, as the stress harness renders it for SNB.
    const RUNS: usize = 1_000;
    let g = persons();
    let q = parse(
        "MATCH (p:Person {id: $id}) CREATE (m:Message:Comment {id: $fresh, creationDate: 1400000000000, \
         content: 'stress', length: 6})-[:HAS_CREATOR]->(p)",
    );
    let runs = if traced { 3 } else { RUNS };
    on_this_thread(arm, traced, runs, || {
        for i in 0..runs as i64 {
            let params = props(&[("id", Value::Int((i * 7_919) % PERSONS)), ("fresh", Value::Int((1 << 40) | i))]);
            run(&g, &q, params);
        }
    })
}

fn unwind_create(arm: Arm, traced: bool) -> Measured {
    const RUNS: usize = 5;
    let q = parse("UNWIND range(1, 1000) AS i CREATE (:W {i: i, s: 'w'})");
    let graphs: Vec<Graph> = (0..RUNS).map(|_| graph()).collect();
    on_this_thread(arm, traced, RUNS, || {
        for g in &graphs {
            run(g, &q, BTreeMap::new());
        }
    })
}

fn bulk_load(arm: Arm, traced: bool) -> Measured {
    let g = graph();
    g.set_bulk_ingest(true).expect("bulk on");
    let q = parse("UNWIND range(1, 2000) AS i CREATE (:B {i: i})-[:R {w: i}]->(:C {i: i})");
    let measured = on_this_thread(arm, traced, 1, || run(&g, &q, BTreeMap::new()));
    g.set_bulk_ingest(false).expect("bulk off");
    measured
}

fn row_puts(arm: Arm, traced: bool) -> Measured {
    const NODES: usize = 5_000;
    let g = graph();
    let n = if traced { 3 } else { NODES };
    on_this_thread(arm, traced, n, || {
        for i in 0..n as i64 {
            g.create_node(&["N".into()], &props(&[("i", Value::Int(i)), ("s", Value::Str("n".into()))])).expect("node");
        }
    })
}

/// One short write transaction: two nodes, committed.
fn one_transaction(g: &Graph, i: i64) {
    g.begin_txn().expect("begin");
    g.create_node(&["T".into()], &props(&[("i", Value::Int(i))])).expect("node");
    g.create_node(&["T".into()], &props(&[("i", Value::Int(-i))])).expect("node");
    g.commit_txn().expect("commit");
}

fn short_transactions(arm: Arm, traced: bool) -> Measured {
    const TXNS: usize = 2_000;
    let g = graph();
    let n = if traced { 3 } else { TXNS };
    on_this_thread(arm, traced, n, || {
        for i in 0..n as i64 {
            one_transaction(&g, i);
        }
    })
}

fn eight_writers_row_puts(arm: Arm, traced: bool) -> Measured {
    const PER_WRITER: usize = 2_000;
    let g = graph();
    let n = if traced { 3 } else { PER_WRITER };
    writers(arm, traced, n, |w| {
        for i in 0..n as i64 {
            let id = (w as i64) << 32 | i;
            g.create_node(&["N".into()], &props(&[("i", Value::Int(id))])).expect("node");
        }
    })
}

fn eight_writers_transactions(arm: Arm, traced: bool) -> Measured {
    const PER_WRITER: usize = 1_000;
    let g = graph();
    let n = if traced { 3 } else { PER_WRITER };
    writers(arm, traced, n, |w| {
        for i in 0..n as i64 {
            one_transaction(&g, (w as i64) << 32 | i);
        }
    })
}

/// A read that hands its executor out and runs on it: a grouped count of
/// 5,000 nodes, led by a carried constant, which the columnar stage folds on
/// the workers. None of the writes above hands the executor out, so the
/// carrier's arm is timed on this one. An `UNWIND`'s grouped count, which
/// this was, built the executor's carriers twice only to decline them; a
/// path that declines builds none now (ledger L-1219), and that statement
/// hands nothing out.
const GROUPED: &str = "WITH 1 AS one MATCH (n:N) WITH n.k AS k, count(*) AS c RETURN k, c";

/// A graph of [`graph`]'s with the 5,000 nodes [`GROUPED`] counts, the
/// column it reads kept by one run of it first: the stage folds on the
/// workers over a kept column, and assembles one on this thread.
fn grouped_graph() -> Graph {
    let g = graph();
    run(&g, &parse("UNWIND range(1, 5000) AS i CREATE (:N {i: i, k: i % 10})"), BTreeMap::new());
    run(&g, &parse(GROUPED), BTreeMap::new());
    g
}

fn grouped_count(arm: Arm, traced: bool) -> Measured {
    const RUNS: usize = 200;
    let g = grouped_graph();
    let q = parse(GROUPED);
    let runs = if traced { 1 } else { RUNS };
    on_this_thread(arm, traced, runs, || {
        for _ in 0..runs {
            run(&g, &q, BTreeMap::new());
        }
    })
}

fn shapes() -> Vec<Shape> {
    vec![
        Shape {
            name: "a grouped count of 5,000 nodes, folded on the workers (a read)",
            unit: "ns per statement",
            sample: grouped_count,
        },
        Shape { name: "boltfloor's write statement", unit: "ns per statement", sample: boltfloor_write },
        Shape { name: "UNWIND 1,000 CREATE, autocommitted", unit: "ns per statement", sample: unwind_create },
        Shape { name: "bulk-ingest load, 2,000 pairs", unit: "ns per load", sample: bulk_load },
        Shape { name: "autocommitted row puts", unit: "ns per node", sample: row_puts },
        Shape { name: "short write transactions", unit: "ns per transaction", sample: short_transactions },
        Shape { name: "8 writers of one graph, row puts", unit: "wall ns per writer's node", sample: eight_writers_row_puts },
        Shape {
            name: "8 writers of one graph, transactions",
            unit: "wall ns per writer's transaction",
            sample: eight_writers_transactions,
        },
    ]
}

/// Which of the arms' counters `fired` holds, by lever: (published,
/// one increment, carried, not carried).
fn levers_fired(fired: &BTreeMap<String, u64>) -> [u64; 4] {
    [PUBLISHED, ONE_INCREMENT, CARRIED, NOT_CARRIED].map(|c| fired.get(c).copied().unwrap_or(0))
}

/// Arm identity on one shape, both ways, for each lever the shape reaches:
/// each arm fires its own counter as often as the serving arm fires the
/// other, and never the other's. A shape reaches at least one. Answers the
/// serving arm's commits and executors handed out, in its traced run.
fn assert_arms_told_apart(shape: &Shape) -> (u64, u64) {
    let fired: Vec<[u64; 4]> = ARMS.iter().map(|arm| levers_fired(&(shape.sample)(*arm, true).1)).collect();
    let [serving, one, no_carrier] = [fired[0], fired[1], fired[2]];
    let name = shape.name;
    assert_eq!(serving[1], 0, "{name}: the serving arm's commits fired {serving:?}");
    assert_eq!(one[0], 0, "{name}: the one-increment arm's commits fired {one:?}");
    assert_eq!(one[1], serving[0], "{name}: the commit-word arms commit as often as each other");
    assert_eq!(serving[3], 0, "{name}: the serving arm handed out an executor without its statement");
    assert_eq!(no_carrier[2], 0, "{name}: the no-carrier arm carried its statement {} times", no_carrier[2]);
    assert_eq!(no_carrier[3], serving[2], "{name}: the carrier arms hand out executors as often as each other");
    assert!(serving[0] > 0 || serving[2] > 0, "{name}: the shape reaches neither lever: {serving:?}");
    (serving[0], serving[2])
}

/// The two levers, each pulled and not, on a commit of every kind and on a
/// statement that hands its executor out: the arms fire their own counters
/// and never each other's, and the one-increment arm moves the sequence as
/// the serving arm does while leaving the point where it was.
#[test]
fn the_rp6_arms_are_told_apart_by_their_counters() {
    let writes = |g: &Graph| {
        g.create_node(&["N".into()], &props(&[("i", Value::Int(1))])).expect("an autocommitted node");
        one_transaction(g, 2);
        run(g, &parse("UNWIND range(1, 3) AS i CREATE (:N {i: i})"), BTreeMap::new());
    };
    let mut seen = Vec::new();
    for word in [CommitWord::Publishing, CommitWord::OneIncrement] {
        let g = graph();
        let point = g.commit_point();
        let ((), t) = engram_observe::with_trace(|| with_commit_word(word, || writes(&g)));
        let [published, one, ..] = levers_fired(t.counters());
        seen.push((word, published, one, g.commit_seq(), g.commit_point() > point));
    }
    let [(_, published, one, seq, moved), (_, published_by_one, by_one, seq_by_one, moved_by_one)] = [seen[0], seen[1]];
    assert!(
        published > 0 && one == 0,
        "the serving arm's commits fired {published} publishing and {one} one-increment counts"
    );
    assert!(
        by_one > 0 && published_by_one == 0,
        "the one-increment arm's commits fired {published_by_one} publishing and {by_one} one-increment counts"
    );
    assert_eq!((published, seq), (by_one, seq_by_one), "both arms count every commit, once");
    assert!(moved && !moved_by_one, "the serving arm moves the commit point and the one-increment arm does not");

    // The carrier: a grouped count folded on the workers hands its executor
    // out.
    let g = grouped_graph();
    let q = parse(GROUPED);
    let fired = |carried: bool| {
        let ((), t) = engram_observe::with_trace(|| with_statement_carried(carried, || run(&g, &q, BTreeMap::new())));
        levers_fired(t.counters())
    };
    let ([.., carried, not], [.., carried_without, not_without]) = (fired(true), fired(false));
    assert!(carried > 0 && not == 0, "the carrying arm fired {carried} carried and {not} not");
    assert!(
        not_without > 0 && carried_without == 0,
        "the arm without the carrier fired {carried_without} carried and {not_without} not"
    );
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_the_commit_word_costs_a_write() {
    let build = build();
    let samples = samples();
    println!("{{\"build\":\"{build}\"}}");
    eprintln!("{build}, {samples} samples per arm, the arms in a rotating order");
    for shape in shapes() {
        let (commits, handed_out) = assert_arms_told_apart(&shape);
        let mut times: Vec<Vec<f64>> = vec![Vec::new(); ARMS.len()];
        for s in 0..samples {
            for k in 0..ARMS.len() {
                let i = (s + k) % ARMS.len();
                times[i].push((shape.sample)(ARMS[i], false).0);
            }
        }
        let base = median(times[0].clone()).0;
        for (arm, t) in ARMS.iter().zip(times) {
            let (m, lo, hi) = median(t);
            eprintln!(
                "{:<38} {:<14} {m:>12.1} {} [{lo:.1}..{hi:.1}]   {:+.2}%",
                shape.name,
                arm.name,
                shape.unit,
                (m / base - 1.0) * 100.0
            );
            println!(
                "{{\"build\":\"{build}\",\"shape\":\"{}\",\"arm\":\"{}\",\"value\":{m},\"unit\":\"{}\"}}",
                shape.name, arm.name, shape.unit
            );
        }
        eprintln!(
            "{:<38} in a traced run of the serving arm: {commits} commits, {handed_out} executors handed out",
            shape.name
        );
    }
}
