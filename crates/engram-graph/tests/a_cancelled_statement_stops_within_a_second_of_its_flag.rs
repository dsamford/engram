// Real threads and a real clock: the flag is set from another thread while the
// statement runs, and how long it runs on past that is the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! The cancellation corpus (remediation plan H11, part 3).
//!
//! A statement's flag is set while it runs — by its timeout, its client's
//! RESET or disconnect, its session ending — and the engine reads it at its
//! checkpoints. Each shape here is one that runs for a long time without
//! answering: a deep variable-length expansion, every `engram.algo.*` stream
//! on a graph large enough to take a while, a cartesian product, a heavy
//! aggregation, a sort, an expression that loops on one row, a write clause
//! over many rows. Each must stop within a second of its flag, and answer
//! `RunError::Cancelled`, never rows.
//!
//! A shape that ANSWERS before its flag is set proves nothing, so it fails
//! here as loudly as one that overruns: the corpus is only as good as its
//! shapes are slow.
//!
//! Its canary: remove one loop's check — an algorithm kernel's, say — and
//! that shape runs on past its second. A write loop's shapes are held by
//! their graph's clock as well, to two rows' worth of writes after the
//! flag: space a write loop's check out, and its shape writes on past that
//! on any host, however fast.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_cypher::{MIN_PARSER_STACK_BYTES, Value, parse_any};
use engram_graph::{Graph, RunError, ScopedExec, run_stmt, with_cancel};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// How long a shape runs before its flag is set. Every shape here takes far
/// longer than this uncancelled, so at this moment it is inside its slow part.
const FLAG_AFTER: Duration = Duration::from_millis(300);

/// The bound: a set flag stops the statement within this.
const STOPS_WITHIN: Duration = Duration::from_secs(1);

/// The tests run one at a time, each from before it builds its graph to its
/// last shape's stop. Run beside each other they share the machine's cores,
/// and how long one shape takes to stop would measure the others — and the
/// graphs the other tests of this binary are building meanwhile, which a
/// lock taken only around the shapes left running beside them (ledger
/// L-1717).
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// This test's turn: see [`ONE_AT_A_TIME`].
fn one_at_a_time() -> std::sync::MutexGuard<'static, ()> {
    ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner())
}

/// Vertices of the large graph, and the edges out of each.
const VERTICES: u64 = 2_000;
const OUT_DEGREE: u64 = 10;

/// The large graph: `VERTICES` `:V` nodes, each with `OUT_DEGREE` `:E` edges
/// to pseudo-random others, a `w` weight on each; and a complete graph on
/// ten `:K` nodes, whose trails a variable-length walk never finishes
/// enumerating.
fn corpus() -> Arc<Graph> {
    corpus_of(VERTICES)
}

/// [`corpus`] with `vertices` `:V` nodes.
fn corpus_of(vertices: u64) -> Arc<Graph> {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let mut ids = Vec::with_capacity(vertices as usize);
    for i in 0..vertices {
        let mut m = BTreeMap::new();
        m.insert("id".to_string(), Value::Int(i as i64));
        m.insert("lat".to_string(), Value::Int((i % 90) as i64));
        ids.push(g.create_node(&["V".into()], &m).expect("node"));
    }
    for i in 0..vertices {
        for k in 1..=OUT_DEGREE {
            let j = (i * 7_919 + k * 104_729) % vertices;
            if j == i {
                continue;
            }
            let mut m = BTreeMap::new();
            m.insert("w".to_string(), Value::Int(((i + k) % 13 + 1) as i64));
            g.create_rel(ids[i as usize], "E", ids[j as usize], &m).expect("rel");
        }
    }
    let mut k = Vec::new();
    for i in 0..10 {
        let mut m = BTreeMap::new();
        m.insert("id".to_string(), Value::Int(i));
        k.push(g.create_node(&["K".into()], &m).expect("node"));
    }
    for &a in &k {
        for &b in &k {
            if a != b {
                g.create_rel(a, "L", b, &BTreeMap::new()).expect("rel");
            }
        }
    }
    Arc::new(g)
}

/// The id of the `:V` node numbered `i`.
fn v(g: &Graph, i: u64) -> i64 {
    let q = parse_any(&format!("MATCH (n:V {{id: {i}}}) RETURN id(n) AS n")).expect("parse");
    match run_stmt(g, &q, BTreeMap::new()).expect("lookup").rows.first().and_then(|r| r.first()) {
        Some(Value::Int(n)) => *n,
        other => panic!("no :V {i}: {other:?}"),
    }
}

/// `n` `:S` nodes, each with an `id` and the properties `p0` to `p{props - 1}`,
/// and nothing else: a label large enough that a write over all of it takes
/// a while.
fn labelled(n: u64, props: u32) -> Arc<Graph> {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for i in 0..n {
        let mut m = BTreeMap::new();
        m.insert("id".to_string(), Value::Int(i as i64));
        for p in 0..props {
            m.insert(format!("p{p}"), Value::Int(i as i64));
        }
        g.create_node(&["S".into()], &m).expect("node");
    }
    Arc::new(g)
}

/// When a shape's flag is set.
enum Flagged {
    /// [`FLAG_AFTER`] after it starts.
    After,
    /// Once its first write lands. A write clause runs over rows already
    /// materialised — under their own checkpoints — so a flag set on a clock
    /// can land before the write loop begins and never test it; set here,
    /// the loop that writes is what has to stop.
    ///
    /// And once the flag is set, the loop writes on for no more than two
    /// rows' worth (a `FOREACH`'s elements are its rows here): the row in
    /// flight as the flag lands, and one more for the moment the flag takes
    /// to be seen, which only a loop that reads its flag before each row's
    /// writes keeps to. A row's worth is read off the shape's graph's clock,
    /// which each write moves: the clock's ticks over the statement, divided
    /// among the rows it began, which `rows_begun` counts once it has
    /// stopped. Unlike [`STOPS_WITHIN`], this does not depend on how fast the
    /// host runs: a `DETACH DELETE` whose loop read its flag every 1,024
    /// deletes stopped within 135 to 185 ms of it on a quiet host, well
    /// inside the second, and deleted on after it all the same (ledger
    /// L-1717).
    AtItsFirstWrite {
        /// A statement answering how many rows the shape began to write.
        rows_begun: String,
    },
}

/// How a shape that stopped ended: how long after its flag, and, for one
/// flagged at its first write, what it moved its graph's clock by.
struct Stopped {
    took: Duration,
    clock: Option<Clocked>,
}

/// What a shape flagged at its first write moved its graph's clock by: the
/// ticks after its flag was set, and the ticks over the statement and the
/// rows it began.
struct Clocked {
    after_flag: u64,
    total: u64,
    rows: u64,
}

impl Clocked {
    /// The rows' worth of writes made after the flag was set.
    fn rows_after_flag(&self) -> f64 {
        self.after_flag as f64 * self.rows as f64 / self.total.max(1) as f64
    }
}

/// Run `query` on its own thread, set its flag when `when` says, and say how
/// it ended: `Err` names what went wrong — it answered before its flag, it
/// failed with something other than its cancellation, it ran on past
/// [`STOPS_WITHIN`], or it wrote on past its flag for more than two rows'
/// worth ([`Flagged::AtItsFirstWrite`]).
fn stops_within_a_second_of_its_flag(g: &Arc<Graph>, query: &str, when: &Flagged) -> Result<Stopped, String> {
    let stmt = parse_any(query).map_err(|e| format!("{query}: does not parse: {e}"))?;
    let flag = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let before = g.now_ts();
    {
        let (g, flag) = (Arc::clone(g), Arc::clone(&flag));
        std::thread::Builder::new()
            .stack_size(MIN_PARSER_STACK_BYTES)
            .spawn(move || {
                let r = with_cancel(Some(flag), || run_stmt(&g, &stmt, BTreeMap::new()));
                // The clock as the statement left it: nothing else writes
                // to this graph.
                let _ = tx.send((r.map(|res| res.rows.len()), Instant::now(), g.now_ts()));
            })
            .expect("spawn");
    }
    let ended_early = |r: Result<usize, RunError>| {
        format!("{query}: ended before its flag was set ({r:?}) — the shape is not slow enough to prove anything")
    };
    match when {
        Flagged::After => std::thread::sleep(FLAG_AFTER),
        Flagged::AtItsFirstWrite { .. } => {
            let wrote_by = Instant::now() + Duration::from_secs(60);
            while g.now_ts() == before {
                if let Ok((r, _, _)) = rx.try_recv() {
                    return Err(ended_early(r));
                }
                if Instant::now() > wrote_by {
                    flag.store(true, Ordering::Relaxed);
                    return Err(format!("{query}: wrote nothing in 60 s"));
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
    if let Ok((r, _, _)) = rx.try_recv() {
        return Err(ended_early(r));
    }
    let set = Instant::now();
    flag.store(true, Ordering::Relaxed);
    // Read once the flag is set, so every write the clock counts past this
    // was made after it.
    let at_flag = g.now_ts();
    match rx.recv_timeout(STOPS_WITHIN) {
        Ok((Err(RunError::Cancelled), ended, clock)) => {
            let took = ended.duration_since(set);
            let Flagged::AtItsFirstWrite { rows_begun } = when else {
                return Ok(Stopped { took, clock: None });
            };
            let counted = parse_any(rows_begun).map_err(|e| format!("{rows_begun}: does not parse: {e}"))?;
            let rows = match run_stmt(g, &counted, BTreeMap::new()).map(|r| r.rows) {
                Ok(rows) => match rows.first().and_then(|r| r.first()) {
                    Some(Value::Int(n)) => *n as u64,
                    other => return Err(format!("{rows_begun}: answered {other:?}, not a count")),
                },
                Err(e) => return Err(format!("{rows_begun}: {e}")),
            };
            let clocked = Clocked { after_flag: clock.saturating_sub(at_flag), total: clock - before, rows };
            // Two rows' worth: `after_flag / (total / rows) <= 2`.
            if clocked.after_flag * clocked.rows > 2 * clocked.total {
                return Err(format!(
                    "{query}: wrote on for {:.1} rows' worth after its flag was set ({} of the clock's {} ticks \
                     over {} rows): the write loop does not read its flag before each row's writes",
                    clocked.rows_after_flag(),
                    clocked.after_flag,
                    clocked.total,
                    clocked.rows
                ));
            }
            Ok(Stopped { took, clock: Some(clocked) })
        }
        Ok((Ok(rows), _, _)) => Err(format!("{query}: answered {rows} row(s) after its flag was set")),
        Ok((Err(e), _, _)) => Err(format!("{query}: failed with something other than its cancellation: {e}")),
        Err(_) => Err(format!("{query}: still running {STOPS_WITHIN:?} after its flag was set")),
    }
}

/// Every shape in `queries`, each flagged [`FLAG_AFTER`] after it starts and
/// reported; the test fails naming all that did not stop in time.
fn each_stops(g: &Arc<Graph>, queries: &[String]) {
    each_stops_on(queries.iter().map(|q| (Arc::clone(g), q.clone(), Flagged::After)));
}

/// [`each_stops`], each shape on the graph it is paired with — built as its
/// turn comes — and flagged when its own [`Flagged`] says. The caller holds
/// its turn ([`one_at_a_time`]).
fn each_stops_on(shapes: impl IntoIterator<Item = (Arc<Graph>, String, Flagged)>) {
    let mut failed = Vec::new();
    for (g, q, when) in shapes {
        match stops_within_a_second_of_its_flag(&g, &q, &when) {
            Ok(Stopped { took, clock: None }) => eprintln!("stopped {took:?} after its flag: {q}"),
            Ok(Stopped { took, clock: Some(c) }) => eprintln!(
                "stopped {took:?} after its flag, {:.2} rows' worth of writes after it ({} of {} ticks over {} \
                 rows): {q}",
                c.rows_after_flag(),
                c.after_flag,
                c.total,
                c.rows
            ),
            Err(why) => failed.push(why),
        }
    }
    assert!(failed.is_empty(), "{} shape(s) did not stop within a second of their flag:\n{}", failed.len(), failed.join("\n"));
}

#[test]
fn a_deep_variable_length_expansion_stops_within_a_second_of_its_flag() {
    let _one = one_at_a_time();
    let g = corpus();
    each_stops(
        &g,
        &[
            // Every trail out of one node of a complete graph: never finishes.
            "MATCH (a:K {id: 0})-[:L*]->(b) RETURN count(b) AS n".into(),
            // Bounded, from every start.
            "MATCH (a:V)-[:E*1..8]->(b) RETURN count(*) AS n".into(),
            // Distinct ends, the breadth-first walk.
            "MATCH (a:V)-[:E*1..40]->(b) RETURN count(DISTINCT b) AS n".into(),
            // A shortest path between every pair.
            "MATCH (a:V), (b:V) MATCH p = shortestPath((a)-[:E*]->(b)) RETURN count(p) AS n".into(),
        ],
    );
}

/// Every `engram.algo.*` stream, each run once per row of a long `UNWIND`
/// with a configuration that differs from one row to the next, so no run is
/// shared and the statement runs algorithm after algorithm — slow on any
/// machine, whichever kernel it is in when its flag is set. `concurrency`
/// changes no answer (a run is bit-identical at every width); it only makes
/// each row's configuration its own.
#[test]
fn every_algorithm_stream_stops_within_a_second_of_its_flag() {
    let _one = one_at_a_time();
    let g = corpus();
    let (src, dst) = (v(&g, 0), v(&g, VERTICES - 1));
    let on = "nodeLabels: ['V'], relationshipTypes: ['E'], concurrency: r % 7 + 1";
    let each = |alg: &str, cfg: &str, field: &str| {
        format!(
            "UNWIND range(1, 100000) AS r CALL engram.algo.{alg}.stream({{{on}{cfg}}}) \
             YIELD {field} RETURN count(*) AS n"
        )
    };
    let mut queries = Vec::new();
    queries.push(each("pagerank", ", maxIterations: 100, tolerance: -1.0", "nodeId"));
    for alg in ["wcc", "degree", "trianglecount", "localclusteringcoefficient", "scc", "betweenness", "closeness"] {
        queries.push(each(alg, "", "nodeId"));
    }
    for alg in ["labelpropagation", "louvain"] {
        queries.push(each(alg, ", maxIterations: 100", "nodeId"));
    }
    // A tolerance no change is under: every run takes its hundred rounds.
    for alg in ["articlerank", "eigenvector"] {
        queries.push(each(alg, ", maxIterations: 100, tolerance: 0.0", "nodeId"));
    }
    queries.push(each("betweenness", ", samplingSize: 1500, samplingSeed: 7", "nodeId"));
    // A node's place: its `lat`, and its `id` as degrees going round and round.
    queries.push(each(
        "astar",
        &format!(", sourceNode: {src}, targetNode: {dst}, latitudeProperty: 'lat', longitudeProperty: 'id'"),
        "index",
    ));
    queries.push(each("bfs", &format!(", sourceNode: {src}"), "nodeId"));
    queries.push(each("sssp", &format!(", sourceNode: {src}, relationshipWeightProperty: 'w'"), "nodeId"));
    queries.push(each("kshortestpaths", &format!(", sourceNode: {src}, targetNode: {dst}, k: 5"), "index"));
    each_stops(&g, &queries);
}

/// Single algorithm runs that alone take far longer than their flag, each in
/// a loop of its own kernel: betweenness and closeness, a breadth-first
/// search from every vertex, and Yen's k shortest paths, a Dijkstra per spur
/// of every path it finds — each running on past its second over this
/// graph's 60,000 edges uncancelled. No statement-level checkpoint runs while
/// a kernel does, so only the kernel's own check can stop it in time — the
/// canary: remove one, and its shape overruns.
#[test]
fn an_all_pairs_algorithm_stops_within_a_second_of_its_flag() {
    let _one = one_at_a_time();
    let g = corpus_of(3 * VERTICES);
    // An operator's lever, raised as far as it goes: the work ceiling refuses
    // this many paths before a kernel runs, and a run the server admits is
    // the one a timeout has to be able to stop.
    g.set_algo_work_ceiling(u64::MAX);
    let (src, dst) = (v(&g, 0), v(&g, 3 * VERTICES - 1));
    let on = "nodeLabels: ['V'], relationshipTypes: ['E']";
    each_stops(
        &g,
        &[
            format!("CALL engram.algo.betweenness.stream({{{on}}}) YIELD nodeId RETURN count(*) AS n"),
            format!("CALL engram.algo.closeness.stream({{{on}}}) YIELD nodeId RETURN count(*) AS n"),
            format!(
                "CALL engram.algo.kshortestpaths.stream({{{on}, sourceNode: {src}, targetNode: {dst}, k: 2000}}) \
                 YIELD index RETURN count(*) AS n"
            ),
        ],
    );
}

#[test]
fn a_cartesian_product_stops_within_a_second_of_its_flag() {
    let _one = one_at_a_time();
    let g = corpus();
    each_stops(
        &g,
        &[
            "MATCH (a:V), (b:V), (c:V) WHERE a.id + b.id + c.id < 0 RETURN count(*) AS n".into(),
            // The same product with no graph at all: a streamed chain of lists.
            "UNWIND range(1, 3000) AS a UNWIND range(1, 3000) AS b UNWIND range(1, 3000) AS c \
             WITH a, b, c WHERE a + b + c < 0 RETURN count(*) AS n"
                .into(),
        ],
    );
}

/// Morsels on real threads, work-stealing — the shape of the server's own
/// executor. A stage split across workers stops as a serial one does: the
/// flag rides to every worker with the statement's morsels.
struct Threads(usize);

impl ScopedExec for Threads {
    fn width(&self) -> usize {
        self.0
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        let cursor = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..self.0.min(n).max(1) {
                s.spawn(|| {
                    loop {
                        let i = cursor.fetch_add(1, Ordering::Relaxed);
                        if i >= n {
                            break;
                        }
                        f(i);
                    }
                });
            }
        });
    }
}

#[test]
fn a_stage_split_across_workers_stops_within_a_second_of_its_flag() {
    let _one = one_at_a_time();
    let g = corpus();
    g.set_exec(Some(Arc::new(Threads(4))));
    g.set_parallel_expand(true);
    g.set_parallel_min_rows(2);
    g.set_algo_min_vertices(1);
    let on = "nodeLabels: ['V'], relationshipTypes: ['E']";
    each_stops(
        &g,
        &[
            "MATCH (a:V)-[:E*1..8]->(b) RETURN count(*) AS n".into(),
            "MATCH (a:V)-[:E*1..40]->(b) RETURN count(DISTINCT b) AS n".into(),
            format!(
                "UNWIND range(1, 100000) AS r CALL engram.algo.trianglecount.stream({{{on}, concurrency: r % 3 + 2}}) \
                 YIELD nodeId RETURN count(*) AS n"
            ),
            format!(
                "UNWIND range(1, 100000) AS r CALL engram.algo.pagerank.stream({{{on}, concurrency: r % 3 + 2, \
                 maxIterations: 100, tolerance: -1.0}}) YIELD nodeId RETURN count(*) AS n"
            ),
        ],
    );
}

#[test]
fn a_heavy_aggregation_stops_within_a_second_of_its_flag() {
    let _one = one_at_a_time();
    let g = corpus();
    each_stops(
        &g,
        &[
            "MATCH (a:V), (b:V), (c:V) RETURN (a.id + b.id + c.id) % 97 AS k, count(*) AS n, sum(a.id * c.id) AS s".into(),
            "MATCH (a:V), (b:V) RETURN a.id * b.id % 1009 AS k ORDER BY k DESC LIMIT 5".into(),
        ],
    );
}

/// A statement that writes as it goes: nine million creates, each row a
/// clause takes reaching a checkpoint.
#[test]
fn a_heavy_write_stops_within_a_second_of_its_flag() {
    let _one = one_at_a_time();
    let g = corpus();
    each_stops(
        &g,
        &["UNWIND range(1, 3000) AS a UNWIND range(1, 3000) AS b CREATE (:W {a: a, b: b})".into()],
    );
}

/// Work done inside one expression on one row, with no clause between its
/// steps: a comprehension over a comprehension, a `reduce` over a `reduce`,
/// a list predicate over a list predicate, each some 10^10 element
/// evaluations. No clause takes another row while it runs, so only the
/// evaluator's own checkpoints can stop it — and the last shape reaches the
/// evaluator from a scan that hands it no graph at all. The canary: remove
/// one loop's check, and its shape overruns.
///
/// A list predicate stops at the element that decides it (ledger L-2251),
/// so the predicates here are written to be decided by none: the any() is
/// False of every element, and its none() reads up to the element that
/// equals `a`, some 5 x 10^9 evaluations in all; the all() is True of every
/// element, and its single() must read the whole list to say so.
#[test]
fn an_expression_that_loops_stops_within_a_second_of_its_flag() {
    let _one = one_at_a_time();
    let g = corpus();
    let comprehension = "size([a IN range(1, 1000000) WHERE size([b IN range(1, 100000) WHERE b = a]) > 0])";
    let xs = "WITH range(1, 100000) AS xs RETURN";
    each_stops(
        &g,
        &[
            format!("RETURN {comprehension} AS n"),
            format!("{xs} size([a IN xs WHERE size([b IN xs WHERE b = -a]) > 0]) AS n"),
            format!("{xs} reduce(s = 0, a IN xs | s + reduce(t = 0, b IN xs | t + 1)) AS n"),
            format!("{xs} any(a IN xs WHERE none(b IN xs WHERE b = a)) AS n"),
            format!("{xs} all(a IN xs WHERE single(b IN xs WHERE b = a)) AS n"),
            format!("MATCH (v:V {{id: 0}}) RETURN {comprehension} AS n"),
        ],
    );
}

/// The write clauses run over rows already materialised, each row a write:
/// every shape here is flagged once its first write lands, so the write
/// loop itself is what must stop. A `MERGE` on a label with no index
/// matches every row against every node it has made so far; a `SET` and a
/// `REMOVE` of twenty properties, and a `DETACH DELETE`, walk a large
/// label; a `FOREACH` writes once per element of a long list; a `CREATE`
/// writes twenty nodes per row of a long `UNWIND`.
///
/// What a stop costs once the loop has seen its flag is the statement's
/// rows, freed as it unwinds: the `CREATE` over a million rows of an
/// `UNWIND` wrote nothing after its flag and still took 212 ms to answer
/// alone in a debug build, and five times that on a loaded host is past the
/// second (ledger L-1717). So each shape writes many times per row, over as
/// few rows as keep its loop running for seconds, and what is left of its
/// stop is its loop's next check and a few milliseconds of rows.
///
/// Each shape has a graph of its own, of as many `:S` nodes as it is paired
/// with: its first write is read off its graph's clock, and so is how far
/// it wrote on after its flag, which is held to two rows' worth
/// ([`Flagged::AtItsFirstWrite`]). That holds each loop's check where it is
/// whatever the host's speed: a `DELETE` that read its flag only every
/// 1,024 deletes stopped in time on a quiet host.
#[test]
fn a_write_loop_stops_within_a_second_of_its_flag() {
    let _one = one_at_a_time();
    let created: Vec<String> = (0..WRITES_PER_ROW).map(|k| format!("(:C {{a: a, k: {k}}})")).collect();
    let set: Vec<String> = (0..WRITES_PER_ROW).map(|p| format!("n.x{p} = n.id")).collect();
    let removed: Vec<String> = (0..WRITES_PER_ROW).map(|p| format!("n.p{p}")).collect();
    // The nodes, the properties each carries, the statement, and what counts
    // the rows it began to write.
    let shapes: [(u64, u32, String, String); 6] = [
        (0, 0, "UNWIND range(1, 30000) AS a MERGE (:W {a: a})".into(), "MATCH (w:W) RETURN count(w) AS n".into()),
        (
            WRITTEN,
            0,
            format!("MATCH (n:S) SET {}", set.join(", ")),
            "MATCH (n:S) WHERE n.x0 IS NOT NULL RETURN count(n) AS n".into(),
        ),
        // A row here is an element, whose write its check is beside, and its
        // one node's `x` is the last element written.
        (
            1,
            0,
            "MATCH (n:S) FOREACH (r IN range(1, 3000000) | SET n.x = r)".into(),
            "MATCH (n:S) RETURN n.x AS n".into(),
        ),
        (
            0,
            0,
            format!("UNWIND range(1, 50000) AS a CREATE {}", created.join(", ")),
            "MATCH (c:C) RETURN count(DISTINCT c.a) AS n".into(),
        ),
        (
            WRITTEN,
            WRITES_PER_ROW,
            format!("MATCH (n:S) REMOVE {}", removed.join(", ")),
            "MATCH (n:S) WHERE n.p0 IS NULL RETURN count(n) AS n".into(),
        ),
        (DELETED, 0, "MATCH (n:S) DETACH DELETE n".into(), format!("MATCH (n:S) RETURN {DELETED} - count(n) AS n")),
    ];
    each_stops_on(shapes.into_iter().map(|(n, props, q, rows_begun)| {
        (labelled(n, props), q, Flagged::AtItsFirstWrite { rows_begun })
    }));
}

/// How many writes each row of [`a_write_loop_stops_within_a_second_of_its_flag`]'s
/// `CREATE`, `SET` and `REMOVE` makes.
const WRITES_PER_ROW: u32 = 20;

/// The `:S` nodes [`a_write_loop_stops_within_a_second_of_its_flag`]'s `SET`
/// and `REMOVE` write over, each [`WRITES_PER_ROW`] times: enough that a
/// pass over all of them runs on well past a second (seven and eight
/// seconds uncancelled, in a debug build).
const WRITTEN: u64 = 10_000;

/// The `:S` nodes its `DETACH DELETE` deletes, one at a time: some five
/// seconds of deletes uncancelled, in a debug build.
const DELETED: u64 = 40_000;

/// The flag set before the statement starts: it runs nothing.
#[test]
fn a_statement_whose_flag_is_already_set_answers_nothing() {
    let _one = one_at_a_time();
    let g = corpus();
    let q = parse_any("MATCH (n:V) RETURN count(n) AS n").expect("parse");
    let flag = Arc::new(AtomicBool::new(true));
    match with_cancel(Some(flag), || run_stmt(&g, &q, BTreeMap::new())) {
        Err(RunError::Cancelled) => {}
        other => panic!("a statement cancelled before it began must answer Cancelled, got {other:?}"),
    }
    // And with no flag, or a clear one, the same statement answers.
    let clear = Arc::new(AtomicBool::new(false));
    let r = with_cancel(Some(clear), || run_stmt(&g, &q, BTreeMap::new())).expect("a clear flag runs");
    assert_eq!(r.rows[0][0], Value::Int(VERTICES as i64));
    let r = run_stmt(&g, &q, BTreeMap::new()).expect("no flag runs");
    assert_eq!(r.rows[0][0], Value::Int(VERTICES as i64));
}
