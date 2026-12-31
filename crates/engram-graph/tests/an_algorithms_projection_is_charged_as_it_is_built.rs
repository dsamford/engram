//! What a graph algorithm's projection holds is on its statement's meter from before it is allocated: a
//! statement past its share is refused by name with nothing built, and again before the relationships are
//! turned around. What a run is charged at its most is the figure the byte ceiling is asked. A projection
//! its graph keeps is the graph's, and charged to no statement that reads it; one that can't be kept
//! takes nothing else's place.
//!
//! The ceiling, the pool, the share and the bound of what is kept are the process's: one test at a time.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Mutex, MutexGuard, PoisonError};

use engram_cypher::{Value, parse_any};
use engram_graph::algo::{kept_projections_held, set_kept_projection_bound};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR, last_statement_peak, statement_bytes};
use engram_graph::{Graph, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const MIB: u64 = 1024 * 1024;
const NODES: u64 = 1_000;
const RELS: u64 = 40_000;
/// The four `f64` a node PageRank keeps, the scores, those they become, the parts these are made
/// in, and what each is shared out by; and the node's id beside its score.
const STATE: u64 = 4 * 8 + 8;

const PAGERANK: &str = "CALL engram.algo.pageRank.stats({relationshipTypes: ['R']}) YIELD nodeCount RETURN nodeCount";
/// Its scores are made in the same four lists.
const ARTICLERANK: &str =
    "CALL engram.algo.articleRank.stats({relationshipTypes: ['R']}) YIELD nodeCount RETURN nodeCount";
const DEGREE: &str = "CALL engram.algo.degree.stats({relationshipTypes: ['R']}) YIELD nodeCount RETURN nodeCount";
const WEIGHTED: &str = "CALL engram.algo.degree.stats({relationshipTypes: ['R'], relationshipWeightProperty: 'w'}) \
                        YIELD nodeCount RETURN nodeCount";

struct Process {
    was: (u64, u64, u64),
    _one: MutexGuard<'static, ()>,
}

/// A governed server that keeps projections up to `kept` bytes, its statements unbounded.
fn process(kept: u64) -> Process {
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    let one = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    set_kept_projection_bound(kept);
    let was =
        (MEMORY_MAX_MB.swap(1_000, Relaxed), STATEMENT_POOL.swap(0, Relaxed), STATEMENT_SHARE_FLOOR.swap(64 * MIB, Relaxed));
    Process { was, _one: one }
}

impl Process {
    /// Each statement may hold `bytes` from here.
    fn share(&self, bytes: u64) {
        STATEMENT_POOL.store(bytes, Relaxed);
        STATEMENT_SHARE_FLOOR.store(bytes, Relaxed);
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.was.0, Relaxed);
        STATEMENT_POOL.store(self.was.1, Relaxed);
        STATEMENT_SHARE_FLOOR.store(self.was.2, Relaxed);
    }
}

/// `rels` relationships from node to node, each weighted.
fn graph(nodes: u64, rels: u64) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let ids: Vec<u64> =
        (0..nodes).map(|_| g.create_node(&["N".to_string()], &BTreeMap::new()).expect("a node")).collect();
    for i in 0..rels {
        let to = ids[((i * 7 + i / nodes + 1) % nodes) as usize];
        let w = BTreeMap::from([("w".to_string(), Value::Int((i % 9) as i64 + 1))]);
        g.create_rel(ids[(i % nodes) as usize], "R", to, &w).expect("a relationship");
    }
    g
}

type Counted = BTreeMap<String, u64>;

fn told(g: &Graph, q: &str) -> (Result<Vec<Vec<Value>>, RunError>, Counted) {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let (out, trace) = engram_observe::with_trace(|| run_stmt(g, &stmt, BTreeMap::new()));
    (out.map(|r| r.rows), trace.counters().iter().map(|(k, v)| (k.to_string(), *v)).collect())
}

fn ok(g: &Graph, q: &str) -> (Vec<Vec<Value>>, Counted) {
    let (rows, counted) = told(g, q);
    (rows.unwrap_or_else(|e| panic!("run `{q}`: {e}")), counted)
}

fn count(counted: &Counted, what: &str) -> u64 {
    counted.get(what).copied().unwrap_or(0)
}

/// The arrays of the projection both ways about, and what PageRank keeps beside them.
fn priced() -> u64 {
    2 * (NODES * 16 + RELS * 4) + NODES * STATE
}

#[test]
fn what_a_run_is_charged_is_what_its_ceiling_is_asked() {
    let _process = process(0);
    let g = graph(NODES, RELS);
    let all = vec![vec![Value::Int(NODES as i64)]];
    g.set_algo_byte_ceiling(priced());
    let (rows, counted) = ok(&g, PAGERANK);
    assert_eq!(rows, all, "at its price it is answered");
    let road = (count(&counted, "algo.pagerank runs"), count(&counted, "algo.reverse built"));
    assert_eq!(road, (1, 1), "the premise: the kernel ran, over a projection turned around");
    let peak = last_statement_peak();
    assert!(peak >= priced(), "a run held {} and was charged {peak}", priced());
    assert!(peak < priced() + priced() / 4, "a run priced at {} was charged {peak}", priced());
    g.set_algo_byte_ceiling(priced() - 1);
    for ranked in [PAGERANK, ARTICLERANK] {
        let e = told(&g, ranked).0.expect_err("a byte past the ceiling").to_string();
        assert!(e.contains("ENGRAM_ALGO_BYTE_CEILING") && e.contains(&priced().to_string()), "`{ranked}`: {e}");
    }
}

#[test]
fn a_build_past_the_share_is_refused_before_it_begins() {
    let process = process(0);
    let g = graph(NODES, RELS);
    // Room for the plain arrays, 176,000 bytes; not for them both ways about, nor for weighted ones.
    process.share(256 * 1024);
    assert_eq!(ok(&g, DEGREE).0, vec![vec![Value::Int(NODES as i64)]], "the premise: this one fits");
    let (out, counted) = told(&g, WEIGHTED);
    assert!(matches!(out, Err(RunError::StatementMemory { .. })), "a build past its share went on: {out:?}");
    assert_eq!(count(&counted, "algo.weights read in one gather"), 0, "it is refused before a weight is read");
    assert_eq!(count(&counted, "algo.graph built"), 0);
    let (out, counted) = told(&g, PAGERANK);
    assert!(matches!(out, Err(RunError::StatementMemory { .. })), "a reverse past the share was made: {out:?}");
    assert_eq!((count(&counted, "algo.graph built"), count(&counted, "algo.reverse built")), (1, 0));
    assert_eq!(kept_projections_held(), (0, 0));
    assert_eq!(ok(&g, DEGREE).0, vec![vec![Value::Int(NODES as i64)]], "the next is answered");
}

/// Whoever turns it around: the first to ask for the reverse is the one that would be charged
/// for it, the statement that reads what another built, or the one that built it. And once
/// they have ended, what is kept stands under the kept ones' figure and in no statement's.
#[test]
fn a_kept_projection_is_not_charged_to_who_reads_it() {
    let _process = process(1 << 30);
    let all = vec![vec![Value::Int(NODES as i64)]];
    let arrays = NODES * 16 + RELS * 4;
    {
        let g = graph(NODES, RELS);
        // Degree asks for no reverse, so the reader is the first that does.
        let (rows, counted) = ok(&g, DEGREE);
        assert_eq!(rows, all);
        assert_eq!(count(&counted, "algo.graph kept for the next statement"), 1, "the premise: it is kept");
        assert_eq!(count(&counted, "algo.reverse built"), 0, "the premise: and not turned around");
        let built = last_statement_peak();
        assert!(built >= arrays, "the control: its build was charged, {built}");

        let (rows, counted) = ok(&g, PAGERANK);
        assert_eq!(rows, all);
        assert_eq!(count(&counted, "algo.graph built"), 0, "the premise: the kept one is read");
        assert_eq!(count(&counted, "algo.reverse built"), 1, "the premise: and turned around by who reads it");
        let peak = last_statement_peak();
        assert!(peak < RELS * 4, "a kept projection stands with its statement too: {peak} bytes charged");
        assert_eq!(kept_projections_held(), (1, 2 * arrays as usize), "the graph answers for both ways about");
        assert_eq!(statement_bytes(), 0, "a statement that ended still answers for a kept projection");
    }

    let g = graph(NODES, RELS);
    let (rows, counted) = ok(&g, PAGERANK);
    assert_eq!(rows, all);
    assert_eq!(count(&counted, "algo.graph kept for the next statement"), 1, "the premise: it is kept");
    assert_eq!(count(&counted, "algo.reverse built"), 1, "the premise: and turned around by who built it");
    let peak = last_statement_peak();
    assert!(peak < 2 * arrays, "the reverse of a kept projection is charged to who built it: {peak} bytes");
    assert_eq!(kept_projections_held(), (1, 2 * arrays as usize));
    assert_eq!(statement_bytes(), 0, "the statement that built it ended and still answers for it");
}

/// A graph keeps two. A third takes the place of the one read longest ago, and only where there is room for it.
#[test]
fn a_third_projection_takes_the_place_of_the_least_read() {
    let _process = process(1 << 30);
    let g = graph(10, 100);
    let run = |orientation: &str, weight: &str| {
        let q = format!(
            "CALL engram.algo.degree.stats({{relationshipTypes: ['R'], orientation: '{orientation}'{weight}}}) \
             YIELD nodeCount RETURN nodeCount"
        );
        count(&ok(&g, &q).1, "algo.graph built") == 0
    };
    let third = || run("UNDIRECTED", ", relationshipWeightProperty: 'w'");
    // Two of 560 bytes, each with its reverse; the third needs 5,120 with its own.
    set_kept_projection_bound(2_240);
    assert!(!run("NATURAL", "") && !run("REVERSE", ""), "the premise: both are built");
    assert!(!third());
    assert_eq!(kept_projections_held().0, 2, "one with no room to be kept put out another");
    assert!(run("REVERSE", "") && run("NATURAL", ""), "both are there still");
    set_kept_projection_bound(1 << 30);
    assert!(!third());
    assert_eq!(kept_projections_held().0, 2);
    assert!(run("NATURAL", ""), "the one read last went, and not the one read longest ago");
    assert!(third() && !run("REVERSE", ""));
}
