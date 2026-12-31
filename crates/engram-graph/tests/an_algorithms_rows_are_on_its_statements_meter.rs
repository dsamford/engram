//! What an algorithm answers is on its statement's meter from the first row
//! the procedure makes, not only once a later clause counts what it was handed:
//! a stream past the statement's share is refused by name, and one whose rows
//! its `WHERE` lets go of is charged for those it keeps. Beside it, what a call
//! says of itself: the cache's size as it is set, and a node's id as it was
//! given.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR, last_statement_peak};
use engram_graph::{Graph, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const MIB: u64 = 1024 * 1024;

/// The ceiling, the pool and the share are the process's: one test at a time.
static PROCESS: Mutex<()> = Mutex::new(());

/// A governed ceiling with a pool and a share, put back when dropped.
struct Pool {
    _held: std::sync::MutexGuard<'static, ()>,
    was: (u64, u64, u64),
}

impl Pool {
    fn of(pool: u64, floor: u64) -> Pool {
        let held = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
        let was = (
            MEMORY_MAX_MB.swap(1000, Relaxed),
            STATEMENT_POOL.swap(pool, Relaxed),
            STATEMENT_SHARE_FLOOR.swap(floor, Relaxed),
        );
        Pool { _held: held, was }
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.was.0, Relaxed);
        STATEMENT_POOL.store(self.was.1, Relaxed);
        STATEMENT_SHARE_FLOOR.store(self.was.2, Relaxed);
    }
}

fn run(g: &Graph, src: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows)
}

const NODES: u64 = 60_000;

fn fixture() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let _pool = Pool::of(0, 64 * MIB);
    run(&g, "UNWIND range(1, 60000) AS i CREATE (:N {k: i})").expect("the fixture");
    g
}

/// The bytes the procedure's own rows hold at the least: four fields each.
fn made() -> u64 {
    let row = std::mem::size_of::<Vec<Value>>() + 4 * std::mem::size_of::<(&'static str, Value)>();
    NODES * row as u64
}

const STREAM: &str = "CALL engram.algo.degree.stream({nodeLabels: ['N']}) YIELD nodeId RETURN count(nodeId) AS n";

#[test]
fn a_stream_is_charged_with_the_rows_it_makes() {
    let g = fixture();
    {
        let _pool = Pool::of(0, 64 * MIB);
        assert_eq!(run(&g, STREAM).expect("answered"), vec![vec![Value::Int(NODES as i64)]]);
        let peak = last_statement_peak();
        assert!(
            peak >= made(),
            "the rows a stream makes are on no meter: {peak} bytes charged at the most, {} held",
            made()
        );
    }
    let _pool = Pool::of(8 * MIB, 8 * MIB);
    let stats = "CALL engram.algo.degree.stats({nodeLabels: ['N']}) YIELD nodeCount RETURN nodeCount";
    assert_eq!(run(&g, stats).expect("a summary fits the share"), vec![vec![Value::Int(NODES as i64)]]);
    let refused = run(&g, STREAM);
    assert!(
        matches!(refused, Err(RunError::StatementMemory { .. })),
        "a stream of {} bytes of rows past a share of 8 MiB is refused by name: {refused:?}",
        made()
    );
    assert_eq!(run(&g, "RETURN 1 AS x").expect("the next statement is answered"), vec![vec![Value::Int(1)]]);
}

/// Eight input rows share one run, and none of what they are handed is kept:
/// the statement holds the run's rows once and nothing for each of the eight.
#[test]
fn a_row_its_where_lets_go_of_is_not_charged() {
    let g = fixture();
    let _pool = Pool::of(0, 64 * MIB);
    let none = "UNWIND range(1, 8) AS i CALL engram.algo.degree.stream({nodeLabels: ['N']}) YIELD nodeId \
                WHERE nodeId < 0 RETURN count(nodeId) AS n";
    assert_eq!(run(&g, none).expect("answered"), vec![vec![Value::Int(0)]]);
    let peak = last_statement_peak();
    assert!(peak < 3 * made(), "rows nobody kept are charged: {peak} bytes for a run of {}", made());
}

/// Four hundred nodes that each keep every other, by a number and by the one
/// neighbour they all have.
#[test]
fn the_pairs_of_the_nodes_compared_are_on_the_meter() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let _pool = Pool::of(0, 64 * MIB);
    run(&g, "CREATE (b:Book) WITH b UNWIND range(1, 400) AS i CREATE (:Reader {k: i})-[:BORROWED]->(b)").expect("made");
    let kept: u64 = 400 * 399;
    for (name, config) in [
        ("engram.algo.knn", "nodeLabels: ['Reader'], nodeProperties: 'k'"),
        ("engram.algo.nodeSimilarity", "nodeLabels: ['Reader', 'Book'], relationshipTypes: ['BORROWED']"),
    ] {
        let src = format!("CALL {name}.stats({{{config}, topK: 399}}) YIELD similarityPairs RETURN similarityPairs");
        assert_eq!(run(&g, &src).expect("answered"), vec![vec![Value::Int(kept as i64)]]);
        // A pair's node and score, twice over while the parts are put together.
        let (peak, holds) = (last_statement_peak(), kept * 2 * 12);
        assert!(peak >= holds, "{name} holds its pairs on no meter: {peak} bytes charged at the most, {holds} held");
    }
}

/// Each call is refused at the step after one that holds much, so the most its
/// statement held is what that step was charged with.
#[test]
fn what_is_read_to_compare_nodes_is_on_the_meter_before_a_pair_is_looked_at() {
    const MANY: u64 = 40_000;
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let _pool = Pool::of(0, 64 * MIB);
    let node = |label: &str, v: Value| {
        g.create_node(&[label.to_string()], &[("v".to_string(), v)].into()).expect("node");
    };
    for i in 0..MANY as i64 {
        node("Slice", Value::List((0..8).map(|k| Value::Float((i + k) as f64 + 0.5)).collect::<Vec<_>>().into()));
        node("Whole", Value::List((0..8).map(|k| Value::Int(i + k)).collect::<Vec<_>>().into()));
    }
    node("Slice", Value::List(vec![Value::Float(0.5)].into()));
    node("Whole", Value::Int(7));
    run(&g, "MATCH (a:Whole), (b:Slice) WITH a, b LIMIT 1 CREATE (a)-[:NEAR]->(b)").expect("one pair");
    let knn = |label: &str| format!("knn.stats({{nodeLabels: ['{label}'], nodeProperties: 'v'}})");
    let alike = "nodeSimilarity.stats({nodeLabels: ['Whole', 'Slice'], relationshipTypes: ['NEAR']})".to_string();
    for (what, call, work, refusal, holds) in [
        ("the nodes' ids", knn("Slice"), 1, "steps between pairs of nodes", MANY * 12),
        ("vectors", knn("Slice"), u64::MAX, "lists of two lengths", MANY * (12 + 72)),
        // Charged a gather after another, and so without the last.
        ("sets", knn("Whole"), u64::MAX, "name a metric", MANY * 60),
        // The sets both ways about, 8 a node each, and 20 a node beside them.
        // The projection is its graph's, which kept it, and on no statement's.
        ("neighbours", alike, 0, "steps over shared neighbours", 2 * MANY * 36),
    ] {
        g.set_algo_work_ceiling(work);
        let e = run(&g, &format!("CALL engram.algo.{call} YIELD nodeCount RETURN nodeCount")).expect_err(what).to_string();
        assert!(e.contains(refusal), "{what}: {e}");
        let peak = last_statement_peak();
        assert!(peak >= holds, "{what} are on no meter: {peak} bytes charged at the most, {holds} held");
    }
}

#[test]
fn a_missing_result_says_the_size_the_cache_has() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_algo_cache_bytes(4_096);
    let e = run(&g, "CALL engram.algo.result.stream({mutateKey: 'none'}) YIELD nodeId RETURN nodeId")
        .expect_err("none")
        .to_string();
    assert!(e.contains("no cached result under `none`"), "{e}");
    assert!(
        e.contains("pass 4096 bytes") && e.contains("ENGRAM_ALGO_CACHE_BYTES"),
        "the size is the one that is set: {e}"
    );
    assert!(e.contains("lets go of a graph nobody uses"), "{e}");
}

/// 2^53 + 1 is no float: taken through one it is the node before it.
#[test]
fn a_source_is_the_node_whose_id_was_given() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE (:N)-[:R]->(:N)").expect("made");
    let bfs = |from: &str| {
        run(
            &g,
            &format!(
                "CALL engram.algo.bfs.stream({{nodeLabels: ['N'], sourceNode: {from}}}) YIELD depth RETURN count(depth)"
            ),
        )
    };
    let e = bfs("9007199254740993").expect_err("no such node").to_string();
    assert!(e.contains("9007199254740993"), "another node's id was asked for: {e}");
    let e = bfs("1.5").expect_err("no node").to_string();
    assert!(e.contains("`sourceNode` must be a whole number"), "{e}");
}
