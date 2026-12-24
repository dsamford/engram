#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A MERGE of a relationship with a map between two nodes its row has bound
//! is matched from the pair (ledger L-2686).
//!
//! `MERGE (a)-[v:T {q: 'x'}]->(c)` was left to the general matcher, which at
//! every row read both nodes whole and copied the start for a trail nothing
//! reads. Held here: a batch that finds its relationships reads neither node
//! whole; it answers, orders its rows and leaves what the general matcher
//! does, which the same statement takes when its pattern has a path
//! variable; what refuses its commit is what refused it; and of two
//! transactions, or eight threads, that each MERGE one relationship, one
//! relationship stands, with precision locking off and on.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, GraphError, GraphTxn, RunError, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const DIRECT: &str = "interp.merge matched a relationship between two bound nodes from their adjacency";
const MAPPED: &str = "interp.merge between two bound nodes held their relationships to its map";
const IN_FULL: &str = "graph.nodes materialised in full";

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// `src` in a transaction of its own, left open: its rows and its counters.
fn open(g: &Graph, src: &str) -> (GraphTxn, Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let ((txn, r), c) =
        engram_observe::with_counters(|| g.with_txn(g.open_txn(), || run_query(g, &q, BTreeMap::new())));
    (txn, r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c)
}

/// `src`, committed.
fn run(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let (txn, rows, c) = open(g, src);
    g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}"));
    (rows, c)
}

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    run(g, src).0
}

fn int(g: &Graph, src: &str) -> i64 {
    match rows(g, src)[..] {
        [ref r] => match r[..] {
            [Value::Int(n)] => n,
            _ => panic!("{src}: {r:?}"),
        },
        ref r => panic!("{src}: {r:?}"),
    }
}

/// Twenty `A` and ten `C`, each with a dozen properties beside its key.
fn estate(precision: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_precision_locking(precision);
    let wide: String = (0..12).map(|i| format!(", w{i}: 'value {i}'")).collect();
    run(&g, &format!("UNWIND range(1, 20) AS k CREATE (:A {{k: k, z: 0{wide}}})"));
    run(&g, &format!("UNWIND range(1, 10) AS k CREATE (:C {{k: k{wide}}})"));
    g
}

/// The same statement through the general matcher: its pattern named.
fn general(src: &str) -> String {
    assert_eq!(src.matches("MERGE (").count(), 1, "one MERGE: {src}");
    src.replace("MERGE (", "MERGE p = (")
}

const EVERY: &str = "MATCH (a:A)-[v:T]->(c:C) RETURN a.k, c.k, properties(v), id(v) ORDER BY id(v)";
const NODES: &str = "MATCH (a:A) RETURN a.k, properties(a) ORDER BY a.k";

const ROWS: u64 = 200;
const BATCH: &str = "MATCH (a:A) UNWIND range(1, 10) AS i MATCH (c:C {k: i}) \
                     MERGE (a)<-[v:T {q: 'x'}]-(c) SET v.n = i, v.m = 'm' \
                     RETURN count(v) AS n, count(DISTINCT a) AS m";

/// THE GAIN: a batch that finds every relationship it merges reads neither
/// of a row's nodes whole. The general matcher read both, at every row.
#[test]
fn a_batch_that_finds_its_relationships_reads_no_node_whole() {
    for precision in [false, true] {
        let (g, oracle) = (estate(precision), estate(precision));
        for round in ["creates", "finds"] {
            let (got, c) = run(&g, BATCH);
            let (want, oc) = run(&oracle, &general(BATCH));
            assert_eq!(got, want, "the run that {round}, precision locking {precision}");
            assert_eq!(got, [vec![Value::Int(200), Value::Int(20)]], "the fixture: the run that {round}");
            assert_eq!(count(&c, MAPPED), ROWS, "a MERGE with a map was left to the general matcher: {c:#?}");
            assert_eq!(count(&c, DIRECT), ROWS, "{c:#?}");
            assert_eq!(count(&oc, MAPPED), 0, "the oracle is the general matcher's");
            if round == "finds" {
                assert!(count(&oc, IN_FULL) >= 2 * ROWS, "the oracle's full reads: {oc:#?}");
                assert!(count(&c, IN_FULL) < ROWS, "a row that finds its relationship read a node whole: {c:#?}");
            }
        }
        const LEFT: &str = "MATCH (c:C)-[v:T]->(a:A) RETURN c.k, a.k, properties(v) ORDER BY c.k, a.k";
        assert_eq!(rows(&g, LEFT), rows(&oracle, LEFT), "what the two left");
        assert_eq!(int(&g, "MATCH ()-[v:T]->() RETURN count(v)"), 200, "each made once");
    }
}

/// THE ANSWER: every map, over a pair that holds several relationships, a
/// pair that holds one and a pair that holds none, answers the general
/// matcher's rows in its order and leaves what it leaves. No ORDER BY.
#[test]
fn every_map_answers_and_leaves_what_the_general_matcher_does() {
    let merges = [
        "MERGE (a)-[v:T {q: 'x'}]->(c)",
        "MERGE (c)<-[v:T {q: 'x'}]-(a)",
        "MERGE (a)-[v:T {q: 'x', n: 2}]->(c)",
        "MERGE (a)-[v:T {n: 2.0}]->(c)",
        "MERGE (a)-[v:T {none: 1}]->(c)",
        "MERGE (a)-[:T {q: 'x'}]->(c)",
        // Of the row, of either node, and of what an earlier row wrote.
        "MERGE (a)-[v:T {n: i}]->(c)",
        "MERGE (a)-[v:T {n: a.k}]->(c)",
        "MERGE (a)-[v:T {n: c.k + 1}]->(c)",
        "MERGE (a)-[v:T {n: a.z}]->(c) ON CREATE SET a.z = a.z + 1, v.by = 'made' ON MATCH SET a.z = a.z + 1",
        "MERGE (a)-[v:T {q: 'x'}]->(c) ON MATCH SET v.q = 'y' ON CREATE SET v.by = i",
        "MERGE (a)-[v:T {q: 'x'}]->(c) ON MATCH SET v.last = i SET v.any = coalesce(v.any, 0) + 1",
    ];
    let held = [
        "MATCH (a:A {k: 1}), (c:C {k: 1}) UNWIND [1, 2, 3, 2] AS n CREATE (a)-[:T {q: 'x', n: n}]->(c)",
        "MATCH (a:A {k: 1}), (c:C {k: 1}) CREATE (a)-[:T {q: 'z', n: 1}]->(c), (a)-[:T]->(c), (c)-[:T {q: 'x'}]->(a)",
        "MATCH (a:A {k: 2}), (c:C {k: 1}) CREATE (a)-[:T {q: 'x', n: 1}]->(c), (a)-[:U {q: 'x'}]->(c)",
    ];
    for precision in [false, true] {
        for merge in merges {
            let (g, oracle) = (estate(precision), estate(precision));
            for src in held {
                run(&g, src);
                run(&oracle, src);
            }
            let returned = if merge.contains("v:T") { "v.q, v.n, v.by, id(v), a.k, c.w3" } else { "a.k, c.w3" };
            let src = format!(
                "MATCH (a:A) WHERE a.k <= 3 WITH a ORDER BY a.k MATCH (c:C {{k: 1}}) UNWIND [1, 2, 2] AS i \
                 {merge} RETURN i, {returned}"
            );
            for round in 0..2 {
                let (got, c) = run(&g, &src);
                let (want, _) = run(&oracle, &general(&src));
                assert_eq!(count(&c, MAPPED), 9, "round {round} of {merge}: {c:#?}");
                assert_eq!(got, want, "a MERGE's rows are not the general matcher's: round {round} of {merge}");
                assert_eq!(rows(&g, EVERY), rows(&oracle, EVERY), "what round {round} of {merge} left");
                assert_eq!(rows(&g, NODES), rows(&oracle, NODES), "the nodes round {round} of {merge} left");
            }
        }
    }
}

/// The start, whole, where the statement returns it whole.
#[test]
fn a_node_returned_after_the_merge_is_whole() {
    let g = estate(true);
    for _ in 0..2 {
        let got = rows(&g, "MATCH (a:A {k: 1}), (c:C {k: 1}) MERGE (a)-[v:T {q: 'x'}]->(c) RETURN a, c");
        for v in &got[0] {
            let Value::Node { props, .. } = v else { panic!("a node: {v:?}") };
            assert!(props.contains_key("k") && props.contains_key("w11"), "{props:?}");
        }
    }
}

/// WHAT REFUSES ITS COMMIT IS WHAT REFUSED IT: a write to either node, of a
/// property the statement never reads, and one to the relationship it found
/// refuse a MERGE that found it; and every other rival refuses it exactly
/// where it refuses the general matcher's.
#[test]
fn a_merge_that_found_its_relationship_is_refused_by_what_refused_it() {
    const HELD: &str = "MATCH (a:A {k: 1}), (c:C {k: 1}) CREATE (a)-[:T {q: 'x'}]->(c)";
    const FOUND: &str = "MATCH (a:A {k: 1}), (c:C {k: 1}) MERGE (a)-[v:T {q: 'x'}]->(c) SET v.seen = 1";
    let rivals = [
        ("MATCH (a:A {k: 1}) SET a.w5 = 'other'", Some(false)),
        ("MATCH (c:C {k: 1}) SET c.w5 = 'other'", Some(false)),
        ("MATCH (:A {k: 1})-[v:T]->(:C {k: 1}) SET v.n = 1", Some(false)),
        ("MATCH (:A {k: 1})-[v:T]->(:C {k: 1}) DELETE v", Some(false)),
        ("MATCH (a:A {k: 1}) DETACH DELETE a", Some(false)),
        ("MATCH (a:A {k: 1}), (c:C {k: 1}) CREATE (a)-[:T {q: 'x'}]->(c)", None),
        ("MATCH (a:A {k: 1}), (c:C {k: 1}) CREATE (a)-[:T {q: 'z'}]->(c)", None),
        ("MATCH (a:A {k: 1}), (c:C {k: 2}) CREATE (a)-[:T {q: 'x'}]->(c)", None),
    ];
    for precision in [false, true] {
        for (rival, want) in rivals {
            let commits = |src: &str| {
                let g = estate(precision);
                run(&g, HELD);
                let (txn, _, _) = open(&g, src);
                run(&g, rival);
                match g.commit_owned(txn) {
                    Ok(()) => true,
                    Err(GraphError::TxnConflict) => false,
                    Err(e) => panic!("{src} beside {rival}: {e:?}"),
                }
            };
            let got = commits(FOUND);
            let said = format!("a MERGE that found its relationship beside `{rival}`, precision locking {precision}");
            assert_eq!(got, commits(&general(FOUND)), "{said}: its commit's fate is not the general matcher's");
            if let Some(want) = want {
                assert_eq!(got, want, "{said}: whether it commits");
            }
        }
    }
}

/// A RIVAL BETWEEN THE LOOK AND THE COMMIT leaves one relationship: made by
/// the same MERGE, by a CREATE, or written from the other end; and one with
/// another map is no match, and stands beside the MERGE's.
#[test]
fn a_rival_between_the_look_and_the_commit_leaves_one() {
    const MERGE: &str = "MATCH (a:A {k: 1}), (c:C {k: 1}) MERGE (a)-[v:T {q: 'x'}]->(c)";
    const FROM_THE_END: &str = "MATCH (a:A {k: 1}), (c:C {k: 1}) MERGE (c)<-[v:T {q: 'x'}]-(a)";
    const CREATE: &str = "MATCH (a:A {k: 1}), (c:C {k: 1}) CREATE (a)-[:T {q: 'x'}]->(c)";
    const OTHER: &str = "MATCH (a:A {k: 1}), (c:C {k: 1}) CREATE (a)-[:T {q: 'z'}]->(c)";
    for precision in [false, true] {
        for mine in [MERGE, FROM_THE_END] {
            for (rival, others) in [(MERGE, 0), (FROM_THE_END, 0), (CREATE, 0), (OTHER, 1)] {
                let said = format!("`{mine}` beside `{rival}`, precision locking {precision}");
                let g = estate(precision);
                let (txn, _, c) = open(&g, mine);
                assert_eq!(count(&c, MAPPED), 1, "{said}: {c:#?}");
                run(&g, rival);
                let done = g.commit_owned(txn);
                assert!(matches!(done, Err(GraphError::TxnConflict)), "{said}: it committed beside its rival: {done:?}");
                run(&g, mine);
                assert_eq!(int(&g, "MATCH (:A)-[v:T {q: 'x'}]->(:C) RETURN count(v)"), 1, "{said}: one stands");
                assert_eq!(int(&g, "MATCH ()-[v:T]->() RETURN count(v)"), 1 + others, "{said}: in all");
            }
        }
    }
}

/// Eight threads that MERGE the same relationships, each run again where it
/// is refused, as it runs (its SET finds the relationship changed since its
/// snapshot) or at its commit, leave one of each, each counted once a thread:
/// from their adjacency and by the general matcher (`MERGE p = ...`) alike.
#[test]
fn threads_merging_the_same_relationships_leave_one_of_each() {
    const THREADS: usize = 8;
    for (precision, path) in [(false, ""), (true, ""), (false, "p = "), (true, "p = ")] {
        let g = estate(precision);
        let start = std::sync::Barrier::new(THREADS);
        std::thread::scope(|s| {
            for _ in 0..THREADS {
                s.spawn(|| {
                    start.wait();
                    for k in 1..=10 {
                        let src = format!(
                            "MATCH (a:A {{k: 1}}), (c:C {{k: {k}}}) MERGE {path}(a)-[v:T {{q: 'x'}}]->(c) \
                             SET v.n = coalesce(v.n, 0) + 1"
                        );
                        let q = parse_statement(&src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
                        let mut tries = 0;
                        loop {
                            let (txn, ran) = g.with_txn(g.open_txn(), || run_query(&g, &q, BTreeMap::new()));
                            let done = match ran {
                                Ok(_) => g.commit_owned(txn),
                                Err(RunError::Graph(e)) => {
                                    g.rollback_owned(txn);
                                    Err(e)
                                }
                                Err(e) => panic!("run {src}: {e:?}"),
                            };
                            match done {
                                Ok(()) => break,
                                Err(GraphError::TxnConflict) => tries += 1,
                                Err(e) => panic!("{src}: {e:?}"),
                            }
                            assert!(tries < 10_000, "{src}: refused {tries} times");
                        }
                    }
                });
            }
        });
        let got = rows(&g, "MATCH (:A {k: 1})-[v:T]->(c:C) RETURN c.k AS k, count(v), sum(v.n) ORDER BY k");
        let want: Vec<Vec<Value>> =
            (1..=10).map(|k| vec![Value::Int(k), Value::Int(1), Value::Int(THREADS as i64)]).collect();
        assert_eq!(got, want, "precision locking {precision}, `MERGE {path}`");
    }
}
