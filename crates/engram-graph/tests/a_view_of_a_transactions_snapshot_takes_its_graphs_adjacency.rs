#![allow(clippy::disallowed_methods)]
//! A transaction's view of its snapshot takes its graph's adjacency (L-1088,
//! the second stage of its design).
//!
//! A read-only explicit transaction reads at its snapshot, and once its graph
//! has moved past it, through a point-in-time view
//! (`Graph::view_at_snapshot`). The first stage gave the view its graph's
//! label memberships and range indexes, carried to the snapshot over the
//! entries their change logs hold since. Everything else a view read it built
//! from the stored versions, once per transaction: a traversal of more nodes
//! than admit a table walked the whole side of the adjacency span to build
//! one, a degree a statement asked for often enough walked it again for a
//! degree table, and a relationship count, a planner's estimate or a test
//! for a type with no relationships walked every membership and relationship
//! row of the graph to build the view's count store.
//!
//! The view takes its graph's adjacency tables instead: the graph's snapshot
//! of each, whichever side of the transaction's snapshot it stands, with the
//! row of every node the side's change logs name since the older of the two
//! read again as it stood at the snapshot. The transaction's hold on its
//! graph's change logs keeps those entries, the adjacency logs' among them.
//! A degree is read from the table taken, a relationship count is the
//! length of the table of its types, and a planner's estimate is its graph's
//! own. The table's base is its graph's, which its graph's budget counts, so
//! the view's part of the budget counts only the rows it read again.
//!
//! Held here, each against an unseeded view of the same point (the oracle):
//! - with the graph's tables standing before the snapshot and past it, a
//!   view's traversals, degrees either way, relationship counts, type
//!   histogram and list of types, and a count whose symmetry its self-loops
//!   decide, answer as the stored versions at the snapshot do, and the view
//!   builds no table, no degree table and no count store;
//! - where its graph holds no untyped table, and of a type only the in
//!   side's, a view counts from one table of each type, either side, and
//!   reads a degree over two types from a table of each;
//! - whether a type has relationships at the view's point, and an export's
//!   size, are read from the tables it took;
//! - a view counts its tables' self-loops and types once, not once a
//!   statement;
//! - a view whose part of the budget is smaller than its graph's table keeps
//!   the table it takes, held to the rows it read again, while its graph
//!   holds the same base; once its graph replaces it, the view's table is
//!   counted whole, let go past its part, idle or not, and kept within it;
//! - a transaction's hold on its graph's adjacency logs is counted with the
//!   change logs';
//! - every view taken beside writers of relationships, direct and in
//!   transactions, answers as its snapshot stood.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, QueryResult, ViewAdjacencyHeld, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, q: &str) -> QueryResult {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{q}`: {e}"))
}

fn rows(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run(g, q).rows
}

/// `n` people `(:P {i})`, `i` from 1, under a declared index on `i`, each
/// knowing two others, and every third liking one.
fn people(n: i64) -> Arc<Graph> {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    run(&g, "CREATE INDEX p_i FOR (p:P) ON (p.i)");
    run(&g, &format!("UNWIND range(1, {n}) AS i CREATE (:P {{i: i}})"));
    run(
        &g,
        &format!("UNWIND range(1, {n}) AS i MATCH (a:P {{i: i}}), (b:P {{i: i % {n} + 1}}) CREATE (a)-[:KNOWS]->(b)"),
    );
    run(
        &g,
        &format!(
            "UNWIND range(1, {n}) AS i MATCH (a:P {{i: i}}), (b:P {{i: (i * 7) % {n} + 1}}) CREATE (a)-[:KNOWS]->(b)"
        ),
    );
    run(
        &g,
        &format!(
            "UNWIND range(1, {n}, 3) AS i MATCH (a:P {{i: i}}), (b:P {{i: (i * 13) % {n} + 1}}) CREATE (a)-[:LIKES]->(b)"
        ),
    );
    Arc::new(g)
}

/// What the transactions read: traversals of every person, out and in, by
/// type and untyped (each more rows than admit an adjacency table), a count
/// of a hop (a degree per person, past the probes that admit a degree
/// table), one person's neighbours, a hop between two labelled ends, the
/// relationship counts, a count of a hop either way (both sides' degrees,
/// less the self-loops) and of two types, a count whose symmetry the
/// joining type's self-loops decide, the type histogram and the types.
const READS: &[&str] = &[
    "MATCH (a:P)-[:KNOWS]->(b) RETURN sum(b.i) AS s",
    "MATCH (a:P)<-[:KNOWS]-(b) RETURN sum(b.i) AS s",
    "MATCH (a:P)-->(b) RETURN sum(b.i) AS s",
    "MATCH (a:P)-[:KNOWS]->(b) RETURN count(*) AS n",
    "MATCH (a:P)-[:LIKES]->(b:P) RETURN count(*) AS n",
    "MATCH (a:P)-[:LIKES]->(b) RETURN sum(b.i) AS s",
    "MATCH (a:P {i: 17})-[:KNOWS]->(b) RETURN b.i AS i ORDER BY i",
    "MATCH ()-[r:KNOWS]->() RETURN count(r) AS n",
    "MATCH ()-[r]->() RETURN count(r) AS n",
    "MATCH (a:P)-[:KNOWS]-(b) RETURN count(*) AS n",
    "MATCH (a:P)-[:KNOWS|LIKES]->(b) RETURN count(*) AS n",
    SYMMETRIC,
    HISTOGRAM,
    TYPES,
];

/// Another session's commits: a relationship made, a person's relationships
/// deleted, a person made with relationships both ways, one deleted with
/// hers, and a self-loop. `round` keeps each round's people apart.
fn moves(g: &Graph, round: i64) {
    let r = round * 10;
    run(g, &format!("MATCH (a:P {{i: {}}}), (b:P {{i: {}}}) CREATE (a)-[:KNOWS]->(b)", 1 + r, 500 + r));
    run(g, &format!("MATCH (a:P {{i: {}}})-[k:KNOWS]->() DELETE k", 2 + r));
    run(
        g,
        &format!(
            "CREATE (c:P {{i: {}}}) WITH c MATCH (b:P {{i: {}}}) CREATE (c)-[:KNOWS]->(b), (b)-[:LIKES]->(c)",
            100_000 + r,
            3 + r
        ),
    );
    run(g, &format!("MATCH (a:P {{i: {}}}) DETACH DELETE a", 4 + r));
    run(g, &format!("MATCH (a:P {{i: {}}}) CREATE (a)-[:KNOWS]->(a)", 5 + r));
}

fn counter(counters: &BTreeMap<String, u64>, name: &str) -> u64 {
    counters.get(name).copied().unwrap_or(0)
}

const SEEDED_ADJ: &str = "graph.a view of a transaction's snapshot took an adjacency table from its graph";
const BUILT: &str = "graph.a view of a transaction's snapshot built a structure from the stored versions";
/// A walk of a whole side of the adjacency span, to build a table.
const TABLES_BUILT: &str = "graph.adjacency tables built";
/// A walk of a whole side of it, to build a degree table.
const DEGREES_BUILT: &str = "graph.degree tables built";
/// A walk of every membership and relationship row, to build a count store.
const STATS_BUILT: &str = "graph.stats rebuilt";

/// Each read's rows, in `READS`' order.
type Answers = Vec<Vec<Vec<Value>>>;

/// What a view of a moved snapshot did, by the trace's counters, with its
/// answers beside an unseeded view's of the same point.
fn a_moved_view(g: &Arc<Graph>, read_after_begin: bool) -> (BTreeMap<String, u64>, Answers, Answers) {
    // The graph's own tables, built by its reads.
    moves(g, 5);
    for q in READS {
        run(g, q);
    }
    // Moved before the transaction began and read by nobody since: the
    // graph's tables stand before the transaction's snapshot.
    moves(g, 0);
    let (txn, at) = g.open_txn_at();
    moves(g, 1);
    if read_after_begin {
        // Read on the graph after `BEGIN`: its tables are repaired past the
        // transaction's snapshot, and its adjacency logs pruned behind them.
        for q in READS {
            run(g, q);
        }
    }
    assert!(!g.stands_at(&at), "the graph moved past the transaction's snapshot");
    let oracle = g.as_of(at.ts).expect("a view of the snapshot built from the stored versions");
    let want: Vec<_> = READS.iter().map(|q| rows(&oracle, q)).collect();
    let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
    let (got, trace) = engram_observe::with_trace(|| READS.iter().map(|q| rows(&view, q)).collect::<Vec<_>>());
    drop((view, hold));
    g.rollback_owned(txn);
    (trace.counters().clone(), got, want)
}

fn assert_carried(counters: &BTreeMap<String, u64>, got: &Answers, want: &Answers) {
    for ((q, got), want) in READS.iter().zip(got).zip(want) {
        assert_eq!(got, want, "{q}: the view answers as the graph stood at the snapshot");
    }
    assert!(counter(counters, SEEDED_ADJ) >= 1, "the view took no adjacency table from its graph: {counters:?}");
    assert_eq!(counter(counters, TABLES_BUILT), 0, "the view walked a side of the span for a table: {counters:?}");
    assert_eq!(counter(counters, DEGREES_BUILT), 0, "the view walked a side of the span for degrees: {counters:?}");
    assert_eq!(counter(counters, STATS_BUILT), 0, "the view walked the whole graph for its counts: {counters:?}");
    assert_eq!(counter(counters, BUILT), 0, "{counters:?}");
}

/// The graph's tables stand before the snapshot: the view carries them
/// forward over the rows the adjacency logs name since, and builds nothing
/// from the stored versions.
#[test]
fn a_view_of_a_snapshot_its_graphs_tables_stand_before_reads_the_delta_not_the_span() {
    let g = people(2_000);
    let (counters, got, want) = a_moved_view(&g, false);
    assert_carried(&counters, &got, &want);
}

/// The graph's tables stand past the snapshot, repaired by its reads after
/// `BEGIN`, which prune its adjacency logs behind them: the transaction's
/// hold keeps the entries since its snapshot, and the view takes each table
/// back to it over them.
#[test]
fn a_view_of_a_snapshot_its_graphs_tables_stand_past_reads_the_delta_not_the_span() {
    let g = people(2_000);
    let (counters, got, want) = a_moved_view(&g, true);
    assert_carried(&counters, &got, &want);
}

/// A view is lent a sixteenth of its graph's adjacency budget. The table it
/// takes from its graph shares the graph's base, which the graph's own
/// budget counts, so the view's part counts only the rows it read again:
/// counted whole, a table its graph could hold was retired from the view at
/// once, or never kept, and the view walked.
#[test]
fn a_views_table_taken_from_its_graph_is_held_to_its_part_by_the_rows_it_read_again() {
    let g = people(2_000);
    // Each table holds a few thousand entries: within the graph's budget,
    // and past a view's sixteenth of it.
    g.set_adj_table_max_entries(16_000);
    let (counters, got, want) = a_moved_view(&g, false);
    assert_carried(&counters, &got, &want);
    assert_eq!(
        counter(&counters, "graph.adjacency tables retired by a lowered entry budget"),
        0,
        "a table the view took was retired by its part of the budget: {counters:?}"
    );
}

/// A small deterministic stream of numbers for the writers.
fn next(x: &mut u64) -> u64 {
    *x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
    *x >> 33
}

/// Beside writers of relationships on other threads — made, deleted and
/// made again between people, and people deleted with theirs — every view a
/// transaction reads answers as an unseeded view of its snapshot does,
/// whatever stood where when it was taken. One writer writes directly; the
/// other commits each write in a transaction, whose adjacency entries are
/// replayed into the logs after the store publishes. Paced, a few writes
/// landing around each `BEGIN` and a few more while its view is read, so
/// each view's delta is what a view carries rather than what it builds over;
/// asserted to have taken tables from the graph, so the comparison is of the
/// path it is meant to hold.
#[test]
fn every_view_taken_beside_writers_of_relationships_answers_as_its_snapshot_stood() {
    const N: u64 = 1_200;
    let g = people(N as i64);
    let reads: &[&str] = &[
        "MATCH (a:P)-[:KNOWS]->(b) RETURN sum(b.i) AS s",
        "MATCH (a:P)<-[:KNOWS]-(b) RETURN sum(b.i) AS s",
        "MATCH (a:P)-[:KNOWS]->(b) RETURN count(*) AS n",
        "MATCH ()-[r:KNOWS]->() RETURN count(r) AS n",
    ];
    for q in reads {
        run(&g, q);
    }
    let stop = AtomicBool::new(false);
    let written = AtomicU64::new(0);
    let allowed = AtomicU64::new(0);
    let committed = AtomicU64::new(0);
    let (seeded, compared) = std::thread::scope(|s| {
        let _stop = SetOnDrop(&stop);
        for w in 0..2u64 {
            let (g, stop, written, allowed, committed) = (Arc::clone(&g), &stop, &written, &allowed, &committed);
            s.spawn(move || {
                let mut x = 0xADD + w;
                while !stop.load(Ordering::Relaxed) {
                    if written.load(Ordering::SeqCst) >= allowed.load(Ordering::SeqCst) {
                        std::thread::yield_now();
                        continue;
                    }
                    let (a, b) = (next(&mut x) % N + 1, next(&mut x) % N + 1);
                    let q = match next(&mut x) % 4 {
                        0 | 1 => format!("MATCH (a:P {{i: {a}}}), (b:P {{i: {b}}}) CREATE (a)-[:KNOWS]->(b)"),
                        2 => format!("MATCH (a:P {{i: {a}}})-[k:KNOWS]->() DELETE k"),
                        _ => format!("MATCH (a:P {{i: {a}}}) DETACH DELETE a CREATE (:P {{i: {a}}})"),
                    };
                    // A conflict with the other writer is refused, and that is
                    // all: the stream goes on.
                    let stmt = parse_any(&q).expect("parses");
                    if w == 0 {
                        let _ = run_stmt(&g, &stmt, BTreeMap::new());
                    } else {
                        let txn = g.open_txn();
                        let (txn, r) = g.with_txn(txn, || run_stmt(&g, &stmt, BTreeMap::new()));
                        match r {
                            Ok(_) => {
                                if g.commit_owned(txn).is_ok() {
                                    committed.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            Err(_) => g.rollback_owned(txn),
                        }
                    }
                    written.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
        let mut seeded = 0u64;
        let mut compared = 0u64;
        for round in 0..30 {
            let started = written.load(Ordering::SeqCst);
            allowed.store(started + 4, Ordering::SeqCst);
            let (txn, at) = g.open_txn_at();
            while written.load(Ordering::SeqCst) < started + 4 {
                std::thread::yield_now();
            }
            // And a few more while the view is taken and read.
            allowed.store(started + 8, Ordering::SeqCst);
            if round % 2 == 0 {
                // Half the rounds read the graph after `BEGIN`, so its tables
                // stand past the snapshot.
                for q in reads {
                    run(&g, q);
                }
            }
            let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
            let (got, trace) = engram_observe::with_trace(|| reads.iter().map(|q| rows(&view, q)).collect::<Vec<_>>());
            drop((view, hold));
            let oracle = g.as_of(at.ts).expect("an unseeded view of the snapshot");
            for (q, got) in reads.iter().zip(&got) {
                assert_eq!(got, &rows(&oracle, q), "round {round}, {q}: the view answers as the snapshot stood");
                compared += 1;
            }
            seeded += counter(trace.counters(), SEEDED_ADJ);
            g.rollback_owned(txn);
        }
        stop.store(true, Ordering::Relaxed);
        (seeded, compared)
    });
    assert!(compared > 0);
    assert!(committed.load(Ordering::Relaxed) > 0, "the transactions' writer committed nothing");
    assert!(seeded >= 30, "the views took {seeded} tables from their graph in 30 rounds: the path was not run");
}

/// A view's counts of the self-loops and of each type's relationships, read
/// by the count fold's symmetry breaking at every execution and by the type
/// histogram's fast path and `db.relationshipTypes`: the symmetric count is
/// a triangle, every order of whose three people is a result, over a type,
/// `KNOWS`, that carries the self-loops `moves` makes, so a view that
/// counted none would break a symmetry the data does not have.
const SYMMETRIC: &str = "MATCH (a:P)-[:KNOWS]-(b:P)-[:KNOWS]-(c:P)-[:KNOWS]-(a) RETURN count(*) AS n";
const HISTOGRAM: &str = "MATCH ()-[r]->() RETURN type(r) AS t, count(*) AS n ORDER BY t";
const TYPES: &str = "CALL db.relationshipTypes() YIELD relationshipType RETURN relationshipType ORDER BY relationshipType";

/// A view counts the self-loops and each type's relationships of the
/// tables it took once, however many of its statements ask. The tables
/// stand at its point for ever, and each count is a pass over every row of
/// them: asked again by every statement, a transaction of many such
/// statements paid one pass each, where its graph answers each from its
/// count store.
#[test]
fn a_view_counts_its_tables_self_loops_and_types_once_for_its_statements() {
    let g = people(2_000);
    moves(&g, 5);
    for q in READS {
        run(&g, q);
    }
    let (txn, at) = g.open_txn_at();
    moves(&g, 1);
    let oracle = g.as_of(at.ts).expect("a view of the snapshot built from the stored versions");
    let asks = [SYMMETRIC, HISTOGRAM, TYPES];
    let want: Vec<_> = asks.iter().map(|q| rows(&oracle, q)).collect();
    let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
    let (got, trace) =
        engram_observe::with_trace(|| (0..3).flat_map(|_| asks.iter().map(|q| rows(&view, q))).collect::<Vec<_>>());
    drop((view, hold));
    g.rollback_owned(txn);
    for (i, got) in got.iter().enumerate() {
        assert_eq!(got, &want[i % asks.len()], "{}: the view answers as the snapshot stood", asks[i % asks.len()]);
    }
    let counters = trace.counters();
    assert!(
        counter(counters, "interp.pipeline fold symmetry declined: a joining type carries self-loops") >= 1,
        "the symmetric count did not find its joining type's self-loops on the view: {counters:?}"
    );
    assert_eq!(
        counter(counters, "graph.a view counted the self-loops of the tables it took"),
        1,
        "three symmetric counts: {counters:?}"
    );
    assert_eq!(
        counter(counters, "graph.a view counted the types of the tables it took"),
        1,
        "three type histograms and three lists of the types: {counters:?}"
    );
    assert_eq!(counter(counters, STATS_BUILT), 0, "{counters:?}");
}

/// A graph whose own traversals all name a type, as a workload's do, holds
/// no untyped table, and of `LIKES` only the in side's. A view then counts
/// every relationship from one table of each type, and `LIKES` from its in
/// side, and lists the types from them, as the stored versions at its
/// snapshot count them: no table built, and no count store.
#[test]
fn a_view_whose_graph_holds_only_typed_tables_counts_from_one_table_of_each_type() {
    let g = people(2_000);
    let own = ["MATCH (a:P)-[:KNOWS]->(b) RETURN sum(b.i) AS s", "MATCH (a:P)<-[:LIKES]-(b) RETURN sum(b.i) AS s"];
    moves(&g, 5);
    for q in own {
        run(&g, q);
    }
    moves(&g, 0);
    let (txn, at) = g.open_txn_at();
    moves(&g, 1);
    let reads = [
        "MATCH ()-[r]->() RETURN count(r) AS n",
        "MATCH ()-[r:LIKES]->() RETURN count(r) AS n",
        "MATCH ()-[r:KNOWS|LIKES]->() RETURN count(r) AS n",
        HISTOGRAM,
        TYPES,
    ];
    let oracle = g.as_of(at.ts).expect("a view of the snapshot built from the stored versions");
    let want: Vec<_> = reads.iter().map(|q| rows(&oracle, q)).collect();
    let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
    let (got, trace) = engram_observe::with_trace(|| reads.iter().map(|q| rows(&view, q)).collect::<Vec<_>>());
    drop((view, hold));
    g.rollback_owned(txn);
    for ((q, got), want) in reads.iter().zip(&got).zip(&want) {
        assert_eq!(got, want, "{q}: the view answers as the graph stood at the snapshot");
    }
    let counters = trace.counters();
    assert!(counter(counters, SEEDED_ADJ) >= 2, "the view took no table of each type from its graph: {counters:?}");
    assert_eq!(counter(counters, TABLES_BUILT), 0, "the view walked a side of the span for a table: {counters:?}");
    assert_eq!(counter(counters, STATS_BUILT), 0, "the view walked the whole graph for its counts: {counters:?}");
    assert_eq!(counter(counters, BUILT), 0, "{counters:?}");
}

/// A hop over two types a statement counts, a degree per person, where its
/// graph holds no table of the two together (it counted the hop from a
/// degree table of its own) but one of each: a view sums each person's rows
/// in the two, where it walked a side of the span to build a degree table
/// of its own. (A traversal over the two together, which walks their rows
/// rather than count them, the view builds the table of, as it does any its
/// graph holds none of.)
#[test]
fn a_view_counts_a_hop_of_two_types_from_a_table_of_each() {
    let g = people(2_000);
    let own = [
        "MATCH (a:P)-[:KNOWS]->(b) RETURN sum(b.i) AS s",
        "MATCH (a:P)-[:LIKES]->(b) RETURN sum(b.i) AS s",
        "MATCH (a:P)<-[:KNOWS]-(b) RETURN sum(b.i) AS s",
        "MATCH (a:P)<-[:LIKES]-(b) RETURN sum(b.i) AS s",
        "MATCH (a:P)-[:KNOWS|LIKES]->(b) RETURN count(*) AS n",
    ];
    moves(&g, 5);
    for q in own {
        run(&g, q);
    }
    moves(&g, 0);
    let (txn, at) = g.open_txn_at();
    moves(&g, 1);
    let oracle = g.as_of(at.ts).expect("a view of the snapshot built from the stored versions");
    let counts = ["MATCH (a:P)-[:KNOWS|LIKES]->(b) RETURN count(*) AS n", "MATCH (a:P)<-[:KNOWS|LIKES]-(b) RETURN count(*) AS n"];
    let want: Vec<_> = counts.iter().map(|q| rows(&oracle, q)).collect();
    let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
    let (got, trace) = engram_observe::with_trace(|| counts.iter().map(|q| rows(&view, q)).collect::<Vec<_>>());
    drop((view, hold));
    g.rollback_owned(txn);
    for ((q, got), want) in counts.iter().zip(&got).zip(&want) {
        assert_eq!(got, want, "{q}: the view answers as the graph stood at the snapshot");
    }
    let counters = trace.counters();
    assert!(
        counter(counters, "graph.a view read a degree from one table of each type") > 0,
        "the view read no degree from a table of each type: {counters:?}"
    );
    assert_eq!(counter(counters, DEGREES_BUILT), 0, "the view walked a side of the span for degrees: {counters:?}");
    assert_eq!(counter(counters, TABLES_BUILT), 0, "{counters:?}");
    assert_eq!(counter(counters, BUILT), 0, "{counters:?}");
}

/// Whether a type has any relationships at a view's point, which decides
/// whether a hop over it is walked at all, is read from the length of the
/// table of the type the view takes from its graph: `MENTORS` had none at
/// the snapshot and has some since, `ADMIRES` had some and has none since.
/// Each hop answers as the stored versions at the snapshot do, where a view
/// that answered from its graph as it stands would find no mentor and every
/// admirer gone.
#[test]
fn a_view_answers_whether_a_type_has_relationships_as_its_snapshot_stood() {
    let g = people(2_000);
    let between = |t: &str| format!("UNWIND range(1, 60) AS i MATCH (a:P {{i: i}}), (b:P {{i: i + 100}}) CREATE (a)-[:{t}]->(b)");
    run(&g, &between("MENTORS"));
    run(&g, &between("ADMIRES"));
    let own = ["MATCH (a:P)-[:MENTORS]->(b) RETURN sum(b.i) AS s", "MATCH (a:P)-[:ADMIRES]->(b) RETURN sum(b.i) AS s"];
    for q in own {
        run(&g, q);
    }
    // No mentor at the snapshot; the graph's table of them repaired to none.
    run(&g, "MATCH ()-[m:MENTORS]->() DELETE m");
    run(&g, own[0]);
    let (txn, at) = g.open_txn_at();
    run(&g, &between("MENTORS"));
    run(&g, "MATCH ()-[m:ADMIRES]->() DELETE m");
    for q in own {
        run(&g, q);
    }
    let reads = [
        "MATCH (a:P)-[:MENTORS]->(b) RETURN count(*) AS n",
        "MATCH (a:P)-[:ADMIRES]->(b) RETURN count(*) AS n",
        "MATCH (a:P)-[:ADMIRES]->(b:P) RETURN a.i AS a, b.i AS b ORDER BY a LIMIT 3",
    ];
    let oracle = g.as_of(at.ts).expect("a view of the snapshot built from the stored versions");
    let want: Vec<_> = reads.iter().map(|q| rows(&oracle, q)).collect();
    let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
    let (got, trace) = engram_observe::with_trace(|| reads.iter().map(|q| rows(&view, q)).collect::<Vec<_>>());
    drop((view, hold));
    g.rollback_owned(txn);
    for ((q, got), want) in reads.iter().zip(&got).zip(&want) {
        assert_eq!(got, want, "{q}: the view answers as the graph stood at the snapshot");
    }
    assert_eq!(want[0], vec![vec![Value::Int(0)]], "no mentor stood at the snapshot");
    assert_eq!(want[1], vec![vec![Value::Int(60)]], "every admirer stood at the snapshot");
    let counters = trace.counters();
    assert!(
        counter(counters, "graph.a view counted relationships from the adjacency tables it took") >= 1,
        "the view did not count a type's relationships from a table it took: {counters:?}"
    );
    assert_eq!(counter(counters, STATS_BUILT), 0, "the view walked the whole graph for its counts: {counters:?}");
}

/// A view's export of a relationship type is sized, against the
/// statement's share of the row budget, from the adjacency table of the
/// type it takes from its graph, as a count of the type is: the count store
/// an export's sizing read walks every membership and relationship row of
/// the graph, once per transaction.
#[test]
fn a_views_export_of_a_relationship_type_is_sized_from_the_table_it_took() {
    let g = people(2_000);
    moves(&g, 5);
    run(&g, "MATCH (a:P)-[:KNOWS]->(b) RETURN sum(b.i) AS s");
    let (txn, at) = g.open_txn_at();
    moves(&g, 1);
    let q = "CALL engram.export.relationships('KNOWS') YIELD id RETURN count(id) AS n";
    let oracle = g.as_of(at.ts).expect("a view of the snapshot built from the stored versions");
    let want = rows(&oracle, q);
    let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
    let (got, trace) = engram_observe::with_trace(|| rows(&view, q));
    drop((view, hold));
    g.rollback_owned(txn);
    assert_eq!(got, want, "the view exports the relationships the snapshot holds");
    let counters = trace.counters();
    assert!(counter(counters, SEEDED_ADJ) >= 1, "the view took no table of the type from its graph: {counters:?}");
    assert_eq!(counter(counters, STATS_BUILT), 0, "the view walked the whole graph to size its export: {counters:?}");
}

/// The entries a transaction's hold keeps in its graph's adjacency logs
/// are counted with the change logs' (`Graph::change_log_entries_held`), as
/// the label and property logs' are: they are what the hold keeps beside a
/// writer of relationships, which writes neither of the others, and what a
/// measurement of the views' memory reports.
#[test]
fn a_transactions_hold_on_the_adjacency_logs_is_counted_with_its_graphs_change_logs() {
    let g = people(2_000);
    let q = "MATCH (a:P)-[:KNOWS]->(b) RETURN sum(b.i) AS s";
    run(&g, q);
    let (txn, _at) = g.open_txn_at();
    for i in 0..40 {
        run(&g, &format!("MATCH (a:P {{i: {}}}), (b:P {{i: {}}}) CREATE (a)-[:KNOWS]->(b)", 100 + i, 900 + i));
    }
    // The graph's read repairs its table past the snapshot, and its logs
    // are pruned behind it, as far as the hold lets them.
    run(&g, q);
    let held = g.change_log_entries_held();
    g.rollback_owned(txn);
    run(&g, "MATCH (a:P {i: 99}), (b:P {i: 899}) CREATE (a)-[:KNOWS]->(b)");
    run(&g, q);
    let released = g.change_log_entries_held();
    assert!(
        held.adj_entries >= released.adj_entries + 30,
        "the hold kept the adjacency logs' 40 entries since the snapshot, and the count did not see them: held \
         {held:?}, released {released:?}"
    );
    assert_eq!(held.adj_bytes, held.adj_entries * std::mem::size_of::<(u64, u64)>(), "{held:?}");
}

/// What a view of a moved snapshot holds of `q`'s tables once its graph has
/// replaced them by `replace`: what it held as it took them, then with no
/// statement of its own run since, and after its next one, whose answer and
/// trace come back with them. Its answers are held to an unseeded view's of
/// the same point before and after.
fn a_view_beside_a_replaced_table(
    g: &Arc<Graph>,
    q: &str,
    replace: impl FnOnce(&Graph),
) -> (ViewAdjacencyHeld, ViewAdjacencyHeld, ViewAdjacencyHeld, BTreeMap<String, u64>) {
    run(g, q);
    moves(g, 0);
    let (txn, at) = g.open_txn_at();
    moves(g, 1);
    let oracle = g.as_of(at.ts).expect("a view of the snapshot built from the stored versions");
    let want = rows(&oracle, q);
    let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
    assert_eq!(rows(&view, q), want, "{q}: the view answers as the snapshot stood");
    let taken = view.view_adjacency_held();
    replace(g);
    let idle = view.view_adjacency_held();
    let (got, trace) = engram_observe::with_trace(|| rows(&view, q));
    assert_eq!(got, want, "{q}: after its graph replaced its table, the view answers as the snapshot stood");
    let after = view.view_adjacency_held();
    drop((view, hold));
    g.rollback_owned(txn);
    (taken, idle, after, trace.counters().clone())
}

/// A way a graph replaces the base of its tables, given the graph, the read
/// that builds the table and the graph's budget.
type Replacement = Box<dyn Fn(&Graph, &str, usize)>;

/// How a graph replaces the base of its tables: retired by a lowered
/// budget and built again by its next read; folded by the maintenance
/// pass, in place, past a small overlay a read's repair left.
fn replacements() -> Vec<(&'static str, Replacement)> {
    vec![
        (
            "retired and built again",
            Box::new(|g: &Graph, q: &str, budget: usize| {
                g.set_adj_table_max_entries(1);
                g.set_adj_table_max_entries(budget);
                run(g, q);
            }),
        ),
        (
            "folded in place by the maintenance pass",
            Box::new(|g: &Graph, q: &str, _budget: usize| {
                g.set_adj_overlay_fold(1);
                moves(g, 2);
                run(g, q);
                g.refresh_stale_derived();
            }),
        ),
    ]
}

/// A view takes its graph's table and shares its base, which the graph's
/// budget counts, so the view's sixteenth of the budget counts only the
/// rows it read again. Once the graph replaces its table (retired and
/// built again, or folded), nothing of the graph's budget counts the base
/// the view still holds: each of the sixteen views kept one per table past
/// what the graph may hold. The view's table is counted whole against its
/// part then, and past it the view lets it go, idle too, and takes the
/// graph's new table at its next statement, over the rows changed since,
/// rather than walk a side of the span.
#[test]
fn a_view_lets_go_of_a_table_its_graph_replaced_past_its_part() {
    for (how, replace) in replacements() {
        let g = people(2_000);
        // Each table holds a few thousand entries: within the graph's
        // budget, and past a view's sixteenth of it.
        let budget = 16_000;
        let part = budget / 16;
        g.set_adj_table_max_entries(budget);
        let q = "MATCH (a:P)-[:KNOWS]->(b) RETURN sum(b.i) AS s";
        let (taken, idle, after, counters) = a_view_beside_a_replaced_table(&g, q, |g| replace(g, q, budget));
        assert!(
            taken.shared_entries > part && taken.let_go_entries == 0,
            "{how}: the view took a table past its part from its graph: {taken:?}"
        );
        assert_eq!(
            idle.let_go_entries, 0,
            "{how}: the idle view holds {} entries of a base its graph let go, past its part of {part}: {idle:?}",
            idle.let_go_entries
        );
        assert!(
            counter(&counters, SEEDED_ADJ) >= 1,
            "{how}: the view's next statement did not take its graph's new table: {counters:?}"
        );
        assert_eq!(counter(&counters, TABLES_BUILT), 0, "{how}: the view walked a side of the span: {counters:?}");
        assert_eq!(after.let_go_entries, 0, "{how}: {after:?}");
    }
}

/// A table whose base its graph has replaced, and which fits the view's
/// part counted whole, is the view's to keep, as one it built would be: its
/// next statement reads it, and takes nothing again.
#[test]
fn a_view_keeps_a_table_its_graph_replaced_within_its_part() {
    for (how, replace) in replacements() {
        let g = people(2_000);
        let budget = 1_000_000;
        let part = budget / 16;
        g.set_adj_table_max_entries(budget);
        let q = "MATCH (a:P)-[:KNOWS]->(b) RETURN sum(b.i) AS s";
        let (taken, idle, _after, counters) = a_view_beside_a_replaced_table(&g, q, |g| replace(g, q, budget));
        assert!(taken.shared_entries > 0, "{how}: the view took no table from its graph: {taken:?}");
        assert_eq!(idle.let_go_entries, taken.shared_entries, "{how}: the view let go of a table within its part: {idle:?}");
        assert!(idle.let_go_entries + idle.own_entries <= part, "{how}: {idle:?} past its part of {part}");
        assert_eq!(counter(&counters, SEEDED_ADJ), 0, "{how}: the view took its table again: {counters:?}");
        assert_eq!(counter(&counters, TABLES_BUILT), 0, "{how}: {counters:?}");
    }
}

/// `n` documents `(:Doc {i, title})`, `i` from 1, every seventh title naming
/// a quasar, under a trigram index and a fulltext index on the title.
fn titled(n: i64) -> Arc<Graph> {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    run(&g, "CREATE TRIGRAM INDEX doc_title_t FOR (d:Doc) ON (d.title)");
    run(&g, "CREATE FULLTEXT INDEX doc_titles FOR (d:Doc) ON EACH [d.title]");
    run(&g, &format!("UNWIND range(1, {n}) AS i CREATE (:Doc {{i: i, title: 'title ' + toString(i) + ' nebula'}})"));
    run(&g, "MATCH (d:Doc) WHERE d.i % 7 = 0 SET d.title = d.title + ' quasar'");
    Arc::new(g)
}

/// Reads a trigram index serves (a substring and a suffix of the title) and
/// one a fulltext index serves.
const TEXT_READS: &[&str] = &[
    "MATCH (d:Doc) WHERE d.title CONTAINS 'itle 17' RETURN d.i AS i ORDER BY i",
    "MATCH (d:Doc) WHERE d.title ENDS WITH 'quasar' RETURN count(d) AS n",
    "CALL db.index.fulltext.queryNodes('doc_titles', 'quasar') YIELD node RETURN node.i AS i ORDER BY i",
];

/// Another session's commits to the titles: a document made, one renamed,
/// one deleted, one taken out of the label.
fn text_moves(g: &Graph, round: i64) {
    let r = round * 10;
    run(g, &format!("CREATE (:Doc {{i: {}, title: 'title 17{r} quasar'}})", 100_000 + r));
    run(g, &format!("MATCH (d:Doc {{i: {}}}) SET d.title = 'renamed quasar'", 170 + r));
    run(g, &format!("MATCH (d:Doc {{i: {}}}) DELETE d", 171 + r));
    run(g, &format!("MATCH (d:Doc {{i: {}}}) REMOVE d:Doc SET d:Gone", 177 + r));
}

const SEEDED_TRIGRAM: &str = "graph.a view of a transaction's snapshot took a trigram index from its graph";
const SEEDED_TERM: &str = "graph.a view of a transaction's snapshot took a term index from its graph";

/// A view takes its graph's trigram and fulltext indexes as it takes its
/// range indexes: the graph's snapshot of each, with the documents the
/// title's and the label's change logs name since read again as they stood
/// at the snapshot, where it built each from every document of the label.
/// With the graph's indexes standing before the snapshot and past it.
#[test]
fn a_view_takes_its_graphs_trigram_and_fulltext_indexes_over_the_delta() {
    for read_after_begin in [false, true] {
        let g = titled(2_000);
        text_moves(&g, 5);
        for q in TEXT_READS {
            run(&g, q);
        }
        text_moves(&g, 0);
        let (txn, at) = g.open_txn_at();
        text_moves(&g, 1);
        if read_after_begin {
            for q in TEXT_READS {
                run(&g, q);
            }
        }
        assert!(!g.stands_at(&at), "the graph moved past the transaction's snapshot");
        let oracle = g.as_of(at.ts).expect("a view of the snapshot built from the stored versions");
        let want: Vec<_> = TEXT_READS.iter().map(|q| rows(&oracle, q)).collect();
        let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
        let (got, trace) = engram_observe::with_trace(|| TEXT_READS.iter().map(|q| rows(&view, q)).collect::<Vec<_>>());
        drop((view, hold));
        g.rollback_owned(txn);
        for ((q, got), want) in TEXT_READS.iter().zip(&got).zip(&want) {
            assert_eq!(got, want, "{q}, read after BEGIN {read_after_begin}: the view answers as the snapshot stood");
        }
        let counters = trace.counters();
        assert!(counter(counters, SEEDED_TRIGRAM) >= 1, "no trigram index taken from the graph: {counters:?}");
        assert!(counter(counters, SEEDED_TERM) >= 1, "no term index taken from the graph: {counters:?}");
        assert_eq!(counter(counters, "graph.trigram index built"), 0, "{counters:?}");
        assert_eq!(counter(counters, "graph.term index built"), 0, "{counters:?}");
        assert_eq!(counter(counters, BUILT), 0, "{counters:?}");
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
