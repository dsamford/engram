#![allow(clippy::disallowed_methods)]
//! A transaction's view of its snapshot is caught up from its graph (L-1088).
//!
//! A read-only explicit transaction reads at its snapshot, and once its graph
//! has moved past it, through a point-in-time view
//! (`Graph::view_at_snapshot`). Built as a new graph over the frozen store, the
//! view built every derived structure its statements read from the stored
//! versions: an indexed point read built the label's membership and the whole
//! range index, one store read per document, 243-289 ms against 10-17.5 us at
//! 100,000 documents, and beside any steady writer nearly every transaction
//! read one.
//!
//! The view takes a label's membership and a range index from its graph
//! instead: the graph's snapshot of it, whichever side of the transaction's
//! snapshot it stands, and every node the structure's change log names since
//! the older of the two, read again as it stood at the snapshot. The graph
//! keeps those entries for as long as the transaction is open (a pin on its
//! change logs at the snapshot), so the work is the delta's, not the label's.
//! What the view still builds for itself (a property column its aggregates
//! read, gathered by a column scan) is not what these tests count: they count
//! point reads of stored versions (`store.gets`), which building a membership
//! and a range index made one of per document.
//!
//! Held here:
//! - a view's memberships and range indexes cost the delta's reads, with the
//!   graph's structures older than the transaction's snapshot and newer, and
//!   the view answers as the stored versions at the snapshot do (an unseeded
//!   view of the same point is the oracle);
//! - so does every view taken beside writers on other threads;
//! - a view its graph's log no longer reaches builds from the stored versions,
//!   answers the same, and says so;
//! - a transaction begun while a commit of its graph was publishing reads its
//!   graph once that commit is recorded, with no wait at `BEGIN` for an instant
//!   at which nothing publishes.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, QueryResult, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, q: &str) -> QueryResult {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{q}`: {e}"))
}

fn rows(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run(g, q).rows
}

/// `docs` documents `(:Doc {i})`, `i` from 1, under a declared index on `i`.
fn docs(docs: i64) -> Arc<Graph> {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    run(&g, "CREATE INDEX doc_i FOR (d:Doc) ON (d.i)");
    run(&g, &format!("UNWIND range(1, {docs}) AS i CREATE (:Doc {{i: i}})"));
    Arc::new(g)
}

/// What the transactions read: an indexed point read, ranges of the index, a
/// label's count and members, and every node's membership.
const READS: &[&str] = &[
    "MATCH (d:Doc {i: 17}) RETURN d.i AS i",
    "MATCH (d:Doc {i: 5001}) RETURN d.i AS i",
    "MATCH (d:Doc) WHERE d.i >= 10 AND d.i < 40 RETURN count(d) AS n",
    "MATCH (d:Doc) WHERE d.i >= 3990 RETURN d.i AS i ORDER BY i",
    "MATCH (d:Doc) RETURN count(d) AS n",
    "MATCH (g:Gone) RETURN g.i AS i ORDER BY i",
    "MATCH (n) WHERE n.i > 3985 RETURN n.i AS i ORDER BY i",
    "MATCH (n) RETURN count(n) AS n",
];

/// Another session's commits: a document made, one moved in the index, one
/// deleted, one taken out of the label and one put into it. `round` keeps
/// each round's nodes apart.
fn moves(g: &Graph, round: i64) {
    let r = round * 10;
    run(g, &format!("CREATE (:Doc {{i: {}}}), (:Doc {{i: {}}})", 5001 + r, 20 + r));
    run(g, &format!("MATCH (d:Doc {{i: {}}}) SET d.i = {}", 17 + r, 3999 - r));
    run(g, &format!("MATCH (d:Doc {{i: {}}}) DELETE d", 30 + r));
    run(g, &format!("MATCH (d:Doc {{i: {}}}) REMOVE d:Doc SET d:Gone", 3995 - r));
    run(g, &format!("CREATE (o:Other {{i: {}}}) SET o:Doc", 25 + r));
}

/// Each read's rows, in `READS`' order.
type Answers = Vec<Vec<Vec<Value>>>;

/// What the view of a moved snapshot read, by the trace's counters, and its
/// answers beside an unseeded view's at the same point.
fn a_moved_view(read_after_begin: bool) -> (BTreeMap<String, u64>, Answers, Answers) {
    let g = docs(4_000);
    // The graph's own structures, built, every label the reads name among
    // them.
    moves(&g, 5);
    for q in READS {
        run(&g, q);
    }
    // Moved before the transaction began and read by nobody since: the
    // graph's snapshots stand before the transaction's.
    moves(&g, 0);
    let (txn, at) = g.open_txn_at();
    moves(&g, 1);
    if read_after_begin {
        // Read on the graph after `BEGIN`: its snapshots stand past the
        // transaction's, and its change logs are pruned behind them.
        for q in READS {
            run(&g, q);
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

fn counter(counters: &BTreeMap<String, u64>, name: &str) -> u64 {
    counters.get(name).copied().unwrap_or(0)
}

const SEEDED_MEMBERS: &str = "graph.a view of a transaction's snapshot took a membership from its graph";
const SEEDED_RANGE: &str = "graph.a view of a transaction's snapshot took a range index from its graph";
const BUILT: &str = "graph.a view of a transaction's snapshot built a structure from the stored versions";
/// A view's count store, built by walking every membership and relationship
/// row of the graph: a count of a label's or of every node's members reads
/// the membership the view took from its graph instead.
const STATS_BUILT: &str = "graph.stats rebuilt";
/// A range index's entries counted by walking its whole base, which an index
/// with removals by body pending costs: a view sizing what it carries by the
/// index's length paid that walk once per transaction, in memory, where
/// `store.gets` does not show it.
const INDEX_WALKED: &str = "index.entries counted by a walk of the base";

/// The graph's structures stand before the snapshot: the view carries them
/// forward over what the log names since. Its work is the delta's — a few
/// dozen stored versions read, where building the label's membership and its
/// index read one per document.
#[test]
fn a_view_of_a_snapshot_its_graphs_structures_stand_before_reads_the_delta_not_the_graph() {
    let (counters, got, want) = a_moved_view(false);
    let gets = counter(&counters, "store.gets");
    assert!(
        gets < 200,
        "the view read {gets} stored versions of 4,000 documents: it built what its graph holds ({counters:?})"
    );
    for ((q, got), want) in READS.iter().zip(&got).zip(&want) {
        assert_eq!(got, want, "{q}: the view answers as the graph stood at the snapshot");
    }
    assert!(counter(&counters, SEEDED_MEMBERS) >= 1, "{counters:?}");
    assert!(counter(&counters, SEEDED_RANGE) >= 1, "{counters:?}");
    assert_eq!(counter(&counters, BUILT), 0, "{counters:?}");
    assert_eq!(counter(&counters, STATS_BUILT), 0, "the counts read the memberships taken: {counters:?}");
    assert_eq!(counter(&counters, INDEX_WALKED), 0, "the view walked a whole index to size its seed: {counters:?}");
}

/// The graph's structures stand past the snapshot, caught up by a read on
/// the graph after `BEGIN`, which prunes their change logs behind them: the
/// transaction's pin keeps what the view needs, and the view takes each
/// structure back to the snapshot over what the log names since it.
#[test]
fn a_view_of_a_snapshot_its_graphs_structures_stand_past_reads_the_delta_not_the_graph() {
    let (counters, got, want) = a_moved_view(true);
    let gets = counter(&counters, "store.gets");
    assert!(
        gets < 200,
        "the view read {gets} stored versions of 4,000 documents: it built what its graph holds ({counters:?})"
    );
    for ((q, got), want) in READS.iter().zip(&got).zip(&want) {
        assert_eq!(got, want, "{q}: the view answers as the graph stood at the snapshot");
    }
    assert!(counter(&counters, SEEDED_MEMBERS) >= 1, "{counters:?}");
    assert!(counter(&counters, SEEDED_RANGE) >= 1, "{counters:?}");
    assert_eq!(counter(&counters, BUILT), 0, "{counters:?}");
    assert_eq!(counter(&counters, STATS_BUILT), 0, "the counts read the memberships taken: {counters:?}");
    assert_eq!(counter(&counters, INDEX_WALKED), 0, "the view walked a whole index to size its seed: {counters:?}");
}

/// A label its graph has only ever counted — answered from the graph's count
/// store, its membership never built — is counted in a view of a
/// transaction's snapshot by building that label's membership at the
/// snapshot, which is counted as a build: work in proportion to the label.
/// It fell through to the view's count store, built by walking every
/// membership and relationship row of the whole graph, once per transaction,
/// and counted as neither.
#[test]
fn a_count_in_a_view_of_a_label_its_graph_has_only_counted_builds_that_label_not_the_graphs_counts() {
    let g = docs(2_000);
    run(&g, "UNWIND range(1, 300) AS i CREATE (:Tally {i: i})");
    // Counted on the graph, from its count store: no membership is built.
    assert_eq!(rows(&g, "MATCH (t:Tally) RETURN count(t) AS n"), vec![vec![Value::Int(300)]]);
    let (txn, at) = g.open_txn_at();
    run(&g, "CREATE (:Tally {i: 301})");
    assert!(!g.stands_at(&at), "the graph moved past the transaction's snapshot");
    let oracle = g.as_of(at.ts).expect("a view of the snapshot built from the stored versions");
    let counts = ["MATCH (t:Tally) RETURN count(t) AS n", "MATCH (n) RETURN count(n) AS n"];
    let want: Vec<_> = counts.iter().map(|q| rows(&oracle, q)).collect();
    assert_eq!(want[0], vec![vec![Value::Int(300)]]);
    let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
    let (got, trace) = engram_observe::with_trace(|| counts.iter().map(|q| rows(&view, q)).collect::<Vec<_>>());
    drop((view, hold));
    g.rollback_owned(txn);
    assert_eq!(got, want, "the view counts as the graph stood at the snapshot");
    let counters = trace.counters();
    assert_eq!(counter(counters, STATS_BUILT), 0, "the view walked the whole graph for a count: {counters:?}");
    assert!(counter(counters, BUILT) >= 2, "each count built its label's membership, counted: {counters:?}");
}

/// A property's change log is made by the first build of an index over it,
/// and a write to a property with no log records nothing. A log made after a
/// transaction began therefore holds none of the changes between its
/// snapshot and the log's making, though nothing it holds says so: a view
/// carried the graph's index back over an empty delta and answered with a
/// value written after its snapshot. Here the graph is opened again over its
/// store, as after a restart, so no index over `i` is built on it when the
/// transaction begins; another session moves a document's `i` and a third
/// builds the index. The view builds that index from the stored versions,
/// says why, and answers as the snapshot stood.
#[test]
fn a_view_whose_graph_made_a_propertys_log_after_its_snapshot_builds_that_index_from_the_stored_versions() {
    let store = Store::new();
    {
        let first = Graph::new(store.clone(), Realm(7), Namespace(1));
        run(&first, "CREATE INDEX doc_i FOR (d:Doc) ON (d.i)");
        run(&first, "UNWIND range(1, 4000) AS i CREATE (:Doc {i: i, k: i})");
    }
    let g = Arc::new(Graph::new(store, Realm(7), Namespace(1)));
    let (txn, at) = g.open_txn_at();
    // Moved by another session through a property with no index, so no
    // index over `i` is built by the move.
    run(&g, "MATCH (d:Doc) WHERE d.k = 17 SET d.i = 9999");
    // And the index built, on the graph, by a third.
    assert_eq!(rows(&g, "MATCH (d:Doc {i: 9999}) RETURN d.k AS k"), vec![vec![Value::Int(17)]]);
    let read = "MATCH (d:Doc {i: 17}) RETURN d.k AS k";
    let oracle = g.as_of(at.ts).expect("a view of the snapshot built from the stored versions");
    assert_eq!(rows(&oracle, read), vec![vec![Value::Int(17)]], "at the snapshot the document's i was 17");
    let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
    let (got, trace) = engram_observe::with_trace(|| rows(&view, read));
    drop((view, hold));
    g.rollback_owned(txn);
    assert_eq!(got, vec![vec![Value::Int(17)]], "the view answered with a value written after its snapshot");
    assert!(
        counter(trace.counters(), "graph.a view's range index was built: its graph's log began after the snapshot") >= 1,
        "and says why: {:?}",
        trace.counters()
    );
}

/// An open transaction holds its graph's change logs at its snapshot, idle
/// or not, so a view of it can carry the graph's structures there. What it
/// holds is bounded by what such a view can use: past an eighth of the
/// structure (and a few dozen), a view would build it from the stored
/// versions anyway, so the hold lapses for that log, is counted, and the
/// graph prunes the log behind its own structures as it would with no
/// transaction open. The view then builds, says so, and answers as the
/// snapshot stood. Every pinned log filled to its cap and kept overflowing.
#[test]
fn a_transactions_hold_on_a_change_log_lapses_past_what_its_view_could_use() {
    let g = docs(4_000);
    for q in READS {
        run(&g, q);
    }
    let (txn, at) = g.open_txn_at();
    // 1,000 documents moved in the index, as one write each, each found by
    // the index and so catching it up: past what a view of a 4,000-entry
    // index carries (an eighth, and 64). Then read on the graph: each index
    // over `i` caught up, and its log pruned.
    let ((), trace) = engram_observe::with_trace(|| {
        for i in 1..=1_000 {
            run(&g, &format!("MATCH (d:Doc {{i: {i}}}) SET d.i = {}", i + 100_000));
        }
        for q in READS {
            run(&g, q);
        }
    });
    assert!(
        counter(trace.counters(), "graph.a transaction's hold on a change log lapsed: more changed than its view could use")
            >= 1,
        "the hold did not lapse: {:?}",
        trace.counters()
    );
    let props = g.change_log_entries_held().prop_entries;
    assert!(props < 600, "the graph's property logs still hold {props} entries for an idle transaction");
    let oracle = g.as_of(at.ts).expect("an unseeded view of the snapshot");
    let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
    let (got, trace) = engram_observe::with_trace(|| rows(&view, "MATCH (d:Doc {i: 17}) RETURN d.i AS i"));
    assert_eq!(got, rows(&oracle, "MATCH (d:Doc {i: 17}) RETURN d.i AS i"));
    assert_eq!(got, vec![vec![Value::Int(17)]]);
    assert!(counter(trace.counters(), BUILT) >= 1, "the view built, and said so: {:?}", trace.counters());
    drop((view, hold));
    g.rollback_owned(txn);
}

/// Stops the writers when the reader's rounds end, by an assertion's panic
/// too: a scope joins its threads before it returns, so a round that
/// panicked with the writers still writing never ended, and its failure
/// was a hang with its message held by the harness.
struct StopOnDrop<'a>(&'a AtomicBool);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// A small deterministic stream of numbers for the writers.
fn next(x: &mut u64) -> u64 {
    *x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
    *x >> 33
}

/// Beside writers on other threads — documents made, moved, deleted, taken
/// out of the label and put back, back to back — every view a transaction
/// reads answers as an unseeded view of its snapshot does, whatever stood
/// where when it was taken. Asserted to have taken structures from the
/// graph, so the comparison is of the path it is meant to hold.
///
/// One writer writes directly; the other commits each write in a
/// transaction, as Bolt and the library run every writing statement: its
/// label and property entries are replayed into the change logs after the
/// store publishes (`touch_after_commit`, under the commit fence), the path
/// a view's settling of in-flight writers exists to cover.
#[test]
fn every_view_taken_beside_writers_answers_as_the_stored_versions_at_its_snapshot() {
    let g = docs(400);
    let reads: &[&str] = &[
        "MATCH (d:Doc) WHERE d.i >= 100 AND d.i < 200 RETURN count(d) AS n",
        "MATCH (d:Doc) WHERE d.i < 40 RETURN d.i AS i ORDER BY i",
        "MATCH (d:Doc {i: 77}) RETURN d.i AS i",
        "MATCH (d:Doc) RETURN count(d) AS n",
        "MATCH (g:Gone) RETURN g.i AS i ORDER BY i",
        "MATCH (n) WHERE n.i < 30 RETURN n.i AS i ORDER BY i",
    ];
    for q in reads {
        run(&g, q);
    }
    let stop = AtomicBool::new(false);
    let written = AtomicU64::new(0);
    let committed = AtomicU64::new(0);
    let (seeded, compared) = std::thread::scope(|s| {
        for w in 0..2u64 {
            let (g, stop, written, committed) = (Arc::clone(&g), &stop, &written, &committed);
            s.spawn(move || {
                let mut x = 0x5EED + w;
                while !stop.load(Ordering::Relaxed) {
                    let (a, b) = (next(&mut x) % 400 + 1, next(&mut x) % 400 + 1);
                    let q = match next(&mut x) % 5 {
                        0 => format!("CREATE (:Doc {{i: {a}}})"),
                        1 => format!("MATCH (d:Doc {{i: {a}}}) SET d.i = {b}"),
                        2 => format!("MATCH (d:Doc {{i: {a}}}) DETACH DELETE d"),
                        3 => format!("MATCH (d:Doc {{i: {a}}}) REMOVE d:Doc SET d:Gone"),
                        _ => format!("MATCH (d:Gone {{i: {a}}}) REMOVE d:Gone SET d:Doc"),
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
                    written.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        let _writers_stop = StopOnDrop(&stop);
        let mut seeded = 0u64;
        let mut compared = 0u64;
        for round in 0..60 {
            let (txn, at) = g.open_txn_at();
            let started = written.load(Ordering::Relaxed);
            while written.load(Ordering::Relaxed) < started + 4 {
                std::thread::yield_now();
            }
            if round % 2 == 0 {
                // Half the rounds read the graph after `BEGIN`, so its
                // structures stand past the snapshot.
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
            seeded += counter(trace.counters(), SEEDED_MEMBERS) + counter(trace.counters(), SEEDED_RANGE);
            g.rollback_owned(txn);
        }
        stop.store(true, Ordering::Relaxed);
        (seeded, compared)
    });
    assert!(compared > 0);
    assert!(committed.load(Ordering::Relaxed) > 0, "the transactions' writer committed nothing");
    assert!(seeded >= 60, "the views took {seeded} structures from their graph in 60 rounds: the path was not run");
}

/// A view the graph's change log no longer reaches back to — more changes
/// to the indexed property since the snapshot than the log holds — builds
/// what it reads from the stored versions, as every view did, answers the
/// same, and is counted.
#[test]
fn a_view_its_graphs_log_no_longer_reaches_builds_from_the_stored_versions_and_says_so() {
    let g = docs(4_000);
    for q in READS {
        run(&g, q);
    }
    let (txn, at) = g.open_txn_at();
    // 20,000 changes to the indexed property: past the log's 16,384.
    for round in 0..5 {
        let step = if round % 2 == 0 { 10_000 } else { -10_000 };
        run(&g, &format!("MATCH (d:Doc) SET d.i = d.i + {step}"));
    }
    // Two reads the index answers: a point read and an ordered range.
    let reads = ["MATCH (d:Doc {i: 17}) RETURN d.i AS i", "MATCH (d:Doc) WHERE d.i >= 3990 RETURN d.i AS i ORDER BY i"];
    for q in reads {
        run(&g, q);
    }
    let oracle = g.as_of(at.ts).expect("an unseeded view of the snapshot");
    let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
    let (got, trace) = engram_observe::with_trace(|| reads.iter().map(|q| rows(&view, q)).collect::<Vec<_>>());
    for (q, got) in reads.iter().zip(&got) {
        assert_eq!(got, &rows(&oracle, q), "{q}: the view built from the stored versions answers as they do");
    }
    assert_eq!(got[0], vec![vec![Value::Int(17)]]);
    assert_eq!(got[1].len(), 11);
    assert!(counter(trace.counters(), BUILT) >= 1, "the fallback is counted: {:?}", trace.counters());
    assert!(
        counter(trace.counters(), "graph.a view's range index was built: its graph's log no longer reaches the snapshot")
            >= 1,
        "and why: {:?}",
        trace.counters()
    );
    drop((view, hold));
    g.rollback_owned(txn);
}

/// `BEGIN` takes its snapshot at once. It used to spin, a bounded number of
/// times, for an instant at which none of its graph's commits was
/// publishing, and a transaction that found none read a view from its first
/// statement however soon the commit it met was recorded. Begun inside a
/// commit — its rows visible, its change logs not yet told — the
/// transaction finds the graph standing at its snapshot once that commit is
/// recorded, and reads the graph, which holds the commit's rows.
#[test]
fn a_transaction_begun_while_a_commit_publishes_reads_its_graph_once_the_commit_is_recorded() {
    let g = docs(100);
    let begun = Arc::new(Mutex::new(None));
    let inside = Arc::clone(&begun);
    g.set_commit_record_hook_for_test(Some(Arc::new(move |g: &Graph| {
        *inside.lock().expect("the hook's") = Some(g.open_txn_at());
    })));
    let ((), trace) = engram_observe::with_trace(|| {
        let txn = g.open_txn();
        let write = parse_any("CREATE (:Doc {i: 777})").expect("parses");
        let (txn, r) = g.with_txn(txn, || run_stmt(&g, &write, BTreeMap::new()));
        r.expect("the write");
        g.commit_owned(txn).expect("the commit");
    });
    assert!(
        counter(trace.counters(), "graph.a transaction's snapshot was taken while its graph was publishing") >= 1,
        "begun while the commit was publishing: {:?}",
        trace.counters()
    );
    let (txn, at) = begun.lock().expect("the hook's").take().expect("begun inside the commit");
    assert!(g.stands_at(&at), "the commit it began inside is recorded, and the graph stands at its snapshot");
    let count = parse_any("MATCH (d:Doc {i: 777}) RETURN count(d) AS n").expect("parses");
    let (txn, r) = g.with_txn(txn, || run_stmt(&g, &count, BTreeMap::new()));
    assert_eq!(r.expect("the read").rows, vec![vec![Value::Int(1)]], "the snapshot holds the commit's rows");
    assert!(g.stands_at(&at));
    g.rollback_owned(txn);
}

/// A transaction holds its graph's change logs at its snapshot while it reads
/// that snapshot — from `BEGIN` — and lets them go at its first write, from
/// which it reads the graph instead, or as it ends. A transaction the server
/// wraps a single statement in takes no hold.
#[test]
fn a_transaction_holds_its_graphs_change_logs_only_while_it_reads_its_snapshot() {
    let g = docs(10);
    let (reader, _) = g.open_txn_at();
    let (writer, _) = g.open_txn_at();
    assert_eq!(g.change_logs_held_for_test(), 2, "each explicit transaction holds them from BEGIN");
    let read = parse_any("MATCH (d:Doc) RETURN count(d) AS n").expect("parses");
    let (writer, r) = g.with_txn(writer, || run_stmt(&g, &read, BTreeMap::new()));
    r.expect("the read");
    assert_eq!(g.change_logs_held_for_test(), 2, "a read keeps the hold");
    let write = parse_any("CREATE (:Doc {i: 99})").expect("parses");
    let (writer, r) = g.with_txn(writer, || run_stmt(&g, &write, BTreeMap::new()));
    r.expect("the write");
    assert_eq!(g.change_logs_held_for_test(), 1, "a write lets it go");
    g.commit_owned(writer).expect("the commit");
    g.rollback_owned(reader);
    assert_eq!(g.change_logs_held_for_test(), 0, "an ended transaction holds nothing");
    let wrapper = g.open_txn();
    assert_eq!(g.change_logs_held_for_test(), 0, "a statement's own transaction takes no hold");
    g.rollback_owned(wrapper);
}
