#![allow(clippy::disallowed_methods)]
//! A statement that writes nothing answers all its rows from a declared
//! composite as its first probe brought it current, after the statement
//! began (ledger L-2679), and checks every candidate against its record as
//! ever.
//!
//! Held here: the rows are those of the same lookup without the composite;
//! a commit of the session's own just before the read is in it; a node
//! deleted, and one moved off its pair, after the statement took its
//! composite are not returned; inside a transaction that has written nodes
//! of the pair, the read sees them; the statement's workers answer from the
//! one composite; a memory reclaim in the middle of the statement leaves its
//! rows as they are, and the composite's bytes are counted as held by the
//! statement until it ends; a MERGE by the pair is never answered from a
//! held composite, and a pair merged twice in one statement makes one node.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, ReclaimRung, ScopedExec, run_query, run_stmt, set_composite_held_hook_for_test};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const DERIVED: &str = "graph.composite index derived";
const CARRIED: &str = "graph.composite index carried its own label's written nodes";
const HELD: &str = "graph.composite index held for its statement";
const SERVED: &str = "graph.composite index served from its statement's hold";

/// The nodes, each `k` its own and `rid` one of ten.
const NODES: i64 = 3_000;

/// The pairs a lookup asks for: every tenth node's, all under `r3`.
const PAIRS: i64 = 100;

/// One test at a time: the bytes statements hold are the process's.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("{src}: {e:?}"))
        .rows
}

/// A write as the server runs it: a statement in a transaction of its own.
fn commit(g: &Graph, src: &str) {
    g.begin_txn().expect("begin");
    run(g, src);
    g.commit_txn().expect("commit");
}

/// `NODES` `:C {rid, k, n}`, under the composite `(rid, k)` and an index on
/// `k` where `indexed`, else under neither.
fn world(indexed: bool) -> Arc<Graph> {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    if indexed {
        for ddl in ["CREATE INDEX c_pair FOR (v:C) ON (v.rid, v.k)", "CREATE INDEX c_k FOR (v:C) ON (v.k)"] {
            run(&g, ddl);
        }
    }
    commit(
        &g,
        &format!(
            "UNWIND range(0, {}) AS i CREATE (:C {{rid: 'r' + toString(i % 10), k: 'k' + toString(i), n: i}})",
            NODES - 1
        ),
    );
    g
}

/// The keys of the pairs looked up, `extra` after them.
fn keys(extra: &[&str]) -> Vec<Value> {
    (0..PAIRS)
        .map(|i| Value::Str(format!("k{}", i * 10 + 3)))
        .chain(extra.iter().map(|k| Value::Str((*k).to_string())))
        .collect()
}

/// The lookup of `ks` under `r3`: its rows, the `n`s in order, and what the
/// statement counted.
fn lookup(g: &Graph, ks: Vec<Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let mut p = BTreeMap::new();
    p.insert("rid".to_string(), Value::Str("r3".to_string()));
    p.insert("ks".to_string(), Value::List(ks.into()));
    let q = parse_statement("UNWIND $ks AS k MATCH (v:C {rid: $rid, k: k}) RETURN v.n AS n ORDER BY n").expect("parse");
    let (rows, t) = engram_observe::with_trace(|| run_query(g, &q, p).expect("the lookup").rows);
    (rows, t.counters().clone())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// The rows the pairs name: every tenth node from the fourth.
fn want() -> Vec<Vec<Value>> {
    (0..PAIRS).map(|i| vec![Value::Int(i * 10 + 3)]).collect()
}

/// THE ROWS OF THE LOOKUP WITHOUT THE COMPOSITE, its rows answered from the
/// one composite the statement held.
#[test]
fn a_reading_statement_answers_the_rows_of_the_lookup_without_the_composite() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let (held, c) = lookup(&world(true), keys(&["k5", "missing"]));
    let (walked, _) = lookup(&world(false), keys(&["k5", "missing"]));
    assert_eq!(held, walked, "the lookup answered other rows from its held composite than without the composite");
    assert_eq!(held, want(), "the fixture");
    assert_eq!(count(&c, HELD), 1, "the statement did not hold its composite once: {c:?}");
    assert!(count(&c, SERVED) >= PAIRS as u64 - 1, "the rows were not answered from the held composite: {c:?}");
    assert!(count(&c, DERIVED) + count(&c, CARRIED) <= 1, "the composite was made current more than once: {c:?}");
}

/// A COMMIT OF THE SESSION'S OWN JUST BEFORE THE READ IS IN IT.
#[test]
fn a_commit_just_before_the_read_is_in_the_composite_it_holds() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let g = world(true);
    let _ = lookup(&g, keys(&[]));
    commit(&g, "CREATE (:C {rid: 'r3', k: 'just-made', n: 99999})");
    let (rows, _) = lookup(&g, keys(&["just-made"]));
    assert!(
        rows.contains(&vec![Value::Int(99999)]),
        "the node committed just before the read was not answered: {rows:?}"
    );
}

/// A NODE DELETED, AND ONE MOVED OFF ITS PAIR, AFTER THE STATEMENT TOOK ITS
/// COMPOSITE, ARE NOT RETURNED: the composite still names them, and their
/// records decide.
#[test]
fn a_node_deleted_or_moved_off_its_pair_after_the_composite_was_taken_is_not_returned() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let g = world(true);
    let writer = Arc::clone(&g);
    set_composite_held_hook_for_test(Some(Box::new(move |_| {
        std::thread::scope(|s| {
            s.spawn(|| {
                commit(&writer, "MATCH (v:C {k: 'k13'}) DETACH DELETE v");
                commit(&writer, "MATCH (v:C {k: 'k23'}) SET v.rid = 'moved'");
            })
            .join()
            .expect("the writer");
        });
    })));
    let (rows, c) = lookup(&g, keys(&[]));
    set_composite_held_hook_for_test(None);
    assert_eq!(count(&c, HELD), 1, "the fixture: the statement held no composite: {c:?}");
    let expected: Vec<Vec<Value>> = want().into_iter().filter(|r| r[0] != Value::Int(13) && r[0] != Value::Int(23)).collect();
    assert_eq!(rows, expected, "a node deleted or moved off its pair after the composite was taken was returned");
}

/// INSIDE A TRANSACTION THAT HAS WRITTEN NODES OF THE PAIR, the read sees
/// them, and is not answered from a held composite.
#[test]
fn inside_a_transaction_that_wrote_nodes_of_the_pair_the_read_sees_them() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let g = world(true);
    let _ = lookup(&g, keys(&[]));
    g.begin_txn().expect("begin");
    run(&g, "CREATE (:C {rid: 'r3', k: 'own-write', n: 77777})");
    let (rows, c) = lookup(&g, keys(&["own-write"]));
    g.rollback_txn();
    assert!(rows.contains(&vec![Value::Int(77777)]), "the transaction's own node was not answered: {rows:?}");
    assert_eq!(count(&c, HELD) + count(&c, SERVED), 0, "a read in a transaction that wrote was answered from a hold: {c:?}");
}

/// IN A TRANSACTION THAT CAN STILL WRITE a statement that only reads holds
/// nothing: what it read is validated at the commit, and a node committed
/// between two of its rows is for its later rows to find.
#[test]
fn a_read_in_a_transaction_that_can_write_holds_no_composite() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let g = world(true);
    // Every thread's, where the trace has this thread's alone.
    let served = || engram_graph::counters::COMPOSITES_SERVED_FROM_A_STATEMENTS_HOLD.load(Ordering::Relaxed);
    let before = served();
    let (alone, c) = lookup(&g, keys(&[]));
    assert!(count(&c, HELD) + count(&c, SERVED) > 0, "the premise: the lookup alone holds its composite: {c:?}");
    assert!(served() > before, "the premise: and is counted as answered from it");
    // With no worker, and with workers beside it, which have no transaction
    // of their own to ask.
    for workers in [None, Some(Arc::new(Threads(4)) as Arc<dyn ScopedExec>)] {
        let beside = workers.is_some();
        g.set_exec(workers);
        g.set_parallel_min_rows(2);
        let before = served();
        g.begin_txn().expect("begin");
        let (rows, c) = lookup(&g, keys(&[]));
        run(&g, "CREATE (:Seen {n: 1})");
        g.commit_txn().expect("commit");
        assert_eq!(rows, alone, "workers {beside}");
        assert_eq!(
            (count(&c, HELD) + count(&c, SERVED), served() - before),
            (0, 0),
            "a read whose transaction can write was answered from a hold, workers {beside}: {c:?}"
        );
    }
    g.set_exec(None);
}

/// Morsels on real threads, work-stealing, as the server's executor.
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

/// THE STATEMENT'S WORKERS answer from the composite it holds, beside a
/// writer of the label, and the rows are the pairs'.
#[test]
fn the_statements_workers_answer_from_the_composite_it_holds_beside_a_writer() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let g = world(true);
    g.set_exec(Some(Arc::new(Threads(4))));
    g.set_parallel_min_rows(2);
    let stop = std::sync::atomic::AtomicBool::new(false);
    let (rows, c) = std::thread::scope(|s| {
        let (writer, stop) = (&g, &stop);
        s.spawn(move || {
            let mut b = 0;
            while !stop.load(Ordering::Relaxed) {
                commit(
                    writer,
                    &format!("UNWIND range(0, 49) AS i CREATE (:C {{rid: 'w', k: 'w{b}-' + toString(i), n: -1}})"),
                );
                b += 1;
            }
        });
        let out = lookup(&g, keys(&[]));
        stop.store(true, Ordering::Relaxed);
        out
    });
    assert_eq!(rows, want(), "the workers answered other rows");
    assert!(
        count(&c, DERIVED) + count(&c, CARRIED) <= 2,
        "the statement's workers made its composite current a row: {c:?}"
    );
}

/// A MEMORY RECLAIM IN THE MIDDLE OF THE STATEMENT leaves its rows as they
/// are, and the composite's bytes are counted as held by the statement until
/// it ends.
#[test]
fn a_reclaim_in_the_middle_leaves_the_rows_and_the_held_bytes_are_counted_until_the_statement_ends() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let g = world(true);
    let before = engram_graph::counters::COMPOSITE_BYTES_HELD_BY_STATEMENTS.load(Ordering::Relaxed);
    let held_then = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let (reclaimer, seen) = (Arc::clone(&g), Arc::clone(&held_then));
    set_composite_held_hook_for_test(Some(Box::new(move |_| {
        seen.store(
            engram_graph::counters::COMPOSITE_BYTES_HELD_BY_STATEMENTS.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        std::thread::scope(|s| {
            s.spawn(|| {
                let _ = reclaimer.reclaim(ReclaimRung::UndeclaredIndexes, u64::MAX);
                let _ = reclaimer.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX);
            })
            .join()
            .expect("the reclaim");
        });
    })));
    let (rows, c) = lookup(&g, keys(&[]));
    set_composite_held_hook_for_test(None);
    assert_eq!(count(&c, HELD), 1, "the fixture: the statement held no composite: {c:?}");
    assert_eq!(rows, want(), "a reclaim in the middle of the statement changed its rows");
    assert!(
        held_then.load(Ordering::Relaxed) > before,
        "the composite the statement held was not counted as held by it"
    );
    assert_eq!(
        engram_graph::counters::COMPOSITE_BYTES_HELD_BY_STATEMENTS.load(Ordering::Relaxed),
        before,
        "the statement's composite was still counted as held after it ended"
    );
}

/// A MERGE BY THE PAIR IS NEVER ANSWERED FROM A HELD COMPOSITE: a pair merged
/// twice in one statement, after a lookup held the composite in an earlier
/// statement, makes one node, the second row finding the first's.
#[test]
fn a_merge_by_the_pair_is_never_answered_from_a_held_composite() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let g = world(true);
    let _ = lookup(&g, keys(&[]));
    // Alone, each row's write committed as it is made, and in a transaction.
    for (pair, open) in [("merged", false), ("again", true)] {
        if open {
            g.begin_txn().expect("begin");
        }
        let merge = format!("UNWIND ['{pair}', '{pair}', 'k3'] AS k MERGE (v:C {{rid: 'r3', k: k}}) ON CREATE SET v.n = -7");
        let (_, t) = engram_observe::with_trace(|| run(&g, &merge));
        if open {
            g.commit_txn().expect("commit");
        }
        let c = t.counters().clone();
        assert_eq!(count(&c, HELD) + count(&c, SERVED), 0, "a MERGE was served from a statement's hold, open {open}: {c:?}");
        let made = run(&g, &format!("MATCH (v:C {{rid: 'r3', k: '{pair}'}}) RETURN count(v) AS n"));
        assert_eq!(made, vec![vec![Value::Int(1)]], "a pair merged twice in one statement made more than one node, open {open}");
    }
    let kept = run(&g, "MATCH (v:C {rid: 'r3', k: 'k3'}) RETURN count(v) AS n");
    assert_eq!(kept, vec![vec![Value::Int(1)]], "a MERGE of a pair a node held made another");
}
