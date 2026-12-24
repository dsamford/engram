// Real threads: commits publishing side by side, beside reads of the columns
// they touch, is the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! A cached property column answers within read-committed bounds while
//! several writers commit to it side by side (ledger L-2217).
//!
//! The random differential is one thread, and the wait's test holds one
//! interleaving. Here four writers commit writes that touch the cached
//! columns — a property set, a member created, a label added — as fast as
//! they can, on one graph, while three readers count over those columns.
//! Every write adds exactly one to the count, so the count only rises: a
//! reader's answer is held between the commits that had returned before its
//! statement began and the commits that had begun by the time it ended. At
//! the end the count, and a sum over the same columns, equal those of a
//! graph that keeps no column and took the same writes.
//!
//! It cannot pass by never racing: commits must have noted their nodes on
//! the columns, reads must have been answered from them and folded them, and
//! at least one read must have found a commit publishing and waited for it.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::counters::PROP_COLUMN_READS_WAITED_FOR_A_COMMIT as WAITS;
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const COUNT: &str = "MATCH (a:A) WHERE a.q IS NULL AND coalesce(a.p, 0) >= 3 RETURN count(a) AS n";
const SUM: &str = "MATCH (a:A) RETURN sum(a.p) AS s, count(a.q) AS q, count(a) AS n";

const WRITERS: u64 = 4;
const WRITES_EACH: u64 = 450;
const READERS: usize = 3;

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, BTreeMap::new())
        .unwrap_or_else(|e| panic!("run {src}: {e:?}"))
        .rows
}

fn count(g: &Graph) -> u64 {
    match run(g, COUNT)[0][0] {
        Value::Int(n) => n as u64,
        ref other => panic!("{other:?}"),
    }
}

/// 4,000 :A, none of them counted: `q` is absent on every fifth, whose `p`
/// is 1 or absent. 1,000 :B with `p` of 4 and no `q`: counted once labelled :A.
fn corpus(cache: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    if cache {
        g.set_prop_column_restamp(true);
    } else {
        g.set_prop_column_budget(0);
    }
    for ddl in ["CREATE INDEX a_i IF NOT EXISTS FOR (a:A) ON (a.i)", "CREATE INDEX b_i IF NOT EXISTS FOR (b:B) ON (b.i)"] {
        run_stmt(&g, &parse_any(ddl).expect("parse"), BTreeMap::new()).expect("ddl");
    }
    run(
        &g,
        "UNWIND range(0, 3999) AS i CREATE (:A {i: i, p: CASE WHEN i % 9 = 0 THEN null ELSE i % 5 END, \
         q: CASE WHEN i % 5 = 1 THEN null ELSE 'x' END})",
    );
    run(&g, "UNWIND range(0, 999) AS i CREATE (:B {i: 10000 + i, p: 4})");
    g
}

/// Writer `w`'s `n`th write: each adds one to the count, and no two writers
/// write the same node.
fn write(w: u64, n: u64) -> String {
    let own = w + WRITERS * (n / 3);
    match n % 3 {
        0 => format!("MATCH (a:A {{i: {}}}) SET a.p = 4", 5 * own + 1),
        1 => format!("CREATE (:A {{i: {}, p: 4}})", 100_000 + w * 10_000 + n),
        _ => format!("MATCH (b:B {{i: {}}}) SET b:A", 10_000 + own),
    }
}

/// One write as the server runs it, a statement in a transaction of its own,
/// run again when it loses a conflict; the counters of the attempt that won.
fn commit(g: &Graph, src: &str) -> BTreeMap<String, u64> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    for _ in 0..200 {
        let (won, t) = engram_observe::with_trace(|| {
            g.begin_txn().expect("begin");
            if run_stmt(g, &stmt, BTreeMap::new()).is_err() {
                if g.in_txn() {
                    g.rollback_txn();
                }
                return false;
            }
            g.commit_txn().is_ok()
        });
        if won {
            return t.counters().clone();
        }
    }
    panic!("`{src}` lost 200 conflicts");
}

#[test]
fn counts_beside_commits_publishing_together_stay_within_what_was_committed() {
    let g = Arc::new(corpus(true));
    assert_eq!(count(&g), 0);
    assert_eq!(count(&g), 0); // from its columns by now
    run(&g, SUM);

    // Commits begun, and commits returned: the count's bounds.
    let begun = AtomicU64::new(0);
    let returned = AtomicU64::new(0);
    let writing = AtomicBool::new(true);
    let noted = AtomicU64::new(0);
    let served = AtomicU64::new(0);
    let folded = AtomicU64::new(0);
    let reads = AtomicU64::new(0);
    let waits = WAITS.load(Ordering::Relaxed);

    std::thread::scope(|s| {
        let mut writers = Vec::new();
        for w in 0..WRITERS {
            let (g, begun, returned, noted) = (&g, &begun, &returned, &noted);
            writers.push(s.spawn(move || {
                for n in 0..WRITES_EACH {
                    begun.fetch_add(1, Ordering::SeqCst);
                    let c = commit(g, &write(w, n));
                    returned.fetch_add(1, Ordering::SeqCst);
                    noted.fetch_add(c.get("graph.property column delta noted").copied().unwrap_or(0), Ordering::Relaxed);
                }
            }));
        }
        for _ in 0..READERS {
            let (g, begun, returned, writing) = (&g, &begun, &returned, &writing);
            let (served, folded, reads) = (&served, &folded, &reads);
            s.spawn(move || {
                while writing.load(Ordering::Acquire) {
                    let low = returned.load(Ordering::SeqCst);
                    let (n, t) = engram_observe::with_trace(|| count(g));
                    let high = begun.load(Ordering::SeqCst);
                    assert!(
                        low <= n && n <= high,
                        "a count of {n} beside {low} commits returned before it began and {high} begun by its end"
                    );
                    let c = t.counters();
                    served.fetch_add(c.get("graph.property column served").copied().unwrap_or(0), Ordering::Relaxed);
                    folded.fetch_add(
                        c.get("graph.property column folded its pending delta").copied().unwrap_or(0),
                        Ordering::Relaxed,
                    );
                    reads.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        for w in writers {
            w.join().expect("a writer");
        }
        writing.store(false, Ordering::Release);
    });

    // Quiescent: what a graph that keeps no column answers after the same
    // writes, which commute (no two write one node).
    let oracle = corpus(false);
    for w in 0..WRITERS {
        for n in 0..WRITES_EACH {
            commit(&oracle, &write(w, n));
        }
    }
    assert_eq!(count(&g), WRITERS * WRITES_EACH);
    assert_eq!(run(&g, COUNT), run(&oracle, COUNT));
    assert_eq!(run(&g, SUM), run(&oracle, SUM));

    // It raced, and the cache was what answered.
    let (noted, served, folded, reads) = (
        noted.load(Ordering::Relaxed),
        served.load(Ordering::Relaxed),
        folded.load(Ordering::Relaxed),
        reads.load(Ordering::Relaxed),
    );
    let waited = WAITS.load(Ordering::Relaxed) - waits;
    assert!(reads >= 20, "{reads} reads beside {} commits", WRITERS * WRITES_EACH);
    assert!(noted > 0, "no commit noted its nodes on a column ({reads} reads)");
    assert!(served > 0 && folded > 0, "the columns served {served} reads and folded {folded} times ({reads} reads)");
    assert!(waited > 0, "no read found a commit publishing and waited for it ({reads} reads, {noted} notes)");
}
