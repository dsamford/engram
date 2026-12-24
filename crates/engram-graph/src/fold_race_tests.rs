//! Folds of one cached column that race (ledger L-2409): a fold that took
//! the column's notes and read its nodes, and finds that another fold landed
//! on the column meanwhile, drops what it read, though a note equal to the
//! one it took is pending at the head again.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_store::Store;

use crate::{FOLD_HOOK, FoldAt, Graph, run_query, run_stmt};

const FOLDED: &str = "graph.property column folded its pending delta";
const ABANDONED: &str = "graph.property column fold abandoned: another fold landed since its take";
const READ_FROM_CACHE: &str = "interp.columnar column read served from the property-column cache";

/// Every member's `i` and `p`.
const LIST: &str = "MATCH (a:A) RETURN a.i AS i, a.p AS p";

/// Six hundred `:A`, `i` from 0 and `p` a short text on each but node 5,
/// whose `p` is `wide('a')`, its writes noted on the cached columns for a
/// fold.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_restamp(true);
    run(&g, "UNWIND range(0, 599) AS i CREATE (:A {i: i, p: 'v' + toString(i)})");
    let first = BTreeMap::from([("p".to_string(), Value::Str(wide('a')))]);
    commit(&g, "MATCH (a:A) WHERE a.i = 5 SET a.p = $p", first);
    g
}

fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run_query(g, &engram_cypher::parse_statement(q).expect("parse"), BTreeMap::new())
        .unwrap_or_else(|e| panic!("{q}: {e:?}"))
        .rows
}

/// A write as the server runs it: a statement in a transaction of its own.
fn commit(g: &Graph, q: &str, params: BTreeMap<String, Value>) {
    g.begin_txn().expect("begin");
    run_stmt(g, &engram_cypher::parse_any(q).expect("parse"), params).unwrap_or_else(|e| panic!("{q}: {e:?}"));
    g.commit_txn().expect("commit");
}

/// A text of `c` wider than a commit carries to a column's note
/// (`CARRY_MAX`).
fn wide(c: char) -> String {
    c.to_string().repeat(crate::CARRY_MAX + 44)
}

/// The `p` the row of member `i` holds in `rows`; `None` where no row is
/// member `i`'s.
fn p_of(rows: &[Vec<Value>], i: i64) -> Option<Value> {
    rows.iter().find(|r| r.first() == Some(&Value::Int(i))).and_then(|r| r.get(1).cloned())
}

fn n(t: &engram_observe::Trace, k: &str) -> u64 {
    t.counters().get(k).copied().unwrap_or(0)
}

/// A FOLD THAT ANOTHER FOLD OVERTOOK DROPS WHAT IT READ. Node 5 leaves `:A`,
/// noted on the column of `p` as a membership, carrying nothing, and as its
/// property, carrying nothing either: its `p` is wider than a commit
/// carries. A read's fold takes those notes and reads node 5. Before it
/// takes the lock it merges under, on another thread a read folds the same
/// notes and lands, node 5's `p` is written, again too wide to carry, while
/// it is outside `:A` (which notes nothing on `:A`'s columns: ledger L-2330's
/// label sets), and node 5 joins `:A` again, noted as when it left. The first
/// fold finds notes equal to its own at the head and another fold landed
/// since its take: it drops its read, counted, and the next statement folds
/// the join, node 5 answering the `p` written. Without the remedy the first
/// fold merged its read, older than both commits, and the column served
/// node 5's `p` as it was before the write. Both values are wider than a
/// commit carries because a node moving between labels notes each of its
/// properties with its value where that is carried: a short `p` makes the
/// notes of the leave and the rejoin differ, and no fold merges then.
#[test]
fn a_fold_another_fold_overtook_drops_what_it_read() {
    let g = graph();
    assert_eq!(
        p_of(&run(&g, LIST), 5),
        Some(Value::Str(wide('a'))),
        "the first statement, which keeps the columns"
    );
    commit(&g, "MATCH (a:A) WHERE a.i = 5 REMOVE a:A SET a:B", BTreeMap::new());
    let beside: Arc<Mutex<Option<BTreeMap<String, u64>>>> = Arc::default();
    let into = Arc::clone(&beside);
    let mut once = true;
    FOLD_HOOK.with(|h| {
        *h.borrow_mut() = Some(Box::new(move |g: &Graph, at: FoldAt| {
            if at != FoldAt::Read || !std::mem::take(&mut once) {
                return;
            }
            // Joined before the hook returns: the first fold goes on only
            // once all three have landed.
            std::thread::scope(|s| {
                s.spawn(|| {
                    let (served, t) = engram_observe::with_trace(|| g.prop_column("A", "p", false).is_some());
                    assert!(served, "the read beside was not served: {:#?}", t.counters());
                    *into.lock().unwrap_or_else(|e| e.into_inner()) = Some(t.counters().clone());
                    let written = BTreeMap::from([("p".to_string(), Value::Str(wide('b')))]);
                    commit(g, "MATCH (b:B) WHERE b.i = 5 SET b.p = $p", written);
                    commit(g, "MATCH (b:B) WHERE b.i = 5 SET b:A", BTreeMap::new());
                });
            });
        }));
    });
    let (_, t) = engram_observe::with_trace(|| g.prop_column("A", "p", false).is_some());
    FOLD_HOOK.with(|h| *h.borrow_mut() = None);
    let beside = beside.lock().unwrap_or_else(|e| e.into_inner()).take().expect("the fold beside ran");
    assert_eq!(beside.get(FOLDED).copied(), Some(1), "the fold beside: {beside:#?}");
    assert_eq!((n(&t, ABANDONED), n(&t, FOLDED)), (1, 0), "the overtaken fold: {:#?}", t.counters());
    let (rows, t) = engram_observe::with_trace(|| run(&g, LIST));
    assert_eq!(rows.len(), 600, "the members");
    assert!(n(&t, READ_FROM_CACHE) >= 2, "not read through the cache: {:#?}", t.counters());
    assert!(n(&t, FOLDED) >= 1, "the join was not folded: {:#?}", t.counters());
    assert_eq!(p_of(&rows, 5), Some(Value::Str(wide('b'))), "node 5's p");
}
