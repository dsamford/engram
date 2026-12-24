//! A column the cache does not hold is told so with no lock (ledger L-2672),
//! and the slots that tell it hold to the entries whatever road takes them.

use std::collections::BTreeMap;

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_store::Store;

use crate::{COLUMNS_LOCK_TAKINGS, Graph, run_query, run_stmt};

/// Told with no lock.
const TOLD: &str = "graph.property column not held: told without the cache's lock";

fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run_query(g, &engram_cypher::parse_statement(q).expect("parse"), BTreeMap::new())
        .unwrap_or_else(|e| panic!("{q}: {e:?}"))
        .rows
}

/// A write as the server runs it: a statement in a transaction of its own.
fn commit(g: &Graph, q: &str) {
    g.begin_txn().expect("begin");
    run_stmt(g, &engram_cypher::parse_any(q).expect("parse"), BTreeMap::new())
        .unwrap_or_else(|e| panic!("{q}: {e:?}"));
    g.commit_txn().expect("commit");
}

/// `n` `:M`, each with a text and a number and one `:BY` to a `:P`, fifty to
/// each whatever `n` is, so the hop takes one road over any `n`: past 64 ends
/// a start they are gathered. Their label is past the whole-read ceiling, so
/// no column of it is kept by a hop's ends.
fn hop_ends(n: usize) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_whole_label_read_max(10);
    g.set_parallel_min_rows(usize::MAX);
    let starts = n / 50;
    run(&g, &format!("UNWIND range(0, {}) AS i CREATE (:P {{i: i}})", starts - 1));
    run(
        &g,
        &format!(
            "UNWIND range(0, {}) AS i MATCH (p:P) WHERE p.i = i % {starts} \
             CREATE (:M {{i: i, a: 'text ' + toString(i), len: i % 50}})-[:BY]->(p)",
            n - 1
        ),
    );
    g
}

/// The hop the slowdown was found on, in miniature: an optional leg whose
/// ends' demand names a column that is not held.
const HOP: &str = "MATCH (p:P) OPTIONAL MATCH (p)<-[:BY]-(m:M) WHERE m.a IS NOT NULL AND m.len < 20 \
                   WITH p, count(m) AS n RETURN n, count(p) AS ps ORDER BY n, ps";

/// THE LOCK'S TAKINGS DO NOT FOLLOW THE ENDS. The hop over 1,600 ends takes
/// the cache's lock no more than once for every four ends it has more than the
/// hop over 400, where each end took it twice.
#[test]
fn a_hops_ends_ask_for_a_column_not_held_without_the_lock() {
    let (mut takings, mut told) = (Vec::new(), Vec::new());
    for n in [400, 1_600] {
        let g = hop_ends(n);
        let before = COLUMNS_LOCK_TAKINGS.with(std::cell::Cell::get);
        let (rows, trace) = engram_observe::with_trace(|| run(&g, HOP));
        takings.push(COLUMNS_LOCK_TAKINGS.with(std::cell::Cell::get) - before);
        let kept: i64 = rows
            .iter()
            .map(|r| match r[..] {
                [Value::Int(n), Value::Int(ps)] => n * ps,
                _ => panic!("the rows: {rows:?}"),
            })
            .sum();
        assert_eq!(kept, (0..n as i64).filter(|i| i % 50 < 20).count() as i64, "the hop counted other ends");
        told.push(trace.counters().get(TOLD).copied().unwrap_or(0));
    }
    assert!(
        takings[1].saturating_sub(takings[0]) <= 1_200 / 4,
        "the cache's lock was taken in proportion to a hop's ends: {takings:?}"
    );
    // The premise, after what it is the premise of: the ends did ask.
    assert!(told[0] >= 400 && told[1] >= 1_600, "the fixture: the ends asked for no column not held: {told:?}");
}

/// Assert the slots count what the cache holds, and return how many.
fn seated(g: &Graph, after: &str) -> usize {
    let held = g.columns_lock().entries.len();
    assert_eq!(g.columns_held.seated(), held, "the slots do not count the columns held after {after}");
    held
}

/// THE SLOTS HOLD TO THE ENTRIES, whichever road lets go of a column: a
/// commit that retires it, room made for another, a budget of none, every
/// column dropped. And a column kept is served.
#[test]
fn the_slots_count_the_columns_held_whatever_lets_go_of_them() {
    let list = |p: &str| format!("MATCH (a:A) RETURN a.i AS i, a.{p} AS p");
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(0, 599) AS i CREATE (:A {i: i, p: 'v' + toString(i), q: 'w' + toString(i)})");
    assert_eq!(seated(&g, "no read"), 0);
    run(&g, &list("p"));
    let first = seated(&g, "a column was kept");
    assert!(first >= 1, "the fixture: no column was kept");
    assert!(g.prop_column("A", "p", false).is_some(), "a column held was told as not held");
    run(&g, &list("q"));
    assert!(seated(&g, "a second was kept") > first, "the fixture: no second column was kept");

    commit(&g, "MATCH (a:A) WHERE a.i < 300 SET a.p = 'changed'");
    run(&g, &list("p"));
    seated(&g, "a commit retired one and a read kept it again");

    let bytes = g.columns_lock().bytes;
    g.set_prop_column_budget(bytes / 2);
    let fewer = seated(&g, "room was made");
    run(&g, &list("q"));
    run(&g, &list("p"));
    seated(&g, "one took another's room");
    assert!(fewer >= 1, "the fixture: no column was left to be let go of below");

    g.forget_all_cached();
    assert_eq!(seated(&g, "every column was dropped"), 0);
    assert!(g.prop_column("A", "p", false).is_none());

    g.set_prop_column_budget(64 << 20);
    run(&g, &list("p"));
    assert!(seated(&g, "one was kept again") >= 1, "the fixture: none was kept again");
    g.set_prop_column_budget(0);
    assert_eq!(seated(&g, "a budget of none"), 0);
}

/// A HELD COLUMN IS SERVED UNDER ONE HOLD of the cache's lock while nothing
/// is pending on it (ledger L-2675); beside a note it goes the rounds, folds
/// it, and serves what the commit wrote.
#[test]
fn a_held_column_with_nothing_pending_is_served_under_one_hold() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_restamp(true);
    run(&g, "UNWIND range(0, 599) AS i CREATE (:A {i: i, p: 'v' + toString(i)})");
    run(&g, "MATCH (a:A) RETURN a.i AS i, a.p AS p");
    let takings = || COLUMNS_LOCK_TAKINGS.with(std::cell::Cell::get);
    let before = takings();
    assert!(g.prop_column("A", "p", false).is_some(), "the fixture: no column is held");
    assert_eq!(takings() - before, 1, "a held column with nothing pending took more than one hold");

    commit(&g, "MATCH (a:A) WHERE a.i = 7 SET a.p = 'changed'");
    assert!(
        g.columns_lock().entries.values().any(|e| !e.pending.is_empty()),
        "the fixture: the commit left no note on the column"
    );
    let Some(crate::PropColumn::Values(col)) = g.prop_column("A", "p", false) else {
        panic!("a column with a note pending was not served");
    };
    let changed = col.iter().filter(|(_, v)| *v == Value::Str("changed".into())).count();
    assert_eq!(changed, 1, "a column with a note pending was served without it");
}
