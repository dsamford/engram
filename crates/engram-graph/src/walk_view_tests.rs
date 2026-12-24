//! A walk's views of the property-column cache's columns, and a fold that
//! lands while a statement holds one (ledger L-2407): the column a walk
//! gathers is kept as its own `Arc`, a fold of a column a statement holds
//! copies it with the cache's lock let go, a fold of one nothing holds moves
//! it under the lock, reads of one held column folding it at once each copy
//! it and one lands, and an aligned copy only the cache holds is patched
//! where it lies.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_store::Store;

use crate::batch::VIEW_BIND_HOOK;
use crate::{FOLD_HOOK, FoldAt, Graph, PropColumn, run_query, run_stmt};

const VIEW: &str = "graph.a walk bound a view of a cached column";
const KEPT: &str = "graph.property column kept";
const COPIED: &str = "graph.a fold copied a column a statement held";
const ALIGNED_COPIED: &str = "graph.a fold copied an aligned copy a statement held";
const DROPPED: &str = "graph.a fold's copy of a held column was dropped: the column changed";
const FOLDED: &str = "graph.property column folded its pending delta";
const IN_PLACE: &str = "graph.property column fold written where the column lies";

/// Every member's `p`: the statement reads that one column, so it binds
/// from one view.
const LIST: &str = "MATCH (a:A) RETURN a.p AS p";

/// The column a walk bound a view of, as the bind hook hands it over.
type BoundColumn = Arc<Mutex<Option<Arc<Vec<(u64, Value)>>>>>;

/// The write a fold folds: twelve members' `p` changed.
const CHANGE: &str = "MATCH (a:A) WHERE a.i % 50 = 3 SET a.p = 'changed'";

/// Six hundred `:A`, `p` a short text on each, its writes noted on the
/// cached columns for a fold.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_restamp(true);
    run(&g, "UNWIND range(0, 599) AS i CREATE (:A {i: i, p: 'v' + toString(i)})");
    g
}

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

/// The column of `p` over `A` as the cache holds it.
fn column(g: &Graph) -> Arc<Vec<(u64, Value)>> {
    match g.prop_column("A", "p", false) {
        Some(PropColumn::Values(col)) => col,
        _ => panic!("p's column is not held"),
    }
}

/// `:A`'s members, ascending.
fn members(g: &Graph) -> Vec<u64> {
    g.members_all(&["A".to_string()]).expect("members").iter().collect()
}

/// The texts `rows` hold, sorted.
fn texts(rows: &[Vec<Value>]) -> Vec<String> {
    let mut out: Vec<String> = rows
        .iter()
        .map(|r| match r.first() {
            Some(Value::Str(s)) => s.clone(),
            other => panic!("a row of {other:?}"),
        })
        .collect();
    out.sort();
    out
}

/// Every member's `p` as the store holds it, those `changed` names changed.
fn want(changed: impl Fn(i64) -> bool) -> Vec<String> {
    let mut out: Vec<String> =
        (0..600).map(|i| if changed(i) { "changed".to_string() } else { format!("v{i}") }).collect();
    out.sort();
    out
}

/// How many of `col`'s entries hold the text `changed`.
fn changed_in(col: &[(u64, Value)]) -> usize {
    col.iter().filter(|(_, v)| *v == Value::Str("changed".into())).count()
}

fn n(t: &engram_observe::Trace, k: &str) -> u64 {
    t.counters().get(k).copied().unwrap_or(0)
}

/// What a fold hook saw, each merge: whether the column was held, and
/// whether the cache's lock was free.
type Seen = Arc<Mutex<Vec<(bool, bool)>>>;

/// Look inside this thread's folds as they merge, into `seen`.
fn watch_folds(seen: &Seen) {
    let seen = Arc::clone(seen);
    FOLD_HOOK.with(|f| {
        *f.borrow_mut() = Some(Box::new(move |g: &Graph, at: FoldAt| {
            if let FoldAt::Merging { held } = at {
                let free = g.prop_columns.try_lock().is_ok();
                seen.lock().unwrap_or_else(|e| e.into_inner()).push((held, free));
            }
        }));
    });
}

/// A GATHERED COLUMN IS KEPT AS THE WALK'S OWN `Arc`. The first statement
/// over a label whose column the cache does not hold gathers it; the cache
/// files the very `Arc` the walk binds from, and the walk binds from a view
/// of it, counted. Without the remedy the cache kept a copy of the walk's
/// column, a second allocation of every value.
#[test]
fn a_gathered_column_is_kept_as_the_walks_own_arc() {
    let g = graph();
    let bound: BoundColumn = Arc::default();
    let into = Arc::clone(&bound);
    VIEW_BIND_HOOK.with(|h| {
        *h.borrow_mut() = Some(Box::new(move |col: &Arc<Vec<(u64, Value)>>| {
            *into.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(col));
        }));
    });
    let (rows, t) = engram_observe::with_trace(|| run(&g, LIST));
    assert_eq!(texts(&rows), want(|_| false));
    assert!(n(&t, KEPT) >= 1, "the premise: the column was not kept: {:#?}", t.counters());
    assert!(n(&t, VIEW) >= 1, "{:#?}", t.counters());
    let bound = bound
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .expect("the walk bound no value from a view of the column it kept");
    assert!(Arc::ptr_eq(&bound, &column(&g)), "the cache kept another column than the walk's own");
}

/// A FOLD THAT LANDS WHILE A STATEMENT HOLDS ITS VIEW COPIES THE COLUMN WITH
/// THE CACHE'S LOCK LET GO. A statement listing `p` reads it through a view
/// of the cache's column. At its first bind, a commit on another thread
/// changes twelve members, and a read there folds them: into a copy, made
/// with the cache's lock free, and counted as a fold of a held column. The
/// statement answers at its view's instant, every value as it was; the next
/// is served the folded column from the cache.
///
/// The commit lands from inside the statement's bind, as the gather tests'
/// commits land from inside a statement's gather
/// (`a_column_gathered_beside_a_commit_is_kept_in_step`): at a bind the walk
/// holds its columns' `Arc`s and its charge, and no lock — the cache's is let
/// go before `Graph::prop_column` returns, and a commit takes it only
/// briefly, for its carries, plan and re-stamp — so nothing the commit waits
/// on is held here.
#[test]
fn a_fold_while_a_statement_holds_its_view_copies_with_the_lock_let_go() {
    let g = Arc::new(graph());
    assert_eq!(texts(&run(&g, LIST)), want(|_| false), "the first statement, which keeps the column");
    let seen: Seen = Arc::default();
    let beside: Arc<Mutex<Option<BTreeMap<String, u64>>>> = Arc::default();
    let (graph_there, seen_there, beside_there) = (Arc::clone(&g), Arc::clone(&seen), Arc::clone(&beside));
    VIEW_BIND_HOOK.with(|h| {
        *h.borrow_mut() = Some(Box::new(move |_: &Arc<Vec<(u64, Value)>>| {
            let g: &Graph = &graph_there;
            std::thread::scope(|s| {
                s.spawn(|| {
                    commit(g, CHANGE);
                    watch_folds(&seen_there);
                    let (_, t) = engram_observe::with_trace(|| column(g));
                    *beside_there.lock().unwrap_or_else(|e| e.into_inner()) = Some(t.counters().clone());
                });
            });
        }));
    });
    let held = run(&g, LIST);
    assert_eq!(texts(&held), want(|_| false), "the statement holding its view did not answer at its view's instant");
    assert_eq!(
        *seen.lock().unwrap_or_else(|e| e.into_inner()),
        vec![(true, true)],
        "the fold beside the statement: (held, the cache's lock free while it copied)"
    );
    let beside = beside.lock().unwrap_or_else(|e| e.into_inner()).take().expect("the read beside the statement ran");
    assert_eq!(beside.get(COPIED).copied(), Some(1), "{beside:#?}");
    assert_eq!(beside.get(FOLDED).copied(), Some(1), "{beside:#?}");
    let (next, t) = engram_observe::with_trace(|| run(&g, LIST));
    assert_eq!(texts(&next), want(|i| i % 50 == 3), "the next statement");
    assert!(n(&t, VIEW) >= 1, "the next statement was not served the folded column: {:#?}", t.counters());
    assert_eq!((n(&t, KEPT), n(&t, FOLDED)), (0, 0), "{:#?}", t.counters());
}

/// A FOLD OF A COLUMN NOTHING HOLDS IS WRITTEN WHERE IT LIES (ledger
/// L-2626). With no view and no other handle on it, the fold of a commit's
/// changes to twelve members is written in place under the cache's lock: no
/// copy is made, the column's buffer is where it was, and no copy of a held
/// column is counted.
#[test]
fn a_fold_of_a_column_nothing_holds_is_written_where_it_lies() {
    let g = graph();
    assert_eq!(texts(&run(&g, LIST)), want(|_| false), "the first statement, which keeps the column");
    let at = column(&g).as_ptr();
    commit(&g, CHANGE);
    let seen: Seen = Arc::default();
    watch_folds(&seen);
    let (rows, t) = engram_observe::with_trace(|| run(&g, LIST));
    FOLD_HOOK.with(|f| *f.borrow_mut() = None);
    assert_eq!(texts(&rows), want(|i| i % 50 == 3));
    assert_eq!(
        *seen.lock().unwrap_or_else(|e| e.into_inner()),
        Vec::<(bool, bool)>::new(),
        "the fold copied the column: (held, the cache's lock free while it copied)"
    );
    assert_eq!(column(&g).as_ptr(), at, "the fold moved the column's buffer");
    assert_eq!((n(&t, COPIED), n(&t, FOLDED), n(&t, KEPT), n(&t, IN_PLACE)), (0, 1, 0, 1), "{:#?}", t.counters());
    assert!(n(&t, VIEW) >= 1, "the statement after the fold was not served the column: {:#?}", t.counters());
}

/// TWO READS FOLDING ONE HELD COLUMN AT ONCE EACH COPY IT, AND ONE LANDS. A
/// handle on the column stands for a statement's view. After a commit, a
/// read's fold finds the column held and copies it with the cache's lock let
/// go; meanwhile a read on another thread folds the same notes, finds the
/// column held (by the first fold's own handle too), copies it and lands.
/// The first fold's copy is dropped at the lock, counted, and its read is
/// served the column the other landed. Both answer the folded values:
/// copied twice, dropped once, folded once. Nothing makes the second wait
/// for the first (ledger L-2407's review, finding 1: measured, not
/// single-flighted).
#[test]
fn two_reads_folding_one_held_column_at_once_copy_it_twice_and_one_lands() {
    let g = graph();
    assert_eq!(texts(&run(&g, LIST)), want(|_| false), "the first statement, which keeps the column");
    let held = column(&g);
    commit(&g, CHANGE);
    type Beside = Arc<Mutex<Option<(Arc<Vec<(u64, Value)>>, BTreeMap<String, u64>)>>>;
    let beside: Beside = Arc::default();
    let into = Arc::clone(&beside);
    let mut once = true;
    FOLD_HOOK.with(|h| {
        *h.borrow_mut() = Some(Box::new(move |g: &Graph, at: FoldAt| {
            // Once, at the first fold's copy, and only with the cache's lock
            // free: a read beside a copy made under it would wait for ever.
            if !matches!(at, FoldAt::Merging { held: true })
                || !std::mem::take(&mut once)
                || g.prop_columns.try_lock().is_err()
            {
                return;
            }
            std::thread::scope(|s| {
                s.spawn(|| {
                    let (col, t) = engram_observe::with_trace(|| column(g));
                    *into.lock().unwrap_or_else(|e| e.into_inner()) = Some((col, t.counters().clone()));
                });
            });
        }));
    });
    let (mine, t) = engram_observe::with_trace(|| column(&g));
    FOLD_HOOK.with(|h| *h.borrow_mut() = None);
    let (theirs, there) = beside.lock().unwrap_or_else(|e| e.into_inner()).take().expect("the read beside ran");
    assert_eq!(changed_in(&mine), 12, "the first read");
    assert_eq!(changed_in(&theirs), 12, "the read beside");
    assert_eq!(changed_in(&held), 0, "the column the handle holds");
    let both = |k: &str| n(&t, k) + there.get(k).copied().unwrap_or(0);
    assert_eq!(
        (both(COPIED), both(DROPPED), both(FOLDED)),
        (2, 1, 1),
        "copied, dropped, folded: here {:#?}, beside {there:#?}",
        t.counters()
    );
    assert_eq!((n(&t, DROPPED), n(&t, FOLDED)), (1, 0), "the first read's copy: {:#?}", t.counters());
}

/// AN ALIGNED COPY ONLY THE CACHE HOLDS IS PATCHED WHERE IT LIES. A handle
/// on the column stands for a statement's view, and nothing holds the
/// column's copy aligned to `:A`'s members. After a commit, the read of the
/// copy folds: the column is copied, the cache's lock let go, and the copy
/// is taken out of the entry, patched in place and put back. The copy
/// served after is the same allocation, equal to the folded column aligned
/// afresh, and no copy of an aligned copy is counted. Without the remedy the
/// fold copied the aligned copy whole as well.
#[test]
fn an_aligned_copy_only_the_cache_holds_is_patched_where_it_lies() {
    let g = graph();
    assert_eq!(texts(&run(&g, LIST)), want(|_| false), "the first statement, which keeps the column");
    let ids = members(&g);
    let at = Arc::as_ptr(&g.prop_column_aligned("A", "p", &ids).expect("the copy"));
    let held = column(&g);
    commit(&g, CHANGE);
    let (now, t) = engram_observe::with_trace(|| g.prop_column_aligned("A", "p", &ids).expect("the copy"));
    assert!(std::ptr::eq(Arc::as_ptr(&now), at), "the aligned copy was copied, not patched where it lies");
    assert_eq!(*now, crate::vectorized::align(&ids, &column(&g)), "the copy served after the fold");
    assert_eq!(now.iter().filter(|v| **v == Value::Str("changed".into())).count(), 12);
    assert_eq!(
        (n(&t, COPIED), n(&t, ALIGNED_COPIED), n(&t, FOLDED)),
        (1, 0, 1),
        "copied the column, copied the aligned copy, folded: {:#?}",
        t.counters()
    );
    assert_eq!(n(&t, "graph.property column aligned copy kept in step by a fold"), 1, "{:#?}", t.counters());
    assert_eq!(n(&t, "graph.property column served aligned"), 1, "{:#?}", t.counters());
    assert_eq!(changed_in(&held), 0, "the column the handle holds");
}
