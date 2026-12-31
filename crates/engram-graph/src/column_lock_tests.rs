//! The property-column cache's lock, taken one way (ledger L-2626): a lock
//! found held by another thread is counted before it is waited for; the
//! cache is locked in one place in the code; work the size of a column panics
//! in a build with the test hooks where it runs under that lock, but for the
//! work the cache's code still does there; and every fold that lands is
//! counted by who read the column.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_store::Store;

use crate::{ColumnReader, Graph, counters, run_query, run_stmt};

/// Every member's `p`, read whole: what keeps `p`'s column.
const LIST: &str = "MATCH (a:A) RETURN a.i AS i, a.p AS p";

/// The write a fold folds: twelve members' `p` changed.
const CHANGE: &str = "MATCH (a:A) WHERE a.i % 50 = 3 SET a.p = 'changed'";

/// Six hundred `:A`, `i` indexed and `p` a short text on each, their writes
/// noted on the cached columns for a fold.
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

fn n(t: &engram_observe::Trace, k: &str) -> u64 {
    t.counters().get(k).copied().unwrap_or(0)
}

/// A LOCK FOUND HELD IS COUNTED, AND WAITED FOR. This thread holds the
/// cache's lock while another asks for it: the other counts the lock found
/// taken, waits, and has its answer once the lock is let go.
#[test]
fn a_lock_found_held_is_counted_and_waited_for() {
    let g = graph();
    run(&g, LIST);
    let before = counters::PROP_COLUMN_LOCK_FOUND_TAKEN.load(Relaxed);
    let (found, held) = std::thread::scope(|s| {
        let guard = g.columns_lock();
        let reader = s.spawn(|| g.cached_prop_columns().len());
        // Until the reader has found the lock held: a bounded spin, no clock.
        let mut spins = 0u64;
        while counters::PROP_COLUMN_LOCK_FOUND_TAKEN.load(Relaxed) == before && spins < 50_000_000 {
            std::thread::yield_now();
            spins += 1;
        }
        let found = counters::PROP_COLUMN_LOCK_FOUND_TAKEN.load(Relaxed) - before;
        drop(guard);
        (found, reader.join().expect("the reader"))
    });
    assert!(held >= 1, "the fixture: no column was kept");
    assert!(found >= 1, "a lock found held was not counted");
}

/// THE CACHE IS LOCKED IN ONE PLACE: `Graph::columns_lock`. A road that took
/// the lock itself would pass by the count and by the mark the panic below
/// reads.
#[test]
fn the_cache_is_locked_in_one_place() {
    fn locks(src: &str) -> usize {
        let mut n = 0;
        let mut rest = src;
        while let Some(at) = rest.find("prop_columns") {
            rest = &rest[at + "prop_columns".len()..];
            if rest.trim_start().starts_with(".lock()") {
                n += 1;
            }
        }
        n
    }
    assert_eq!(locks(include_str!("lib.rs")), 1, "lib.rs takes the cache's lock past `Graph::columns_lock`");
    assert_eq!(locks(include_str!("columns.rs")), 0, "columns.rs takes the cache's lock past `Graph::columns_lock`");
    assert_eq!(locks(include_str!("reclaim.rs")), 0, "reclaim.rs takes the cache's lock past `Graph::columns_lock`");
}

/// WORK THE SIZE OF A COLUMN PANICS UNDER THE LOCK, in a build with the test
/// hooks: a fold's copy of a held column, made with the lock let go, is named
/// work that may not run under it.
#[test]
fn work_the_size_of_a_column_panics_under_the_lock() {
    let g = graph();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _locked = g.columns_lock();
        crate::work_outside_the_columns_lock("fold_a_held_column");
    }));
    assert!(caught.is_err(), "work the size of a column ran under the cache's lock without a panic");
    // The mark went with the guard as it unwound: the same work, unlocked, passes.
    crate::work_outside_the_columns_lock("fold_a_held_column");
}

/// THE WORK THE CACHE'S CODE STILL DOES UNDER THE LOCK PASSES THERE, by name,
/// until it moves out (ledger L-2626).
#[test]
fn the_work_still_done_under_the_lock_passes_there() {
    let g = graph();
    let _locked = g.columns_lock();
    for what in crate::STILL_UNDER_THE_COLUMNS_LOCK.iter().copied() {
        crate::work_outside_the_columns_lock(what);
    }
}

/// NOTHING IS LEFT UNDER THE LOCK (ledger L-2626) but an align a graph is
/// switched to do there: a fold writes there only where its column lies, in O(k),
/// and merges, copies, sizes and aligns with the lock let go.
#[test]
fn only_an_align_is_left_under_the_lock() {
    assert_eq!(
        crate::STILL_UNDER_THE_COLUMNS_LOCK,
        ["align, switched to"],
        "work the size of a column is let pass under the cache's lock"
    );
}

/// AN ALIGN PANICS UNDER THE LOCK, in a build with the test hooks: a column is
/// lined up from its handle with the lock let go.
#[test]
fn an_align_panics_under_the_lock() {
    let g = graph();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _locked = g.columns_lock();
        crate::vectorized::align_with_room(&[1], &[(1, Value::Int(1))])
    }));
    assert!(caught.is_err(), "a column was lined up under the cache's lock without a panic");
}

/// A MERGE PANICS UNDER THE LOCK, in a build with the test hooks: road II
/// merges into its copy with the lock let go (ledger L-2626).
#[test]
fn a_merge_panics_under_the_lock() {
    let g = graph();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _locked = g.columns_lock();
        crate::merge_folded(vec![(1u64, ())], &[1], Vec::new(), &mut Vec::new())
    }));
    assert!(caught.is_err(), "a column was merged under the cache's lock without a panic");
}

/// A FOLD INTO A COLUMN PANICS UNDER THE LOCK, in a build with the test
/// hooks: road II folds into its copy with the lock let go (ledger L-2626).
#[test]
fn a_fold_into_a_column_panics_under_the_lock() {
    let g = graph();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _locked = g.columns_lock();
        // A read of the other kind than the column: nothing is merged.
        crate::fold_into(crate::PropColumn::Presence(std::sync::Arc::new(vec![1])), Ok(Vec::new()), &[], &[1], None)
            .col
    }));
    assert!(caught.is_err(), "a fold merged into a column under the cache's lock without a panic");
}

/// SIZING A COLUMN PANICS UNDER THE LOCK, in a build with the test hooks: a
/// walk of every value's heap is work the size of the column, and a landing
/// moves the charge by what it knows instead (ledger L-2626).
#[test]
fn sizing_a_column_panics_under_the_lock() {
    let g = graph();
    run(&g, LIST);
    let col = g.prop_column("A", "p", false).expect("the column");
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _locked = g.columns_lock();
        crate::prop_column_charge(&col)
    }));
    assert!(caught.is_err(), "a column was sized under the cache's lock without a panic");
}

/// A FOLD IS COUNTED BY ITS READER. A whole-label read folds a commit's
/// notes as a statement reading the label whole; a seek whose rows come from
/// the label's columns folds the next commit's as a seek.
#[test]
fn a_fold_is_counted_by_its_reader() {
    let g = graph();
    run_stmt(&g, &engram_cypher::parse_any("CREATE INDEX a_i FOR (a:A) ON (a.i)").expect("parse"), BTreeMap::new())
        .expect("the index");
    run(&g, LIST);
    let whole = &counters::PROP_COLUMN_FOLDS_BY_READER[ColumnReader::Whole as usize];
    let seek = &counters::PROP_COLUMN_FOLDS_BY_READER[ColumnReader::Seek as usize];
    commit(&g, CHANGE);
    let before = whole.load(Relaxed);
    let rows = run(&g, LIST);
    assert!(
        rows.iter().filter(|r| r.get(1) == Some(&Value::Str("changed".into()))).count() == 12,
        "the whole read's answer"
    );
    assert!(whole.load(Relaxed) > before, "a whole-label read's fold was not counted as a whole read's");
    commit(&g, "MATCH (a:A) WHERE a.i = 3 SET a.p = 'again'");
    let before = seek.load(Relaxed);
    let (rows, t) = engram_observe::with_trace(|| run(&g, "MATCH (a:A) WHERE a.i = 3 RETURN a.p AS p"));
    assert_eq!(rows, vec![vec![Value::Str("again".into())]], "the seek's answer");
    assert!(
        n(&t, "interp.columnar sought rows read from the cached columns") >= 1,
        "the fixture: the seek's rows were not read from the columns: {:#?}",
        t.counters()
    );
    assert!(seek.load(Relaxed) > before, "a seek's fold was not counted as a seek's");
}

/// A PUBLISHER'S WAIT FOR THE LOCK IS TOLD, and a reader's is not. This thread
/// holds the cache's lock while a commit takes its step; the clock moves
/// meanwhile, and only then. The counts are the process's, and other tests'
/// commits may move them too: they are held from below.
#[test]
fn a_publishers_wait_for_the_lock_is_told() {
    use std::sync::atomic::AtomicU64;
    static NOW: AtomicU64 = AtomicU64::new(1);
    /// The publisher's own reads of the clock: as it is seen to publish, and as
    /// it begins to wait.
    static READ_BY_IT: AtomicU64 = AtomicU64::new(0);
    const PUBLISHER: &str = "the publisher that waits";
    const WAIT: u64 = 30_000;
    const LOCK: usize = 1;
    crate::set_spent_clock(Box::new(|| {
        if std::thread::current().name() == Some(PUBLISHER) {
            READ_BY_IT.fetch_add(1, Relaxed);
        }
        NOW.load(Relaxed)
    }));
    let g = graph();
    run(&g, LIST);
    let at = counters::COMMITS_PUBLISHING_AT_LEAST_US.iter().position(|us| *us == 25_000).expect("a threshold");
    let told = || {
        (
            counters::COMMITS_PUBLISHING_MICROS[LOCK].load(Relaxed),
            counters::COMMITS_PUBLISHING_AT_LEAST[LOCK][at].load(Relaxed),
        )
    };
    let before = told();
    std::thread::scope(|s| {
        let (there, came) = std::sync::mpsc::channel::<()>();
        let (go, gone) = std::sync::mpsc::channel::<()>();
        let hold = (std::sync::Mutex::new(there), std::sync::Mutex::new(gone));
        let g = &g;
        // Published and not yet noted: what it takes next is the cache's lock.
        g.set_commit_window_hook_for_test(Some(std::sync::Arc::new(move |_: &Graph, _: u64| {
            let _ = hold.0.lock().expect("the sender").send(());
            let _ = hold.1.lock().expect("the receiver").recv();
        })));
        let publisher = std::thread::Builder::new().name(PUBLISHER.to_string());
        let commit = publisher.spawn_scoped(s, move || commit(g, CHANGE)).expect("a thread");
        came.recv().expect("the commit is in its window");
        let guard = g.columns_lock();
        let read = READ_BY_IT.load(Relaxed);
        go.send(()).expect("the commit goes on");
        // Until it has read the clock to wait: a bounded spin.
        let mut spins = 0u64;
        while READ_BY_IT.load(Relaxed) == read && spins < 5_000_000 {
            std::thread::yield_now();
            spins += 1;
        }
        NOW.fetch_add(WAIT, Relaxed);
        drop(guard);
        commit.join().expect("the commit");
    });
    let after = told();
    assert!(after.0 - before.0 >= WAIT && after.1 > before.1, "a publisher's wait for the lock was not told: {before:?}, {after:?}");
}

/// Whether nobody holds the cache's lock.
fn is_free(g: &Graph) -> bool {
    g.prop_columns.try_lock().is_ok()
}

fn while_lined_up(then: impl FnMut(&Graph) + 'static) {
    crate::LINED_UP_HOOK.with(|h| *h.borrow_mut() = Some(Box::new(then)));
}

fn as_it_is_freed(then: impl FnMut(usize) + 'static) {
    crate::LET_GO_HOOK.with(|h| *h.borrow_mut() = Some(Box::new(then)));
}

fn no_hooks() {
    crate::LINED_UP_HOOK.with(|h| *h.borrow_mut() = None);
    crate::LET_GO_HOOK.with(|h| *h.borrow_mut() = None);
}

const LINED_UP: &str = "graph.property column aligned";
const FOUND_LINED_UP: &str = "graph.property column served aligned";

/// Twelve members' `p` changed in one commit, by their ids: no column is read for
/// it, which would wait for the turn a column is lined up in.
fn change_by_id(g: &Graph) {
    let ids = g.members_ids(Some("A")).expect("members");
    g.begin_txn().expect("begin");
    for id in ids.iter().skip(3).step_by(50) {
        g.set_prop(true, *id, "p", &Value::Str("changed".into())).expect("the write");
    }
    g.commit_txn().expect("commit");
}

/// `p`'s column as it is lined up with `:A`'s members, and how it came.
fn lined_up(g: &Graph) -> (Vec<Value>, engram_observe::Trace) {
    let members = g.members_ids(Some("A")).expect("members");
    let (col, t) = engram_observe::with_trace(|| g.prop_column_aligned("A", "p", &members));
    (col.expect("p's column is held").to_vec(), t)
}

/// What the records hold of `p`, a member after another.
fn records(g: &Graph) -> Vec<Value> {
    g.set_columnar_scans(false);
    let rows = run(g, "MATCH (a:A) RETURN a.i AS i, a.p AS p ORDER BY i");
    g.set_columnar_scans(true);
    rows.into_iter().map(|mut r| r.pop().expect("p")).collect()
}

/// A COMMIT AND A SHORT READ GO ON WHILE A COLUMN IS LINED UP: the lock is let go
/// of, and both end before the copy is put back. The reader's answer is of the
/// column as it was served; the next reader's has the commit in it, whose notes
/// the copy put back was patched with.
#[test]
fn a_commit_goes_on_while_a_column_is_lined_up() {
    let g = graph();
    run(&g, LIST);
    let before = records(&g);
    let mut once = true;
    while_lined_up(move |g| {
        if std::mem::take(&mut once) {
            assert!(is_free(g), "a column was lined up under the cache's lock");
            std::thread::scope(|s| {
                s.spawn(|| change_by_id(g)).join().expect("the commit");
                s.spawn(|| g.cached_prop_columns()).join().expect("the short read");
            });
        }
    });
    let (first, t) = lined_up(&g);
    no_hooks();
    assert_eq!((n(&t, LINED_UP), first), (1, before.clone()), "the column as it was served");
    let (next, t) = lined_up(&g);
    let now = records(&g);
    assert_ne!(now, before, "the premise: the commit changed `p`");
    assert_eq!(next, now, "an answer from an older commit");
    assert_eq!((n(&t, LINED_UP), n(&t, FOUND_LINED_UP)), (0, 1), "the copy put back was not kept in step");
}

/// THE VERSION IT WAS MADE FOR. While one reader lines a column up a commit
/// changes it, and another reader folds the commit in: the cache holds another
/// column then. The copy of the old one is not put beside it.
#[test]
fn a_copy_of_an_older_column_is_not_put_back() {
    let g = graph();
    run(&g, LIST);
    let mut once = true;
    while_lined_up(move |g| {
        if std::mem::take(&mut once) {
            std::thread::scope(|s| {
                s.spawn(|| {
                    change_by_id(g);
                    // Folds it in, and is no reader that lines a column up.
                    drop(g.prop_column("A", "p", false));
                });
            });
        }
    });
    let _ = lined_up(&g);
    no_hooks();
    let now = records(&g);
    assert_eq!(now.iter().filter(|v| **v == Value::Str("changed".into())).count(), 12, "the premise: the commit's");
    for asked in 0..2 {
        assert_eq!(lined_up(&g).0, now, "an answer from an older commit, asked again {asked}");
    }
}

/// Until `n` readers wait for the turn to line a column up: a bounded spin.
fn until_there_wait(g: &Graph, n: usize) {
    let mut spins = 0u64;
    while g.lining_up.waiting.load(Relaxed) < n && spins < 50_000_000 {
        std::thread::yield_now();
        spins += 1;
    }
    assert_eq!(g.lining_up.waiting.load(Relaxed), n, "the premise: {n} wait for their turn");
}

/// A READER THAT WAITS ITS TURN HEARS ITS STOP, the one at it still at work, and
/// leaves the turn to the next: the reader that waits beside it is given the copy.
#[test]
#[allow(clippy::disallowed_methods)]
fn a_reader_stopped_as_it_waits_its_turn_leaves_it_to_the_next() {
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex, mpsc};
    let g = Arc::new(graph());
    run(&g, LIST);
    let (heard, next) = (Arc::new(AtomicBool::new(false)), Arc::new(Mutex::new(None)));
    let (ours, told, theirs) = (Arc::clone(&g), Arc::clone(&heard), Arc::clone(&next));
    while_lined_up(move |_| {
        let stop = Arc::new(AtomicBool::new(false));
        let (ended, end) = mpsc::channel();
        let (its, flag) = (Arc::clone(&ours), Arc::clone(&stop));
        std::thread::spawn(move || {
            let members = its.members_ids(Some("A")).expect("members");
            let got = crate::with_cancel(Some(flag), || its.prop_column_aligned("A", "p", &members));
            let _ = ended.send(got.is_none());
        });
        until_there_wait(&ours, 1);
        let its = Arc::clone(&ours);
        *theirs.lock().expect("the slot") = Some(std::thread::spawn(move || {
            let (col, t) = lined_up(&its);
            (col, n(&t, LINED_UP), n(&t, FOUND_LINED_UP))
        }));
        until_there_wait(&ours, 2);
        stop.store(true, Relaxed);
        // It ends while this one has the turn, or not at all.
        told.store(end.recv_timeout(std::time::Duration::from_secs(10)) == Ok(true), Relaxed);
    });
    let (first, _) = lined_up(&g);
    no_hooks();
    assert!(heard.load(Relaxed), "a stopped reader waited on for its turn");
    let next = next.lock().expect("the slot").take().expect("the next reader");
    let (col, made, given) = next.join().expect("the next reader");
    assert_eq!((col, made, given), (first, 0, 1), "the next reader did not get its turn");
}

/// THE ORDER OF THE LOCKS: who holds the cache's never asks for the turn.
#[test]
fn asking_for_the_turn_panics_under_the_lock() {
    let g = graph();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _locked = g.columns_lock();
        g.lining_up.try_take().is_some()
    }));
    assert!(caught.is_err(), "the turn was asked for under the cache's lock without a panic");
    assert!(g.lining_up.try_take().is_some(), "the turn is there once the lock is let go");
}

/// ONE COPY FOR TWO READERS: one that asks while another lines the column up
/// waits for it, and is given its copy.
#[test]
#[allow(clippy::disallowed_methods)]
fn a_reader_that_waited_its_turn_is_given_the_others_copy() {
    let g = std::sync::Arc::new(graph());
    run(&g, LIST);
    let (ours, second) = (std::sync::Arc::clone(&g), std::sync::Arc::new(std::sync::Mutex::new(None)));
    let theirs = std::sync::Arc::clone(&second);
    while_lined_up(move |_| {
        let g = std::sync::Arc::clone(&ours);
        *theirs.lock().expect("the slot") = Some(std::thread::spawn(move || {
            let (col, t) = lined_up(&g);
            (col, n(&t, LINED_UP), n(&t, FOUND_LINED_UP))
        }));
        until_there_wait(&ours, 1);
    });
    let (first, _) = lined_up(&g);
    no_hooks();
    let second = second.lock().expect("the slot").take().expect("the second reader");
    let (col, made, given) = second.join().expect("the second reader");
    assert_eq!(col, first, "the two readers' columns");
    assert_eq!((made, given), (0, 1), "the second reader lined the column up again");
}

/// FREED WITH THE LOCK LET GO, and counted as held until then.
#[test]
fn a_column_let_go_of_is_freed_outside_the_lock() {
    let g = std::sync::Arc::new(graph());
    run(&g, LIST);
    let held = g.memory_report().prop_column_bytes;
    assert!(held > 0, "the premise: a column is held");
    let (ours, seen) = (std::sync::Arc::clone(&g), std::rc::Rc::new(std::cell::Cell::new(0)));
    let told = std::rc::Rc::clone(&seen);
    as_it_is_freed(move |bytes| {
        assert!(is_free(&ours), "a column was freed under the cache's lock");
        assert!(ours.memory_report().prop_column_bytes >= bytes, "a column being freed is counted as gone");
        told.set(told.get() + bytes);
    });
    g.set_prop_column_budget(0);
    no_hooks();
    assert_eq!(seen.get(), held, "the bytes freed");
    assert_eq!(g.memory_report().prop_column_bytes, 0, "nothing is held once it is freed");
}

/// A COMMIT ENDS BEFORE IT FREES the column it retired: no reader waits for that.
#[test]
fn a_commit_has_ended_as_the_column_it_retired_is_freed() {
    let g = std::sync::Arc::new(graph());
    run(&g, LIST);
    let (ours, freed) = (std::sync::Arc::clone(&g), std::rc::Rc::new(std::cell::Cell::new(false)));
    let told = std::rc::Rc::clone(&freed);
    as_it_is_freed(move |_| {
        assert!(ours.cache_vintage().is_some(), "the commit publishes still as it frees the column it retired");
        told.set(true);
    });
    // Every member's `p`: more than a column takes notes of.
    commit(&g, "MATCH (a:A) SET a.p = 'every one'");
    no_hooks();
    assert!(freed.get(), "the premise: the commit retired the column");
}

/// WITH THE SWITCH OFF the same columns come, and the work is done under the lock.
#[test]
fn with_the_switch_off_the_columns_are_the_same() {
    let g = graph();
    run(&g, LIST);
    g.set_column_work_outside_lock(false);
    while_lined_up(|_| panic!("a column was lined up outside the lock with the switch off"));
    as_it_is_freed(|_| panic!("a column was freed outside the lock with the switch off"));
    assert_eq!(lined_up(&g).0, records(&g));
    commit(&g, CHANGE);
    assert_eq!(lined_up(&g).0, records(&g));
    g.set_prop_column_budget(0);
    no_hooks();
}
