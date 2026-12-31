//! A fold's charge (ledger L-2626): what a cached column is charged moves
//! under the cache's lock only by what is known there, and is corrected by
//! what the fold took out once the lock is let go, by an owner whose drop
//! makes the correction; a correction applies only to a part nothing sized
//! afresh since, and only to the entry it knew. A kept column is charged for
//! its length and its room, never for a builder's capacity past that.

use std::collections::BTreeMap;
use std::sync::mpsc;

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_store::Store;

use crate::{FOLD_HOOK, FoldAt, Graph, PropColumn, run_query, run_stmt};

/// Every member's `p`, read whole: what keeps `p`'s column.
const LIST: &str = "MATCH (a:A) RETURN a.i AS i, a.p AS p";

/// Twelve members' `p` changed: what the next read of the column folds.
const CHANGE: &str = "MATCH (a:A) WHERE a.i % 50 = 3 SET a.p = 'changed'";

/// Twelve other members' `p` changed.
const CHANGE_AGAIN: &str = "MATCH (a:A) WHERE a.i % 50 = 4 SET a.p = 'changed again'";

const FOLDED: &str = "graph.property column folded its pending delta";
const MADE: &str = "graph.property column charge correction made after its fold's landing";
const DROPPED_COLUMN: &str = "graph.property column charge correction dropped: the column was sized afresh";
const DROPPED_ALIGNED: &str = "graph.property column charge correction dropped: the aligned copy was sized afresh";
const DROPPED_GONE: &str = "graph.property column charge correction dropped: the column is gone";
const COPIED_HELD: &str = "graph.a fold copied a column a statement held";

/// A cached column's key: `(label token, property token, presence-only)`.
type Key = (u32, u32, bool);

/// Six hundred `:A`, `i` from 0, `p` a short text and `l` a list on each,
/// their writes noted on the cached columns for a fold; `p`'s column kept by
/// a read of the label, and a copy of it aligned to the label's members kept
/// beside it.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_restamp(true);
    run(&g, "UNWIND range(0, 599) AS i CREATE (:A {i: i, p: 'v' + toString(i), l: [toString(i), 'w' + toString(i)]})");
    run(&g, LIST);
    drop(g.prop_column_aligned("A", "p", &members(&g)).expect("the aligned copy"));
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
    run_stmt(g, &engram_cypher::parse_any(q).expect("parse"), BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e:?}"));
    g.commit_txn().expect("commit");
}

fn members(g: &Graph) -> Vec<u64> {
    g.members_all(&["A".to_string()]).expect("members").iter().collect()
}

/// The key of `prop`'s value column over `:A`.
pub(crate) fn key(g: &Graph, prop: &str) -> Key {
    let lt = g.token_peek("lbl:", &g.labels, "A").expect("the label");
    let pt = g.token_peek("prop:", &g.props, prop).expect("the property");
    (lt, pt, false)
}

fn n(t: &engram_observe::Trace, k: &str) -> u64 {
    t.counters().get(k).copied().unwrap_or(0)
}

/// What a column is charged, in its parts.
#[derive(Debug, PartialEq, Eq)]
struct Charge {
    /// What its values hold on the heap.
    heap: usize,
    /// Its aligned copy.
    aligned: usize,
    /// The whole: its slots, its values' heap, its notes and its copy.
    bytes: usize,
    /// Its corrections not yet made.
    open: u32,
}

/// The column `key` as its entry charges it, and as its values and its
/// aligned copy hold, sized afresh with the cache's lock let go.
fn charge(g: &Graph, key: Key) -> (Charge, Charge) {
    let (col, copy, charged, notes) = {
        let cache = g.columns_lock();
        let e = cache.entries.get(&key).expect("the column is not held");
        let charged = Charge { heap: e.heap, aligned: e.aligned_bytes, bytes: e.bytes, open: e.open_corrections };
        (e.col.clone(), e.aligned.clone(), charged, crate::notes_bytes(&e.pending))
    };
    let (sized, heap) = crate::prop_column_charge(&col);
    let aligned = copy.as_ref().map_or(0, crate::aligned_charge);
    (charged, Charge { heap, aligned, bytes: sized + notes + aligned, open: 0 })
}

/// The column `key` is charged for what it holds, with no correction open.
pub(crate) fn assert_charged_as_held(g: &Graph, key: Key, what: &str) {
    let (charged, held) = charge(g, key);
    assert_eq!(charged, held, "{what}: the column's charge is not what it holds");
}

/// The cache's sum, and the sum of its columns' charges.
pub(crate) fn sums(g: &Graph) -> (usize, usize) {
    let cache = g.columns_lock();
    (cache.bytes, cache.entries.values().map(|e| e.bytes).sum())
}

/// The charge checks run on this thread; 0 in a release build, which runs
/// none.
fn checks() -> u64 {
    #[cfg(debug_assertions)]
    {
        crate::CHARGE_CHECKS.with(std::cell::Cell::get)
    }
    #[cfg(not(debug_assertions))]
    {
        0
    }
}

/// Run `then` once, at the first fold on this thread to land, with no lock of
/// the cache held, before that fold's correction is made.
fn at_the_landing(then: impl FnOnce(&Graph) + 'static) {
    let mut then = Some(then);
    FOLD_HOOK.with(|h| {
        *h.borrow_mut() = Some(Box::new(move |g: &Graph, at: FoldAt| {
            if at == FoldAt::Landed {
                if let Some(then) = then.take() {
                    then(g);
                }
            }
        }));
    });
}

fn no_hook() {
    FOLD_HOOK.with(|h| *h.borrow_mut() = None);
}

/// A FOLD'S CHARGE IS CORRECTED BY WHAT IT TOOK OUT. A commit replaces twelve
/// members' lists with wider ones; the next read folds them in, its charge
/// moved under the lock by the lists it put in, and corrected once the lock
/// is let go by the lists it took out, walked for their elements. The
/// column's charge is then what its values hold, sized afresh.
#[test]
fn a_folds_charge_is_corrected_by_what_it_took_out() {
    let g = graph();
    run(&g, "MATCH (a:A) RETURN a.i AS i, a.l AS l");
    let l = key(&g, "l");
    commit(&g, "MATCH (a:A) WHERE a.i % 50 = 3 SET a.l = [toString(a.i), 'a wider text than the one before', 'and one more']");
    let (served, t) = engram_observe::with_trace(|| g.prop_column("A", "l", false).is_some());
    assert!(served, "the column was not served: {:#?}", t.counters());
    assert_eq!((n(&t, FOLDED), n(&t, MADE)), (1, 1), "{:#?}", t.counters());
    assert_charged_as_held(&g, l, "a list replaced");
    // A vector, whose heap is its coordinates, in place of a list.
    commit(&g, "MATCH (a:A) WHERE a.i % 50 = 4 SET a.l = vector([1.0, 2.0, 3.0, 4.0], 4, FLOAT)");
    let (served, t) = engram_observe::with_trace(|| g.prop_column("A", "l", false).is_some());
    assert!(served, "the column was not served: {:#?}", t.counters());
    assert_eq!((n(&t, FOLDED), n(&t, MADE)), (1, 1), "{:#?}", t.counters());
    assert_charged_as_held(&g, l, "a list replaced by a vector");
}

/// A CORRECTION WHOSE COLUMN WAS LET GO OF GOES WITH IT. Between a fold's
/// landing and its correction the column is let go of for room, a second
/// column kept beside it: the correction is dropped, and the cache's sum is
/// the other columns' charges, never lowered by it; with them let go of too,
/// it is 0.
#[test]
fn a_correction_whose_column_was_let_go_of_goes_with_it() {
    let g = graph();
    let p = key(&g, "p");
    commit(&g, CHANGE);
    at_the_landing(move |g| {
        let mut cache = g.columns_lock();
        cache.entries.get_mut(&p).expect("p's column").used = 0;
        let room = cache.budget.saturating_sub(cache.bytes) + 1;
        cache.evict_to(room);
        let (beside, gone) = (cache.entries.len(), !cache.entries.contains_key(&p));
        drop(cache);
        assert!(beside > 0, "the fixture: no column beside p's");
        assert!(gone, "p's column was not let go of");
    });
    let (_, t) = engram_observe::with_trace(|| g.prop_column("A", "p", false));
    no_hook();
    assert_eq!((n(&t, FOLDED), n(&t, DROPPED_GONE), n(&t, MADE)), (1, 1, 0), "{:#?}", t.counters());
    let (sum, each) = sums(&g);
    assert_eq!(sum, each, "the cache's sum is not its columns' charges once a correction went with its column");
    g.columns_lock().evict_to(usize::MAX);
    assert_eq!(sums(&g), (0, 0), "the cache's sum with every column let go of");
}

/// A CORRECTION AFTER ITS COLUMN WAS SIZED AFRESH IS DROPPED. Between a
/// fold's landing and its correction, a read holds the column, a commit
/// lands, and a fold finds the column held: it copies the column with the
/// lock let go, and sizes the merged copy and the patched aligned copy
/// afresh. The first correction's two parts are dropped, and the column's
/// charge is what it holds.
#[test]
fn a_correction_after_its_column_was_sized_afresh_is_dropped() {
    let g = graph();
    let p = key(&g, "p");
    commit(&g, CHANGE);
    at_the_landing(|g| {
        std::thread::scope(|s| {
            s.spawn(|| {
                let held = g.prop_column("A", "p", false).expect("the column");
                commit(g, CHANGE_AGAIN);
                let (served, t) = engram_observe::with_trace(|| g.prop_column("A", "p", false).is_some());
                assert!(served, "the read beside was not served: {:#?}", t.counters());
                assert_eq!(n(&t, COPIED_HELD), 1, "the fold beside did not copy the held column: {:#?}", t.counters());
                drop(held);
            });
        });
    });
    let (_, t) = engram_observe::with_trace(|| g.prop_column("A", "p", false));
    no_hook();
    assert_eq!(
        (n(&t, DROPPED_COLUMN), n(&t, DROPPED_ALIGNED), n(&t, MADE)),
        (1, 1, 1),
        "{:#?}",
        t.counters()
    );
    assert_charged_as_held(&g, p, "a correction after a fresh sizing");
}

/// A CORRECTION AFTER AN ALIGN DROPS ONLY ITS ALIGNED PART. Between a fold's
/// landing and its correction, the column is aligned afresh to other members
/// and that copy takes the place of the one the fold patched: the
/// correction's part for the patched copy is dropped, its part for the column
/// applies, and the charge is what the column and the new copy hold.
#[test]
fn a_correction_after_an_align_drops_only_its_aligned_part() {
    let g = graph();
    let p = key(&g, "p");
    let fewer: Vec<u64> = members(&g)[1..].to_vec();
    commit(&g, CHANGE);
    at_the_landing(move |g| {
        std::thread::scope(|s| {
            s.spawn(|| drop(g.prop_column_aligned("A", "p", &fewer).expect("aligned afresh")));
        });
    });
    let (_, t) = engram_observe::with_trace(|| g.prop_column("A", "p", false));
    no_hook();
    assert_eq!(
        (n(&t, DROPPED_COLUMN), n(&t, DROPPED_ALIGNED), n(&t, MADE)),
        (0, 1, 1),
        "{:#?}",
        t.counters()
    );
    assert_charged_as_held(&g, p, "a correction after an align");
}

/// TWO LANDINGS, THE FIRST CORRECTED FIRST. A fold lands; before its
/// correction, a commit and a second fold land on the same column, and the
/// second fold's correction waits until the first's is made. Both apply, and
/// the column's charge is what it holds. In a debug build the charge is
/// checked against the column's values by the correction that leaves none
/// open, and only by it.
#[test]
fn two_landings_corrected_first_to_last() {
    let g = graph();
    let p = key(&g, "p");
    commit(&g, CHANGE);
    let (mine, theirs, t) = std::thread::scope(|s| {
        let (a_landed, b_starts) = mpsc::channel::<()>();
        let (b_landed, a_goes_on) = mpsc::channel::<()>();
        let (first_made, b_goes_on) = mpsc::channel::<()>();
        let (b_checks, b_checked) = mpsc::channel::<(u64, BTreeMap<String, u64>)>();
        let g = &g;
        s.spawn(move || {
            b_starts.recv().expect("the first fold landed");
            commit(g, CHANGE_AGAIN);
            at_the_landing(move |_| {
                b_landed.send(()).expect("to the first fold");
                b_goes_on.recv().expect("the first correction made");
            });
            let before = checks();
            let (_, t) = engram_observe::with_trace(|| g.prop_column("A", "p", false));
            no_hook();
            b_checks.send((checks() - before, t.counters().clone())).expect("to the first fold");
        });
        at_the_landing(move |_| {
            a_landed.send(()).expect("to the second fold");
            a_goes_on.recv().expect("the second fold landed");
        });
        let before = checks();
        let (_, t) = engram_observe::with_trace(|| g.prop_column("A", "p", false));
        no_hook();
        let mine = checks() - before;
        first_made.send(()).expect("to the second fold");
        let theirs = b_checked.recv().expect("the second fold's checks");
        (mine, theirs, t)
    });
    let (theirs, there) = theirs;
    assert_eq!((n(&t, FOLDED), n(&t, MADE)), (1, 1), "the first fold: {:#?}", t.counters());
    assert_eq!(
        (there.get(FOLDED).copied(), there.get(MADE).copied()),
        (Some(1), Some(1)),
        "the second fold: {there:#?}"
    );
    if cfg!(debug_assertions) {
        assert_eq!((mine, theirs), (0, 1), "the charge was checked with a correction open, or never");
    }
    assert_charged_as_held(&g, p, "two landings corrected first to last");
}

/// TWO LANDINGS, THE LAST CORRECTED FIRST. A fold lands; before its
/// correction, a commit and a second fold land on the same column and the
/// second's correction is made at once. Both apply, the column's charge is
/// what it holds, and in a debug build the check is made by the first fold's
/// correction alone, which leaves none open.
#[test]
fn two_landings_corrected_last_to_first() {
    let g = graph();
    let p = key(&g, "p");
    commit(&g, CHANGE);
    let (to_first, beside) = mpsc::channel::<(u64, BTreeMap<String, u64>)>();
    at_the_landing(move |g| {
        std::thread::scope(|s| {
            s.spawn(|| {
                commit(g, CHANGE_AGAIN);
                let before = checks();
                let (_, t) = engram_observe::with_trace(|| g.prop_column("A", "p", false));
                to_first.send((checks() - before, t.counters().clone())).expect("to the first fold");
            });
        });
    });
    let before = checks();
    let (_, t) = engram_observe::with_trace(|| g.prop_column("A", "p", false));
    no_hook();
    let mine = checks() - before;
    let (theirs, there) = beside.recv().expect("the second fold ran");
    assert_eq!((n(&t, FOLDED), n(&t, MADE)), (1, 1), "the first fold: {:#?}", t.counters());
    assert_eq!(
        (there.get(FOLDED).copied(), there.get(MADE).copied()),
        (Some(1), Some(1)),
        "the second fold: {there:#?}"
    );
    if cfg!(debug_assertions) {
        assert_eq!((mine, theirs), (1, 0), "the charge was checked with a correction open, or never");
    }
    assert_charged_as_held(&g, p, "two landings corrected last to first");
}

/// A STATEMENT DYING PAST ITS FOLD'S LANDING STILL CORRECTS ITS CHARGE. The
/// read's fold lands, and the statement dies before the correction is made:
/// the fold's owner of the correction is dropped as the statement unwinds,
/// and makes it. No correction is left open, and the column's charge is what
/// it holds.
#[test]
fn a_statement_dying_past_its_landing_still_corrects_its_charge() {
    let g = graph();
    let p = key(&g, "p");
    commit(&g, CHANGE);
    at_the_landing(|_| panic!("the statement dies past its fold's landing"));
    let (died, t) = engram_observe::with_trace(|| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| g.prop_column("A", "p", false).is_some()))
    });
    no_hook();
    assert!(died.is_err(), "the statement did not die");
    assert_eq!(n(&t, MADE), 1, "the correction was not made as the statement unwound: {:#?}", t.counters());
    assert_charged_as_held(&g, p, "a statement that died past its landing");
}

/// A KEPT COLUMN IS CHARGED FOR ITS LENGTH AND ITS ROOM. The room is a
/// 256th of the length, and never fewer than 256 slots. A builder's capacity
/// past the room is let go of as the column is kept, and never charged.
#[test]
fn a_kept_column_is_charged_for_its_length_and_room() {
    assert_eq!(crate::column_room(10), 256);
    assert_eq!(crate::column_room(1_230_000), 4_804);
    assert_eq!(crate::charged_slots(10, 10), 10);
    assert_eq!(crate::charged_slots(10, 100), 100);
    assert_eq!(crate::charged_slots(10, 100_000), 266, "a builder's capacity past the room was charged");
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let mut col = Vec::with_capacity(100_000);
    for i in 0..10i64 {
        let m = BTreeMap::from([("p".to_string(), Value::Int(i))]);
        col.push((g.create_node(&["A".into()], &m).expect("a member"), Value::Int(i)));
    }
    assert!(g.keep_prop_column("A", "p", g.column_stamp(), PropColumn::Values(std::sync::Arc::new(col))));
    let cache = g.columns_lock();
    let e = cache.entries.values().next().expect("the column kept");
    let PropColumn::Values(v) = &e.col else {
        panic!("a value column kept as presence");
    };
    assert_eq!(v.capacity(), 10 + 256, "the builder's capacity was kept whole");
    assert_eq!(e.bytes, 266 * std::mem::size_of_val(&v[0]), "the column's length and room, at what a slot takes");
}

/// A COLUMN AND ITS ALIGNED COPY ARE CHARGED WHAT THEIR LISTS HAVE ALLOCATED
/// (ledger L-2736), read off the lists themselves: numbers hold nothing on
/// the heap, so slots and room are all there is. A slot was charged 40 bytes
/// and an aligned one 32, and the two take 80 and 72.
#[test]
fn a_column_of_numbers_and_its_aligned_copy_are_charged_what_they_have_allocated() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let mut col = Vec::new();
    for i in 0..1_000i64 {
        let m = BTreeMap::from([("p".to_string(), Value::Int(i))]);
        col.push((g.create_node(&["A".into()], &m).expect("a member"), Value::Int(i)));
    }
    let ids: Vec<u64> = col.iter().map(|(id, _)| *id).collect();
    assert!(g.keep_prop_column("A", "p", g.column_stamp(), PropColumn::Values(std::sync::Arc::new(col))));
    drop(g.prop_column_aligned("A", "p", &ids).expect("aligned"));
    let cache = g.columns_lock();
    let e = cache.entries.values().next().expect("the column kept");
    let PropColumn::Values(v) = &e.col else {
        panic!("a value column kept as presence");
    };
    let (members, values) = e.aligned.as_ref().expect("the copy kept beside its column");
    let copy = values.capacity() * std::mem::size_of_val(&values[0]) + members.capacity() * 8;
    assert_eq!(e.aligned_bytes, copy, "the aligned copy is not charged what it has allocated");
    let column = v.capacity() * std::mem::size_of_val(&v[0]);
    assert_eq!(e.bytes - e.aligned_bytes, column, "the column is not charged what it has allocated");
}

/// EVERY FORM A KEPT VALUE TAKES is charged by its size (ledger L-2778): the
/// slot is the same for a number, a string, a time, and a relationship's value
/// takes a column's slot; what each holds on the heap comes on top. A presence
/// column's is an id, and a commit's note what a note takes.
#[test]
fn each_form_a_column_keeps_is_charged_what_it_takes() {
    let time = |zone: Option<&str>| Value::DateTime {
        epoch_seconds: 0,
        nanos: 0,
        offset_seconds: 0,
        zone: zone.map(str::to_string),
    };
    let slot = std::mem::size_of::<(u64, Value)>();
    for (what, v, heap) in [
        ("an integer", Value::Int(7), 0),
        ("a float", Value::Float(0.5), 0),
        ("nothing", Value::Null, 0),
        ("a string", Value::Str("twelve bytes".into()), 12),
        ("a time", time(None), 0),
        ("a time of a named zone", time(Some("Europe/Oslo")), 11),
    ] {
        let values: Vec<(u64, Value)> = (0..50).map(|i| (i, v.clone())).collect();
        assert_eq!(crate::rel_prop_charge(&values), 50 * (slot + heap), "{what}, of a relationship");
        let (bytes, on_the_heap) = crate::prop_column_charge(&PropColumn::Values(std::sync::Arc::new(values)));
        assert_eq!((bytes, on_the_heap), (50 * (slot + heap), 50 * heap), "{what}, of a node");
    }
    let (bytes, heap) = crate::prop_column_charge(&PropColumn::Presence(std::sync::Arc::new((0..50).collect())));
    assert_eq!((bytes, heap), (50 * 8, 0), "a presence column");
    let note = crate::Note { id: 1, wrote: None, ts: 1 };
    assert_eq!(crate::notes_bytes(&[note]), std::mem::size_of::<crate::Note>(), "a commit's note");
}

/// A list's items are values of their own, each in a slot on the heap.
#[test]
fn a_list_in_a_column_is_charged_what_its_items_take() {
    let items: Vec<Value> = (0..100).map(Value::Int).collect();
    let take = std::mem::size_of_val(items.as_slice());
    assert_eq!(crate::value_heap_bytes(&Value::List(items.into())), take, "the list's items are not charged what they take");
}
