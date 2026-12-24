//! A fold's two roads (ledger L-2626). Road I writes a fold of up to 256
//! nodes, each one its column holds or one past its last, where the column
//! lies, under the cache's lock in O(k), and patches the column's aligned
//! copy there, teaching it only the members its label's own membership holds.
//! Road II copies the column with the lock let go for any other fold of a
//! reader of the whole label; a seek, the ends of a hop or a walk over part of
//! a label declines it and reads by id, or gathers what it needs.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_store::Store;

use crate::charge_tests::{assert_charged_as_held, key, sums};
use crate::{FOLD_HOOK, FoldAt, Graph, PropColumn, run_query, run_stmt};

/// Every member's `i` and `p`, read whole: what keeps `p`'s column.
const LIST: &str = "MATCH (a:A) RETURN a.i AS i, a.p AS p";

/// The members `:A` holds at first.
const N: i64 = 2_400;

/// Members whose `p` the fixture holds, `i % 50 = 3`, changed.
const CHANGE: &str = "MATCH (a:A) WHERE a.i % 50 = 3 AND a.i % 7 <> 0 SET a.p = 'changed'";

/// Other members' `p` changed.
const CHANGE_AGAIN: &str = "MATCH (a:A) WHERE a.i % 50 = 4 AND a.i % 7 <> 0 SET a.p = 'changed again'";

const FOLDED: &str = "graph.property column folded its pending delta";
const IN_PLACE: &str = "graph.property column fold written where the column lies";
const DECLINED: &str = "graph.property column fold declined: its reader may not copy the column";
const ALIGNED: &str = "graph.property column aligned";
const SERVED_ALIGNED: &str = "graph.property column served aligned";
const COPIED_HELD: &str = "graph.property column fold copied its column: a statement held it";
const COPIED_TOO_MANY: &str = "graph.property column fold copied its column: more nodes than road I writes";
const COPIED_REMOVED: &str = "graph.property column fold copied its column: a node lost its value";
const COPIED_INSERTED: &str = "graph.property column fold copied its column: a node fell below its last";
const COPIED_NO_ROOM: &str = "graph.property column fold copied its column: its room was full";
const STALE_HELD: &str = "graph.property column aligned copy let go of by a fold: a statement held it";
const STALE_NO_ROOM: &str = "graph.property column aligned copy let go of by a fold: its room was full";

/// `N` `:A`, `i` from 0 and `p` a short text on each but every seventh,
/// their writes noted on the cached columns for a fold; `p`'s column kept by
/// a read of the label, and a copy of it aligned to the label's members kept
/// beside it.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_restamp(true);
    run(
        &g,
        "UNWIND range(0, 2399) AS i \
         CREATE (:A {i: i, p: CASE WHEN i % 7 = 0 THEN null ELSE 'v' + toString(i) END})",
    );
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
fn commit_with(g: &Graph, q: &str, params: BTreeMap<String, Value>) {
    g.begin_txn().expect("begin");
    run_stmt(g, &engram_cypher::parse_any(q).expect("parse"), params).unwrap_or_else(|e| panic!("{q}: {e:?}"));
    g.commit_txn().expect("commit");
}

fn commit(g: &Graph, q: &str) {
    commit_with(g, q, BTreeMap::new());
}

fn members(g: &Graph) -> Vec<u64> {
    g.members_all(&["A".to_string()]).expect("members").iter().collect()
}

/// The column of `p` over `:A` as the cache holds it.
fn column(g: &Graph) -> Arc<Vec<(u64, Value)>> {
    match g.prop_column("A", "p", false) {
        Some(PropColumn::Values(col)) => col,
        _ => panic!("p's column is not held"),
    }
}

/// The `p` of member `i` in `rows` of `LIST`.
fn p_of(rows: &[Vec<Value>], i: i64) -> Option<Value> {
    rows.iter().find(|r| r.first() == Some(&Value::Int(i))).and_then(|r| r.get(1).cloned())
}

/// How many rows of `LIST` hold `text`.
fn holding(rows: &[Vec<Value>], text: &str) -> usize {
    rows.iter().filter(|r| r.get(1) == Some(&Value::Str(text.into()))).count()
}

fn n(t: &engram_observe::Trace, k: &str) -> u64 {
    t.counters().get(k).copied().unwrap_or(0)
}

/// The road II copies a trace counted, for any why.
fn copies(t: &BTreeMap<String, u64>) -> u64 {
    [COPIED_HELD, COPIED_TOO_MANY, COPIED_REMOVED, COPIED_INSERTED, COPIED_NO_ROOM]
        .iter()
        .map(|k| t.get(*k).copied().unwrap_or(0))
        .sum()
}

/// Run `then` at every road II copy on this thread, with whether the column
/// was held and whether the cache's lock was free there.
fn at_each_copy(then: impl FnMut(&Graph, bool, bool) + 'static) {
    let mut then = then;
    FOLD_HOOK.with(|h| {
        *h.borrow_mut() = Some(Box::new(move |g: &Graph, at: FoldAt| {
            if let FoldAt::Merging { held } = at {
                let free = g.prop_columns.try_lock().is_ok();
                then(g, held, free);
            }
        }));
    });
}

fn no_hook() {
    FOLD_HOOK.with(|h| *h.borrow_mut() = None);
}

/// A FOLD OF NODES THE COLUMN HOLDS IS WRITTEN WHERE THE COLUMN LIES. A
/// commit changes the `p` of some forty members; the next read folds them in
/// place: the column's buffer is where it was, no copy is made, the values
/// read are the ones committed, and the charge is what the column holds.
/// What the fold replaced is freed by its correction, which takes the lock
/// only once it is let go (`work_outside_the_columns_lock`).
#[test]
fn a_fold_of_nodes_the_column_holds_is_written_where_it_lies() {
    let g = graph();
    let at = column(&g).as_ptr();
    commit(&g, CHANGE);
    let (rows, t) = engram_observe::with_trace(|| run(&g, LIST));
    let changed = (0..N).filter(|i| i % 50 == 3 && i % 7 != 0).count();
    assert_eq!(holding(&rows, "changed"), changed, "the values folded");
    assert_eq!((n(&t, IN_PLACE), copies(t.counters())), (1, 0), "{:#?}", t.counters());
    assert_eq!(column(&g).as_ptr(), at, "the fold moved the column");
    assert_charged_as_held(&g, key(&g, "p"), "a fold written in place");
}

/// WITH ONLY ITS ALIGNED COPY HELD, A COLUMN IS STILL WRITTEN IN PLACE, AND
/// THE COPY LET GO OF. A statement holds the column's aligned copy across a
/// commit: the fold writes the column where it lies and lets the entry's
/// handle on the copy go, counted, rather than copy it under the lock. The
/// statement's copy is as it was; the next read aligns the column afresh.
#[test]
fn with_only_its_aligned_copy_held_a_column_is_written_in_place_and_the_copy_let_go() {
    let g = graph();
    let ids = members(&g);
    let held = g.prop_column_aligned("A", "p", &ids).expect("the copy");
    let was = (*held).clone();
    let at = column(&g).as_ptr();
    commit(&g, CHANGE);
    let (_, t) = engram_observe::with_trace(|| g.prop_column("A", "p", false));
    assert_eq!((n(&t, IN_PLACE), copies(t.counters()), n(&t, STALE_HELD)), (1, 0, 1), "{:#?}", t.counters());
    assert_eq!(column(&g).as_ptr(), at, "the fold moved the column");
    assert_eq!(*held, was, "the fold changed the copy a statement held");
    drop(held);
    let (now, t) = engram_observe::with_trace(|| g.prop_column_aligned("A", "p", &ids).expect("the copy"));
    assert_eq!(n(&t, ALIGNED), 1, "the copy let go of was not aligned afresh: {:#?}", t.counters());
    assert_eq!(*now, crate::vectorized::align(&ids, &column(&g)), "the copy after the fold");
    assert_charged_as_held(&g, key(&g, "p"), "a copy let go of");
}

/// A NODE THAT JOINS IS WRITTEN PAST THE COLUMN'S LAST AND TAUGHT TO THE
/// COPY. A node made with the label and no `p` is taught to the aligned copy
/// with Null; one made with `p` is written past the column's last and taught
/// with its value. Each fold is written in place, and each next read is served
/// the copy for the members now, never aligned afresh.
#[test]
fn a_node_that_joins_is_written_past_the_columns_last_and_taught_to_the_copy() {
    let g = graph();
    for (round, q) in ["CREATE (:A {i: 5000})", "CREATE (:A {i: 5001, p: 'joined'})"].into_iter().enumerate() {
        commit(&g, q);
        let after = members(&g);
        let (now, t) = engram_observe::with_trace(|| g.prop_column_aligned("A", "p", &after).expect("the copy"));
        assert_eq!(
            *now,
            crate::vectorized::align(&after, &column(&g)),
            "round {round}: the copy for the members now is not the column aligned afresh"
        );
        assert_eq!(
            (n(&t, IN_PLACE), n(&t, ALIGNED), n(&t, SERVED_ALIGNED)),
            (1, 0, 1),
            "round {round}: {:#?}",
            t.counters()
        );
    }
    let col = column(&g);
    assert_eq!(col.last().map(|(_, v)| v.clone()), Some(Value::Str("joined".into())), "past the column's last");
    drop(col);
    assert_charged_as_held(&g, key(&g, "p"), "nodes that joined");
}

/// WITHOUT ROOM THE COPY IS LET GO OF, AND THE NEXT READ ALIGNS IT. The
/// aligned copy's lists are left with no room past their length; a node
/// joins: the fold writes the column in place and lets the copy go, counted,
/// and the next read aligns the column afresh and answers right.
#[test]
fn without_room_the_copy_is_let_go_of_and_the_next_read_aligns_it() {
    let g = graph();
    let p = key(&g, "p");
    {
        let mut cache = g.columns_lock();
        let e = cache.entries.get_mut(&p).expect("p's column");
        let (m, v) = e.aligned.as_mut().expect("the copy");
        Arc::get_mut(m).expect("only the cache holds the copy").shrink_to_fit();
        Arc::get_mut(v).expect("only the cache holds the copy").shrink_to_fit();
    }
    commit(&g, "CREATE (:A {i: 5000, p: 'joined'})");
    let (_, t) = engram_observe::with_trace(|| g.prop_column("A", "p", false));
    assert_eq!((n(&t, IN_PLACE), n(&t, STALE_NO_ROOM)), (1, 1), "{:#?}", t.counters());
    let after = members(&g);
    let (now, t) = engram_observe::with_trace(|| g.prop_column_aligned("A", "p", &after).expect("the copy"));
    assert_eq!(n(&t, ALIGNED), 1, "the copy let go of was not aligned afresh: {:#?}", t.counters());
    assert_eq!(*now, crate::vectorized::align(&after, &column(&g)), "the copy after the fold");
    assert_charged_as_held(&g, p, "a copy with no room");
}

/// A FULL COLUMN IS COPIED, WITH THE LOCK LET GO, AND THE COPY GIVEN ITS
/// ROOM. `p`'s column is left with no room past its length; a node joins with
/// `i` and `p`: the fold of `p` copies the column with the cache's lock free,
/// counted for want of room, and the copy put in has its room. `i`'s column,
/// which `LIST` reads too, has its room, and its fold is written in place.
#[test]
fn a_full_column_is_copied_with_the_lock_let_go_and_given_its_room() {
    let g = graph();
    let p = key(&g, "p");
    {
        let mut cache = g.columns_lock();
        let e = cache.entries.get_mut(&p).expect("p's column");
        let before = crate::column_slot_bytes(&e.col);
        if let PropColumn::Values(v) = &mut e.col {
            Arc::get_mut(v).expect("no statement holds the column").shrink_to_fit();
        }
        let gone = before - crate::column_slot_bytes(&e.col);
        e.bytes -= gone;
        cache.bytes -= gone;
    }
    commit(&g, "CREATE (:A {i: 5000, p: 'joined'})");
    let seen: Arc<Mutex<Vec<(bool, bool)>>> = Arc::default();
    let into = Arc::clone(&seen);
    at_each_copy(move |_, held, free| into.lock().unwrap_or_else(|e| e.into_inner()).push((held, free)));
    let (rows, t) = engram_observe::with_trace(|| run(&g, LIST));
    no_hook();
    assert_eq!(p_of(&rows, 5000), Some(Value::Str("joined".into())), "the node that joined");
    // `i`'s fold in place, `p`'s copied.
    assert_eq!((n(&t, IN_PLACE), n(&t, COPIED_NO_ROOM)), (1, 1), "{:#?}", t.counters());
    assert_eq!(
        *seen.lock().unwrap_or_else(|e| e.into_inner()),
        vec![(false, true)],
        "the copy: (held, the cache's lock free while it was made)"
    );
    let col = column(&g);
    assert!(col.capacity() - col.len() >= crate::column_room(col.len()), "the copy was not given its room");
    drop(col);
    assert_charged_as_held(&g, p, "a full column copied");
}

/// MORE THAN 256 NODES ARE COPIED; 256 ARE WRITTEN IN PLACE.
#[test]
fn more_than_256_nodes_are_copied_and_256_written_in_place() {
    let g = graph();
    // 257 members of `i < 300` hold `p`.
    commit(&g, "MATCH (a:A) WHERE a.i < 300 AND a.i % 7 <> 0 SET a.p = 'many'");
    let (rows, t) = engram_observe::with_trace(|| run(&g, LIST));
    assert_eq!(holding(&rows, "many"), 257, "the values folded");
    assert_eq!(
        (n(&t, IN_PLACE), n(&t, COPIED_TOO_MANY)),
        (0, 1),
        "257 nodes were written in place: {:#?}",
        t.counters()
    );
    // 256 members of `1000 <= i < 1299` hold `p`.
    commit(&g, "MATCH (a:A) WHERE a.i >= 1000 AND a.i < 1299 AND a.i % 7 <> 0 SET a.p = 'fewer'");
    let (rows, t) = engram_observe::with_trace(|| run(&g, LIST));
    assert_eq!(holding(&rows, "fewer"), 256, "the values folded");
    assert_eq!((n(&t, IN_PLACE), copies(t.counters())), (1, 0), "256 nodes were copied: {:#?}", t.counters());
    assert_charged_as_held(&g, key(&g, "p"), "folds of 257 and 256");
}

/// AN INSERTION AND A REMOVAL ARE COPIED, EACH COUNTED BY ITS WHY. Member 7
/// held no `p` and is given one, below the column's last; member 8's `p` is
/// removed. Each fold copies the column, and the answers are the ones
/// committed.
#[test]
fn an_insertion_and_a_removal_are_copied() {
    let g = graph();
    commit(&g, "MATCH (a:A) WHERE a.i = 7 SET a.p = 'inserted'");
    let (rows, t) = engram_observe::with_trace(|| run(&g, LIST));
    assert_eq!(p_of(&rows, 7), Some(Value::Str("inserted".into())), "an inserted value");
    assert_eq!((n(&t, IN_PLACE), n(&t, COPIED_INSERTED)), (0, 1), "{:#?}", t.counters());
    commit(&g, "MATCH (a:A) WHERE a.i = 8 REMOVE a.p");
    let (rows, t) = engram_observe::with_trace(|| run(&g, LIST));
    assert_eq!(p_of(&rows, 8), Some(Value::Null), "a removed value was served");
    assert_eq!((n(&t, IN_PLACE), n(&t, COPIED_REMOVED)), (0, 1), "{:#?}", t.counters());
    assert_charged_as_held(&g, key(&g, "p"), "an insertion and a removal");
}

/// A 100 KB TEXT IS WRITTEN IN PLACE: road I's bound is the count, and a
/// value moves under the lock whatever its heap.
#[test]
fn a_100_kb_text_is_written_in_place() {
    let g = graph();
    let wide = "x".repeat(100_000);
    commit_with(
        &g,
        "MATCH (a:A) WHERE a.i = 9 SET a.p = $p",
        BTreeMap::from([("p".to_string(), Value::Str(wide.clone()))]),
    );
    let (rows, t) = engram_observe::with_trace(|| run(&g, LIST));
    assert_eq!(p_of(&rows, 9), Some(Value::Str(wide)), "the wide text");
    assert_eq!((n(&t, IN_PLACE), copies(t.counters())), (1, 0), "{:#?}", t.counters());
    assert_charged_as_held(&g, key(&g, "p"), "a wide text written in place");
}

/// A COPY A HELD FOLD TOOK OUT IS LET GO OF BY A FOLD WRITTEN IN PLACE
/// MEANWHILE. The aligned copy is out of its entry, its bytes still counted
/// there, as a held fold leaves it while it patches; a fold written in place
/// lands: the entry charges no copy, and the cache's sum is its columns'
/// charges.
#[test]
fn a_fold_written_in_place_lets_go_of_a_copy_a_held_fold_took_out() {
    let g = graph();
    let p = key(&g, "p");
    let taken = {
        let mut cache = g.columns_lock();
        let e = cache.entries.get_mut(&p).expect("p's column");
        assert!(e.aligned_bytes > 0, "the fixture: no aligned copy");
        e.aligned.take()
    };
    commit(&g, CHANGE);
    let (_, t) = engram_observe::with_trace(|| g.prop_column("A", "p", false));
    assert_eq!(n(&t, IN_PLACE), 1, "{:#?}", t.counters());
    drop(taken);
    let charged = g.columns_lock().entries.get(&p).map(|e| e.aligned_bytes);
    assert_eq!(charged, Some(0), "the copy taken out is still charged");
    let (sum, each) = sums(&g);
    assert_eq!(sum, each, "the cache's sum is not its columns' charges");
    assert_charged_as_held(&g, p, "a copy a held fold took out");
}

/// NOTES A COMMIT ADDS WHILE A COPY IS MADE STAY PENDING FOR THE NEXT FOLD.
/// A statement holds the column; a read's fold copies it, and while the copy
/// is made a commit changes other members. The copy lands with what it read,
/// the commit's notes still pending, and the read's next fold takes them: it
/// is served both commits' values.
#[test]
fn notes_a_commit_adds_while_a_copy_is_made_stay_pending_for_the_next_fold() {
    let g = graph();
    let held = column(&g);
    commit(&g, CHANGE);
    let mut once = true;
    at_each_copy(move |g, _, _| {
        if std::mem::take(&mut once) {
            std::thread::scope(|s| {
                s.spawn(|| commit(g, CHANGE_AGAIN));
            });
        }
    });
    let (_, t) = engram_observe::with_trace(|| g.prop_column("A", "p", false));
    no_hook();
    drop(held);
    assert_eq!(n(&t, FOLDED), 2, "the second fold did not take the notes: {:#?}", t.counters());
    let rows = run(&g, LIST);
    assert_eq!(
        holding(&rows, "changed again"),
        (0..N).filter(|i| i % 50 == 4 && i % 7 != 0).count(),
        "the commit landed during the copy was lost"
    );
    assert_eq!(holding(&rows, "changed"), (0..N).filter(|i| i % 50 == 3 && i % 7 != 0).count());
}

/// THIRTY SEEKS BESIDE A HELD COLUMN COPY NOTHING. A statement holds the
/// column and a commit changes some forty members; thirty seeks at once, each
/// by its key, find the column held: road I is closed to them, and none of
/// them may copy it. Each declines, counted, reads its row by id, and answers
/// the value committed.
#[test]
fn thirty_seeks_beside_a_held_column_copy_nothing() {
    let g = graph();
    run_stmt(&g, &engram_cypher::parse_any("CREATE INDEX a_i FOR (a:A) ON (a.i)").expect("parse"), BTreeMap::new())
        .expect("the index");
    run(&g, LIST);
    let held = column(&g);
    commit(&g, CHANGE);
    std::thread::scope(|s| {
        let seeks: Vec<_> = (0..30)
            .map(|_| {
                s.spawn(|| {
                    let (rows, t) =
                        engram_observe::with_trace(|| run(&g, "MATCH (a:A) WHERE a.i = 53 RETURN a.p AS p"));
                    (rows, t.counters().clone())
                })
            })
            .collect();
        let seeks: Vec<_> = seeks.into_iter().map(|s| s.join().expect("a seek")).collect();
        // Every seek's copies before any seek's decline: one served what
        // another copied has nothing to decline.
        for (_, t) in &seeks {
            assert_eq!(copies(t), 0, "a seek copied the column: {t:#?}");
        }
        for (rows, t) in seeks {
            assert_eq!(rows, vec![vec![Value::Str("changed".into())]], "a seek's answer");
            assert!(t.get(DECLINED).copied().unwrap_or(0) >= 1, "the seek did not decline the fold: {t:#?}");
        }
    });
    drop(held);
}

/// A NODE IS TAUGHT TO THE ALIGNED COPY ONLY WHERE ITS LABEL HOLDS IT. `:A`
/// and `:B` share `p`. A writer makes nodes of `:B`, which no column of `:A`
/// notes (ledger L-2330); a node that joins `:A` and passes to `:B` before
/// the next read, which `:A`'s column notes and its label no longer holds;
/// and a node that joins `:A` and stays. Each read of `:A`'s aligned copy
/// folds in place, teaches it the node that stays alone, and is served the
/// copy, never aligned afresh.
#[test]
fn only_the_labels_own_members_are_taught_to_its_aligned_copy() {
    let g = graph();
    // In a transaction, as the server runs a write: one outside a transaction
    // moves the graph's vintage past every cached column with no commit's
    // step to carry them, and `:A`'s `p`, with no change log, is judged by
    // that vintage, so its next serve would retire it.
    commit(&g, "UNWIND range(0, 99) AS i CREATE (:B {i: 10000 + i, p: 'b' + toString(i)})");
    for round in 0..3 {
        commit(&g, &format!("CREATE (:B {{i: {}, p: 'of b'}})", 20_000 + round));
        commit(&g, &format!("CREATE (:A {{i: {}, p: 'joins'}})", 30_000 + round));
        commit(&g, &format!("MATCH (n:A) WHERE n.i = {} REMOVE n:A SET n:B", 30_000 + round));
        commit(&g, &format!("CREATE (:A {{i: {}, p: 'stays'}})", 40_000 + round));
        let now = members(&g);
        let (copy, t) = engram_observe::with_trace(|| g.prop_column_aligned("A", "p", &now).expect("the copy"));
        assert_eq!(
            n(&t, ALIGNED),
            0,
            "round {round}: the copy was aligned afresh: a node its label does not hold was taught to it: {:#?}",
            t.counters()
        );
        assert_eq!((n(&t, IN_PLACE), n(&t, SERVED_ALIGNED)), (1, 1), "round {round}: {:#?}", t.counters());
        assert_eq!(*copy, crate::vectorized::align(&now, &column(&g)), "round {round}: the copy served");
    }
}

/// ROAD I'S HOLD OF THE LOCK, MEASURED: 256 values, half replaced and half
/// appended, written where a column of 1.23 million entries and its aligned
/// copy lie, as road I makes the plan, the write and the patch under the
/// cache's lock; the median and the longest of 1,000 rounds. The line is a
/// millisecond: past it, `IN_PLACE_MAX` comes down until the longest is under
/// it.
#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
#[allow(clippy::disallowed_methods)]
fn road_ones_hold_of_the_lock_is_under_a_millisecond() {
    const LEN: u64 = 1_230_000;
    let text = |i: u64| Value::Str(format!("value {i}"));
    let room = crate::column_room(LEN as usize);
    let mut entries = Vec::with_capacity(LEN as usize + room);
    let mut ids = Vec::with_capacity(LEN as usize + room);
    let mut values = Vec::with_capacity(LEN as usize + room);
    for i in 0..LEN {
        entries.push((i * 2, text(i)));
        ids.push(i * 2);
        values.push(text(i));
    }
    let mut col = PropColumn::Values(Arc::new(entries));
    let mut copy: crate::AlignedColumn = (Arc::new(ids), Arc::new(values));
    let mut times = Vec::with_capacity(1_000);
    for round in 0..1_000u64 {
        let noted: Vec<u64> = (0..128).map(|k| k * (LEN / 128) * 2).chain((0..128).map(|k| (LEN + k) * 2)).collect();
        let got: Vec<(u64, Value)> = noted.iter().map(|id| (*id, text(round))).collect();
        let heaps: Vec<usize> = got.iter().map(|(_, v)| crate::value_heap_bytes(v)).collect();
        let fresh = got.clone();
        let joined = noted[128..].to_vec();
        let known =
            crate::FoldRead { ids: &noted, heaps: &heaps, gained: heaps.iter().sum(), joined: Some(&joined) };
        let got: crate::Got = Ok(got);
        let (mut replaced, mut replaced_aligned, mut unused) = (Vec::new(), Vec::new(), Vec::new());
        let t = std::time::Instant::now();
        let slots = crate::plan_in_place(&col, &noted, &got).expect("road I");
        crate::write_in_place(&mut col, got, &slots, &mut replaced);
        crate::copy_takes(&mut copy, &known).expect("road I patches the copy");
        crate::patch_in_place(&mut copy, &known, fresh, &mut replaced_aligned, &mut unused);
        times.push(t.elapsed());
        assert_eq!((replaced.len(), replaced_aligned.len()), (128, 128), "round {round}");
        if let PropColumn::Values(v) = &mut col {
            Arc::get_mut(v).expect("only this holds the column").truncate(LEN as usize);
        }
        Arc::get_mut(&mut copy.0).expect("only this holds the copy").truncate(LEN as usize);
        Arc::get_mut(&mut copy.1).expect("only this holds the copy").truncate(LEN as usize);
    }
    times.sort();
    let (median, longest) = (times[times.len() / 2], times[times.len() - 1]);
    engram_observe::log_line!("road I under the lock, 256 values into 1.23M: median {median:?}, longest {longest:?}");
    assert!(longest < std::time::Duration::from_millis(1), "road I held the lock {longest:?}, past a millisecond");
}
