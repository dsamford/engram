#![allow(clippy::disallowed_methods)]
//! A walk's column is charged for what it still holds (ledger L-2647). With
//! the property-column cache off, the aggregate walk owns the columns it
//! gathers, and its fold's binds MOVE each value out of them: a value its
//! aggregate keeps is copied there, charged as it is kept, and the moved
//! value is let go at the next bind. The walk's charge for the column stood
//! whole until the walk was dropped, so a `collect` of a label's texts was
//! charged for the column and the list together, twice what it held, and
//! refused at a share it fitted. Now the walk's charge falls as its binds
//! let values go, by the measure the column was charged at — a value's heap,
//! never its slot — a mebibyte held back for what an aggregate keeps and has
//! not told yet.
//!
//! Only a fold that charges all it keeps of a row gives back: no group key,
//! and every aggregate a `count`, `sum`, `avg` or `collect`. A `min` or a
//! `max` keeps a value a group uncharged, and a group key's serialized copy
//! is charged by nothing: such a walk keeps its charge whole, as before.
//!
//! Each statement here: answered where it is held once, its meter's peak
//! within a few mebibytes of what it holds and never under what its list
//! holds, the statements' charge back where it stood when it ends, however
//! it ends.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{
    STATEMENT_POOL, STATEMENT_SHARE_FLOOR, last_statement_peak, statement_bytes, take_last_statement_peak,
};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const MIB: u64 = 1 << 20;
const TEXT: usize = 64 * 1024;

/// The ceiling, the pool and the statements' charge are the process's: the
/// tests here run one at a time.
static LOCK: Mutex<()> = Mutex::new(());

const SCANS: &str = "interp.columnar aggregate scans";
const CACHED: &str = "interp.columnar aggregate folded over cached columns";
const GAVE_BACK: &str = "interp.columnar aggregate's walk gave back what its fold let go";

/// A ceiling and a pool with a share floor of its size (0: none), put back as
/// it drops.
struct Governed(u64, u64, u64);

impl Governed {
    fn with_pool(pool: u64) -> Governed {
        Governed(
            MEMORY_MAX_MB.swap(4_000, Relaxed),
            STATEMENT_POOL.swap(pool, Relaxed),
            STATEMENT_SHARE_FLOOR.swap(if pool > 0 { pool } else { 64 * MIB }, Relaxed),
        )
    }
}

impl Drop for Governed {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.0, Relaxed);
        STATEMENT_POOL.store(self.1, Relaxed);
        STATEMENT_SHARE_FLOOR.store(self.2, Relaxed);
    }
}

/// `docs` Docs, each with a text `t` of `bytes`, and a second text `u` of as
/// many where `two`; the columnar scans on and the property-column cache
/// off, so that each walk owns the columns it gathers.
fn docs(realm: u32, docs: i64, bytes: usize, two: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(realm), Namespace(1));
    let _ungoverned = Governed::with_pool(0);
    let q = if two {
        format!("UNWIND range(1, {docs}) AS i CREATE (:Doc {{i: i, t: $t, u: $u}})")
    } else {
        format!("UNWIND range(1, {docs}) AS i CREATE (:Doc {{i: i, t: $t}})")
    };
    let mut p = BTreeMap::new();
    p.insert("t".to_string(), Value::Str("t".repeat(bytes)));
    p.insert("u".to_string(), Value::Str("u".repeat(bytes)));
    run_stmt(&g, &parse_any(&q).expect("parse"), p).expect("the Docs");
    g.set_columnar_scans(true);
    g.set_prop_column_budget(0);
    g
}

/// One run of `q` under a pool of `pool`: its rows or its error, its meter's
/// peak, and its trace counters; the statements' charge back where it stood
/// before it, however it ended.
struct Ran {
    rows: Result<Vec<Vec<Value>>, String>,
    peak: u64,
    counters: BTreeMap<String, u64>,
}

fn once(g: &Graph, q: &str, pool: u64) -> Ran {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let before = statement_bytes();
    let (rows, peak, t) = {
        let _governed = Governed::with_pool(pool);
        let _ = take_last_statement_peak();
        let (r, t) = engram_observe::with_trace(|| run_stmt(g, &stmt, BTreeMap::new()));
        (r.map(|r| r.rows).map_err(|e| format!("{e:?}")), last_statement_peak(), t)
    };
    assert_eq!(statement_bytes(), before, "`{q}` left its charge on the statements' meter: {rows:?}");
    Ran { rows, peak, counters: t.counters().clone() }
}

fn moved(r: &Ran, counter: &str) -> bool {
    r.counters.get(counter).copied().unwrap_or(0) > 0
}

/// The lengths of the lists in each row.
fn lists(rows: &[Vec<Value>]) -> Vec<usize> {
    rows.iter()
        .flat_map(|r| r.iter())
        .filter_map(|v| match v {
            Value::List(l) => Some(l.len()),
            _ => None,
        })
        .collect()
}

/// What a list of `n` texts of `bytes` holds, a value each.
fn list_of(n: u64, bytes: usize) -> u64 {
    n * (bytes as u64 + std::mem::size_of::<Value>() as u64)
}

/// What a walk's column of `n` texts of `bytes` holds, an entry each.
fn column_of(n: u64, bytes: usize) -> u64 {
    n * (bytes as u64 + std::mem::size_of::<(u64, Value)>() as u64)
}

/// What a statement may be charged past what it holds: the mebibyte a walk
/// holds back of what its binds let go and the quarter it gives back at a
/// time (1,310,720 B), a mebibyte the column read and one the kept list may
/// each be told late by (2,097,152 B), and the rest of four (786,432 B) for
/// the fold's group, its scope and the statement's other holdings.
const BESIDE: u64 = 4 * MIB;

/// What the walk holds back of what its binds let go, by its own measure,
/// and the quarter it may not yet have given: 1 MiB + 1 MiB / 4.
const HELD_BACK: u64 = MIB + MIB / 4;

/// The share a statement holding `holds` at most is run under: that and
/// [`BESIDE`].
fn share_for(holds: u64) -> u64 {
    holds + BESIDE
}

/// Answered on the batch walk's own fold under `share`, given back, its
/// peak never past the share — `holds` and [`BESIDE`] — and never under
/// `kept`, what its lists hold; the share under `doubled`, what a column
/// charged beside its list reaches, so that counting twice would have
/// refused it.
fn held_once(what: &str, r: &Ran, share: u64, kept: u64, doubled: u64) {
    assert!(doubled > share, "the fixture: {what}, counted twice, would fit its share");
    assert!(r.rows.is_ok(), "{what} was refused: {:?}", r.rows.as_ref().map(Vec::len));
    assert!(moved(r, SCANS) && !moved(r, CACHED), "the fixture: {what} was not the batch walk's own fold: {:?}", r.counters);
    assert!(moved(r, GAVE_BACK), "{what} did not give back what its fold let go: {:?}", r.counters);
    assert!(
        r.peak <= share,
        "{what} was charged {} MiB at its peak, past its share of {} MiB: the column it took its texts from was charged \
         beside them",
        r.peak / MIB,
        share / MIB
    );
    assert!(r.peak >= kept, "{what} was charged {} MiB at its peak, its lists holding {} MiB", r.peak / MIB, kept / MIB);
}

/// THE BATCH WALK'S COLLECTS OF TEXTS ARE ANSWERED WHERE THEY ARE HELD ONCE:
/// a thousand texts of 64 KiB collected whole, and 154 of them returned as a
/// list, each under a share of what it holds at most — the column's untaken
/// rest and the list, that is the column and the list's slots — and
/// [`BESIDE`]: each answered, never past it, never under its list.
#[test]
fn the_batch_walks_collects_of_texts_are_answered_where_they_are_held_once() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = docs(2_647, 1_000, TEXT, false);
    // 1,000 × 65,536 = 65,536,000 B of text, 62.5 MiB, its entries' and the
    // list's slots beside, and 4 MiB.
    let (column, list) = (column_of(1_000, TEXT), list_of(1_000, TEXT));
    let share = share_for(column + 1_000 * std::mem::size_of::<Value>() as u64);
    let whole = once(&g, "MATCH (d:Doc) RETURN collect(d.t) AS ts", share);
    held_once("a collect of 1,000 texts", &whole, share, list, column + list);
    assert_eq!(lists(whole.rows.as_ref().expect("answered")), vec![1_000]);
    // 154 × 65,536 = 10,092,544 B of text, 9.625 MiB, the slots beside, and
    // 4 MiB: about 13.6 MiB, where the column and the list together hold
    // 19.3 MiB.
    let few = docs(2_648, 154, TEXT, false);
    let (column, list) = (column_of(154, TEXT), list_of(154, TEXT));
    let share = share_for(column + 154 * std::mem::size_of::<Value>() as u64);
    let returned = once(&few, "MATCH (d:Doc) WHERE d.i >= 0 RETURN collect(d.t) AS ts", share);
    held_once("a collect of 154 texts returned", &returned, share, list, column + list);
    assert_eq!(lists(returned.rows.as_ref().expect("answered")), vec![154]);
}

/// A COLLECT'S PEAK IS ITS COLUMN READ'S, AND WHAT THE WALK HOLDS BACK: the
/// 154 texts read by a fold that keeps none of them, `count(d.t)`, and by
/// one that collects them, on the same road, cache off, under the same
/// share. The count's peak is the column read's own, before and without any
/// list; the collect's is no more than that, the mebibyte and the quarter
/// the walk holds back, and the list's slots. Both printed.
#[test]
fn a_collects_peak_is_its_column_reads_and_what_the_walk_holds_back() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let few = docs(2_654, 154, TEXT, false);
    let column = column_of(154, TEXT);
    let slots = 154 * std::mem::size_of::<Value>() as u64;
    let share = share_for(column + slots);
    let read = once(&few, "MATCH (d:Doc) WHERE d.i >= 0 RETURN count(d.t) AS n", share);
    let kept = once(&few, "MATCH (d:Doc) WHERE d.i >= 0 RETURN collect(d.t) AS ts", share);
    println!(
        "154 texts under {} B: the count's peak {} B, the collect's {} B, the walk's hold-back {} B and the list's slots {} B",
        share, read.peak, kept.peak, HELD_BACK, slots
    );
    assert_eq!(read.rows, Ok(vec![vec![Value::Int(154)]]), "the fixture: the count of 154 texts");
    assert!(kept.rows.is_ok(), "the collect of 154 texts was refused: {:?}", kept.rows.as_ref().map(Vec::len));
    for (r, what) in [(&read, "count"), (&kept, "collect")] {
        assert!(moved(r, SCANS) && !moved(r, CACHED), "the fixture: the {what} was not the batch walk's own fold: {:?}", r.counters);
    }
    // The column read by the same road in both.
    for counter in [
        "graph.a column read past its statement's share declined to its per-member read",
        "graph.column point-gather",
        "graph.column record-gather",
    ] {
        assert_eq!(
            read.counters.get(counter),
            kept.counters.get(counter),
            "the fixture: the count and the collect read their column by other roads (`{counter}`)"
        );
    }
    assert!(
        read.peak >= column,
        "the count's peak of {} B is under the column of {} B it read",
        read.peak,
        column
    );
    assert!(
        kept.peak <= read.peak + HELD_BACK + slots,
        "the collect's peak of {} B is past the column read's {} B by more than the walk holds back and the list's \
         slots, {} B: it was charged for the column and the list together",
        kept.peak,
        read.peak,
        HELD_BACK + slots
    );
}

/// A FOLD THAT KEEPS WHAT IT DOES NOT CHARGE KEEPS ITS WALK'S CHARGE WHOLE:
/// a `min` of the texts by a unique key, which keeps one text a group, and a
/// collect by a group key, whose serialized copy nothing charges: neither
/// gives back, and the meter stands at the column it read at least.
#[test]
fn a_fold_that_keeps_what_it_does_not_charge_keeps_its_walks_charge_whole() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = docs(2_652, 1_000, TEXT, false);
    let column = list_of(1_000, TEXT);
    for q in [
        "MATCH (d:Doc) RETURN d.i AS k, min(d.t) AS m",
        "MATCH (d:Doc) WHERE d.i >= 0 WITH d.i % 3 AS g, collect(d.t) AS ts RETURN g, size(ts) AS n",
    ] {
        let r = once(&g, q, 0);
        assert!(r.rows.is_ok(), "`{q}` with no pool: {:?}", r.rows.as_ref().map(Vec::len));
        assert!(moved(&r, SCANS), "the fixture: `{q}` was not the batch walk's own fold: {:?}", r.counters);
        assert!(!moved(&r, GAVE_BACK), "`{q}` gave back what its fold let go, keeping what it does not charge");
        assert!(r.peak >= column, "`{q}` was charged {} MiB at its peak, its column holding {} MiB", r.peak / MIB, column / MIB);
    }
}

/// A WALK WHOSE WHERE DROPS HALF GIVES BACK WHAT IT DROPPED: half the texts
/// collected, the other half bound and let go; under a share of the column
/// it read, the list's slots and [`BESIDE`], answered, never past it.
#[test]
fn a_walk_whose_where_drops_half_gives_back_what_it_dropped() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = docs(2_649, 1_000, TEXT, false);
    // 62.5 MiB of text read, the slots beside, and 4 MiB; together with the
    // half it keeps, 93.75 MiB of text.
    let (column, list) = (column_of(1_000, TEXT), list_of(500, TEXT));
    let share = share_for(column + 500 * std::mem::size_of::<Value>() as u64);
    let r = once(&g, "MATCH (d:Doc) WHERE d.i % 2 = 0 RETURN collect(d.t) AS ts", share);
    held_once("a collect of half of 1,000 texts", &r, share, list, column + list);
    assert_eq!(lists(r.rows.as_ref().expect("answered")), vec![500]);
}

/// SEVERAL COLUMNS GIVE BACK EACH WHAT IT LETS GO: two texts of 32 KiB a Doc,
/// each collected, under a share of the two columns, the two lists' slots
/// and [`BESIDE`]: answered, never past it. Under 64 MiB, 1.5 MiB past its
/// 62.5 MiB of text, it was refused: the walk's hold-back and quarter
/// (1,310,720 B) and one row of the two texts (65,536 B), 1,376,256 B of
/// that room, and the slots and the fold's own the rest.
#[test]
fn several_columns_give_back_each_what_it_lets_go() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = docs(2_650, 1_000, TEXT / 2, true);
    // 2 × 1,000 × 32,768 = 65,536,000 B of text, the slots beside, and 4 MiB.
    let (columns, lists_held) = (2 * column_of(1_000, TEXT / 2), 2 * list_of(1_000, TEXT / 2));
    let share = share_for(columns + 2_000 * std::mem::size_of::<Value>() as u64);
    let r = once(&g, "MATCH (d:Doc) RETURN collect(d.t) AS ts, collect(d.u) AS us", share);
    held_once("collects of two columns of 1,000 texts", &r, share, lists_held, columns + lists_held);
    assert_eq!(lists(r.rows.as_ref().expect("answered")), vec![1_000, 1_000]);
}

/// A WALK ENDED IN THE MIDDLE OF ITS FOLD LEAVES NOTHING CHARGED: its WHERE
/// turns to a text halfway, an error there, and a share it passes halfway,
/// a refusal there; each ends so, and the statements' charge is back where
/// it stood (as `once` holds of every run here).
#[test]
fn a_walk_ended_in_the_middle_of_its_fold_leaves_nothing_charged() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = docs(2_651, 1_000, TEXT, false);
    let error = once(
        &g,
        "MATCH (d:Doc) WHERE CASE WHEN d.i = 500 THEN 'no' ELSE true END RETURN collect(d.t) AS ts",
        0,
    );
    assert!(
        error.rows.as_ref().is_err_and(|e| e.contains("boolean")),
        "the fixture: a WHERE that turns to a text halfway did not end the walk there: {:?}",
        error.rows.as_ref().map(Vec::len)
    );
    let refused = once(&g, "MATCH (d:Doc) RETURN collect(d.t) AS ts", 40 * MIB);
    assert!(
        refused.rows.as_ref().is_err_and(|e| e.contains("StatementMemory")),
        "the fixture: a collect of 64 MiB was not refused under a share of 40 MiB: {:?}",
        refused.rows.as_ref().map(Vec::len)
    );
}
