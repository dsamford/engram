#![allow(clippy::disallowed_methods)]
//! A top-k over a label of wide texts holds the rows it keeps, not the
//! label's texts (ledger L-2404).
//!
//! A statement that keeps twenty rows of a label, ordered, with tests over
//! its text properties among its conjuncts, read the predicate's columns over
//! every member before judging one: on a loaded server it was refused by its share
//! of the statement pool holding 1,348 MB, 856 MB of it three text columns.
//! Its lanes, the projection scan and then the stage, now hand such a top-k
//! to the general path when the columns are too wide to read whole, judged
//! from a first window, or when a walk judged narrow passes the share, which
//! no later lane of the statement walks again. The general path cuts the
//! seed's filter down to its conjuncts over narrow columns, the rest left to
//! the WHERE, and drives what they keep a member at a time where its columns
//! are too wide to hold, as a plain LIMIT's seed is driven (ledger L-2126),
//! its parallel windows sized by what they buffer. The top-k's own rows are
//! on the statement's meter. A population read whole only to keep its
//! columns gives up at the share and reads the population.
//!
//! The pool, its share floor and the ceiling are the process's: every
//! statement here runs under one lock, so each meter's share is its own.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{
    READS_GIVEN_UP, STATEMENT_BOUND_REFUSALS, STATEMENT_POOL, STATEMENT_SHARE_FLOOR, last_statement_peak,
};
use engram_graph::{Graph, QueryResult, RunError, WALK_NOTE_AGE_MS, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

#[path = "support/morsel_exec.rs"]
mod morsel_exec;

use morsel_exec::TestExec;

const MIB: u64 = 1024 * 1024;

static PROCESS: Mutex<()> = Mutex::new(());

/// A governed ceiling with a statement pool and share floor, put back when
/// dropped.
struct Pool {
    _held: std::sync::MutexGuard<'static, ()>,
    was: (u64, u64, u64),
}

impl Pool {
    /// A pool of `pool` bytes (0 bounds nothing) and a share floor of the same.
    fn of(pool: u64) -> Pool {
        let held = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
        let was = (
            MEMORY_MAX_MB.swap(1000, Relaxed),
            STATEMENT_POOL.swap(pool, Relaxed),
            STATEMENT_SHARE_FLOOR.swap(if pool == 0 { 64 * MIB } else { pool }, Relaxed),
        );
        Pool { _held: held, was }
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.was.0, Relaxed);
        STATEMENT_POOL.store(self.was.1, Relaxed);
        STATEMENT_SHARE_FLOOR.store(self.was.2, Relaxed);
    }
}

fn run_with(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> Result<QueryResult, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params)
}

fn run(g: &Graph, src: &str) -> Result<QueryResult, RunError> {
    run_with(g, src, BTreeMap::new())
}

/// The share every bounded run here is given.
const SHARE: u64 = 8 * MIB;

/// `n` runs of label `Run`, with no pool: `id` is `i`; `state` is `a`, `b`
/// or `c` as `i % 3` is 1, 2 or 0; `k` is `key(i)`; `t1` is `t1(i)` bytes of
/// `x` and then `i`; `t2` is `i` and then `w2` bytes of `y`; `t3` is short.
fn runs(g: &Graph, n: i64, key: &str, t1: &str, w2: usize) {
    let _ungoverned = Pool::of(0);
    let mut params = BTreeMap::new();
    params.insert("n".to_string(), Value::Int(n));
    params.insert("w2".to_string(), Value::Str("y".repeat(w2)));
    params.insert("big".to_string(), Value::Str("x".repeat(64 << 10)));
    params.insert("mid".to_string(), Value::Str("x".repeat(32 << 10)));
    params.insert("small".to_string(), Value::Str("x".repeat(100)));
    let src = format!(
        "UNWIND range(1, $n) AS i CREATE (:Run {{id: i, state: CASE i % 3 WHEN 1 THEN 'a' WHEN 2 THEN 'b' ELSE 'c' \
         END, k: {key}, t1: {t1} + toString(i), t2: toString(i) + $w2, t3: 'z' + toString(i)}})"
    );
    run_with(g, &src, params).expect("the fixture's runs");
}

/// A run's state, as [`runs`] gives it.
fn state(i: i64) -> &'static str {
    match i % 3 {
        1 => "a",
        2 => "b",
        _ => "c",
    }
}

/// What a counter of `trace` reads.
fn count(trace: &engram_observe::Trace, counter: &str) -> u64 {
    trace.counters().get(counter).copied().unwrap_or(0)
}

/// Its answer and its meter's peak, under a pool of `pool` (0 bounds
/// nothing), traced.
fn bounded(g: &Graph, src: &str, pool: u64) -> (Result<QueryResult, RunError>, u64, engram_observe::Trace) {
    let _pool = Pool::of(pool);
    let (r, trace) = engram_observe::with_trace(|| run(g, src));
    (r, last_statement_peak(), trace)
}

const TOP_K: &str = "MATCH (r:Run) WHERE r.state IN ['a', 'b'] AND NOT r.t1 CONTAINS 'zz' AND r.k < 5 RETURN r.id AS \
                     id, r.t3 AS t3, size(r.t2) AS w ORDER BY r.k DESC, r.id ASC LIMIT 20";
const TOP_K_SKIP: &str = "MATCH (r:Run) WHERE r.state IN ['a', 'b'] AND NOT r.t1 CONTAINS 'zz' AND r.k < 5 RETURN \
                          r.id AS id, r.t3 AS t3, size(r.t2) AS w ORDER BY r.k DESC, r.id ASC SKIP 7 LIMIT 20";

/// What [`TOP_K`] answers over `n` runs keyed `i % 7`, past `skip`.
fn top_k_rows(n: i64, skip: usize) -> Vec<Vec<Value>> {
    let mut kept: Vec<i64> = (1..=n).filter(|i| state(*i) != "c" && i % 7 < 5).collect();
    kept.sort_by_key(|i| (std::cmp::Reverse(i % 7), *i));
    kept.into_iter()
        .skip(skip)
        .take(20)
        .map(|i| vec![Value::Int(i), Value::Str(format!("z{i}")), Value::Int(i.to_string().len() as i64 + 1024)])
        .collect()
}

/// A TOP-K OVER A LABEL WHOSE TEXT COLUMNS ARE TOO WIDE FOR ITS SHARE
/// ANSWERS UNDER IT. Six hundred runs with a text of 32 KiB each, about 20
/// MB, none kept by the property-column cache, under a share of 8 MiB: the
/// projection scan and the stage hand the top-k on, the filter is cut to its
/// narrow conjuncts, and what they keep is driven a member at a time, its
/// meter's peak under the share. The answer is the one computed here, and the
/// one answered with no share, on one thread and on an executor four wide,
/// whose windows start at a start a worker, with and without SKIP. Without
/// the remedy the top-k is refused by its share; with the windows sized by
/// their rows' count, on the executor, its first window of 256 texts was.
#[test]
fn a_top_k_over_texts_too_wide_for_its_share_answers_under_it() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_budget(0);
    g.set_parallel_min_rows(64);
    runs(&g, 600, "i % 7", "$mid", 1024);
    for (src, skip) in [(TOP_K, 0), (TOP_K_SKIP, 7)] {
        let want = top_k_rows(600, skip);
        let (unbounded, _, _) = bounded(&g, src, 0);
        assert_eq!(unbounded.expect("the top-k with no share").rows, want, "the column road: {src}");
        for width in [0, 4] {
            g.set_exec((width > 0).then(|| Arc::new(TestExec(width)) as Arc<dyn engram_graph::ScopedExec>));
            let (answered, peak, trace) = bounded(&g, src, SHARE);
            let answered = answered.unwrap_or_else(|e| {
                panic!("a top-k of twenty over 20 MB of text was refused under a share of 8 MiB (width {width}): {e}")
            });
            assert_eq!(answered.rows, want, "the top-k under its share answered other rows (width {width}): {src}");
            for counter in [
                "interp.columnar projection declined a top-k: its predicate's columns are too wide to read whole",
                "interp.columnar stage declined a top-k: its columns are too wide to read whole",
                "interp.seed column filter cut to its narrow conjuncts: its columns are too wide to read whole",
                "interp.seed of a top-k driven a member at a time: its starts' columns are too wide to hold",
            ] {
                assert!(count(&trace, counter) > 0, "no `{counter}` (width {width}): {src}");
            }
            if width > 0 {
                assert!(
                    count(&trace, "interp.seed drive of starts too wide to hold sized its windows by what they buffered") > 0,
                    "the premise: the member drive was not split (width {width}): {src}"
                );
            }
            assert!(
                peak < SHARE,
                "the top-k held {} MiB by its meter under a share of 8 MiB (width {width}): it held its texts whole",
                peak / MIB
            );
        }
        g.set_exec(None);
    }
}

/// A TOP-K WHOSE PREDICATE'S COLUMNS ARE CURRENT STAYS ON THE COLUMN ROAD.
/// The same label, its columns kept by a first run: the top-k is judged
/// column-at-a-time in its lane, handed nowhere, and answers as before.
#[test]
fn a_top_k_whose_columns_are_current_stays_on_the_column_road() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_budget(1 << 30);
    runs(&g, 600, "i % 7", "$mid", 1024);
    let (first, _, _) = bounded(&g, TOP_K, 0);
    assert_eq!(first.expect("the first run, which keeps the columns").rows, top_k_rows(600, 0));
    let (warm, _, trace) = bounded(&g, TOP_K, 0);
    assert_eq!(warm.expect("the warm run").rows, top_k_rows(600, 0));
    assert!(count(&trace, "interp.columnar projection predicate evaluated column-at-a-time") > 0, "not column-at-a-time");
    for counter in [
        "interp.columnar projection declined a top-k: its predicate's columns are too wide to read whole",
        "interp.columnar projection's walk judged narrow passed its share: the top-k was declined",
        "interp.seed column filter cut to its narrow conjuncts: its columns are too wide to read whole",
    ] {
        assert_eq!(count(&trace, counter), 0, "the warm top-k left the column road: `{counter}`");
    }
}

/// TIES AT THE LIMIT KEEP ID ORDER ON THE MEMBER DRIVE. Six thousand runs,
/// a text of 4 KiB each, keyed by `i` up to 14 and 15 from there: the 15th
/// to 20th rows are ties, broken by arrival. Driven a member at a time on an
/// executor four wide under a share of 8 MiB, the rows are those the column
/// road and an unsplit serial run answer: ids 1 to 20.
#[test]
fn ties_at_a_top_ks_limit_keep_id_order_on_the_member_drive() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_budget(0);
    g.set_parallel_min_rows(64);
    let mut params = BTreeMap::new();
    params.insert("t".to_string(), Value::Str("x".repeat(4 << 10)));
    {
        let _ungoverned = Pool::of(0);
        run_with(
            &g,
            "UNWIND range(1, 6000) AS i CREATE (:Run {id: i, state: 'a', k: CASE WHEN i <= 14 THEN i ELSE 15 END, \
             t1: $t + toString(i)})",
            params,
        )
        .expect("the fixture's runs");
    }
    let src = "MATCH (r:Run) WHERE r.state = 'a' AND NOT r.t1 CONTAINS 'zz' RETURN r.id AS id ORDER BY r.k ASC LIMIT 20";
    let want: Vec<Vec<Value>> = (1..=20).map(|i| vec![Value::Int(i)]).collect();
    let (column_road, _, _) = bounded(&g, src, 0);
    assert_eq!(column_road.expect("the column road").rows, want);
    for width in [0, 4] {
        g.set_exec((width > 0).then(|| Arc::new(TestExec(width)) as Arc<dyn engram_graph::ScopedExec>));
        let (answered, _, trace) = bounded(&g, src, SHARE);
        assert_eq!(answered.expect("the top-k under its share").rows, want, "ties broken out of id order (width {width})");
        assert!(
            count(&trace, "interp.seed of a top-k driven a member at a time: its starts' columns are too wide to hold") > 0,
            "the premise: not driven a member at a time (width {width})"
        );
        if width > 0 {
            assert!(count(&trace, "interp.seed scan driven in parallel") > 0, "the premise: the drive was not split");
        }
    }
    g.set_exec(None);
}

/// THE FILTER IS CUT TO ITS NARROW CONJUNCTS, AND THE WHERE KEEPS ITS
/// ERRORS. Six hundred runs, a text of 32 KiB each, under a share of 8 MiB:
/// a conjunct over the text is left to the WHERE and the narrow one filters,
/// answering what the column road answers. A conjunct left out that would
/// raise for a start the narrow one is False of stays hidden, as the WHERE
/// hides it (ledgers L-2251, L-2284); one that raises for a start the narrow
/// one is true of refuses the statement on both roads.
#[test]
fn a_filter_too_wide_to_read_whole_is_cut_to_its_narrow_conjuncts_and_the_where_keeps_its_errors() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_budget(0);
    runs(&g, 600, "i % 7", "$mid", 16);
    let src = "MATCH (r:Run) WHERE r.k = 3 AND r.t1 CONTAINS '7' RETURN r.id AS id ORDER BY id LIMIT 50";
    let want: Vec<Vec<Value>> =
        (1..=600i64).filter(|i| i % 7 == 3 && i.to_string().contains('7')).take(50).map(|i| vec![Value::Int(i)]).collect();
    assert!(!want.is_empty(), "the fixture");
    let (column_road, _, _) = bounded(&g, src, 0);
    assert_eq!(column_road.expect("the column road").rows, want);
    let (answered, _, trace) = bounded(&g, src, SHARE);
    assert_eq!(answered.expect("the cut filter under its share").rows, want);
    assert!(
        count(&trace, "interp.seed column filter cut to its narrow conjuncts: its columns are too wide to read whole") > 0,
        "the filter was not cut"
    );
    let hidden = "MATCH (r:Run) WHERE r.k > 100 AND 100 / (size(r.t1) - size(r.t1)) > 1 RETURN r.id AS id ORDER BY id \
                  LIMIT 5";
    for pool in [0, SHARE] {
        let (r, _, _) = bounded(&g, hidden, pool);
        assert_eq!(r.expect("a conjunct that raises, hidden by one that is False").rows, Vec::<Vec<Value>>::new());
    }
    let raised = "MATCH (r:Run) WHERE r.k = 3 AND 100 / (size(r.t1) - size(r.t1)) > 1 RETURN r.id AS id ORDER BY id \
                  LIMIT 5";
    for pool in [0, SHARE] {
        let (r, _, _) = bounded(&g, raised, pool);
        match r {
            Err(RunError::StatementMemory { .. }) | Ok(_) => {
                panic!("a conjunct that raises for a start the other is true of was not raised (pool {pool}): {r:?}")
            }
            Err(_) => {}
        }
    }
}

/// A WALK ITS FIRST WINDOW JUDGED NARROW GIVES UP AT ITS SHARE AND ANSWERS.
/// Six hundred runs whose texts are 100 bytes for the first four hundred and
/// 64 KiB for the rest, about 13 MB, under a share of 8 MiB: the first
/// window judges the walk narrow, and the walk passes the share. It gives up
/// there once, in the projection scan: the stage and the general path, told
/// by the statement, do not walk it again, the filter is cut down to the
/// columns the cache holds, and the label is driven a member at a time. The
/// top-k answers what it answers with no share, no statement is refused, and
/// its meter's peak is within a step of the share. Run again, on this graph
/// with no wall clock, the statement walks and gives up as the first did:
/// the note is the first statement's, and its graph keeps none.
#[test]
fn a_walk_its_first_window_judged_narrow_gives_up_at_its_share_and_answers() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_budget(0);
    runs(&g, 600, "i % 7", "CASE WHEN i <= 400 THEN $small ELSE $big END", 16);
    let src = "MATCH (r:Run) WHERE r.state IN ['a', 'b'] AND NOT r.t1 CONTAINS 'zz' RETURN r.id AS id ORDER BY r.k \
               DESC, r.id ASC LIMIT 20";
    let mut kept: Vec<i64> = (1..=600).filter(|i| state(*i) != "c").collect();
    kept.sort_by_key(|i| (std::cmp::Reverse(i % 7), *i));
    let want: Vec<Vec<Value>> = kept.into_iter().take(20).map(|i| vec![Value::Int(i)]).collect();
    let (unbounded, _, _) = bounded(&g, src, 0);
    assert_eq!(unbounded.expect("the top-k with no share").rows, want);
    for run_no in 1..=2 {
        // Under the one lock, so that no other statement here is refused
        // while the count is read.
        let (answered, peak, trace, refused) = {
            let _pool = Pool::of(SHARE);
            let refusals = STATEMENT_BOUND_REFUSALS.load(Relaxed);
            let (r, trace) = engram_observe::with_trace(|| run(&g, src));
            (r, last_statement_peak(), trace, STATEMENT_BOUND_REFUSALS.load(Relaxed) - refusals)
        };
        let answered = answered
            .unwrap_or_else(|e| panic!("a walk that passed its share was refused, not given up (run {run_no}): {e}"));
        assert_eq!(answered.rows, want, "run {run_no}");
        assert_eq!(refused, 0, "a give-up was counted as a refusal (run {run_no})");
        for (counter, times) in [
            ("interp.columnar projection's walk judged narrow passed its share: the top-k was declined", 1),
            ("interp.a lane declined a walk that gave up at its share earlier in its statement", 2),
            ("interp.columnar stage's walk judged narrow passed its share: the top-k was declined", 0),
            ("interp.seed column walk judged narrow passed its share: the filter was cut down", 0),
        ] {
            assert_eq!(count(&trace, counter), times, "`{counter}` (run {run_no})");
        }
        assert!(peak <= SHARE + 2 * MIB, "the walk held {} MiB before it gave up (run {run_no})", peak / MIB);
    }
}

/// A TOP-K'S HELD ROWS ARE ON ITS METER. Twelve thousand runs, a text of 2
/// KiB each, under a share of 8 MiB: `SKIP 5000 LIMIT 5000` holds ten
/// thousand rows of about 2 KiB, 20 MB, while its starts are driven a member
/// at a time. It is refused by name, its meter's peak within a step of the
/// share; with a share it fits it answers its five thousand rows. Without
/// the heap's charge it answered, holding them uncounted.
#[test]
fn a_top_ks_held_rows_are_on_its_meter_and_refused_past_its_share() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_budget(0);
    runs(&g, 12_000, "i % 7", "$small", 2048);
    let src = "MATCH (r:Run) WHERE r.state IN ['a', 'b', 'c'] AND NOT r.t2 CONTAINS 'zz' RETURN r.id AS id, r.t2 AS t2 \
               ORDER BY r.id SKIP 5000 LIMIT 5000";
    let (refused, peak, trace) = bounded(&g, src, SHARE);
    assert!(
        count(&trace, "interp.seed of a top-k driven a member at a time: its starts' columns are too wide to hold") > 0,
        "the premise: its starts were not driven a member at a time, so its heap was not what held the most"
    );
    assert!(
        matches!(refused, Err(RunError::StatementMemory { .. })),
        "a top-k holding 20 MB of rows under a share of 8 MiB was not refused by name: {:?}",
        refused.map(|r| r.rows.len())
    );
    assert!(peak <= SHARE + 2 * MIB, "the top-k was refused holding {} MiB by its meter", peak / MIB);
    let (fits, _, _) = bounded(&g, src, 256 * MIB);
    let rows = fits.expect("the top-k under a share it fits").rows;
    assert_eq!(rows.len(), 5000);
    assert_eq!(rows[0][0], Value::Int(5001));
    assert_eq!(rows[4999][0], Value::Int(10_000));
}

/// A TOP-K WHOSE EVERY ROW DISPLACES ANOTHER IS CHARGED THE ROWS IT HOLDS.
/// Its runs' keys fall as they are scanned, so each row the general path
/// keeps displaces the heap's last, under a share of 8 MiB. Twenty thousand
/// runs of a text of 1 KiB its WHERE reads, twenty kept, on the late heap
/// (its rows, one returning a list) and on the projected heap (an ORDER BY
/// over a projected item, nothing deferred): each row let go of gives back
/// what it was charged at, and the statement answers, though the rows it
/// kept in turn hold 20 MB; no shared value is let go with its last row,
/// the rows holding their values alone. Ten thousand
/// runs whose first five thousand scanned hold a text of 100 bytes and the
/// rest one of 2 KiB, which sort before them: keeping five thousand, each
/// wide row displaces a narrow one, and the statement is refused by name at
/// its share, its meter's peak within a step of it; with a share it fits it
/// answers. Without a displacing row's own charge it answered, holding the
/// 10 MB of the rows it kept uncounted. What a displacement charges is the
/// meter's unit test's
/// (`a_displacement_gives_back_what_its_row_was_charged_and_charges_the_row_taking_its_place`).
#[test]
fn a_top_k_whose_every_row_displaces_another_is_charged_the_rows_it_holds() {
    const LET_GO: &str = "graph.a top-k's shared value was let go with its last row";
    const DEFERRED: &str = "interp.late projection deferred a property";
    const KEYED: &str = "interp.top-k keyed its rows and projected the survivors alone";
    const LEAN: &str = "interp.top-k key read from the lean row";
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_budget(0);
    g.set_columnar_scans(false);
    runs(&g, 20_000, "$n - i", "$small", 1024);
    let want: Vec<Value> = (19_981..=20_000).rev().map(Value::Int).collect();
    for (src, late) in [
        ("MATCH (r:Run) WHERE NOT r.t2 CONTAINS 'zz' RETURN r.id AS id, r.t2 AS t2 ORDER BY r.k LIMIT 20", true),
        ("MATCH (r:Run) WHERE NOT r.t2 CONTAINS 'zz' RETURN r.id AS id, [r.t3, r.t2] AS l ORDER BY r.k LIMIT 20", true),
        (
            "MATCH (r:Run) WHERE NOT r.t2 CONTAINS 'zz' AND r.id > 0 AND r.k >= 0 RETURN r.id AS id, r.t2 AS t2, r.k AS \
             k ORDER BY k LIMIT 20",
            false,
        ),
    ] {
        let (answered, _, trace) = bounded(&g, src, SHARE);
        let rows = answered.unwrap_or_else(|e| panic!("`{src}` under a share of 8 MiB: {e}")).rows;
        let ids: Vec<Value> = rows.iter().map(|row| row[0].clone()).collect();
        assert_eq!(ids, want, "`{src}`");
        assert_eq!(count(&trace, LET_GO), 0, "`{src}`: a row reached the heap holding a shared value");
        let on_late = count(&trace, DEFERRED) + count(&trace, KEYED) > 0;
        assert_eq!(on_late, late, "`{src}`: the premise, which heap kept its rows");
    }
    let wide = Graph::new(Store::new(), Realm(1), Namespace(1));
    wide.set_prop_column_budget(0);
    wide.set_columnar_scans(false);
    {
        let _ungoverned = Pool::of(0);
        let mut params = BTreeMap::new();
        params.insert("small".to_string(), Value::Str("x".repeat(100)));
        params.insert("w2".to_string(), Value::Str("y".repeat(2048)));
        let src = "UNWIND range(1, 10000) AS i CREATE (:Run {id: i, k: 10000 - i, t1: CASE WHEN i <= 5000 THEN $small \
                   ELSE $w2 END + toString(i)})";
        run_with(&wide, src, params).expect("the widening runs");
    }
    let src = "MATCH (r:Run) WHERE NOT r.t1 CONTAINS 'zz' RETURN r.id AS id ORDER BY r.k LIMIT 5000";
    let (refused, peak, trace) = bounded(&wide, src, SHARE);
    assert!(
        count(&trace, LEAN) > 5000,
        "the premise: no row past the first five thousand reached the heap, so none displaced another"
    );
    assert!(
        matches!(refused, Err(RunError::StatementMemory { .. })),
        "a top-k whose displacing rows hold 10 MB under a share of 8 MiB was not refused by name: {:?}",
        refused.map(|r| r.rows.len())
    );
    assert!(peak <= SHARE + 2 * MIB, "the top-k was refused holding {} MiB by its meter", peak / MIB);
    let (fits, _, _) = bounded(&wide, src, 256 * MIB);
    let rows = fits.expect("the top-k under a share it fits").rows;
    let ids: Vec<Value> = rows.iter().map(|row| row[0].clone()).collect();
    let want: Vec<Value> = (5001..=10_000).rev().map(Value::Int).collect();
    assert_eq!(ids, want);
}

/// A TOP-K UNDER ITS SHARE READS ITS TRANSACTION'S OWN WRITES. Inside an
/// explicit transaction that has written, under a share of 8 MiB, the seed's
/// column filter stands aside and the label is walked a record at a time: a
/// run written in it that passes the narrow conjuncts is found, one changed
/// to fail one is not, one deleted is not. Each answer is the computed one
/// and the one the same transaction answers with no share, its meter's peak
/// under the share.
#[test]
fn a_top_k_under_its_share_reads_its_transactions_own_writes() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_budget(0);
    runs(&g, 600, "i % 7", "$mid", 16);
    let src = "MATCH (r:Run) WHERE r.state IN ['a', 'b'] AND NOT r.t1 CONTAINS 'zz' AND r.k < 7 RETURN r.id AS id \
               ORDER BY r.k DESC, r.id ASC LIMIT 10";
    // The first ten with k 6 are 13, 20, 34, 41, 55, ...: 13 changed to
    // fail the state test, 20 deleted, and a run 0 with k 6 written.
    let mut kept: Vec<i64> = (1..=600).filter(|i| state(*i) != "c" && *i != 13 && *i != 20).collect();
    kept.push(0);
    kept.sort_by_key(|i| (std::cmp::Reverse(if *i == 0 { 6 } else { i % 7 }), *i));
    let want: Vec<Vec<Value>> = kept.into_iter().take(10).map(|i| vec![Value::Int(i)]).collect();
    let mut answers = Vec::new();
    for pool in [0, SHARE] {
        let _pool = Pool::of(pool);
        let txn = g.open_txn();
        let (txn, (answer, peak)) = g.with_txn(txn, || {
            let mut p = BTreeMap::new();
            p.insert("t".to_string(), Value::Str("x".repeat(32 << 10)));
            run_with(&g, "CREATE (:Run {id: 0, state: 'a', k: 6, t1: $t, t2: 'n', t3: 'z0'})", p).expect("a write");
            run(&g, "MATCH (r:Run {id: 13}) SET r.state = 'c'").expect("a change");
            run(&g, "MATCH (r:Run {id: 20}) DETACH DELETE r").expect("a delete");
            let answer = run(&g, src);
            (answer, last_statement_peak())
        });
        g.rollback_owned(txn);
        let answer = answer.unwrap_or_else(|e| panic!("the top-k in its transaction (pool {pool}): {e}"));
        assert_eq!(answer.rows, want, "the top-k in its transaction (pool {pool})");
        if pool > 0 {
            assert!(peak < SHARE, "the top-k in its transaction held {} MiB by its meter", peak / MIB);
        }
        answers.push(answer.rows);
    }
    assert_eq!(answers[0], answers[1]);
}

/// The projection of a population: a seventh of the label's runs, each with
/// the size of its text.
const POPULATION: &str = "MATCH (r:Run) WHERE r.k % 7 = 3 RETURN r.id AS id, size(r.t1) AS w";

/// What counts a whole read of a label, begun for a population to keep the
/// label's columns, that gave up at its statement's share.
const WHOLE_READ_GAVE_UP: &str =
    "interp.columnar whole-label read for a population gave up at its share: the population was read";

/// [`POPULATION`] over six hundred runs whose `t1` is `t1(i)`, of `width(i)`
/// bytes before its number: answered with no share, where it reads the label
/// whole to keep its columns, and then under [`SHARE`]. Under it the rows
/// are the same and nothing is refused; what its meter peaked at and its
/// trace are given back.
fn a_population_under_its_share(t1: &str, width: impl Fn(i64) -> i64) -> (u64, engram_observe::Trace) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_budget(0);
    runs(&g, 600, "i % 7", t1, 16);
    let want: Vec<Vec<Value>> = (1..=600i64)
        .filter(|i| i % 7 == 3)
        .map(|i| vec![Value::Int(i), Value::Int(width(i) + i.to_string().len() as i64)])
        .collect();
    let sorted = |mut rows: Vec<Vec<Value>>| {
        rows.sort_by_key(|r| match r[0] {
            Value::Int(i) => i,
            _ => i64::MIN,
        });
        rows
    };
    let (unbounded, _, trace) = bounded(&g, POPULATION, 0);
    assert_eq!(sorted(unbounded.expect("the projection with no share").rows), want);
    assert!(
        count(&trace, "interp.columnar population read its label whole to keep the columns") > 0,
        "the premise: with no share the survivors' columns were not read from the label whole"
    );
    let (answered, peak, trace, refused) = {
        let _pool = Pool::of(SHARE);
        let refusals = STATEMENT_BOUND_REFUSALS.load(Relaxed);
        let (r, trace) = engram_observe::with_trace(|| run(&g, POPULATION));
        (r, last_statement_peak(), trace, STATEMENT_BOUND_REFUSALS.load(Relaxed) - refusals)
    };
    let answered = answered.unwrap_or_else(|e| panic!("a read of the label whole to keep it was refused: {e}"));
    assert_eq!(sorted(answered.rows), want);
    assert_eq!(refused, 0, "a give-up was counted as a refusal");
    (peak, trace)
}

/// A POPULATION READ WHOLE TO KEEP ITS COLUMNS GIVES UP AT ITS SHARE. Six
/// hundred runs, a text of 32 KiB each but for the sixteen the label's width
/// is sampled from, which are short: the estimate says the label fits, and a
/// projection whose survivors are a seventh of it begins to read its texts
/// whole to keep them, about 19 MB under a share of 8 MiB. It gives up at
/// its share and reads the survivors' alone. Without the give-up its
/// statement was refused by its share.
#[test]
fn a_population_read_whole_to_keep_its_columns_gives_up_at_its_share() {
    // Sixteen members, one in every 600 / 16 = 37 from the first.
    let sampled = |i: i64| (i - 1) % 37 == 0;
    let (peak, trace) =
        a_population_under_its_share("CASE WHEN (i - 1) % 37 = 0 THEN $small ELSE $mid END", |i| {
            if sampled(i) { 100 } else { 32 << 10 }
        });
    assert_eq!(count(&trace, WHOLE_READ_GAVE_UP), 1, "the premise: the sample did not mislead the estimate");
    assert!(peak <= SHARE + 2 * MIB, "the read held {} MiB before it gave up", peak / MIB);
}

/// A POPULATION WHOSE LABEL IS PAST ITS ROOM BY THE ESTIMATE IS READ ALONE
/// (ledger L-2636). The same with every text of 32 KiB: the label's texts,
/// about 19 MB, are past the room by the sample, so no whole read is begun,
/// none is given up, and the statement holds the survivors' texts, under
/// 3 MiB, where it held its share before it gave up.
#[test]
fn a_population_whose_label_is_past_its_room_is_read_alone() {
    let (peak, trace) = a_population_under_its_share("$mid", |_| 32 << 10);
    assert_eq!(count(&trace, WHOLE_READ_GAVE_UP), 0, "a whole read was begun that the estimate put past the room");
    assert!(peak < SHARE / 2, "the survivors' texts are under 3 MiB, and the read held {} KiB", peak >> 10);
}

/// A TOP-K WHOSE PROJECTOR HOLDS EVERY START IS NOT JUDGED TOO WIDE TO HOLD.
/// Its skip + limit, evaluated with the statement's parameters, is at least
/// its starts' count, so its projector holds what it projects of every one
/// however they are read, and whether their columns are too wide to hold is
/// not judged: the judgement's first window, which a two-label top-k gathered
/// from the records on every run, is not read. Forty starts of two labels,
/// each projected whole, which the columnar lanes decline, as the seed's
/// column filter keeps them and as the label gives them: a
/// LIMIT $n of forty is not judged and one of thirty-nine is; a SKIP counts
/// beside it; a count that is no non-negative integer is judged, and the
/// projector raises its error. The rows are the top-k's in every case.
#[test]
fn a_top_k_whose_projector_holds_every_start_is_not_judged_too_wide() {
    const NOT_JUDGED: &str = "interp.seed of a top-k not judged too wide to hold: its projector holds every start";
    const STARTS: i64 = 40;
    let _ungoverned = Pool::of(0);
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let mut params = BTreeMap::new();
    params.insert("n".to_string(), Value::Int(STARTS));
    run_with(&g, "UNWIND range(1, $n) AS i CREATE (:Run:Kept {id: i, k: i % 7, t: 'x' + toString(i)})", params)
        .expect("the fixture");
    let want = |skip: i64, limit: i64| -> Vec<Vec<Value>> {
        let mut ids: Vec<i64> = (1..=STARTS).collect();
        ids.sort_by_key(|i| (std::cmp::Reverse(i % 7), *i));
        ids.into_iter()
            .skip(skip as usize)
            .take(limit as usize)
            .map(|i| {
                let p = [("id", Value::Int(i)), ("k", Value::Int(i % 7)), ("t", Value::Str(format!("x{i}")))];
                vec![Value::Int(i), Value::Map(p.into_iter().map(|(k, v)| (k.to_string(), v)).collect())]
            })
            .collect()
    };
    let top_k = |src: &str, skip: &Value, limit: &Value| {
        let mut params = BTreeMap::new();
        params.insert("s".to_string(), skip.clone());
        params.insert("n".to_string(), limit.clone());
        engram_observe::with_trace(|| run_with(&g, src, params))
    };
    for src in [
        "MATCH (r:Run:Kept) WHERE r.k >= 0 RETURN r.id AS id, properties(r) AS p ORDER BY r.k DESC, r.id SKIP $s \
         LIMIT $n",
        "MATCH (r:Run:Kept) RETURN r.id AS id, properties(r) AS p ORDER BY r.k DESC, r.id SKIP $s LIMIT $n",
    ] {
        for (skip, limit, held) in [(0, STARTS, 1), (0, STARTS - 1, 0), (3, STARTS - 3, 1), (3, STARTS - 4, 0)] {
            let (r, trace) = top_k(src, &Value::Int(skip), &Value::Int(limit));
            let r = r.unwrap_or_else(|e| panic!("`{src}` SKIP {skip} LIMIT {limit}: {e}"));
            assert_eq!(r.rows, want(skip, limit), "`{src}` SKIP {skip} LIMIT {limit}");
            assert_eq!(count(&trace, NOT_JUDGED), held, "`{src}` SKIP {skip} LIMIT {limit}: {:?}", trace.counters());
        }
        for (skip, limit, error) in [
            (Value::Int(0), Value::Int(-1), "LIMIT takes a non-negative integer, got Int(-1)"),
            (Value::Int(0), Value::Str("x".to_string()), "LIMIT takes a non-negative integer, got Str(\"x\")"),
            (Value::Int(-1), Value::Int(STARTS), "SKIP takes a non-negative integer, got Int(-1)"),
        ] {
            let (r, trace) = top_k(src, &skip, &limit);
            let e = r.err().unwrap_or_else(|| panic!("`{src}` SKIP {skip:?} LIMIT {limit:?} answered"));
            assert!(e.to_string().contains(error), "`{src}` SKIP {skip:?} LIMIT {limit:?}: {e}");
            assert_eq!(count(&trace, NOT_JUDGED), 0, "`{src}` SKIP {skip:?} LIMIT {limit:?}");
        }
    }
}

/// A WALK THAT GAVE UP IS DECLINED BY THE STATEMENTS AFTER IT THAT COULD NOT
/// HOLD IT EITHER. The label of the walk its first window judged narrow,
/// on a graph with a wall clock: the top-k's walk gives up at a share of 8
/// MiB, and its graph notes how far the walk reached. A statement after it
/// whose share, and so its room, is no larger declines the walk in the lane
/// that would walk it, gives up nothing and answers the same rows; the same
/// label read for other columns walks. Room past the note walks again, and
/// giving up raises it; a share past the walk walks it whole. The note
/// stands for its age from its last give-up. The seed's column filter
/// declines as the lanes do, and not over columns the cache holds.
#[test]
fn a_walk_that_gave_up_is_declined_by_the_statements_after_it_that_could_not_hold_it() {
    const LATELY: &str = "interp.a lane declined a walk that gave up at its share in an earlier statement";
    const PROJECTION: &str = "interp.columnar projection's walk judged narrow passed its share: the top-k was declined";
    const FILTER: &str = "interp.seed column walk judged narrow passed its share: the filter was cut down";
    const T0: i64 = 1_800_000_000_000;
    const MINUTE: i64 = 60_000;
    let age = i64::try_from(WALK_NOTE_AGE_MS).expect("an age in range");
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_budget(0);
    runs(&g, 600, "i % 7", "CASE WHEN i <= 400 THEN $small ELSE $big END", 16);
    let top_k = "MATCH (r:Run) WHERE r.state IN ['a', 'b'] AND NOT r.t1 CONTAINS 'zz' RETURN r.id AS id ORDER BY r.k \
                 DESC, r.id ASC LIMIT 20";
    let other = "MATCH (r:Run) WHERE r.state IN ['a', 'b'] AND NOT r.t2 CONTAINS 'zz' RETURN r.id AS id ORDER BY r.k \
                 DESC, r.id ASC LIMIT 20";
    let filter = "MATCH (r:Run) WHERE r.state IN ['a', 'b'] AND NOT r.t1 CONTAINS 'zz' RETURN r.id AS id, properties(r) \
                  AS p ORDER BY r.k DESC, r.id ASC LIMIT 20";
    let mut kept: Vec<i64> = (1..=600).filter(|i| state(*i) != "c").collect();
    kept.sort_by_key(|i| (std::cmp::Reverse(i % 7), *i));
    let want: Vec<Value> = kept.into_iter().take(20).map(Value::Int).collect();
    // A run at `at` under a pool of `pool`: its ids, its trace, the reads it gave up.
    let run_at = |at: i64, pool: u64, src: &str| {
        g.set_wall_ms(at);
        let _pool = Pool::of(pool);
        let given = READS_GIVEN_UP.load(Relaxed);
        let (r, trace) = engram_observe::with_trace(|| run(&g, src));
        let r = r.unwrap_or_else(|e| panic!("`{src}` at {at} under {pool}: {e}"));
        let ids: Vec<Value> = r.rows.iter().map(|row| row[0].clone()).collect();
        (ids, trace, READS_GIVEN_UP.load(Relaxed) - given)
    };
    let last = T0 + 4 * MINUTE;
    for (at, pool, src, given, lately, walked_and_gave_up, what) in [
        (T0, SHARE, top_k, 1, 0, PROJECTION, "the first gives up"),
        (T0 + MINUTE, SHARE, top_k, 0, 1, "", "the next, at the same share, declines"),
        (T0 + 2 * MINUTE, SHARE / 2, top_k, 0, 1, "", "a smaller share declines"),
        (T0 + 3 * MINUTE, SHARE, other, 0, 0, "", "other columns of the label walk"),
        (last, 11 * MIB, top_k, 1, 0, PROJECTION, "room past the note walks, and gives up"),
        (T0 + 5 * MINUTE, 11 * MIB, top_k, 0, 1, "", "the note raised by it, that room declines"),
        (T0 + 6 * MINUTE, 64 * MIB, top_k, 0, 0, "", "a share past the walk walks it whole"),
        (last + age - 1, SHARE, top_k, 0, 1, "", "within the age of the last give-up"),
        (last + age, SHARE, top_k, 1, 0, PROJECTION, "past it, the walk is tried again"),
        (T0 + 30 * MINUTE, SHARE, filter, 1, 0, FILTER, "the seed's filter gives up"),
        (T0 + 31 * MINUTE, SHARE, filter, 0, 1, "", "and declines after it"),
    ] {
        let (ids, trace, gave) = run_at(at, pool, src);
        assert_eq!(ids, want, "{what}");
        assert_eq!(gave, given, "{what}: reads given up");
        assert_eq!(count(&trace, LATELY), lately, "{what}: declined by the note");
        for counter in [PROJECTION, FILTER] {
            let times = u64::from(counter == walked_and_gave_up);
            assert_eq!(count(&trace, counter), times, "{what}: `{counter}`");
        }
    }
    // The filter's columns kept current by a run with no share: the walk
    // reads none, so its columns are not judged and the note is not asked.
    // Wider than the share, they are bound as views of the cache's columns,
    // which charge the statement nothing (ledger L-2407): it answers under
    // its share, giving up nothing, as with no note.
    g.set_prop_column_budget(1 << 30);
    let (ids, _, _) = run_at(T0 + 32 * MINUTE, 0, filter);
    assert_eq!(ids, want, "with no share");
    let (ids, trace, gave) = run_at(T0 + 33 * MINUTE, SHARE, filter);
    assert_eq!(ids, want, "over current columns wider than the share");
    assert_eq!((count(&trace, LATELY), count(&trace, FILTER), gave), (0, 0, 0), "over current columns");
}
