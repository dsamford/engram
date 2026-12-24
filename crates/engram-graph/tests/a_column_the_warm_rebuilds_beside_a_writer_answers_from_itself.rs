//! A column the warm rebuilds beside a writer answers from itself (ledger
//! L-2657).
//!
//! A start rebuilds its working set once it listens, on one thread, while a
//! writer commits all the time: some commits to the columns' own property,
//! most elsewhere. Every commit of the graph moves its vintage, so a column
//! read across one was kept a step behind, and its first reader retired it:
//! the warm's time went for nothing. The warm notes each column before its
//! first read, as a statement's walk does (ledger L-2305): a commit that
//! touches neither the column's label nor its property carries the note past
//! itself, and one that does notes the nodes it changed, which the column's
//! first reader reads again into it.
//!
//! The writer is held to the warm's parts by the graph's column-gather hook,
//! armed again each time it fires: between every two parts of every column,
//! and before each keep, another thread commits a burst, one write to each
//! label's own property and more elsewhere. Then each column is asked once:
//! every one answers from the column, none is retired, and every answer is
//! the records'.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, MergeRaceHook, WarmedColumn, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The labels whose columns of `p` the warm rebuilds.
const LABELS: [&str; 3] = ["A", "B", "C"];

/// Each label's members, numbered from 1 by `id` and with `p` the same.
const MEMBERS: i64 = 7_000;

/// The column cache's budget: it holds the three columns, and under it the
/// warm gathers 6,553 members a part, so each column is two parts.
const BUDGET: usize = 2 << 20;

/// A read served from a cached column, and a column a commit retired, as a
/// statement's trace counts them.
const SERVED: &str = "graph.property column served";
const RETIRED: &str = "graph.property column retired by a commit";

fn run(g: &Graph, q: &str) {
    run_stmt(g, &parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
}

/// A write committed as a server commits one, in an autocommit transaction:
/// a write with no transaction around it carries no plan, and a column
/// gathered across it is retired.
fn commit(g: &Graph, q: &str) {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let (txn, r) = g.with_autocommit_txn(g.open_txn(), || run_stmt(g, &stmt, BTreeMap::new()));
    if let Err(e) = r {
        g.rollback_owned(txn);
        panic!("`{q}`: {e:?}");
    }
    if let Err((e, _)) = g.commit_owned_reporting(txn) {
        panic!("commit `{q}`: {e:?}");
    }
}

fn rows(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    let s = parse_statement(q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
    run_query(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run {q}: {e:?}")).rows
}

/// What a read of `label`'s `p` answers: how many, their sum, the least and
/// the most.
fn aggregate(label: &str) -> String {
    format!("MATCH (n:{label}) RETURN count(n.p) AS c, sum(n.p) AS s, min(n.p) AS lo, max(n.p) AS hi")
}

/// Run `work` on another thread while this one stands inside the warm's
/// gathering, and wait for it. Work that cannot finish there, stopped by
/// something the warming thread holds, would wait for ever: the process ends
/// with a line saying so instead.
fn beside(g: &Graph, work: impl FnOnce(&Graph) + Send) {
    let (done, finished) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|s| {
        s.spawn(move || {
            work(g);
            let _ = done.send(());
        });
        if finished.recv_timeout(std::time::Duration::from_secs(120)).is_err() {
            eprintln!("a writer beside the warm did not finish in two minutes: the warming thread holds what it needs");
            std::process::exit(101);
        }
    });
}

/// Each label's rows.
type Answers = Vec<Vec<Vec<Value>>>;

/// How a burst makes one write: [`commit`], or [`run`] with no transaction.
type Write = fn(&Graph, &str);

/// The writer's burst `n`, each write a commit of its own: member `n` of
/// each label has its `p` negated, and four nodes are made elsewhere.
fn burst(g: &Graph, n: i64, write: Write) {
    for label in LABELS {
        write(g, &format!("MATCH (x:{label} {{id: {n}}}) SET x.p = -x.p"));
    }
    for i in 0..4 {
        write(g, &format!("CREATE (:Elsewhere {{x: {}}})", n * 4 + i));
    }
}

/// Arm the hook to commit a burst beside the warm wherever it next fires,
/// and to arm itself again, until `on` is let go.
fn arm(g: &Graph, on: Arc<AtomicBool>, bursts: Arc<AtomicI64>, write: Write) {
    // No write waits for the warm that stands still for it (ledger L-2708).
    engram_graph::serve_with(1);
    g.set_gathers_in_turn(true);
    let hook: MergeRaceHook = Arc::new(move |g: &Graph| {
        if !on.load(Ordering::Acquire) {
            return;
        }
        let n = bursts.fetch_add(1, Ordering::AcqRel) + 1;
        beside(g, |g| burst(g, n, write));
        arm(g, Arc::clone(&on), Arc::clone(&bursts), write);
    });
    g.set_column_gather_hook_for_test(false, Some(hook));
}

/// Warm each label's column of `p` while bursts made by `write` land between
/// its parts and before its keep, then ask each once: how many answered from
/// the column, how many were retired, the answers, and the records' own.
fn warmed_beside(write: Write) -> (usize, u64, Answers, Answers) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_columnar_scans(true);
    g.set_prop_column_restamp(true);
    g.set_prop_column_budget(BUDGET);
    for label in LABELS {
        run(&g, &format!("CREATE INDEX {}_id FOR (n:{label}) ON (n.id)", label.to_lowercase()));
        run(&g, &format!("UNWIND range(1, {MEMBERS}) AS i CREATE (:{label} {{id: i, p: i}})"));
    }
    let (on, bursts) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicI64::new(0)));
    arm(&g, Arc::clone(&on), Arc::clone(&bursts), write);
    let warmed: Vec<WarmedColumn> =
        LABELS.iter().map(|label| g.warm_prop_column_within_room(label, "p", false, 0, &|| false)).collect();
    on.store(false, Ordering::Release);
    g.set_column_gather_hook_for_test(false, None);
    let landed = bursts.load(Ordering::Acquire);
    assert!(
        warmed.iter().all(|w| matches!(w, WarmedColumn::Kept(_))),
        "the fixture: the warm did not keep every column: {warmed:?}"
    );
    assert!(
        landed >= 2 * LABELS.len() as i64,
        "the fixture: {landed} burst(s) of commits landed beside the warm, not one in each column's two parts"
    );
    // Each column asked once, from the cache.
    let (mut from_the_column, mut retired, mut answers) = (0usize, 0u64, Vec::new());
    for label in LABELS {
        let (r, t) = engram_observe::with_trace(|| rows(&g, &aggregate(label)));
        let count = |k: &str| t.counters().get(k).copied().unwrap_or(0);
        if count(SERVED) > 0 && count(RETIRED) == 0 {
            from_the_column += 1;
        }
        retired += count(RETIRED);
        answers.push(r);
    }
    // The same, from the records alone.
    g.set_columnar_scans(false);
    let records: Vec<Vec<Vec<Value>>> = LABELS.iter().map(|label| rows(&g, &aggregate(label))).collect();
    (from_the_column, retired, answers, records)
}

/// THE SET REBUILT BESIDE A WRITER: each label's column of `p` warmed while
/// bursts of commits land between its parts and before its keep; then each
/// column is asked once. Every one answers from the column, none is retired,
/// and every answer is the records'.
#[test]
fn a_column_the_warm_rebuilds_beside_a_writer_answers_from_itself() {
    let (from_the_column, retired, answers, records) = warmed_beside(commit);
    assert_eq!(
        (from_the_column, retired),
        (LABELS.len(), 0),
        "of {} columns the warm rebuilt beside a writer, {from_the_column} answered from the column and {retired} \
         were retired",
        LABELS.len()
    );
    assert_eq!(answers, records, "a column the warm rebuilt beside a writer answered other rows than the records");
}

/// SEVERAL COLUMNS OF A LABEL READ TOGETHER BESIDE A WRITER (ledger
/// L-2701): bursts land between the reading's parts, each writing one
/// member's `p` and nodes elsewhere. Each column has its own note: `p` is
/// kept with the nodes written pending on it, `q` and `r` are carried past
/// the commits, and each answers from itself, as the records do.
#[test]
fn several_columns_the_warm_reads_together_beside_a_writer_each_answer_from_themselves() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_columnar_scans(true);
    g.set_prop_column_restamp(true);
    g.set_prop_column_budget(BUDGET);
    for label in LABELS {
        run(&g, &format!("CREATE INDEX {}_id FOR (n:{label}) ON (n.id)", label.to_lowercase()));
        let n = if label == "A" { MEMBERS } else { 100 };
        run(&g, &format!("UNWIND range(1, {n}) AS i CREATE (:{label} {{id: i, p: i, q: i * 2, r: i % 7}})"));
    }
    let (on, bursts) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicI64::new(0)));
    arm(&g, Arc::clone(&on), Arc::clone(&bursts), commit);
    let wants = ["p", "q", "r"].map(|p| (p.to_string(), false, 1));
    let warmed = g.warm_label_columns_within_room("A", &wants, &|| false);
    on.store(false, Ordering::Release);
    g.set_column_gather_hook_for_test(false, None);
    assert!(warmed.iter().all(|w| matches!(w, WarmedColumn::Kept(_))), "the fixture: not every column kept: {warmed:?}");
    let landed = bursts.load(Ordering::Acquire);
    assert!(landed >= 2, "the fixture: {landed} burst(s) landed beside the reading, of its several parts");
    let of = |p: &str| format!("MATCH (n:A) RETURN count(n.{p}) AS c, sum(n.{p}) AS s, min(n.{p}) AS lo, max(n.{p}) AS hi");
    let mut answers = Vec::new();
    for p in ["p", "q", "r"] {
        let (r, t) = engram_observe::with_trace(|| rows(&g, &of(p)));
        let count = |k: &str| t.counters().get(k).copied().unwrap_or(0);
        assert!(
            count(SERVED) > 0 && count(RETIRED) == 0,
            "`{p}`, read beside a writer with the label's other columns, was not answered from the column"
        );
        answers.push(r);
    }
    g.set_columnar_scans(false);
    let records: Vec<Vec<Vec<Value>>> = ["p", "q", "r"].iter().map(|p| rows(&g, &of(p))).collect();
    assert_eq!(answers, records, "a column read beside a writer answered other rows than the records");
}

/// THE LIMIT, stated: a write with no transaction around it (a caller of the
/// graph crate that opens none; a server's statements all run in one)
/// carries no plan, so a column gathered across it is retired by its first
/// reader, and the answer is the records' all the same.
#[test]
fn a_write_outside_a_transaction_retires_the_column_and_the_answer_is_still_the_records() {
    let (from_the_column, retired, answers, records) = warmed_beside(run);
    assert_eq!((from_the_column, retired), (0, LABELS.len() as u64), "a column gathered across a write with no plan");
    assert_eq!(answers, records, "a retired column answered other rows than the records");
}
