// Real threads: a writer on another thread held inside its commit's window
// while sessions write and MERGE is the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! A MERGE on a declared composite's keys makes no second node of a tuple a
//! commit has already made, while an unrelated writer is held inside its
//! commit's window (ledger L-2554).
//!
//! A MERGE matches its node by the seek its map offers. A declared composite
//! over the map's two string keys is probed first, and its answer is taken
//! whole: the ids it gives are checked against their records, but a node it
//! misses is not looked for. The composite catches up from its properties'
//! change logs and reads each written node's record at the catch-up's
//! stamp, held below every writer in flight. An unrelated writer held in its
//! commit's window, registered before the session's commit, holds that stamp
//! below the session's commit: the node the session made is read as it
//! stood before, the tuple is missing, and the MERGE creates a second node.
//!
//! Each case builds `:Pair` with `MEMBERS` nodes (past the 512 a label's
//! seek needs), a declared composite over `(p1, p2)`, and the composite
//! warmed by two seeks. Then, on another thread, a transaction creating an
//! `:Elsewhere` node, a label nothing here reads, is held in its window. The
//! session, this thread, then:
//! - commits a `CREATE` of a new tuple, and a MERGE of it follows, from the
//!   same session or from another;
//! - or MERGEs a new tuple twice, one after the other;
//! - or commits a `CREATE` of a new tuple, then reads the tuple through the
//!   composite and, finding nothing, creates it: the same miss without a
//!   MERGE.
//!
//! Each MERGE runs as an autocommit statement, in an explicit transaction,
//! or as `UNWIND $rows AS r MERGE …`. Once the writer is let go, the nodes
//! holding the tuple are counted from the records, by a walk of the label
//! with the columns off, which reads no composite: there must be one. Two
//! controls must also count one: a uniqueness constraint on one key,
//! whose markers answer the seek; and no writer held. The constraint is on
//! one key and not on both: one over exactly the properties an index covers
//! is refused (`IndexAlreadyExists`).
//!
//! A case whose MERGE did not probe the composite ("interp.seed probed a
//! declared composite"), outside the constraint's control, proves nothing,
//! and is a setup failure; so is one whose writer was not held across the
//! MERGE.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Counters = BTreeMap<String, u64>;

/// The `:Pair` nodes made before each case: past the 512 a label's seek
/// needs.
const MEMBERS: i64 = 640;
/// How long a thread waits for the other.
const WAIT: Duration = Duration::from_secs(60);
/// The tuple the cases make and MERGE.
const NEW_P1: &str = "p1-new";
const NEW_P2: &str = "p2-new";

/// The roads that probe a declared composite: a seed's, a columnar seek's
/// and a columnar covered count's. A statement takes the one its shape and
/// lane choose; each reads the composite as caught up to it.
const PROBED_COMPOSITE: [&str; 3] = [
    "interp.seed probed a declared composite",
    "interp.columnar seek probed a declared composite",
    "interp.columnar covered count sought a composite",
];
/// A composite caught up by carrying its label's written nodes, read at the
/// present above the stamp a writer in flight held it below (ledger L-2554):
/// the fix a read beside a held writer goes through.
const CARRIED_ABOVE_A_HELD_STAMP: &str =
    "graph.composite carry read above a stamp a writer in flight held below its logs";

/// The roads among [`PROBED_COMPOSITE`] that `c` counts, by name.
fn probed_by(c: &Counters) -> Vec<&'static str> {
    PROBED_COMPOSITE.iter().copied().filter(|k| count_of(c, k) > 0).collect()
}
const COMPOSITE_SERVED: [&str; 4] = [
    "graph.composite index derived",
    "graph.composite index cache hit",
    "graph.composite index still current",
    "graph.composite index carried its own label's written nodes",
];

/// How a statement runs.
#[derive(Clone, Copy, Debug)]
enum Mode {
    /// As the server runs one alone: a transaction of its own, committed once
    /// it has run.
    Autocommit,
    /// In an explicit transaction, committed after it.
    Explicit,
    /// As an autocommit statement, the MERGE fed by `UNWIND $rows`.
    Unwind,
}

/// Which session MERGEs the tuple the session made.
#[derive(Clone, Copy, Debug)]
enum Who {
    Same,
    Another,
}

#[derive(Clone, Copy, Debug)]
enum Shape {
    /// The session commits a `CREATE` of the tuple; then `Who` MERGEs it.
    CreateThenMerge(Who),
    /// The session MERGEs the new tuple twice, one after the other.
    TwoMerges,
    /// The session commits a `CREATE` of the tuple; then it reads the tuple
    /// and creates it where it finds none.
    ReadThenCreate,
}

#[derive(Clone, Copy, Debug)]
struct Case {
    shape: Shape,
    mode: Mode,
    /// A uniqueness constraint on `p1`, one of the keys: the control whose markers
    /// answer the seek.
    unique: bool,
    /// The unrelated writer held in its window; off for the control.
    held: bool,
}

fn count_of(c: &Counters, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn add(into: &mut Counters, from: &Counters) {
    for (k, v) in from {
        *into.entry(k.clone()).or_default() += v;
    }
}

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("run {src}: {e:?}"));
}

/// `src` run on `g` as `mode` runs a statement, with `params`: the counters
/// its run moved, or why it failed.
fn exec(g: &Graph, mode: Mode, src: &str, params: &BTreeMap<String, Value>) -> Result<Counters, String> {
    let q = parse_any(src).map_err(|e| format!("parse {src}: {e}"))?;
    match mode {
        Mode::Autocommit | Mode::Unwind => {
            let (txn, run) = g.with_autocommit_txn(g.open_txn(), || {
                engram_observe::with_counters(|| run_stmt(g, &q, params.clone()))
            });
            match run {
                (Ok(_), c) => g.commit_owned(txn).map(|()| c).map_err(|e| format!("commit {src}: {e}")),
                (Err(e), _) => {
                    g.rollback_owned(txn);
                    Err(format!("run {src}: {e:?}"))
                }
            }
        }
        Mode::Explicit => {
            g.begin_txn().map_err(|e| format!("begin {src}: {e}"))?;
            match engram_observe::with_counters(|| run_stmt(g, &q, params.clone())) {
                (Ok(_), c) => g.commit_txn().map(|()| c).map_err(|e| format!("commit {src}: {e}")),
                (Err(e), _) => {
                    g.rollback_txn();
                    Err(format!("run {src}: {e:?}"))
                }
            }
        }
    }
}

/// The MERGE of the new tuple, as `mode` runs it.
fn merge(g: &Graph, mode: Mode) -> Result<Counters, String> {
    let tuple = BTreeMap::from([
        ("a".to_string(), Value::Str(NEW_P1.into())),
        ("b".to_string(), Value::Str(NEW_P2.into())),
    ]);
    match mode {
        Mode::Unwind => {
            let rows = Value::List(Arc::new(vec![Value::Map(tuple)]));
            exec(
                g,
                mode,
                "UNWIND $rows AS r MERGE (n:Pair {p1: r.a, p2: r.b})",
                &BTreeMap::from([("rows".to_string(), rows)]),
            )
        }
        _ => exec(g, mode, "MERGE (n:Pair {p1: $a, p2: $b})", &tuple),
    }
}

/// The session's `CREATE` of the new tuple. An `UNWIND` case creates it as an
/// autocommit statement.
fn create(g: &Graph, mode: Mode) -> Result<Counters, String> {
    let params = BTreeMap::from([
        ("a".to_string(), Value::Str(NEW_P1.into())),
        ("b".to_string(), Value::Str(NEW_P2.into())),
    ]);
    let mode = if let Mode::Unwind = mode { Mode::Autocommit } else { mode };
    exec(g, mode, "CREATE (:Pair {k: -1, p1: $a, p2: $b})", &params)
}

/// `:Pair` with `MEMBERS` nodes, a declared composite over `(p1, p2)`, and,
/// for the control, a uniqueness constraint on one of them; the composite warmed
/// by two seeks. Answers the graph and the warm seeks' counters.
fn corpus(unique: bool) -> (Graph, Counters) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ddl(&g, "CREATE INDEX pair_p1_p2 FOR (n:Pair) ON (n.p1, n.p2)");
    if unique {
        ddl(&g, "CREATE CONSTRAINT pair_p1_unique FOR (n:Pair) REQUIRE n.p1 IS UNIQUE");
    }
    g.begin_txn().expect("begin the corpus");
    ddl(
        &g,
        &format!(
            "UNWIND range(0, {}) AS i CREATE (:Pair {{k: i, p1: 'p1-' + toString(i), p2: 'p2-' + toString(i)}})",
            MEMBERS - 1
        ),
    );
    g.commit_txn().expect("commit the corpus");
    let mut warm = Counters::new();
    for _ in 0..2 {
        let (got, c) = engram_observe::with_counters(|| {
            let q = parse_any("MATCH (n:Pair {p1: 'p1-5', p2: 'p2-5'}) RETURN n.k AS k").expect("parse");
            run_stmt(&g, &q, BTreeMap::new()).expect("the warm seek").rows
        });
        assert_eq!(got, vec![vec![Value::Int(5)]], "the warm seek");
        add(&mut warm, &c);
    }
    (g, warm)
}

/// The nodes holding the new tuple, from the records: a walk of `:Pair` with
/// the columns off, which reads no composite. Answers the count and the
/// walk's counters.
fn holding_the_tuple(g: &Graph) -> (usize, Counters) {
    g.set_columnar_scans(false);
    let (rows, c) = engram_observe::with_counters(|| {
        let q = parse_any("MATCH (n:Pair) RETURN n.p1 AS a, n.p2 AS b").expect("parse");
        run_stmt(g, &q, BTreeMap::new()).expect("the walk").rows
    });
    g.set_columnar_scans(true);
    let n = rows
        .iter()
        .filter(|r| r.first() == Some(&Value::Str(NEW_P1.into())) && r.get(1) == Some(&Value::Str(NEW_P2.into())))
        .count();
    (n, c)
}

/// The read of the new tuple through the composite, then its `CREATE` where
/// the read found none, as `mode` runs them: in one explicit transaction, or
/// each as an autocommit statement, the read fed by `UNWIND $rows` in an
/// `UNWIND` case. Answers the read's counters.
fn read_then_create(g: &Graph, mode: Mode) -> Result<Counters, String> {
    let tuple = BTreeMap::from([
        ("a".to_string(), Value::Str(NEW_P1.into())),
        ("b".to_string(), Value::Str(NEW_P2.into())),
    ]);
    let (src, params) = match mode {
        Mode::Unwind => (
            "UNWIND $rows AS r MATCH (n:Pair {p1: r.a, p2: r.b}) RETURN count(n) AS c",
            BTreeMap::from([("rows".to_string(), Value::List(Arc::new(vec![Value::Map(tuple.clone())])))]),
        ),
        _ => ("MATCH (n:Pair {p1: $a, p2: $b}) RETURN count(n) AS c", tuple.clone()),
    };
    let q = parse_any(src).map_err(|e| format!("parse {src}: {e}"))?;
    let found = |rows: &[Vec<Value>]| -> Result<i64, String> {
        match rows {
            [row] => match row.as_slice() {
                [Value::Int(n)] => Ok(*n),
                other => Err(format!("{src}: not a count: {other:?}")),
            },
            other => Err(format!("{src}: not one row: {other:?}")),
        }
    };
    let make = "CREATE (:Pair {k: -2, p1: $a, p2: $b})";
    match mode {
        Mode::Explicit => {
            g.begin_txn().map_err(|e| format!("begin: {e}"))?;
            let (read, c) = engram_observe::with_counters(|| run_stmt(g, &q, params.clone()));
            let n = match read {
                Ok(r) => found(&r.rows),
                Err(e) => Err(format!("run {src}: {e:?}")),
            };
            let n = match n {
                Ok(n) => n,
                Err(e) => {
                    g.rollback_txn();
                    return Err(e);
                }
            };
            if n == 0 {
                let create = parse_any(make).map_err(|e| format!("parse {make}: {e}"))?;
                if let Err(e) = run_stmt(g, &create, tuple.clone()) {
                    g.rollback_txn();
                    return Err(format!("run {make}: {e:?}"));
                }
            }
            g.commit_txn().map_err(|e| format!("commit: {e}"))?;
            Ok(c)
        }
        Mode::Autocommit | Mode::Unwind => {
            let (txn, (read, c)) = g.with_autocommit_txn(g.open_txn(), || {
                engram_observe::with_counters(|| run_stmt(g, &q, params.clone()))
            });
            let n = match read {
                Ok(r) => found(&r.rows),
                Err(e) => Err(format!("run {src}: {e:?}")),
            };
            match n {
                Ok(n) => {
                    g.commit_owned(txn).map_err(|e| format!("commit {src}: {e}"))?;
                    if n == 0 {
                        exec(g, Mode::Autocommit, make, &tuple)?;
                    }
                    Ok(c)
                }
                Err(e) => {
                    g.rollback_owned(txn);
                    Err(e)
                }
            }
        }
    }
}

/// The session's part of `case`: its writes and MERGEs, in order. Answers
/// the MERGEs' counters.
fn session(g: &Graph, case: Case) -> Result<Counters, String> {
    let mut merges = Counters::new();
    match case.shape {
        Shape::CreateThenMerge(who) => {
            create(g, case.mode)?;
            let c = match who {
                Who::Same => merge(g, case.mode)?,
                Who::Another => std::thread::scope(|s| s.spawn(|| merge(g, case.mode)).join())
                    .map_err(|_| "the other session's thread panicked".to_string())??,
            };
            add(&mut merges, &c);
        }
        Shape::TwoMerges => {
            for _ in 0..2 {
                add(&mut merges, &merge(g, case.mode)?);
            }
        }
        Shape::ReadThenCreate => {
            create(g, case.mode)?;
            add(&mut merges, &read_then_create(g, case.mode)?);
        }
    }
    Ok(merges)
}

/// One case: its count of nodes holding the tuple, or the failures that
/// make it prove nothing.
fn run_case(case: Case) -> Result<usize, String> {
    let (g, warm) = corpus(case.unique);
    if !case.unique && COMPOSITE_SERVED.iter().map(|k| count_of(&warm, k)).sum::<u64>() == 0 {
        return Err(format!("{case:?}: setup: the warm seeks took no composite: {warm:?}"));
    }
    let merges = if !case.held {
        session(&g, case)?
    } else {
        let (entered_tx, entered) = channel::<()>();
        let (release, released) = channel::<()>();
        let held = Arc::new(AtomicBool::new(false));
        let (out, held_after, beside) = std::thread::scope(|s| {
            let held_in = Arc::clone(&held);
            let g = &g;
            let beside = s.spawn(move || {
                g.begin_txn().expect("the writer beside: begin");
                g.create_node(&["Elsewhere".to_string()], &BTreeMap::from([("k".to_string(), Value::Int(1))]))
                    .expect("the writer beside's node");
                let (entered_tx, released) = (Mutex::new(entered_tx), Mutex::new(released));
                let fired = Arc::new(AtomicBool::new(false));
                let fired_in = Arc::clone(&fired);
                // Armed only now, so that this transaction's commit is the
                // next one: the session commits only once this window is
                // open.
                g.set_commit_window_hook_for_test(Some(Arc::new(move |_: &Graph, _: u64| {
                    if fired_in.swap(true, Ordering::SeqCst) {
                        return;
                    }
                    held_in.store(true, Ordering::SeqCst);
                    let _ = entered_tx.lock().expect("entered").send(());
                    let _ = released.lock().expect("released").recv_timeout(WAIT);
                    held_in.store(false, Ordering::SeqCst);
                })));
                let committed = g.commit_txn();
                g.set_commit_window_hook_for_test(None);
                (committed.map_err(|e| format!("{e:?}")), fired.load(Ordering::SeqCst))
            });
            let (out, held_after) = if entered.recv_timeout(WAIT).is_err() {
                (Err(format!("{case:?}: setup: the writer beside opened no window")), false)
            } else {
                let out = session(g, case);
                (out, held.load(Ordering::SeqCst))
            };
            let _ = release.send(());
            (out, held_after, beside.join().expect("the writer beside"))
        });
        match beside {
            (Err(e), _) => return Err(format!("{case:?}: setup: the writer beside's commit: {e}")),
            (Ok(()), false) => return Err(format!("{case:?}: setup: the writer beside's commit opened no window")),
            (Ok(()), true) => {}
        }
        if !held_after {
            return Err(format!("{case:?}: setup: the writer beside was not held across the MERGE"));
        }
        out?
    };
    let roads = probed_by(&merges);
    if !case.unique && roads.is_empty() {
        return Err(format!(
            "{case:?}: setup: no statement probed the composite by any of {PROBED_COMPOSITE:?}: {merges:?}"
        ));
    }
    let (n, walk) = holding_the_tuple(&g);
    if let Some((k, _)) = walk.iter().find(|(k, v)| k.starts_with("graph.composite") && **v > 0) {
        return Err(format!("{case:?}: setup: the count read a composite ({k})"));
    }
    eprintln!("{case:?}: probed by {roads:?}");
    // Asked after the answer: a second node is the finding, whatever the read
    // counted; one node says something of the fix only where it was used.
    if matches!(case.shape, Shape::ReadThenCreate) && case.held && n == 1 && count_of(&merges, CARRIED_ABOVE_A_HELD_STAMP) == 0 {
        return Err(format!(
            "{case:?}: setup: the read probed the composite by {roads:?} and carried nothing above a stamp the \
             writer beside held ({CARRIED_ABOVE_A_HELD_STAMP}): {merges:?}"
        ));
    }
    Ok(n)
}

/// Every case of `cases`: each must count one node holding the tuple.
fn each_counts_one(cases: &[Case]) {
    let mut failures = Vec::new();
    for &case in cases {
        match run_case(case) {
            Ok(1) => eprintln!("{case:?}: one node"),
            Ok(n) => failures.push(format!("{case:?}: {n} nodes hold the tuple, not one")),
            Err(e) => failures.push(e),
        }
    }
    assert!(failures.is_empty(), "{} failure(s):\n{}", failures.len(), failures.join("\n"));
}

const MODES: [Mode; 3] = [Mode::Autocommit, Mode::Explicit, Mode::Unwind];

#[test]
fn a_merge_by_the_session_that_created_the_node_makes_no_second_node() {
    let cases: Vec<Case> = MODES
        .iter()
        .map(|&mode| Case { shape: Shape::CreateThenMerge(Who::Same), mode, unique: false, held: true })
        .collect();
    each_counts_one(&cases);
}

#[test]
fn a_merge_by_another_session_makes_no_second_node() {
    let cases: Vec<Case> = MODES
        .iter()
        .map(|&mode| Case { shape: Shape::CreateThenMerge(Who::Another), mode, unique: false, held: true })
        .collect();
    each_counts_one(&cases);
}

#[test]
fn a_second_merge_of_a_new_tuple_makes_no_second_node() {
    let cases: Vec<Case> =
        MODES.iter().map(|&mode| Case { shape: Shape::TwoMerges, mode, unique: false, held: true }).collect();
    each_counts_one(&cases);
}

#[test]
fn a_read_that_finds_nothing_and_creates_makes_no_second_node() {
    let cases: Vec<Case> =
        MODES.iter().map(|&mode| Case { shape: Shape::ReadThenCreate, mode, unique: false, held: true }).collect();
    each_counts_one(&cases);
}

#[test]
fn with_a_uniqueness_constraint_on_one_of_the_keys_a_merge_makes_no_second_node() {
    let cases: Vec<Case> = [Shape::CreateThenMerge(Who::Same), Shape::TwoMerges]
        .iter()
        .flat_map(|&shape| MODES.iter().map(move |&mode| Case { shape, mode, unique: true, held: true }))
        .collect();
    each_counts_one(&cases);
}

#[test]
fn with_no_writer_held_a_merge_makes_no_second_node() {
    let cases: Vec<Case> = [
        Shape::CreateThenMerge(Who::Same),
        Shape::CreateThenMerge(Who::Another),
        Shape::TwoMerges,
        Shape::ReadThenCreate,
    ]
    .iter()
    .flat_map(|&shape| MODES.iter().map(move |&mode| Case { shape, mode, unique: false, held: false }))
    .collect();
    each_counts_one(&cases);
}
