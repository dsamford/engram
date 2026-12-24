// Real threads: a second commit on another thread, landing inside the first
// commit's window, is the behaviour under test, and the wide lane's executor
// runs scoped workers.
#![allow(clippy::disallowed_methods)]
//! A note stamped below a note its cached column has already folded is not
//! decoded: its node is read again from its record (ledger L-2545).
//!
//! Every commit of a graph publishes from before its stamp is allocated
//! until its step, and no fold that serves takes notes while one publishes,
//! so no note arrives below a stamp its column folded. The column keeps the
//! highest stamp it folded (`folded_ts`) all the same, and reads a node whose
//! newest note is older again rather than take what the note carried: the
//! commit that stamped it may have been replaced by one the column holds.
//!
//! The test seam `Graph::fold_prop_column_past_publishers_for_test` folds as
//! a fold beside a publishing commit would. Commit A, setting `score` of `x`
//! to `A_SETS_X` and of `y` to `A_SETS_Y`, is held in its window, its rows
//! visible and its step not taken; on another thread commit B sets `score`
//! of `x` to `B_SETS_X`, commits at a later stamp, takes its step, and the
//! seam folds B's note. Then A takes its step and notes `x` and `y` at its
//! older stamp: `x`'s note carries the value B replaced, and `y`'s is of a
//! node the column has never folded. The next read must answer as the
//! records do for both, by reading them again, and say so in its trace and
//! in `engram_property_column_notes_read_again_past_the_folded_stamp_total`:
//! once its fold has landed, two nodes, since each of A's notes carries what
//! A wrote and would have been decoded.
//!
//! Each wrong answer moves the sum by its own amount: `x` decoded from A's
//! note by `B_SETS_X - A_SETS_X`, `y` left at its old score by
//! `A_SETS_Y - Y_HELD`.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engram_cypher::Value;
use engram_graph::Graph;

#[path = "support/morsel_exec.rs"]
mod morsel_exec;

#[path = "support/held_commits.rs"]
mod held_commits;

use held_commits::{
    BY_READING, Counters, FOLDED, LANES, Lane, READ_AGAIN, SERVED, SUM, WRITTEN_KEY, add, corpus, count_of, in_lane,
    int, records,
};

/// The member the column folds B's note of, and the one it has never folded.
const X_KEY: usize = WRITTEN_KEY as usize;
const Y_KEY: usize = X_KEY + 1;
/// What A sets, and B.
const A_SETS_X: i64 = 100;
const A_SETS_Y: i64 = 300;
const B_SETS_X: i64 = 200;
/// `y`'s score in the corpus.
const Y_HELD: i64 = Y_KEY as i64;

/// What the two commits and the seam's fold did, as the hook and B's thread
/// saw it.
#[derive(Debug)]
struct Steps {
    a_ts: u64,
    seq_held: u64,
    /// Whether the cache held the `Item.score` column as A's window opened.
    held: bool,
    /// B's commit point and the sequence once it returned, or why not.
    b: Result<(u64, u64), String>,
    /// Whether the seam folded B's note.
    seam_folded: bool,
}

/// B: `score` of `x` set to `B_SETS_X` in a transaction of its own. Its
/// commit point and the sequence once it returned, or why it was refused.
fn b_commits(g: &Graph, x: u64) -> Result<(u64, u64), String> {
    g.begin_txn().map_err(|e| format!("begin: {e}"))?;
    if let Err(e) = g.set_prop(true, x, "score", &Value::Int(B_SETS_X)) {
        g.rollback_txn();
        return Err(format!("set: {e}"));
    }
    g.commit_txn().map_err(|e| format!("commit: {e}"))?;
    Ok((g.commit_point(), g.commit_seq()))
}

/// Commit A in a transaction of its own and, inside its window, commit B on
/// another thread and fold the column past A with the seam.
fn a_held_while_b_commits_and_folds(g: &Graph, x: u64, y: u64) -> Option<Steps> {
    let (ask, asked) = channel::<()>();
    let (tell, told) = channel::<(Result<(u64, u64), String>, bool)>();
    let slot: Arc<Mutex<Option<Steps>>> = Arc::new(Mutex::new(None));
    std::thread::scope(|s| {
        s.spawn(move || {
            if asked.recv().is_err() {
                return;
            }
            let b = b_commits(g, x);
            let seam_folded = b.is_ok() && g.fold_prop_column_past_publishers_for_test("Item", "score");
            let _ = tell.send((b, seam_folded));
        });
        g.begin_txn().expect("begin A");
        g.set_prop(true, x, "score", &Value::Int(A_SETS_X)).expect("A's set of x");
        g.set_prop(true, y, "score", &Value::Int(A_SETS_Y)).expect("A's set of y");
        let (ask, told, held) = (Mutex::new(ask), Mutex::new(told), Arc::clone(&slot));
        g.set_commit_window_hook_for_test(Some(Arc::new(move |g: &Graph, ts: u64| {
            let seq_held = g.commit_seq();
            let column = g.cached_prop_columns().iter().any(|(l, p, presence)| l == "Item" && p == "score" && !presence);
            ask.lock().expect("ask").send(()).expect("B's thread is waiting");
            let (b, seam_folded) = told
                .lock()
                .expect("told")
                .recv_timeout(Duration::from_secs(120))
                .expect("B's commit inside A's window");
            *held.lock().expect("held") = Some(Steps {
                a_ts: ts,
                seq_held,
                held: column,
                b,
                seam_folded,
            });
        })));
        let committed = g.commit_txn();
        g.set_commit_window_hook_for_test(None);
        committed.expect("A's commit");
    });
    slot.lock().expect("held").take()
}

struct Case {
    took_column: bool,
    read_again: u64,
    line: String,
    failures: Vec<String>,
    first: Counters,
}

fn case(indexed: bool, lane: Lane) -> Case {
    let at = format!("{}, {lane:?}", if indexed { "indexed" } else { "not indexed" });
    let mut failures = Vec::new();
    let (g, ids, _) = corpus(true, true, indexed);
    in_lane(&g, lane);
    let (x, y) = (ids[X_KEY], ids[Y_KEY]);

    let want = records(&g, &ids, &[]).sum();
    assert_eq!(int(&g, SUM).0, want, "{at}: the sum before the commits, cold");
    let (warm, c) = int(&g, SUM);
    assert_eq!(warm, want, "{at}: the sum before the commits, warm");
    let took_column = count_of(&c, SERVED) > 0;

    let steps = a_held_while_b_commits_and_folds(&g, x, y);
    let recs = records(&g, &ids, &[]);
    let score = |id: u64| recs.nodes.get(&id).and_then(|r| r.props.get("score").cloned());
    let (first, c1) = int(&g, SUM);
    let (second, _) = int(&g, SUM);
    let read_again = count_of(&c1, READ_AGAIN);

    match &steps {
        None => failures.push(format!("{at}: setup: A opened no window")),
        Some(s) => {
            match &s.b {
                Err(e) => failures.push(format!("{at}: setup: B was refused inside A's window: {e}")),
                Ok((b_ts, seq_after_b)) => {
                    if *b_ts <= s.a_ts {
                        failures.push(format!("{at}: setup: B's stamp {b_ts} is not after A's {}", s.a_ts));
                    }
                    if *seq_after_b != s.seq_held + 1 {
                        failures.push(format!("{at}: setup: B did not step while A was held"));
                    }
                }
            }
            if took_column {
                if !s.held {
                    failures.push(format!("{at}: setup: the column was not held as A's window opened"));
                }
                if !s.seam_folded {
                    failures.push(format!("{at}: setup: the seam did not fold B's note before A's step"));
                }
                // x's note and y's, both below B's folded stamp and both
                // carrying what A wrote: counted once the fold landed.
                if read_again != 2 {
                    failures.push(format!(
                        "{at}: the first read after A's step read {read_again} note(s) again, not x's and y's \
                         (folded {}, by reading {})",
                        count_of(&c1, FOLDED),
                        count_of(&c1, BY_READING)
                    ));
                }
            }
        }
    }
    if score(x) != Some(Value::Int(B_SETS_X)) || score(y) != Some(Value::Int(A_SETS_Y)) {
        failures.push(format!("{at}: the records hold x {:?} and y {:?}", score(x), score(y)));
    }
    let records_sum = recs.sum();
    for (n, got) in [("first", first), ("second", second)] {
        if got != records_sum {
            let off = got - records_sum;
            let which = if off == A_SETS_X - B_SETS_X {
                "x as A's older note carried it"
            } else if off == Y_HELD - A_SETS_Y {
                "y as the column held it before A"
            } else if off == A_SETS_X - B_SETS_X + Y_HELD - A_SETS_Y {
                "x as A's note carried it and y as the column held it"
            } else {
                "neither x's nor y's difference alone"
            };
            failures.push(format!("{at}: the {n} sum after both commits answered {got}, the records {records_sum}: {which}"));
        }
    }
    Case {
        took_column,
        read_again,
        line: format!("{at}: took column {took_column}: {steps:?}; read again {read_again}; sum {first} then {second}"),
        failures,
        first: c1,
    }
}

#[test]
fn a_note_older_than_a_folded_note_is_read_from_its_record() {
    let before = engram_graph::counters::PROP_COLUMN_NOTES_READ_AGAIN_PAST_THE_FOLDED_STAMP.load(Relaxed);
    let (mut took, mut read_again, mut failures, mut first) = (0usize, 0u64, Vec::new(), Counters::new());
    for indexed in [false, true] {
        for lane in LANES {
            let c = case(indexed, lane);
            eprintln!("{}", c.line);
            if c.took_column {
                took += 1;
                read_again += c.read_again;
                add(&mut first, &c.first);
            }
            failures.extend(c.failures);
        }
    }
    let after = engram_graph::counters::PROP_COLUMN_NOTES_READ_AGAIN_PAST_THE_FOLDED_STAMP.load(Relaxed);
    eprintln!(
        "{took} of {} cases served the sum from the column; {read_again} note(s) read again; the first reads moved \
         {:?}",
        2 * LANES.len(),
        first.iter().filter(|(k, _)| k.starts_with("graph.property column")).collect::<BTreeMap<_, _>>()
    );
    assert!(took > 0, "no lane served the sum from the column, so this proves nothing");
    if after - before < read_again {
        failures.push(format!(
            "the exported count of notes read again rose by {}, the traces counted {read_again}",
            after - before
        ));
    }
    assert!(failures.is_empty(), "{} failure(s):\n{}", failures.len(), failures.join("\n"));
}
