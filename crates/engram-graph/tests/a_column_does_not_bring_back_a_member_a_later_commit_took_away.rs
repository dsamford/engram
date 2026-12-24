// Real threads: a second commit on another thread, landing inside the first
// commit's window, is the behaviour under test, and the wide lane's executor
// runs scoped workers.
#![allow(clippy::disallowed_methods)]
//! A cached column does not bring back a member that a later-stamped commit
//! took away, when the earlier commit, which set the member's property, takes
//! its step last (ledger L-2545).
//!
//! Commit A sets `score` of member `x` to `A_SETS` and is held in its window,
//! its rows visible; commit B begins then, deletes `x`, or takes the label
//! from it, commits at the later stamp and takes its step; then A takes its
//! step. A's note carries the value it wrote; B's carries `x` gone, or is a
//! label note the fold reads again. The fold keeps B's, the newer, so `x` is
//! not counted. A node that left the label is read back into the column with
//! its value (the fold's gather does not ask for the label), and the reads
//! that take the column take its members alone.
//!
//! Reads come before both commits, between the two steps and after both: at
//! each the count and the sum answer as the records do, and `x` is not
//! counted once B has stepped. Between the steps A still publishes, so no
//! read folds. Re-stamp and fold on, the property indexed and not, in every
//! lane.
//!
//! A net, not a pin: a fold that kept A's older note would put `A_SETS` back
//! into the column for `x`, and the answer would not change, since the reads
//! that take a column take its label's members alone and `x` is not one. It
//! holds the answer under a schedule whose notes the fold now orders by
//! stamp, so a change to how a column's reads take its members is caught
//! here.

use std::collections::BTreeMap;

use engram_cypher::Value;
use engram_graph::Graph;

#[path = "support/morsel_exec.rs"]
mod morsel_exec;

#[path = "support/held_commits.rs"]
mod held_commits;

use held_commits::{
    COUNT, Commit, Counters, FOLDED, LANES, Lane, MEMBERS, SERVED, STEPPED_OUT_OF_ORDER, SUM, add, commit_held_and_step_in,
    corpus, count_of, in_lane, in_txn, int, records,
};

/// The member A sets and B takes away: one no corpus relationship touches.
const X_KEY: usize = 500;
const A_SETS: i64 = 100;

#[derive(Clone, Copy, Debug)]
enum TakenBy {
    /// B deletes `x`.
    Delete,
    /// B takes the label from `x`, which keeps its `score`.
    LabelRemoval,
}

struct Case {
    took_column: bool,
    failures: Vec<String>,
    last: Counters,
}

fn case(taken_by: TakenBy, indexed: bool, lane: Lane) -> Case {
    let at = format!("{taken_by:?}, {}, {lane:?}", if indexed { "indexed" } else { "not indexed" });
    let mut failures = Vec::new();
    let (g, ids, _) = corpus(true, true, indexed);
    in_lane(&g, lane);
    let x = ids[X_KEY];

    let recs = records(&g, &ids, &[]);
    assert_eq!(int(&g, SUM).0, recs.sum(), "{at}: the sum before the commits, cold");
    let (warm, c) = int(&g, SUM);
    assert_eq!(warm, recs.sum(), "{at}: the sum before the commits, warm");
    assert_eq!(int(&g, COUNT).0, MEMBERS, "{at}: the count before the commits");
    let took_column = count_of(&c, SERVED) > 0;

    let a = |g: &Graph| in_txn(g, || g.set_prop(true, x, "score", &Value::Int(A_SETS)));
    let b = |g: &Graph| {
        in_txn(g, || match taken_by {
            TakenBy::Delete => g.delete_node(x, true),
            TakenBy::LabelRemoval => g.remove_labels(x, &["Item".to_string()]),
        })
    };
    let mut last = Counters::new();
    let mut gaps = Vec::new();
    // B, stamped later, steps first.
    let commits: [Commit<'_>; 2] = [&a, &b];
    let held = commit_held_and_step_in(&g, &commits, &[1, 0], |j, still| {
        let recs = records(&g, &ids, &[]);
        let (sum, cs) = int(&g, SUM);
        let (count, cc) = int(&g, COUNT);
        let between = if still > 0 { "between the steps" } else { "after both steps" };
        if sum != recs.sum() || count != recs.count() {
            gaps.push(format!(
                "{between} (commit {j} last): sum {sum} and count {count}, the records {} and {}",
                recs.sum(),
                recs.count()
            ));
        }
        if count != MEMBERS - 1 || recs.members().any(|(id, _)| *id == x) {
            gaps.push(format!("{between}: x is counted, or the records hold it a member: count {count}"));
        }
        if still > 0 && count_of(&cs, FOLDED) + count_of(&cc, FOLDED) > 0 {
            gaps.push(format!("{between}: a read folded while A published"));
        }
        if still == 0 {
            last = cs;
        }
    });
    failures.extend(gaps.into_iter().map(|line| format!("{at}: {line}")));
    if held.iter().any(|h| !h.committed()) || held.iter().any(|h| h.ts.is_none()) {
        failures.push(format!(
            "{at}: setup: both commits held and committed: {:?}",
            held.iter().map(|h| (h.ts, h.outcome.clone())).collect::<Vec<_>>()
        ));
    } else if held[0].ts >= held[1].ts {
        failures.push(format!("{at}: setup: B's stamp {:?} is not after A's {:?}", held[1].ts, held[0].ts));
    }
    if count_of(&held[0].counters, STEPPED_OUT_OF_ORDER) != 1 {
        failures.push(format!("{at}: A stepped after B, uncounted"));
    }
    let after = records(&g, &ids, &[]);
    let x_now = after.nodes.get(&x);
    match taken_by {
        TakenBy::Delete if x_now.is_some() => failures.push(format!("{at}: the record of x is still there")),
        TakenBy::LabelRemoval if x_now.and_then(|r| r.props.get("score")) != Some(&Value::Int(A_SETS)) => {
            failures.push(format!("{at}: the record of x does not hold A's score: {x_now:?}"));
        }
        _ => {}
    }
    Case {
        took_column,
        failures,
        last,
    }
}

fn in_every_lane(taken_by: TakenBy) {
    let (mut took, mut folded_last) = (0usize, 0usize);
    let mut failures = Vec::new();
    let mut last = Counters::new();
    for indexed in [false, true] {
        for lane in LANES {
            let c = case(taken_by, indexed, lane);
            if c.took_column {
                took += 1;
                folded_last += usize::from(count_of(&c.last, FOLDED) > 0);
                add(&mut last, &c.last);
            }
            failures.extend(c.failures);
        }
    }
    eprintln!(
        "{taken_by:?}: {took} case(s) served the sum from the column before the commits; the read after both steps \
         folded in {folded_last} and moved {:?}",
        last.iter().filter(|(k, _)| k.starts_with("graph.property column")).collect::<BTreeMap<_, _>>()
    );
    assert!(took > 0, "{taken_by:?}: no lane served the sum from the column, so this proves nothing");
    assert!(failures.is_empty(), "{taken_by:?}: {} failure(s):\n{}", failures.len(), failures.join("\n"));
}

#[test]
fn a_column_does_not_bring_back_a_member_a_later_commit_deleted() {
    in_every_lane(TakenBy::Delete);
}

#[test]
fn a_column_does_not_bring_back_a_member_a_later_commit_took_the_label_from() {
    in_every_lane(TakenBy::LabelRemoval);
}
