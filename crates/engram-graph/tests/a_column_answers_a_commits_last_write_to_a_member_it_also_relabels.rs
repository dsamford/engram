// The wide lane's executor runs scoped workers.
#![allow(clippy::disallowed_methods)]
//! A cached column answers the last of a commit's writes to one member when
//! the commit sets the member's `score` twice and changes its labels between
//! the two, and takes the value of a node a commit gives its label and a
//! value from what the commit left (ledger L-2545).
//!
//! A commit notes a node it changed on a column once for each way it touched
//! it, all at its stamp: a label note where it moved the node into or out of
//! the column's label, which carries nothing and is read again, and a
//! property note, which carries the commit's final record. A fold keeps a
//! node's newest note, and of notes of one stamp the one that came last: the
//! property note, since a commit notes a node's label before its property.
//! The order cannot change the answer, which is the commit's last write
//! either way; it changes how the fold has it.
//!
//! Two of the tests are a net, not a pin: they pass on a fold that keeps a
//! node's last note whatever its stamp, and on one that keeps the earlier of
//! two notes of one stamp. The commit sets `score` of `x` to `FIRST`, changes
//! its labels, sets `score` to `LAST`, and every read after it answers as the
//! records do. Two ways of changing the labels: another label added, and the
//! column's own label taken away and given back, which leaves `x`'s
//! membership as it was, so the commit notes no label of it on the column.
//!
//! The third pins the tie-break between two notes of one stamp, not the
//! defect of ledger L-2545: a node not of the label, `w`, is given it and a
//! `score` by one commit, which notes it twice on the column at one stamp,
//! by its label and by its property. The fold after it takes `w`'s value
//! from what the commit left and reads no node: kept the earlier note, it
//! would read `w` again. The sum is the same either way, so it passes on a
//! fold that keeps a node's last note whatever its stamp, and fails under
//! the canary that keeps the earlier of two notes of one stamp by its trace
//! counters alone. Re-stamp and fold on, the property indexed and not, in
//! every lane.

use std::collections::BTreeMap;

use engram_cypher::Value;
use engram_graph::{Graph, GraphError};

#[path = "support/morsel_exec.rs"]
mod morsel_exec;

#[path = "support/held_commits.rs"]
mod held_commits;

use held_commits::{
    BY_READING, Counters, FOLDED, FROM_WRITES, LANES, Lane, SERVED, SUM, WRITTEN_KEY, add, corpus, count_of, in_lane,
    in_txn, int, records,
};

const X_KEY: usize = WRITTEN_KEY as usize;
const FIRST: i64 = 111;
const LAST: i64 = 222;
/// The key and the first score of `w`, the node the third test's commit
/// gives the label `Item`.
const W_KEY: i64 = 5_000;
const W_HELD: i64 = 9;

#[derive(Clone, Copy, Debug)]
enum Relabel {
    /// `:Flagged` added.
    AnotherLabelAdded,
    /// `:Item` taken away and given back.
    ItsLabelTakenAndGivenBack,
    /// `w`, of `:Spare` alone, given `:Item` and its `score` set: the
    /// commit's label note and property note of one node at one stamp.
    ItsLabelGivenToAnotherNode,
}

/// The commit: on `x`, or on `w` where the label goes to another node.
fn commit(g: &Graph, x: u64, w: u64, relabel: Relabel) -> Result<(), String> {
    in_txn(g, || -> Result<(), GraphError> {
        match relabel {
            Relabel::AnotherLabelAdded => {
                g.set_prop(true, x, "score", &Value::Int(FIRST))?;
                g.add_labels(x, &["Flagged".to_string()])?;
                g.set_prop(true, x, "score", &Value::Int(LAST))
            }
            Relabel::ItsLabelTakenAndGivenBack => {
                g.set_prop(true, x, "score", &Value::Int(FIRST))?;
                g.remove_labels(x, &["Item".to_string()])?;
                g.add_labels(x, &["Item".to_string()])?;
                g.set_prop(true, x, "score", &Value::Int(LAST))
            }
            Relabel::ItsLabelGivenToAnotherNode => {
                g.add_labels(w, &["Item".to_string()])?;
                g.set_prop(true, w, "score", &Value::Int(LAST))
            }
        }
    })
}

struct Case {
    took_column: bool,
    failures: Vec<String>,
    first: Counters,
}

fn case(relabel: Relabel, indexed: bool, lane: Lane) -> Case {
    let at = format!("{relabel:?}, {}, {lane:?}", if indexed { "indexed" } else { "not indexed" });
    let mut failures = Vec::new();
    let (g, mut ids, _) = corpus(true, true, indexed);
    in_lane(&g, lane);
    let x = ids[X_KEY];
    let w = g
        .create_node(
            &["Spare".to_string()],
            &BTreeMap::from([("key".to_string(), Value::Int(W_KEY)), ("score".to_string(), Value::Int(W_HELD))]),
        )
        .unwrap_or_else(|e| panic!("{at}: create w: {e}"));
    ids.push(w);

    let before = records(&g, &ids, &[]).sum();
    assert_eq!(int(&g, SUM).0, before, "{at}: the sum before the commit, cold");
    let (warm, c) = int(&g, SUM);
    assert_eq!(warm, before, "{at}: the sum before the commit, warm");
    let took_column = count_of(&c, SERVED) > 0;

    if let Err(e) = commit(&g, x, w, relabel) {
        failures.push(format!("{at}: the commit was refused: {e}"));
    }
    let recs = records(&g, &ids, &[]);
    let written = if matches!(relabel, Relabel::ItsLabelGivenToAnotherNode) { w } else { x };
    let held = recs.nodes.get(&written).and_then(|r| r.props.get("score").cloned());
    if held != Some(Value::Int(LAST)) || !recs.nodes.get(&written).is_some_and(|r| r.labels.contains("Item")) {
        failures.push(format!("{at}: the record of the node written: {:?}", recs.nodes.get(&written)));
    }
    let (first, c1) = int(&g, SUM);
    // The one node the commit noted, `w`, twice at one stamp: taken from
    // what the commit left, never read again.
    let joined = matches!(relabel, Relabel::ItsLabelGivenToAnotherNode);
    let read_w = count_of(&c1, BY_READING) != 0 || count_of(&c1, FROM_WRITES) == 0;
    if joined && took_column && count_of(&c1, FOLDED) > 0 && read_w {
        failures.push(format!(
            "{at}: the fold after the commit read {} node(s) and took {} from what the commit left, not w from \
             its property note",
            count_of(&c1, BY_READING),
            count_of(&c1, FROM_WRITES)
        ));
    }
    let (second, _) = int(&g, SUM);
    for (n, got) in [("first", first), ("second", second)] {
        if got != recs.sum() {
            let which = match relabel {
                Relabel::ItsLabelGivenToAnotherNode if got - recs.sum() == -LAST => ": w not counted",
                Relabel::ItsLabelGivenToAnotherNode => "",
                _ if got - recs.sum() == FIRST - LAST => ": x as the commit first set it",
                _ => "",
            };
            failures.push(format!("{at}: the {n} sum after the commit answered {got}, the records {}{which}", recs.sum()));
        }
    }
    Case {
        took_column,
        failures,
        first: c1,
    }
}

fn in_every_lane(relabel: Relabel) -> Counters {
    let mut took = 0usize;
    let mut failures = Vec::new();
    let mut first = Counters::new();
    for indexed in [false, true] {
        for lane in LANES {
            let c = case(relabel, indexed, lane);
            if c.took_column {
                took += 1;
                add(&mut first, &c.first);
            }
            failures.extend(c.failures);
        }
    }
    eprintln!(
        "{relabel:?}: {took} case(s) served the sum from the column before the commit; the first reads after it \
         folded {} time(s) and moved {:?}",
        count_of(&first, FOLDED),
        first.iter().filter(|(k, _)| k.starts_with("graph.property column")).collect::<BTreeMap<_, _>>()
    );
    assert!(took > 0, "{relabel:?}: no lane served the sum from the column, so this proves nothing");
    assert!(failures.is_empty(), "{relabel:?}: {} failure(s):\n{}", failures.len(), failures.join("\n"));
    first
}

#[test]
fn a_column_answers_a_commits_last_write_to_a_member_it_gave_another_label() {
    in_every_lane(Relabel::AnotherLabelAdded);
}

#[test]
fn a_column_answers_a_commits_last_write_to_a_member_whose_label_it_took_and_gave_back() {
    in_every_lane(Relabel::ItsLabelTakenAndGivenBack);
}

#[test]
fn a_column_takes_a_joining_members_value_from_its_commit_not_from_its_record() {
    let first = in_every_lane(Relabel::ItsLabelGivenToAnotherNode);
    // The fold ran, or the order of the two notes was not tested.
    assert!(count_of(&first, FOLDED) > 0, "no read after the commit folded its notes, so this proves nothing");
}
