//! What is read of relationships' properties, asked of [`Graph::rel_props_aligned`] itself: what
//! the statement's meter is told against what stands, by the sizes of the lists there are; what is
//! asked before a column to keep is made; and that the answer is the records', kept or not.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_key::{Namespace, Realm};
use engram_store::Store;

use super::*;
use crate::stmt_memory::{Holder, alone, test_meter, with_meter};

const MADE: &str = "graph.relationship property values made into a column to keep";
const KEPT: &str = "graph.relationship property values kept for the next statement";
const SERVED: &str = "graph.relationship property served from values already read";
const OVER: &str = "graph.relationship property values not kept: over budget";

const PIPES: usize = 3_000;

/// Pipes from tap to pot: each with a `flow`, nine in ten with a `mark` of a hundred letters.
fn pipes() -> (Graph, Vec<u64>) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let node = |label: &str| g.create_node(&[label.to_string()], &BTreeMap::new()).expect("a node");
    let (tap, pot) = (node("Tap"), node("Pot"));
    let ids = (0..PIPES)
        .map(|i| {
            let mut props = BTreeMap::from([("flow".to_string(), Value::Int(i as i64))]);
            if i % 10 != 0 {
                props.insert("mark".to_string(), Value::Str(format!("{i:0100}")));
            }
            g.create_rel(tap, "FILLS", pot, &props).expect("a relationship")
        })
        .collect();
    (g, ids)
}

type Counts = BTreeMap<String, u64>;

fn read(g: &Graph, props: &[&str], ids: &[u64]) -> (Vec<Vec<Value>>, Counts) {
    let props: Vec<String> = props.iter().map(|p| (*p).to_string()).collect();
    let (read, counts) = engram_observe::with_counters(|| g.rel_props_aligned(&props, ids));
    (read.expect("read").expect("answered here"), counts)
}

fn count(counts: &Counts, what: &str) -> u64 {
    counts.get(what).copied().unwrap_or(0)
}

/// `prop` of each of `ids`, by its record.
fn by_record(g: &Graph, prop: &str, ids: &[u64]) -> Vec<Value> {
    ids.iter()
        .map(|id| g.rel(*id).expect("read").expect("there").props.get(prop).cloned().unwrap_or(Value::Null))
        .collect()
}

/// What a column of values takes, its places and its values' own.
fn weighs(column: &Vec<Value>) -> u64 {
    (column.capacity() * std::mem::size_of::<Value>() + column.iter().map(Value::heap_bytes).sum::<usize>()) as u64
}

/// `mark` of every pipe read under a meter of its own: the answer, what was counted, and the meter.
fn metered(g: &Graph, ids: &[u64], realm: u32) -> (Vec<Value>, Counts, Arc<Holder>) {
    let meter = test_meter(realm);
    let (mut read, counts) = with_meter(Some(Arc::clone(&meter)), || read(g, &["mark"], ids));
    (read.remove(0), counts, meter)
}

/// The answer and the column kept stand together as the second is made, and nothing else of their
/// size does.
#[test]
fn what_stands_as_values_are_kept_is_on_the_meter() {
    let _alone = alone();
    let (g, ids) = pipes();
    let (answer, counts, meter) = metered(&g, &ids, 46);
    assert_eq!(count(&counts, MADE), PIPES as u64, "the premise: a column was made to be kept: {counts:?}");
    assert_eq!(count(&counts, KEPT), 1, "the premise: and kept: {counts:?}");
    let kept = g.memory_report().rel_prop_bytes as u64;
    assert!(kept >= (PIPES * SLOT + PIPES / 10 * 9 * 100) as u64, "the premise: the report has it, {kept}");
    let (stood, peak) = (weighs(&answer) + kept, meter.peak());
    assert!(peak >= stood, "an answer and the column kept of it stood at {stood} bytes and were told at {peak}");
    // Beside the two, where each stands: two numbers a pipe.
    let beside = (PIPES * 32) as u64;
    assert!(peak < stood + beside, "more is told than an answer and the column kept of it: {peak} bytes for {stood}");
    assert_eq!(meter.held(), 0, "a read that ended is charged still");

    // The next one is served, and makes nothing.
    let (again, counts, _) = metered(&g, &ids, 46);
    assert_eq!((count(&counts, SERVED), count(&counts, MADE)), (1, 0), "{counts:?}");
    assert_eq!(again, answer);
}

/// A byte of the budget is between a column that is made and one that isn't.
#[test]
fn a_column_past_the_budget_is_never_made() {
    let _alone = alone();
    let (g, ids) = pipes();
    let want = by_record(&g, "mark", &ids);
    let (answer, _, _) = metered(&g, &ids, 47);
    assert_eq!(answer, want);
    let fits = g.memory_report().rel_prop_bytes;
    g.set_prop_column_budget(0);
    assert_eq!(g.memory_report().rel_prop_bytes, 0, "the premise: nothing is kept now");
    g.set_prop_column_budget(fits);
    let (_, counts, _) = metered(&g, &ids, 47);
    assert_eq!(count(&counts, KEPT), 1, "the premise: at its size it is kept: {counts:?}");

    g.set_prop_column_budget(0);
    g.set_prop_column_budget(fits - 1);
    let (answer, counts, meter) = metered(&g, &ids, 48);
    assert_eq!(count(&counts, OVER), 1, "the premise: a byte less has no room for it: {counts:?}");
    assert_eq!(count(&counts, MADE), 0, "a column was made before it was asked whether it may be kept");
    let both = weighs(&answer) + fits as u64;
    assert!(meter.peak() < both, "what wasn't made was told: {} bytes, both would be {both}", meter.peak());
    assert_eq!(answer, want, "values that aren't kept are answered otherwise");
    assert_eq!(g.memory_report().rel_prop_bytes, 0);
}

/// Two properties, one of them kept in part, so that each lacks others: read from one record, and
/// each value goes to its own relationship, in the answer and in what is kept.
#[test]
fn the_values_answered_and_kept_are_their_records() {
    let (g, ids) = pipes();
    let (mark, flow) = (by_record(&g, "mark", &ids), by_record(&g, "flow", &ids));
    let half: Vec<u64> = ids.iter().copied().step_by(2).collect();
    for budget in [0, 1 << 30] {
        g.set_prop_column_budget(budget);
        let (part, _) = read(&g, &["mark"], &half);
        assert_eq!(part, [by_record(&g, "mark", &half)]);
        let (both, counts) = read(&g, &["flow", "mark"], &ids);
        assert_eq!(count(&counts, "graph.relationship properties read together from one record"), 1, "{counts:?}");
        assert_eq!(count(&counts, SERVED), u64::from(budget > 0), "the premise: half the marks were kept: {counts:?}");
        assert_eq!(both, [flow.clone(), mark.clone()], "with a budget of {budget}, an answer is not its records'");
        let (again, counts) = read(&g, &["mark", "flow"], &ids);
        assert_eq!(count(&counts, SERVED), if budget > 0 { 2 } else { 0 }, "{counts:?}");
        assert_eq!(count(&counts, MADE), 0, "{counts:?}");
        assert_eq!(again, [mark.clone(), flow.clone()], "with a budget of {budget}, what is kept is not its records'");
    }
}
