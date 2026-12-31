//! The memory report's figures of the property columns (ledger L-2555): what
//! their values hold on the heap, what the copies aligned beside them are
//! charged, and those no statement has read within the hour, each read from
//! what a column carries, under the cache's lock, with no value read.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_store::Store;

use crate::reclaim::{UNSERVED_EPOCHS, unserved, use_epoch};
use crate::{Graph, PropColumn, run_query, run_stmt, value_heap_bytes};

fn run(g: &Graph, q: &str) {
    run_query(g, &engram_cypher::parse_statement(q).expect("parse"), BTreeMap::new())
        .unwrap_or_else(|e| panic!("{q}: {e:?}"));
}

/// A write as the server runs it: a statement in a transaction of its own.
fn commit(g: &Graph, q: &str) {
    g.begin_txn().expect("begin");
    run_stmt(g, &engram_cypher::parse_any(q).expect("parse"), BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e:?}"));
    g.commit_txn().expect("commit");
}

/// Member `i`'s text: wider for a higher `i`.
fn text(i: usize) -> Value {
    Value::Str(format!("member {i} {}", "x".repeat(i * 16)))
}

/// Six `:A`, each with a text `p` and an integer `q`, and the columns of
/// both kept as a walk assembles them, with no statement running. The
/// members' ids, ascending, and the heap the text column's values hold.
fn kept() -> (Graph, Vec<u64>, usize) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let mut ids = Vec::new();
    for i in 0..6usize {
        let m = BTreeMap::from([("p".to_string(), text(i)), ("q".to_string(), Value::Int(i as i64))]);
        ids.push(g.create_node(&["A".into()], &m).expect("a member"));
    }
    let p: Vec<(u64, Value)> = ids.iter().enumerate().map(|(i, id)| (*id, text(i))).collect();
    let q: Vec<(u64, Value)> = ids.iter().enumerate().map(|(i, id)| (*id, Value::Int(i as i64))).collect();
    let heap = p.iter().map(|(_, v)| value_heap_bytes(v)).sum::<usize>();
    assert!(g.keep_prop_column("A", "p", g.column_stamp(), PropColumn::Values(Arc::new(p))));
    assert!(g.keep_prop_column("A", "q", g.column_stamp(), PropColumn::Values(Arc::new(q))));
    (g, ids, heap)
}

/// THE REPORT NAMES WHAT THE COLUMNS' VALUES HOLD ON THE HEAP AND WHAT THE
/// ALIGNED COPIES BESIDE THEM ARE CHARGED, AS EACH COLUMN IS CHARGED. The
/// text column's values hold their strings' bytes past their slots; the
/// integer column's hold none. A copy of the text column aligned to the
/// label's members, kept beside it, is charged what a value slot takes and 8
/// bytes a member id, each for its length and its room of 256 (ledger L-2626), and
/// its values' heap, and adds that to the columns' bytes and to nothing else.
#[test]
fn the_report_names_the_columns_values_heap_and_their_aligned_copies_as_each_is_charged() {
    let (g, ids, heap) = kept();
    let r = g.memory_report();
    assert_eq!(r.prop_columns, 2);
    assert!(heap > 0, "the fixture's text holds no heap");
    assert_eq!(r.prop_column_value_bytes, heap, "the values' heap is not the text column's");
    assert_eq!(r.prop_column_aligned_bytes, 0, "an aligned copy was counted before any was made");

    let a = g.prop_column_aligned("A", "p", &ids).expect("aligned");
    let copy = (a.len() + 256) * std::mem::size_of::<Value>() + a.iter().map(value_heap_bytes).sum::<usize>() + (ids.len() + 256) * 8;
    let after = g.memory_report();
    assert_eq!(after.prop_column_aligned_bytes, copy, "the aligned copy kept is not charged as the cache charges it");
    assert_eq!(after.prop_column_value_bytes, heap, "an aligned copy changed what the columns' values hold");
    assert_eq!(after.prop_column_bytes, r.prop_column_bytes + copy);
}

/// A FOLD CHARGES WHAT THE FOLDED VALUES HOLD. A column read by a statement
/// is kept; a commit writes a wider text to one member, noted on the column;
/// the next serve folds the note in. What the report names of the values'
/// heap is the folded column's: the wider text's bytes in place of the old.
#[test]
fn a_fold_charges_the_heap_the_folded_values_hold() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_restamp(true);
    run(&g, "UNWIND range(0, 599) AS i CREATE (:A {i: i, p: 'v' + toString(i)})");
    run(&g, "MATCH (a:A) RETURN a.i AS i, a.p AS p");
    let before = g.memory_report();
    assert!(before.prop_columns >= 2, "the read kept no columns: {before:?}");
    commit(&g, "MATCH (a:A) WHERE a.i = 5 SET a.p = 'a wider text than v5'");
    assert!(g.prop_column("A", "p", false).is_some(), "the column was not served");
    let (heap, folds) = {
        let cache = g.prop_columns.lock().unwrap_or_else(|e| e.into_inner());
        let heap = cache
            .entries
            .values()
            .map(|e| match &e.col {
                PropColumn::Values(v) => v.iter().map(|(_, x)| value_heap_bytes(x)).sum::<usize>(),
                PropColumn::Presence(_) => 0,
            })
            .sum::<usize>();
        (heap, cache.entries.values().map(|e| e.folds).max().unwrap_or(0))
    };
    assert!(folds >= 1, "no fold landed on a column, so this test did not test a fold");
    let after = g.memory_report();
    assert_eq!(after.prop_column_value_bytes, heap, "the report's heap is not the columns' as they hold it now");
    assert_eq!(
        after.prop_column_value_bytes,
        before.prop_column_value_bytes + "a wider text than v5".len() - "v5".len(),
        "the fold did not charge the wider text in place of the old"
    );
}

/// A COLUMN NO STATEMENT HAS READ WITHIN THE HOUR IS UNSERVED, WITH ITS
/// BYTES. The hour is in use epochs, one a reclaim wake, read from the
/// column's hot stamp: the epoch of its last read by a running statement,
/// 0 for none. A column read 35,999 epochs ago is served; one read 36,000
/// ago, or never, is not. The gaps a stamp keeps above its epoch count for
/// nothing here.
#[test]
fn a_column_no_statement_has_read_within_the_hour_is_unserved_with_its_bytes() {
    let now = 100_000u32;
    assert!(unserved(0, now), "a column never read was served");
    assert!(!unserved(u64::from(now), now));
    assert!(!unserved(u64::from(now - (UNSERVED_EPOCHS - 1)), now));
    assert!(unserved(u64::from(now - UNSERVED_EPOCHS), now));
    assert!(!unserved((7u64 << 48) | (3u64 << 32) | u64::from(now - 10), now), "a stamp's gaps were read as its epoch");
    assert!(unserved(0, 0), "a column never read was served at the first epoch");

    // Kept with no statement running, neither column has been read; the
    // text column is then read by a statement now.
    let (g, _, _) = kept();
    let all = g.memory_report();
    assert_eq!((all.prop_columns_unserved, all.prop_column_unserved_bytes), (2, all.prop_column_bytes));
    let integers = {
        let mut cache = g.prop_columns.lock().unwrap_or_else(|e| e.into_inner());
        let mut integers = 0;
        for e in cache.entries.values_mut() {
            if e.heap > 0 {
                e.hot_stamp = u64::from(use_epoch());
            } else {
                integers = e.bytes;
            }
        }
        integers
    };
    let r = g.memory_report();
    assert_eq!(r.prop_columns_unserved, 1, "the column read now was counted unserved");
    assert_eq!(r.prop_column_unserved_bytes, integers, "the unserved bytes are not the unread column's");
}
