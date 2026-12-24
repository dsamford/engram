//! A walked label's candidates are tested by the pattern's map from their
//! columns, where the clause has no WHERE (ledger L-2325).
//!
//! An application's osprey sweep asks, for each open wait, `EXISTS {
//! MATCH (:Meadow {targetLabel: 'WorkItem', targetId: w.matchValue})
//! }`; no index covers `targetId`, and every record was read from the store
//! to test the map, for every wait.
//!
//! Held here: the sweep's EXISTS, a NOT EXISTS, a named start, a MATCH and an
//! OPTIONAL MATCH with a map from the row, an integer and a boolean value, a
//! null value and a list value (left to the walk) answer as with the column
//! filter switched off, and the store reads fall; and what a writing
//! transaction records is what the walk recorded (the security session's
//! reading): with precision locking on, a record made meanwhile that the
//! map names refuses its commit, and one it does not name leaves it alone,
//! as with the filter off.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, GraphTxn, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const TESTED: &str = "interp.walked start's candidates were tested by its map from their label's columns";
const GETS: &str = "store.projected gets";

fn counted(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_stmt(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c.into_iter().collect())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// 300 waits, 164 approval records naming every third work item, a
/// priority and a flag on each.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    counted(
        &g,
        "UNWIND range(0, 299) AS i CREATE (:Wait {id: i, matchValue: 'wi-' + toString(i % 400), status: CASE WHEN i % 4 = 0 THEN 'open' ELSE 'settled' END, rank: i % 9, hot: i % 2 = 0})",
    );
    counted(
        &g,
        "UNWIND range(0, 163) AS i CREATE (:Meadow {id: 'ar-' + toString(i), targetLabel: 'WorkItem', targetId: 'wi-' + toString(i * 3), rank: i % 9, hot: i % 3 = 0})",
    );
    counted(&g, "CREATE (:Meadow {id: 'ar-other', targetLabel: 'Other', targetId: 'wi-0'})");
    g
}

#[test]
fn a_maps_test_from_columns_answers_as_the_walk() {
    let g = estate();
    let statements = [
        "MATCH (w:Wait) WHERE w.status = 'open' AND EXISTS { MATCH (:Meadow {targetLabel: 'WorkItem', targetId: w.matchValue}) } RETURN collect(w.id) AS ids",
        "MATCH (w:Wait) WHERE w.status = 'open' AND NOT EXISTS { MATCH (:Meadow {targetLabel: 'WorkItem', targetId: w.matchValue}) } RETURN collect(w.id) AS ids",
        "MATCH (w:Wait) WHERE w.status = 'open' AND EXISTS { MATCH (a:Meadow {targetId: w.matchValue}) } RETURN collect(w.id) AS ids",
        "MATCH (w:Wait) WHERE w.id < 40 MATCH (a:Meadow {targetId: w.matchValue}) RETURN collect([w.id, a.id]) AS pairs",
        "MATCH (w:Wait) WHERE w.id < 40 OPTIONAL MATCH (a:Meadow {targetId: w.matchValue, targetLabel: 'WorkItem'}) RETURN collect([w.id, a.id]) AS pairs",
        "MATCH (w:Wait) WHERE w.id < 40 RETURN collect([w.id, COUNT { MATCH (:Meadow {rank: w.rank, hot: w.hot}) }]) AS counts",
    ];
    // The subqueries take the test (the sweep's form); a clause's own MATCH
    // of this shape is answered by the streaming matcher, which this does not
    // change, and must answer the same.
    for (i, src) in statements.iter().enumerate() {
        let subquery = !matches!(i, 3 | 4);
        let (got, c) = counted(&g, src);
        g.set_writer_column_filter(false);
        let (want, wc) = counted(&g, src);
        g.set_writer_column_filter(true);
        assert_eq!(got, want, "{src}");
        if subquery {
            assert!(count(&c, TESTED) >= 1, "{src}: {c:#?}");
            assert!(count(&c, GETS) < count(&wc, GETS), "{src}: {} store reads against {} with the filter off", count(&c, GETS), count(&wc, GETS));
        }
    }
    // A null value and a list value are left to the walk, and answer as it.
    for src in [
        "MATCH (w:Wait) WHERE w.id < 10 RETURN collect([w.id, EXISTS { MATCH (:Meadow {targetId: CASE WHEN w.id > 100 THEN 'x' END}) }]) AS r",
        "MATCH (w:Wait) WHERE w.id < 10 RETURN collect([w.id, EXISTS { MATCH (:Meadow {targetId: [w.matchValue]}) }]) AS r",
    ] {
        let (got, c) = counted(&g, src);
        g.set_writer_column_filter(false);
        let (want, _) = counted(&g, src);
        g.set_writer_column_filter(true);
        assert_eq!(got, want, "{src}");
        assert_eq!(count(&c, TESTED), 0, "{src}: {c:#?}");
    }
}

/// A MAP VALUE THAT RAISES (the security session's reading) is left to the
/// walk: the statement raises, or answers, as it did with the filter off.
#[test]
fn a_map_value_that_raises_is_left_to_the_walk() {
    let g = estate();
    let outcome = |src: &str| -> Result<Vec<Vec<Value>>, String> {
        let q = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
        run_stmt(&g, &q, BTreeMap::new()).map(|r| r.rows).map_err(|e| format!("{e:?}"))
    };
    for src in [
        "MATCH (w:Wait) WHERE w.id < 3 RETURN collect(EXISTS { MATCH (:Meadow {targetId: w.id / 0}) }) AS r",
        "MATCH (w:Wait) WHERE w.id < 3 RETURN collect(EXISTS { MATCH (:Meadow {targetId: w.matchValue, rank: 1 / (w.id - 1)}) }) AS r",
    ] {
        let got = outcome(src);
        g.set_writer_column_filter(false);
        let want = outcome(src);
        g.set_writer_column_filter(true);
        assert_eq!(got, want, "{src}");
    }
}

/// WHAT A WRITING TRANSACTION RECORDS (the security session's reading): it
/// reads that a wait has no approval, then writes; a record made meanwhile
/// that the map names refuses its commit, and one it does not name does not,
/// with the column filter on as with it off.
#[test]
fn a_record_the_map_names_made_meanwhile_refuses_the_commit() {
    let writer = "MATCH (w:Wait {id: 1}) WHERE NOT EXISTS { MATCH (:Meadow {targetLabel: 'WorkItem', targetId: w.matchValue}) } SET w.flagged = true RETURN count(w) AS n";
    let outcome = |filter: bool, other: &str| -> Result<(), GraphError> {
        let g = estate();
        g.set_precision_locking(true);
        g.set_writer_column_filter(filter);
        let stmt = parse_any(writer).expect("parse");
        let txn: GraphTxn = g.open_txn();
        let ((txn, r), c) = engram_observe::with_counters(|| g.with_txn(txn, || run_stmt(&g, &stmt, BTreeMap::new())));
        let rows = r.expect("the writer").rows;
        assert_eq!(rows, vec![vec![Value::Int(1)]], "wait 1 (wi-1) has no approval");
        let c: BTreeMap<String, u64> = c.into_iter().collect();
        if filter {
            assert!(count(&c, TESTED) >= 1, "the filter was not taken in the transaction: {c:#?}");
        }
        counted(&g, other);
        g.commit_owned(txn)
    };
    let named = "CREATE (:Meadow {id: 'ar-new', targetLabel: 'WorkItem', targetId: 'wi-1'})";
    let unnamed = "CREATE (:Meadow {id: 'ar-new', targetLabel: 'WorkItem', targetId: 'wi-2'})";
    for filter in [true, false] {
        let got = outcome(filter, named);
        assert!(matches!(got, Err(GraphError::TxnConflict)), "filter {filter}: a record the map names, made meanwhile, did not refuse the commit: {got:?}");
        let got = outcome(filter, unnamed);
        assert!(got.is_ok(), "filter {filter}: a record the map does not name, made meanwhile, refused the commit: {got:?}");
    }
}
