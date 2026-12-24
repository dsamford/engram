#![allow(clippy::disallowed_methods)]
//! A bound node no table measures counts its row and seeks its end (ledger
//! L-2683).
//!
//! A hop from a bound node to an end its map seeks by a declared key is
//! driven from that end where the bound node holds more relationships than
//! the seek names nodes (ledger L-2635). The bound node's row was measured by
//! the resident tables alone, and where none was resident, as in a writing
//! statement whose commits move the epoch a table is admitted in, the walk
//! was kept: every relationship of the bound node read, and the node it
//! reaches with it, for every row. A subquery's `UNWIND $b AS v2 MATCH
//! (v1)-[:T]->(v3:L2 {p4: v2})` over a node of many relationships read them
//! all at each of its rows. The row is now counted from its
//! keys where no table says, once a statement for the node, and the seek
//! drives the hop.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The relationships of the bound node: past the 256 under which the walk
/// is kept.
const ROW: i64 = 400;

const TURNED: &str = "interp.a hop from a bound start was driven from the end its map or WHERE seeks";
const COUNTED: &str = "interp.a bound node's row was counted from its keys: no table says how long it is";

/// The values the subquery's rows seek.
const SOUGHT: [i64; 3] = [3, 7, 311];

/// A writing statement whose subquery hops from the bound node to an end its
/// map seeks by a row's value, three rows.
const WRITE: &str = "MATCH (v1:L1 {p3: 'a'}) CALL { WITH v1 UNWIND $b AS v2 \
                     MATCH (v1)-[:T]->(v3:L2 {p4: v2}) SET v3.seen = true RETURN count(v3) AS n } RETURN n";

fn run(g: &Graph, q: &str, params: BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    run_stmt(g, &parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}")), params)
        .unwrap_or_else(|e| panic!("`{q}`: {e:?}"))
        .rows
}

/// A store with one `L1` of `ROW` relationships `T` to as many `L2`s, `p4`
/// declared on `L2`; and a graph opened over it, which holds no table.
fn opened() -> Graph {
    let store = Store::new();
    let writer = Graph::new(store.clone(), Realm(1), Namespace(1));
    run(&writer, "CREATE INDEX l2_p4 FOR (n:L2) ON (n.p4)", BTreeMap::new());
    run(&writer, "CREATE (:L1 {p3: 'a'})", BTreeMap::new());
    run(
        &writer,
        &format!("MATCH (v1:L1 {{p3: 'a'}}) UNWIND range(1, {ROW}) AS i CREATE (v1)-[:T]->(:L2 {{p4: i}})"),
        BTreeMap::new(),
    );
    Graph::new(store, Realm(1), Namespace(1))
}

fn sought() -> BTreeMap<String, Value> {
    let mut p = BTreeMap::new();
    p.insert("b".to_string(), Value::List(SOUGHT.iter().map(|v| Value::Int(*v)).collect::<Vec<_>>().into()));
    p
}

/// The rows, what was counted on this thread, and the rows seen after.
type Written = (Vec<Vec<Value>>, BTreeMap<String, u64>, Vec<Vec<Value>>);

/// What the statement answered and counted, with the seek's lever as given:
/// in a transaction of its own, as a server runs a statement that writes.
fn written(seek: bool) -> Written {
    let g = opened();
    g.set_bound_end_seek(seek);
    let (rows, counted) = engram_observe::with_counters(|| {
        let (txn, rows) = g.with_txn(g.open_txn(), || run(&g, WRITE, sought()));
        g.commit_owned(txn).expect("commit");
        rows
    });
    let seen = run(&g, "MATCH (v:L2) WHERE v.seen RETURN v.p4 AS p ORDER BY p", BTreeMap::new());
    (rows, counted, seen)
}

fn count(c: &BTreeMap<String, u64>, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

/// A BOUND NODE NO TABLE MEASURES COUNTS ITS ROW, ONCE A STATEMENT, AND SEEKS
/// ITS END. The subquery's three rows each drive the hop from the end their
/// value seeks, the row counted once; they answer and write as the walk does
/// with the seek off, which is the control.
#[test]
fn a_bound_node_no_table_measures_counts_its_row_once_and_seeks_its_end() {
    let (rows, counted, seen) = written(true);
    let (walked_rows, walked, walked_seen) = written(false);
    assert_eq!(count(&walked, TURNED), 0, "the premise: with the seek off the hops walk: {walked:?}");
    assert_eq!(rows, walked_rows, "the hops driven from their sought ends answered otherwise than the walk");
    assert_eq!(seen, walked_seen, "the hops driven from their sought ends wrote otherwise than the walk");
    let ones: Vec<Vec<Value>> = SOUGHT.iter().map(|v| vec![Value::Int(*v)]).collect();
    assert_eq!(seen, ones, "the premise: each sought end was written once");
    assert_eq!(
        count(&counted, TURNED),
        SOUGHT.len() as u64,
        "a hop from a bound node no table measures was not driven from the end its map seeks: {counted:?}"
    );
    assert_eq!(count(&counted, COUNTED), 1, "the bound node's row was not counted once a statement: {counted:?}");
}
