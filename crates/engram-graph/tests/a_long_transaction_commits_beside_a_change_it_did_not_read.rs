//! A LONG TRANSACTION COMMITS BESIDE A CHANGE OF WHAT IT DID NOT READ, as a
//! short one does (ledger L-2774, L-2775).
//!
//! Where the commit window reaches a transaction, each commit beside it says
//! what it changed of a node, and a read is refused only where it read that.
//! Past the window nothing says so, and a node read was refused for any change
//! of it: a long load beside a session that counts something up on a node it
//! had found never committed. The commit now compares the version read with the
//! newest. So every case here has one verdict, whichever side of the window
//! its transaction is on.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows
}

/// Whether `own`'s commit is refused after `beside`, its transaction older
/// than the window or not. Whichever it is, what `COUNTS` counted stays.
fn refused(own: &str, beside: &str, older: bool) -> bool {
    let store = Store::new();
    store.set_commit_window_capacity(100);
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let far = Graph::new(store, Realm(2), Namespace(1));
    run(&g, "CREATE INDEX part_key FOR (n:Pane) ON (n.key)");
    run(&g, "UNWIND range(1, 5) AS k CREATE (:Pane:Spare {key: k, count: 0, name: 'a'})");
    g.set_precision_locking(true);
    let (txn, _) = g.with_txn(g.open_txn(), || run(&g, own));
    run(&g, beside);
    if older {
        run(&far, "UNWIND range(1, 200) AS i CREATE (:Far {i: i})");
    }
    let refused = match g.commit_owned(txn) {
        Ok(()) => false,
        Err(GraphError::TxnConflict) => true,
        Err(e) => panic!("the commit failed otherwise than by a conflict: {e:?}"),
    };
    if beside == COUNTS {
        let count = run(&g, "MATCH (n:Pane {key: 1}) RETURN n.count");
        assert_eq!(count, [[Value::Int(1)]], "`{own}` lost what was counted beside it, older than the window: {older}");
    }
    refused
}

const COUNTS: &str = "MATCH (n:Pane {key: 1}) SET n.count = n.count + 1";
const REKEYS: &str = "MATCH (n:Pane {key: 1}) SET n.key = 99";
const UNLABELS: &str = "MATCH (n:Pane {key: 1}) REMOVE n:Pane";
const DELETES: &str = "MATCH (n:Pane {key: 1}) DETACH DELETE n";

fn check(cases: &[(&str, &str, bool)]) {
    let mut wrong = Vec::new();
    for (own, beside, refuses) in cases {
        for older in [false, true] {
            if refused(own, beside, older) != *refuses {
                wrong.push(format!("`{own}` beside `{beside}`, older than the window: {older}: not refused: {refuses}"));
            }
        }
    }
    assert!(wrong.is_empty(), "the verdicts that are wrong: {wrong:#?}");
}

/// A node a MATCH found, its writes elsewhere.
#[test]
fn a_matched_node_refuses_for_what_was_read_of_it() {
    const KEEPS: &str = "MATCH (n:Pane {key: 1}) CREATE (:Kept {key: n.key})";
    const KEEPS_ITS_COUNT: &str = "MATCH (n:Pane {key: 1}) CREATE (:Kept {count: n.count})";
    check(&[
        (KEEPS, COUNTS, false),
        (KEEPS, REKEYS, true),
        (KEEPS, UNLABELS, true),
        (KEEPS, DELETES, true),
        (KEEPS_ITS_COUNT, COUNTS, true),
        ("MATCH (n:Pane {key: 1}) WITH n CREATE (:Kept {all: toString(properties(n).count)})", COUNTS, true),
    ]);
}

/// A node a MERGE of one node found: held to its key, its labels, that it is
/// there, and what the statement reads of it after. One that writes the node
/// is refused for any change of it: it writes the whole record back.
#[test]
fn a_merged_node_refuses_for_what_was_read_of_it() {
    const KEEPS: &str = "MERGE (n:Pane {key: 1}) CREATE (:Kept)";
    const COUNTS_TOO: &str = "MERGE (n:Pane {key: 1}) ON MATCH SET n.name = 'b'";
    check(&[
        (KEEPS, COUNTS, false),
        (KEEPS, REKEYS, true),
        (KEEPS, UNLABELS, true),
        (KEEPS, DELETES, true),
        ("MERGE (n:Pane {key: 1}) CREATE (:Kept {name: n.name})", COUNTS, false),
        ("MERGE (n:Pane {key: 1}) CREATE (:Kept {count: n.count})", COUNTS, true),
        ("MERGE (n:Pane {key: 1}) CREATE (:Kept) RETURN n", COUNTS, true),
        (COUNTS_TOO, COUNTS, true),
        ("MERGE (n:Pane {key: 7}) CREATE (:Kept)", "CREATE (:Pane {key: 7})", true),
        ("MERGE (n:Pane {key: 7}) CREATE (:Kept)", "MATCH (n:Pane {key: 2}) SET n.key = 7", true),
    ]);
}

/// What the MERGE's own items and the clauses after it read of the node, under
/// whatever name. The node they write is another where the read is the case: the
/// node a MERGE writes refuses for any change of it, whatever was read.
#[test]
fn a_merged_nodes_reads_are_told_from_its_items_and_by_its_other_names() {
    const FROM: &str = "MATCH (o:Pane {key: 2}) MERGE (n:Pane {key: 1}) ON MATCH SET";
    let read = |items: &str| format!("{FROM} {items}");
    let (value, other, whole, added) =
        (read("o.got = n.count"), read("o.got = n.name"), read("o += properties(n)"), read("o += {got: n.count}"));
    check(&[
        (value.as_str(), COUNTS, true),
        (other.as_str(), COUNTS, false),
        (whole.as_str(), COUNTS, true),
        (added.as_str(), COUNTS, true),
        ("MERGE (n:Pane {key: 1}) ON MATCH SET n += {name: 'b'}", COUNTS, true),
        ("MERGE (n:Pane {key: 1}) ON MATCH SET n = {key: n.key}", COUNTS, true),
        ("MERGE (n:Pane {key: 1}) ON MATCH SET n.name = n.count", COUNTS, true),
        ("MERGE (n:Pane {key: 1}) CREATE (:Kept) WITH n AS m RETURN m.count", COUNTS, true),
        ("MERGE (n:Pane {key: 1}) CREATE (:Kept) WITH n AS m RETURN m", COUNTS, true),
        ("MERGE (n:Pane {key: 1}) WITH n AS m CREATE (:Kept {count: m.count})", COUNTS, true),
    ]);
}

/// A NODE SET TO WHAT IT HOLDS IS NOT WRITTEN (ledger L-2397), and was read
/// whole. Where the transaction writes anything else, a change of the node
/// refuses it. Where that was all it did it has written nothing: it commits as
/// a read does, before the change, and the change stays.
#[test]
fn a_node_set_to_itself_is_a_read_of_the_whole_of_it() {
    for found in ["MATCH (n:Pane {key: 1})", "MERGE (n:Pane {key: 1}) ON MATCH"] {
        for item in ["n = properties(n)", "n += properties(n)", "n = n"] {
            let alone = format!("{found} SET {item}");
            let and_writes = format!("{alone} CREATE (:Kept)");
            check(&[(alone.as_str(), COUNTS, false), (and_writes.as_str(), COUNTS, true)]);
        }
    }
    // These write: a property the node loses, and another node.
    check(&[
        ("MATCH (n:Pane {key: 1}) SET n = {key: n.key}", COUNTS, true),
        ("MATCH (n:Pane {key: 1}) MATCH (m:Spare {key: 2}) SET m = properties(n)", COUNTS, true),
    ]);
}
