#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A MERGE that creates one end of its relationship is refused where another
//! transaction made a relationship to an end like it, and nowhere else
//! (ledger L-2256).
//!
//! `MATCH (a:A {k: 1}) MERGE (a)-[:T]->(:N {k: 1})` in two transactions:
//! each finds none while the other has not committed, and each creates a
//! node and a relationship. Neo4j's second waits on the first's lock and
//! then matches its relationship, leaving one of each (5.26.33, a throwaway
//! server, 2026-11-13). Here the second records the bound node's adjacency
//! rows of the type as a range read, filtered by the end it made: its
//! commit is refused where another's relationship under the range ends at
//! a node the made end's pattern matches, and run again it matches it. A
//! relationship to any other end refuses nothing. Held on each way a
//! commit's validation is reached, with precision locking off and on.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, GraphError, GraphTxn, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const RECORDED: &str = "graph.merge recorded what it read from a bound node toward the end it created";
const REFUSED: &str = "store.txn conflicts on a filtered range read";
const ASKED: &str = "store.validate asked a filtered range read of a row";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Arm {
    Window,
    Tail,
    Sealed,
}

struct Estate {
    g: Graph,
    store: Store,
    arm: Arm,
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// One `A`, one `C` and one `D`, each `{k: 1}`, and no relationship.
fn estate(precision: bool, arm: Arm) -> Estate {
    let store = Store::new();
    store.set_commit_window_validation(arm == Arm::Window);
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    g.set_precision_locking(precision);
    let e = Estate { g, store, arm };
    e.auto("CREATE (:A {k: 1}), (:C {k: 1}), (:D {k: 1})");
    e
}

impl Estate {
    fn open(&self, src: &str) -> GraphTxn {
        let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
        let txn = self.g.open_txn();
        let (txn, r) = self.g.with_txn(txn, || run_query(&self.g, &q, BTreeMap::new()));
        r.unwrap_or_else(|e| panic!("run {src}: {e:?}"));
        txn
    }

    fn commit(&self, txn: GraphTxn) -> Result<(), GraphError> {
        let done = self.g.commit_owned(txn);
        if self.arm == Arm::Sealed {
            let _ = self.store.seal();
        }
        done
    }

    fn auto(&self, src: &str) -> Vec<Vec<Value>> {
        let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
        let txn = self.g.open_txn();
        let (txn, r) = self.g.with_txn(txn, || run_query(&self.g, &q, BTreeMap::new()));
        let rows = r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows;
        self.commit(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}"));
        rows
    }

    fn matches(&self, pattern: &str) -> i64 {
        match &self.auto(&format!("MATCH {pattern} RETURN count(*)"))[0][0] {
            Value::Int(n) => *n,
            v => panic!("a count answered {v:?}"),
        }
    }
}

fn every_arm(mut f: impl FnMut(bool, Arm)) {
    for precision in [false, true] {
        for arm in [Arm::Window, Arm::Tail, Arm::Sealed] {
            f(precision, arm);
        }
    }
}

/// The second of two is refused, and run again matches the first's: one
/// relationship of the pattern and one end made. Each shape: the first's
/// statement, the second's, the pattern both are a match of, and the end.
#[test]
fn the_second_of_two_merges_that_make_one_end_is_refused_and_run_again_matches() {
    let shapes: [(&str, &str, &str, &str); 7] = [
        (
            "MATCH (a:A {k: 1}) MERGE (a)-[:T]->(:N {k: 1})",
            "MATCH (a:A {k: 1}) MERGE (a)-[:T]->(:N {k: 1})",
            "(:A)-[:T]->(:N {k: 1})",
            "(:N)",
        ),
        (
            "MATCH (a:A {k: 1}) MERGE (a)<-[:T]-(:N {k: 1})",
            "MATCH (a:A {k: 1}) MERGE (a)<-[:T]-(:N {k: 1})",
            "(:A)<-[:T]-(:N {k: 1})",
            "(:N)",
        ),
        // No direction: either way is a match; the first made it outgoing.
        (
            "MATCH (a:A {k: 1}) MERGE (a)-[:T]-(:N {k: 1})",
            "MATCH (a:A {k: 1}) MERGE (a)-[:T]-(:N {k: 1})",
            "(:A)-[:T]-(:N {k: 1})",
            "(:N)",
        ),
        // The made end first in the pattern, the bound one last.
        (
            "MATCH (c:C {k: 1}) MERGE (:N {k: 1})-[:T]->(c)",
            "MATCH (c:C {k: 1}) MERGE (:N {k: 1})-[:T]->(c)",
            "(:N {k: 1})-[:T]->(:C)",
            "(:N)",
        ),
        // Two labels, both asked of the end.
        (
            "MATCH (a:A {k: 1}) MERGE (a)-[:T]->(:N:M {k: 1})",
            "MATCH (a:A {k: 1}) MERGE (a)-[:T]->(:N:M {k: 1})",
            "(:A)-[:T]->(:N:M {k: 1})",
            "(:N)",
        ),
        // Two hops from the bound node, both ends made.
        (
            "MATCH (a:A {k: 1}) MERGE (a)-[:T]->(:N {k: 1})-[:U]->(:O {k: 2})",
            "MATCH (a:A {k: 1}) MERGE (a)-[:T]->(:N {k: 1})-[:U]->(:O {k: 2})",
            "(:A)-[:T]->(:N {k: 1})-[:U]->(:O {k: 2})",
            "(:N)",
        ),
        // The first a CREATE of an end the MERGE would have matched.
        (
            "MATCH (a:A {k: 1}) CREATE (a)-[:T]->(:N {k: 1})",
            "MATCH (a:A {k: 1}) MERGE (a)-[:T]->(:N {k: 1})",
            "(:A)-[:T]->(:N {k: 1})",
            "(:N)",
        ),
    ];
    every_arm(|precision, arm| {
        for (first, second, pattern, end) in shapes {
            let said = format!("precision locking {precision}, {arm:?}, `{first}` then `{second}`");
            let e = estate(precision, arm);
            let (t1, (t2, recorded)) = (e.open(first), engram_observe::with_counters(|| e.open(second)));
            assert!(count(&recorded, RECORDED) >= 1, "{said}: {recorded:#?}");
            e.commit(t1).unwrap_or_else(|err| panic!("{said}: the first: {err:?}"));
            let (c2, counters) = engram_observe::with_counters(|| e.commit(t2));
            assert!(matches!(c2, Err(GraphError::TxnConflict)), "{said}: the second committed: {c2:?}");
            assert_eq!(count(&counters, REFUSED), 1, "{said}: {counters:#?}");
            assert_eq!(e.matches(pattern), 1, "{said}: a refused commit left something");
            e.commit(e.open(second)).unwrap_or_else(|err| panic!("{said}: run again: {err:?}"));
            assert_eq!(e.matches(pattern), 1, "{said}: run again, the second matches the first's");
            assert_eq!(e.matches(end), 1, "{said}: one end made");
        }
    });
}

/// A relationship of the type from the bound node to an end the MERGE would
/// not have matched refuses nothing; nor does one of another type, or one
/// from another node. Both commit, and the filter was asked of the row
/// where the range holds it.
#[test]
fn a_relationship_to_an_end_unlike_the_made_one_refuses_nothing() {
    const MERGE: &str = "MATCH (a:A {k: 1}) MERGE (a)-[:T]->(:N {k: 1})";
    let firsts: [(&str, bool); 5] = [
        ("MATCH (a:A {k: 1}) MERGE (a)-[:T]->(:N {k: 2})", true),
        ("MATCH (a:A {k: 1}) MERGE (a)-[:T]->(:M {k: 1})", true),
        ("MATCH (a:A {k: 1}) MERGE (a)<-[:T]-(:N {k: 1})", false),
        ("MATCH (a:A {k: 1}) MERGE (a)-[:U]->(:N {k: 1})", false),
        ("MATCH (d:D {k: 1}) MERGE (d)-[:T]->(:N {k: 1})", false),
    ];
    every_arm(|precision, arm| {
        for (first, under_the_range) in firsts {
            let said = format!("precision locking {precision}, {arm:?}, `{first}` then `{MERGE}`");
            let e = estate(precision, arm);
            let (t1, t2) = (e.open(first), e.open(MERGE));
            e.commit(t1).unwrap_or_else(|err| panic!("{said}: the first: {err:?}"));
            let (c2, counters) = engram_observe::with_counters(|| e.commit(t2));
            c2.unwrap_or_else(|err| panic!("{said}: the second was refused: {err:?}"));
            assert_eq!(count(&counters, REFUSED), 0, "{said}: {counters:#?}");
            if under_the_range {
                assert!(count(&counters, ASKED) >= 1, "{said}: the filter was not asked: {counters:#?}");
            }
            assert_eq!(e.matches("(:A)-[:T]->(:N {k: 1})"), 1, "{said}");
        }
    });
}

/// Under one hub: a transaction that MERGEs two hundred ends, beside one
/// that MERGEs an end none of them is, both commit; beside one that MERGEs
/// one of them, the two hundred are refused and run again match it. The
/// two hundred patterns are one filter, asked once of the other's row.
#[test]
fn merges_under_one_hub_refuse_only_where_their_ends_meet() {
    const MANY: &str = "MATCH (a:A {k: 1}) UNWIND range(1, 200) AS i MERGE (a)-[:T]->(:N {k: i})";
    for (other, refused) in [
        ("MATCH (a:A {k: 1}) MERGE (a)-[:T]->(:N {k: 1000})", false),
        ("MATCH (a:A {k: 1}) MERGE (a)-[:T]->(:N {k: 77})", true),
    ] {
        every_arm(|precision, arm| {
            let said = format!("precision locking {precision}, {arm:?}, beside `{other}`");
            let e = estate(precision, arm);
            // `T` in use before the race. A MERGE that read `T` before its
            // first relationship is also recorded by the name, a second
            // filter over the hub's rows (ledger L-2373); this counts the
            // one the two hundred patterns are.
            e.auto("CREATE (:Z)-[:T]->(:Z)");
            let ((t1, recorded), t2) = (engram_observe::with_counters(|| e.open(MANY)), e.open(other));
            assert_eq!(count(&recorded, RECORDED), 200, "{said}: {recorded:#?}");
            e.commit(t2).unwrap_or_else(|err| panic!("{said}: the other: {err:?}"));
            let (c1, counters) = engram_observe::with_counters(|| e.commit(t1));
            assert_eq!(count(&counters, ASKED), 1, "{said}: the other's row asked once: {counters:#?}");
            if refused {
                assert!(matches!(c1, Err(GraphError::TxnConflict)), "{said}: {c1:?}");
                e.commit(e.open(MANY)).unwrap_or_else(|err| panic!("{said}: run again: {err:?}"));
                assert_eq!(e.matches("(:A)-[:T]->(:N)"), 200, "{said}");
                assert_eq!(e.matches("(:N {k: 77})"), 1, "{said}: one end of k 77");
            } else {
                c1.unwrap_or_else(|err| panic!("{said}: the two hundred were refused: {err:?}"));
                assert_eq!(e.matches("(:A)-[:T]->(:N)"), 201, "{said}");
            }
        });
    }
}
