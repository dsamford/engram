//! A LARGE MERGE IN AN OLD TRANSACTION doubles no key another made meanwhile:
//! more keys than a transaction holds one by one (ledger L-2770), and a
//! transaction the commit window no longer reaches (ledger L-2773), together.
//! And a key held past the first bound by a property nothing has written yet.

use std::collections::BTreeMap;

use engram_cypher::parse_any;
use engram_graph::{Graph, GraphError, GraphTxn, QueryResult, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The registrations a transaction holds one by one here.
const CAP: i64 = 300;
const PAST_THE_CAP: &str = "graph.a restriction past the cap held by the print of its values";
const WALKED: &str = "store.a commit older than the window walked the store for what was changed since";

fn run(g: &Graph, src: &str) -> QueryResult {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}"))
}

/// `statements` in one transaction left open, and how many of its keys were
/// held past the cap.
fn open(g: &Graph, statements: &[&str]) -> (GraphTxn, u64) {
    let (txn, c) = engram_observe::with_counters(|| {
        statements.iter().fold(g.open_txn(), |txn, src| g.with_txn(txn, || run(g, src)).0)
    });
    (txn, c.get(PAST_THE_CAP).copied().unwrap_or(0))
}

/// Whether its commit was refused, and whether it walked the store.
fn refused(g: &Graph, txn: GraphTxn) -> (bool, bool) {
    let (r, c) = engram_observe::with_counters(|| g.commit_owned(txn));
    let refused = match r {
        Ok(()) => false,
        Err(GraphError::TxnConflict) => true,
        Err(e) => panic!("the commit failed otherwise than by a conflict: {e:?}"),
    };
    (refused, c.get(WALKED).copied().unwrap_or(0) > 0)
}

/// A tenant's graph and another's beside it, over a window of 20 keys.
fn graphs() -> (Graph, Graph) {
    let store = Store::new();
    store.set_commit_window_capacity(20);
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let far = Graph::new(store, Realm(2), Namespace(1));
    run(&g, "CREATE INDEX left_key FOR (n:Left) ON (n.key)");
    run(&g, "CREATE (:Left {key: -1})");
    g.set_precision_locking(true);
    g.set_restrictions_held_one_by_one_for_test(CAP as usize);
    (g, far)
}

/// BOTH AT ONCE. One of the load's keys made beside it, among those held one by
/// one and among those past them: refused, and run again it finds it. Another
/// key, or none: it commits.
#[test]
fn a_load_past_the_cap_and_past_the_window_is_tested_for_its_keys() {
    let load = format!("UNWIND range(1, {}) AS k MERGE (:Left {{key: k}})", CAP + 50);
    for (beside, refuses) in [
        ("CREATE (:Left {key: 7})", true),
        ("CREATE (:Left {key: 345})", true),
        ("CREATE (:Left {key: 1000})", false),
        ("CREATE (:Elsewhere {key: 345})", false),
        ("RETURN 1", false),
    ] {
        let (g, far) = graphs();
        let (txn, past) = open(&g, &[&load]);
        assert!(past >= 50, "the premise: {past} keys past the cap");
        run(&g, beside);
        run(&far, "UNWIND range(1, 60) AS i CREATE (:Far {i: i})");
        let (was, walked) = refused(&g, txn);
        assert!(walked, "the premise: the window did not reach it");
        assert_eq!(was, refuses, "beside `{beside}`");
        if was {
            let (again, _) = open(&g, &[&load]);
            assert!(!refused(&g, again).0, "run again it was refused");
        }
        let twice = run(&g, "MATCH (n:Left) WITH n.key AS k, count(*) AS c WHERE c > 1 RETURN k").rows.len();
        assert_eq!(twice, 0, "a key made twice, beside `{beside}`");
    }
}

/// TWO PROPERTIES PAST THE CAP, THE SECOND NEVER WRITTEN BEFORE. One print holds
/// both values, the named property's first and then the one that had no token.
/// The node another makes meanwhile, which gives it one, is printed in that
/// order too, whichever way round they are asked for. The same values the other
/// way about are another key.
#[test]
fn a_key_with_a_name_never_written_is_held_past_the_cap() {
    let fills = format!("UNWIND range(1, {CAP}) AS k MERGE (:Left {{key: k}})");
    for asked in ["MERGE (:Left {key: 1000, zone: 2000})", "MERGE (:Left {zone: 2000, key: 1000})"] {
        for older in [false, true] {
            for (beside, refuses) in [
                ("CREATE (:Left {key: 1000, zone: 2000})", true),
                ("CREATE (:Left {key: 2000, zone: 1000})", false),
                ("CREATE (:Left {key: 1000, zone: 2001})", false),
            ] {
                let (g, far) = graphs();
                let (txn, past) = open(&g, &[&fills, asked]);
                assert!(past >= 1, "the premise: the key is past the cap: `{asked}`");
                run(&g, beside);
                if older {
                    run(&far, "UNWIND range(1, 60) AS i CREATE (:Far {i: i})");
                }
                assert_eq!(refused(&g, txn).0, refuses, "`{asked}` beside `{beside}`, older than the window: {older}");
            }
        }
    }
}
