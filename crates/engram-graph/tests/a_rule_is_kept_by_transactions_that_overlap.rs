//! What a transaction leaves is asked at its commit by the rules it was written under, whatever
//! another does meanwhile: a rule declared, or built, or dropped beside it, another's write to the
//! same node, and a transaction before it that was undone.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use engram_cypher::{Value, parse_any};
use engram_graph::schema::set_constraint_batch_hook_for_test;
use engram_graph::{Graph, GraphError, GraphTxn, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn asked(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows)
}

fn ok(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    asked(g, q).unwrap_or_else(|e| panic!("`{q}`: {e}"))
}

/// `q` in an explicit transaction, answered and not yet committed.
fn open(g: &Graph, q: &str) -> GraphTxn {
    let (txn, r) = g.with_txn(g.open_txn(), || asked(g, q));
    r.unwrap_or_else(|e| panic!("a statement was refused before its commit: `{q}`: {e}"));
    txn
}

fn count(g: &Graph, q: &str) -> i64 {
    match ok(g, q)[0][0] {
        Value::Int(n) => n,
        ref other => panic!("`{q}`: {other:?}"),
    }
}

fn new_graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

const TYPE: &str = "CREATE CONSTRAINT rule FOR (n:Kelp) REQUIRE n.v IS :: INTEGER";
const NOT_NULL: &str = "CREATE CONSTRAINT rule FOR (n:Kelp) REQUIRE n.v IS NOT NULL";
const KEY: &str = "CREATE CONSTRAINT rule FOR (n:Kelp) REQUIRE (n.k, n.v) IS NODE KEY";

/// Each rule, and what a write leaves in `v` that breaks it.
const RULES: [(&str, &str); 3] = [(TYPE, "'three'"), (NOT_NULL, "null"), (KEY, "null")];

/// The nodes under a rule whose `v` is what breaks it.
fn broken(g: &Graph) -> i64 {
    count(g, "MATCH (n:Kelp) WHERE n.v IS NULL OR n.v = 'three' RETURN count(n)")
}

/// A transaction that wrote before a rule was declared noted nothing: its commit is a conflict.
#[test]
fn what_was_written_before_a_rule_was_declared_does_not_commit_after_it() {
    for (rule, breaks) in RULES {
        for write in [
            format!("CREATE (:Kelp {{k: 2, v: {breaks}}})"),
            format!("MATCH (n:Sand) SET n.v = {breaks} SET n:Kelp"),
            format!("MATCH (n:Kelp) SET n.v = {breaks}"),
            format!("MATCH (n:Kelp) SET n += {{v: {breaks}, w: 1}}"),
        ] {
            let g = new_graph();
            ok(&g, "CREATE (:Kelp {k: 1, v: 1}), (:Sand {k: 3, v: 1})");
            let txn = open(&g, &write);
            ok(&g, rule);
            let r = g.commit_owned(txn);
            assert!(matches!(r, Err(GraphError::TxnConflict)), "it stood beside `{rule}`: `{write}`: {r:?}");
            assert_eq!(broken(&g), 0, "`{rule}` is broken by `{write}`");
        }
    }
}

/// While a rule is built, between two of its batches: a node the build has yet to reach, one it has
/// passed, and one that joins them, each left broken by a transaction and by its next one mended.
#[test]
fn a_rule_still_building_is_asked_at_a_commit() {
    for (rule, breaks) in RULES {
        let g = new_graph();
        ok(&g, "UNWIND range(1, 1500) AS k CREATE (:Kelp {k: k, v: k})");
        ok(&g, "CREATE (:Sand {k: 9000, v: 1})");
        let said: Rc<RefCell<Vec<String>>> = Rc::default();
        let says = Rc::clone(&said);
        set_constraint_batch_hook_for_test(Some(Box::new(move |g: &Graph, _: u64| {
            for write in [
                format!("MATCH (n:Kelp {{k: 1490}}) SET n.v = {breaks}"),
                format!("MATCH (n:Kelp {{k: 5}}) SET n.v = {breaks}"),
                format!("MATCH (n:Sand) SET n.v = {breaks} SET n:Kelp"),
            ] {
                let left = g.commit_owned(open(g, &write));
                let mended = g.commit_owned(open(g, &format!("{write} SET n.v = 7")));
                if !matches!(left, Err(GraphError::ConstraintViolation(_))) || mended.is_err() {
                    says.borrow_mut().push(format!("`{write}`: left {left:?}, mended {mended:?}"));
                }
            }
            says.borrow_mut().push("asked".into());
        })));
        let built = asked(&g, rule);
        set_constraint_batch_hook_for_test(None);
        assert!(built.is_ok(), "`{rule}`: {built:?}");
        let said = said.borrow();
        assert!(said.len() >= 2, "the premise: more batches than one: {said:?}");
        assert!(said.iter().all(|s| s == "asked"), "beside the build of `{rule}`: {said:?}");
        assert_eq!(broken(&g), 0, "`{rule}`");
        assert_eq!(g.verify_constraint_markers().expect("the markers' check"), Vec::<String>::new(), "`{rule}`");
    }
}

/// Two transactions on one node, neither of which breaks the rule alone: one gives the label, the
/// other what the label's rule does not allow. In either order the second to commit is refused.
#[test]
fn two_transactions_that_break_a_rule_together_do_not_both_stand() {
    for (rule, breaks) in RULES {
        for label_first in [true, false] {
            let g = new_graph();
            ok(&g, rule);
            ok(&g, "CREATE (:Sand {k: 3, v: 1})");
            let (label, value) = (open(&g, "MATCH (n:Sand) SET n:Kelp"), open(&g, &format!("MATCH (n:Sand) SET n.v = {breaks}")));
            let (first, second) = if label_first { (label, value) } else { (value, label) };
            g.commit_owned(first).expect("alone it breaks nothing");
            let r = g.commit_owned(second);
            assert!(matches!(r, Err(GraphError::TxnConflict)), "both stood under `{rule}`, the label first: {label_first}: {r:?}");
            assert_eq!(broken(&g), 0, "`{rule}`, the label first: {label_first}");
        }
    }
}

/// A transaction rolled back, and one refused at its commit, leave nothing to the next on their
/// thread: no note, and no hold on a key they had taken.
#[test]
fn a_transaction_undone_leaves_nothing_to_the_next() {
    for (rule, breaks) in RULES {
        let g = new_graph();
        ok(&g, rule);
        let both = format!("CREATE (:Kelp {{k: 1, v: 1}}) CREATE (:Kelp {{k: 2, v: {breaks}}})");
        g.rollback_owned(open(&g, &both));
        g.commit_owned(open(&g, "CREATE (:Sand {k: 1})")).expect("after one rolled back");
        let r = g.commit_owned(open(&g, &both));
        assert!(matches!(r, Err(GraphError::ConstraintViolation(_))), "`{rule}`: {r:?}");
        g.commit_owned(open(&g, "CREATE (:Kelp {k: 1, v: 1})")).expect("after one refused");
        assert_eq!(count(&g, "MATCH (n:Kelp) RETURN count(n)"), 1, "`{rule}`");
        assert_eq!(g.verify_constraint_markers().expect("the markers' check"), Vec::<String>::new(), "`{rule}`");
    }
}

/// A rule dropped while a transaction is open that broke it: that transaction does not stand, and
/// run again it does.
#[test]
fn a_transaction_that_broke_a_rule_dropped_since_is_run_again() {
    for (rule, breaks) in RULES {
        let g = new_graph();
        ok(&g, rule);
        let write = format!("CREATE (:Kelp {{k: 2, v: {breaks}}})");
        let txn = open(&g, &write);
        ok(&g, "DROP CONSTRAINT rule");
        let r = g.commit_owned(txn);
        assert!(r.is_err(), "it stood though the rules moved under it: `{rule}`");
        assert_eq!(broken(&g), 0, "`{rule}`");
        g.commit_owned(open(&g, &write)).expect("nothing holds it now");
        assert_eq!(broken(&g), 1, "`{rule}`");
    }
}
