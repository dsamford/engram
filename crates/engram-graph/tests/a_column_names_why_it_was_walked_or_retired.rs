//! A cached property column names why it was retired (ledger L-2341). A loaded server rebuilt one column over 738,000
//! brambles 43 times in 160 minutes, and its exported counters could not say which step the column had
//! not followed. Each counter here is held to the one event it names: a write with no transaction around it, a
//! transaction with no re-stamp plan, and the read that then retires the column for the step it did not follow,
//! against a transaction the re-stamp carries the column past. The counters are process-wide, so this binary holds
//! one test and every figure is a difference across one step. The column is of a property with no index, so it has
//! no change log and no epoch pair: it lives by its stamp, as a loaded server's chit-sweep columns do.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, counters, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const READ: &str = "MATCH (n:L) WHERE n.p >= 0 RETURN n.p AS p ORDER BY p";

fn ask(g: &Graph, q: &str) -> String {
    let r = run_stmt(g, &parse_any(q).unwrap_or_else(|e| panic!("parse {q}: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("{q}: {e}"));
    format!("{:?}", r.rows)
}

/// `q` in a transaction of its own, as Bolt runs a writing statement: an embedding's `CREATE` with none around it
/// publishes each write as it runs.
fn in_txn(g: &Graph, q: &str) {
    g.begin_txn().expect("begin");
    ask(g, q);
    g.commit_txn().expect("commit");
}

fn now(c: &AtomicU64) -> u64 {
    c.load(Ordering::SeqCst)
}

/// The figures one step moves.
struct Figures {
    served: u64,
    out_of_step: u64,
    direct: u64,
    no_plan: u64,
}

fn figures() -> Figures {
    Figures {
        served: now(&counters::PROP_COLUMNS_SERVED),
        out_of_step: now(&counters::PROP_COLUMNS_RETIRED_OUT_OF_STEP),
        direct: now(&counters::GRAPH_WRITES_PUBLISHED_WITHOUT_A_TRANSACTION),
        no_plan: now(&counters::TRANSACTIONS_PUBLISHED_WITHOUT_A_RESTAMP_PLAN),
    }
}

#[test]
fn a_step_no_commit_noted_is_named_where_it_is_taken_and_where_its_column_is_retired() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_restamp(true);
    ask(&g, "UNWIND range(0, 199) AS k CREATE (:L {p: k})");
    let answer = ask(&g, READ);

    // The premise: the column is kept, and the next read is served from it.
    let before = figures();
    assert_eq!(ask(&g, READ), answer);
    assert!(figures().served > before.served, "the second read is served from the kept column");

    // A transaction that writes another label: the re-stamp carries the column past it.
    let before = figures();
    in_txn(&g, "CREATE (:Other {q: 1})");
    assert_eq!(ask(&g, READ), answer);
    let after = figures();
    assert_eq!(after.no_plan - before.no_plan, 0, "a transaction with a plan is not counted as one without");
    assert_eq!(after.direct - before.direct, 0, "a transaction is not a write without one");
    assert_eq!(after.out_of_step - before.out_of_step, 0, "the column followed the step");
    assert!(after.served > before.served, "and was served");

    // A write with no transaction around it: it steps past the column and notes nothing on it, and the next read
    // retires the column for that step, named.
    let before = figures();
    g.create_node(&["Other".to_string()], &BTreeMap::from([("q".to_string(), Value::Int(2))]))
        .expect("a direct write");
    let after_write = figures();
    assert!(after_write.direct > before.direct, "the direct write is named where it publishes");
    assert_eq!(ask(&g, READ), answer, "the answer is the column's, read again");
    let after = figures();
    assert!(after.out_of_step > before.out_of_step, "the read retired the column for the step it missed");

    // Kept again, it is served again.
    let before = figures();
    assert_eq!(ask(&g, READ), answer);
    assert!(figures().served > before.served, "the column the last read assembled is served");

    // A transaction published with the re-stamp off has no plan: named, and the column is retired at its next read.
    g.set_prop_column_restamp(false);
    let before = figures();
    in_txn(&g, "CREATE (:Other {q: 3})");
    let after_write = figures();
    assert_eq!(after_write.no_plan - before.no_plan, 1, "the transaction with no plan is named where it publishes");
    assert_eq!(after_write.direct - before.direct, 0, "and is not a write without a transaction");
    assert_eq!(ask(&g, READ), answer);
    assert!(figures().out_of_step > before.out_of_step, "the read retired the column for that step");
}
