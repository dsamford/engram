//! A constraint is held from the moment the commit that declares it is visible, and not from
//! when the graph has recorded that commit; and is let go of the same way as it is dropped.
//! A declaration is several commits: the constraint's row, the nodes that stood in batches,
//! and the row again. What another writes in the window of any of them is held to it.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, GraphTxn, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// What is done in the window of a commit, told which window it is, from 1.
type Beside = Arc<dyn Fn(&Graph, i64) + Send + Sync>;

fn asked(g: &Graph, src: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows)
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    asked(g, src).unwrap_or_else(|e| panic!("run {src}: {e:?}"))
}

fn broke_it<T: std::fmt::Debug>(r: &Result<T, RunError>) -> bool {
    matches!(r, Err(RunError::Graph(GraphError::ConstraintViolation(_))))
}

/// Badges 1 to 20, each with its `tag`, and the list of constraints read by the writes that
/// made them.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(1, 20) AS k CREATE (:Badge {k: k, tag: k})");
    run(&g, "CREATE (:Badge {k: 21, tag: 21})");
    g.set_precision_locking(true);
    g
}

fn badges(g: &Graph, tag: i64) -> usize {
    run(g, &format!("MATCH (n:Badge {{tag: {tag}}}) RETURN n.k AS k")).len()
}

fn badge(k: i64, tag: i64) -> String {
    format!("CREATE (:Badge {{k: {k}, tag: {tag}}})")
}

const UNIQUE: &str = "CREATE CONSTRAINT badge_tag FOR (n:Badge) REQUIRE n.tag IS UNIQUE";
const NOT_NULL: &str = "CREATE CONSTRAINT badge_tag FOR (n:Badge) REQUIRE n.tag IS NOT NULL";
const DROP: &str = "DROP CONSTRAINT badge_tag";

/// What a commit's window says of itself: each word a case that went wrong in it.
type Said = Arc<Mutex<Vec<String>>>;

/// Runs `beside` in the window of this graph's next commit, and of every commit after it,
/// told which it is from 1; its own commits are not among them.
fn in_every_window(g: &Graph, n: i64, beside: Beside) {
    g.set_commit_window_hook_for_test(Some(Arc::new(move |g: &Graph, _: u64| {
        beside(g, n);
        in_every_window(g, n + 1, Arc::clone(&beside));
    })));
}

/// Runs `ddl` with `beside` in the window of each of its commits: how many there were, and
/// how the statement ended.
fn declared_beside(
    g: &Graph,
    ddl: &str,
    beside: impl Fn(&Graph, i64) + Send + Sync + 'static,
) -> (i64, Result<Vec<Vec<Value>>, RunError>) {
    let windows = Arc::new(Mutex::new(0));
    let count = Arc::clone(&windows);
    in_every_window(
        g,
        1,
        Arc::new(move |g: &Graph, n| {
            *count.lock().unwrap_or_else(|e| e.into_inner()) = n;
            beside(g, n);
        }),
    );
    let ended = asked(g, ddl);
    g.set_commit_window_hook_for_test(None);
    let n = *windows.lock().unwrap_or_else(|e| e.into_inner());
    (n, ended)
}

fn told(said: &Said) -> Vec<String> {
    said.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// UNIQUE: of two one after the other the second is refused by the constraint, of two that
/// overlap one by its commit, in every window of the declaration.
#[test]
fn two_of_one_value_beside_a_declaration_are_one() {
    let g = graph();
    let said = Said::default();
    let says = Arc::clone(&said);
    let (windows, ended) = declared_beside(&g, UNIQUE, move |g, n| {
        let (after, over) = (1000 + n, 2000 + n);
        run(g, &badge(after, after));
        let second = asked(g, &badge(-after, after));
        let (a, _) = g.with_txn(g.open_txn(), || run(g, &badge(over, over)));
        let (b, late) = g.with_txn(g.open_txn(), || asked(g, &badge(-over, over)));
        let first = g.commit_owned(a);
        let both = first.is_ok() && late.is_ok() && g.commit_owned(b).is_ok();
        let left = (badges(g, after), badges(g, over));
        if !broke_it(&second) || both || left != (1, 1) {
            let mut says = says.lock().unwrap_or_else(|e| e.into_inner());
            says.push(format!("commit {n}: the second {second:?}, both stood: {both}, left {left:?}"));
        }
    });
    let said = told(&said);
    assert!(said.is_empty(), "two nodes of one value got in beside the constraint's declaration: {said:#?}");
    assert!(ended.is_ok(), "the declaration: {ended:?}");
    assert!(windows >= 3, "the premise: its row, its nodes and its row again: {windows}");
    assert_eq!(g.verify_constraint_markers().expect("the check"), Vec::<String>::new());
    for tag in [5, 1001, 2001, 1000 + windows, 2000 + windows] {
        assert!(broke_it(&asked(&g, &badge(9, tag))), "a second {tag} got in once it was declared");
    }
}

/// NOT NULL: a node without the property is refused in every window.
#[test]
fn a_node_that_breaks_it_beside_a_declaration_is_refused() {
    let g = graph();
    let said = Said::default();
    let says = Arc::clone(&said);
    let (windows, ended) = declared_beside(&g, NOT_NULL, move |g, n| {
        let made = asked(g, &format!("CREATE (:Badge {{k: {}}})", 1000 + n));
        let taken = asked(g, "MATCH (b:Badge {k: 7}) REMOVE b.tag");
        if !broke_it(&made) || !broke_it(&taken) {
            let mut says = says.lock().unwrap_or_else(|e| e.into_inner());
            says.push(format!("commit {n}: made {made:?}, taken away {taken:?}"));
        }
    });
    let said = told(&said);
    assert!(said.is_empty(), "a node without the property got in beside the constraint's declaration: {said:#?}");
    assert!(ended.is_ok(), "the declaration: {ended:?}");
    assert!(windows >= 2, "the premise: more commits than one: {windows}");
    assert!(run(&g, "MATCH (n:Badge) WHERE n.tag IS NULL RETURN n.k").is_empty());
}

/// A TRANSACTION OPENED BEFORE the declaration, that wrote before it or in its first window,
/// is refused its commit there.
#[test]
fn a_transaction_older_than_the_declaration_is_refused_beside_it() {
    for wrote_before in [true, false] {
        let g = graph();
        let txn = g.open_txn();
        let write = |g: &Graph, txn: GraphTxn| g.with_txn(txn, || asked(g, &badge(-5, 5)));
        let (txn, wrote) = if wrote_before { write(&g, txn) } else { (txn, Ok(Vec::new())) };
        assert!(wrote.is_ok(), "the premise: nothing refuses it yet: {wrote:?}");
        let (held, stood) = (Mutex::new(Some(txn)), Arc::new(Mutex::new(false)));
        let told = Arc::clone(&stood);
        let (_, ended) = declared_beside(&g, UNIQUE, move |g, _| {
            let Some(txn) = held.lock().unwrap_or_else(|e| e.into_inner()).take() else {
                return;
            };
            let (txn, wrote) = if wrote_before { (txn, Ok(Vec::new())) } else { g.with_txn(txn, || asked(g, &badge(-5, 5))) };
            let it_stood = wrote.is_ok() && g.commit_owned(txn).is_ok();
            *told.lock().unwrap_or_else(|e| e.into_inner()) = it_stood;
        });
        let stood = *stood.lock().unwrap_or_else(|e| e.into_inner());
        assert!(!stood, "a transaction older than the declaration stood beside it, written before: {wrote_before}");
        assert!(ended.is_ok(), "the declaration, written before: {wrote_before}: {ended:?}");
        assert_eq!(badges(&g, 5), 1, "written before: {wrote_before}");
    }
}

/// THE OTHER WAY ROUND: a constraint declared, whole, in the window of a write. The node is
/// one of those the declaration checks.
#[test]
fn a_declaration_beside_a_write_not_yet_recorded_checks_its_node() {
    for (tag, holds) in [(7000, true), (5, false)] {
        let g = graph();
        let ended = Arc::new(Mutex::new(None));
        let ends = Arc::clone(&ended);
        g.set_commit_window_hook_for_test(Some(Arc::new(move |g: &Graph, _: u64| {
            *ends.lock().unwrap_or_else(|e| e.into_inner()) = Some(broke_it(&asked(g, UNIQUE)));
        })));
        let (txn, _) = g.with_txn(g.open_txn(), || run(&g, &badge(7000, tag)));
        g.commit_owned(txn).expect("the write");
        let broke = ended.lock().unwrap_or_else(|e| e.into_inner()).take();
        assert_eq!(broke, Some(!holds), "a constraint declared beside a write of {tag} did not check its node");
        assert_eq!(g.verify_constraint_markers().expect("the check"), Vec::<String>::new(), "{tag}");
        assert_eq!(broke_it(&asked(&g, &badge(7001, tag))), holds, "a second {tag}, once it is recorded");
    }
}

/// DROPPED: in the window of the drop's commit a second node of a value is made as after it,
/// and the constraint declared again finds the two.
#[test]
fn a_constraint_dropped_is_gone_from_the_moment_its_drop_is_visible() {
    let g = graph();
    run(&g, UNIQUE);
    assert!(broke_it(&asked(&g, &badge(-5, 5))), "the premise: it holds");
    let said = Said::default();
    let says = Arc::clone(&said);
    let (windows, ended) = declared_beside(&g, DROP, move |g, n| {
        if let Err(e) = asked(g, &badge(-n, n)) {
            says.lock().unwrap_or_else(|e| e.into_inner()).push(format!("commit {n}: {e:?}"));
        }
    });
    let said = told(&said);
    assert!(ended.is_ok(), "the drop: {ended:?}");
    assert!(windows >= 1, "the premise: a drop commits");
    assert!(said.is_empty(), "a constraint held a write after its drop was visible: {said:#?}");
    assert_eq!(badges(&g, 1), 2);
    assert!(broke_it(&asked(&g, UNIQUE)), "declared again over two nodes of one value");
    assert!(run(&g, "SHOW CONSTRAINTS").is_empty(), "and not left behind");
}
