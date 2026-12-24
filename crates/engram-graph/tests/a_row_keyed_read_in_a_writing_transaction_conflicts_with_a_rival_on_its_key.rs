//! A row-keyed MATCH read inside a writing transaction is refused its commit
//! by a rival that makes its key match (ledger L-2661).
//!
//! A writing statement's own clauses run on the materialising loop, which
//! neither the stage's memo nor its seed choice reaches. But a read-only
//! statement inside an explicit transaction that writes, and a read-only
//! `CALL { … }` body of a writing statement, run on the stage. There a key a
//! uniqueness constraint serves is now sought a row at a time by its markers,
//! where from the second row on the label was read whole into a memo.
//!
//! The seek reads the marker of each row's key through the transaction, and
//! that read stands in its read set whether or not a node holds the key. A
//! rival that makes a node with the key, or gives one the key, writes that very
//! marker. So the reader's commit is refused.
//!
//! Under a plain index it is not (ledger L-2662). The stage's seek over the
//! declared index registers nothing for a key that comes from the row, on its
//! first row and every later one, and the statement's start registers only a
//! map of literals or parameters. That is a gap, older than L-2661. It is
//! pinned here as it holds today, so the pin goes red the day the gap is
//! mended, and the wanted assertion stands beside it, ignored.
//!
//! The common write's own road is not the stage's. A writing statement's MATCH
//! runs on the materialising loop, which registers each row's key as a
//! predicate: a row-keyed SET, a CREATE beside a parameter-keyed MATCH that
//! finds nothing, and a MERGE are refused by both rivals under a plain index
//! too. The world runs under precision locking, as the server does.

#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Stmt, Value, parse_any};
use engram_graph::{Graph, GraphError, GraphTxn, QueryResult, SnapshotAt, run_stmt_counted};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// What serves `B.id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Served {
    Constraint,
    Index,
}

fn show(v: &Value) -> String {
    match v {
        Value::Int(i) => i.to_string(),
        Value::Null => "null".into(),
        other => format!("{other:?}"),
    }
}

fn rows(r: &QueryResult) -> String {
    let body: Vec<String> = r
        .rows
        .iter()
        .map(|row| format!("[{}]", row.iter().map(show).collect::<Vec<_>>().join(", ")))
        .collect();
    format!("{} row(s) {}", r.rows.len(), body.join(" ")).trim_end().to_string()
}

/// An autocommit write the way the server commits one, run again on a
/// conflict.
fn other(g: &Graph, src: &str) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let retries = g.autocommit_retry_limit();
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        let txn = g.open_txn();
        let (txn, r) = g.with_autocommit_txn(txn, || run_stmt_counted(g, &stmt, BTreeMap::new()));
        match r {
            Err(e) => {
                g.rollback_owned(txn);
                panic!("the rival's `{src}`: {e}");
            }
            Ok(_) => match g.commit_owned_reporting(txn) {
                Ok(()) => return,
                Err((GraphError::TxnConflict, _)) if attempt <= retries => {}
                Err((e, _)) => panic!("the rival's `{src}`: {e}"),
            },
        }
    }
}

/// An explicit transaction, as the server's session holds one: a read-only
/// statement before its first write reads at its snapshot.
struct Tx {
    g: Arc<Graph>,
    txn: Option<GraphTxn>,
    at: SnapshotAt,
}

impl Tx {
    fn begin(g: &Arc<Graph>) -> Tx {
        let (txn, at) = g.open_txn_at();
        Tx { g: Arc::clone(g), txn: Some(txn), at }
    }

    fn run(&mut self, src: &str) -> String {
        self.run_with(src, BTreeMap::new())
    }

    fn run_with(&mut self, src: &str, p: BTreeMap<String, Value>) -> String {
        let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
        let txn = self.txn.take().expect("the transaction");
        let snapshot = !txn.has_writes() && matches!(&stmt, Stmt::Query(_)) && !stmt.may_write();
        let g = Arc::clone(&self.g);
        let (txn, r) = if snapshot && g.stands_at(&self.at) {
            let (back, r) = g.with_txn(txn, || run_stmt_counted(&g, &stmt, p.clone()));
            if g.stands_at(&self.at) {
                (back, r)
            } else {
                drop(r);
                let (view, _hold) = g.view_at_snapshot(&self.at).expect("a view at the snapshot");
                g.with_txn(back, || run_stmt_counted(&view, &stmt, p))
            }
        } else if snapshot {
            let (view, _hold) = g.view_at_snapshot(&self.at).expect("a view at the snapshot");
            g.with_txn(txn, || run_stmt_counted(&view, &stmt, p))
        } else {
            g.with_txn(txn, || run_stmt_counted(&g, &stmt, p))
        };
        self.txn = Some(txn);
        match r {
            Ok((r, _)) => rows(&r),
            Err(e) => format!("ERROR {e}"),
        }
    }

    fn commit(mut self) -> Result<(), GraphError> {
        let txn = self.txn.take().expect("the transaction");
        self.g.commit_owned_reporting(txn).map_err(|(e, _)| e)
    }
}

/// 600 B's of `id` 0 to 599, its key served as `served` says, under
/// precision locking as the server runs.
fn world(served: Served) -> Arc<Graph> {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    g.set_precision_locking(true);
    let ddl = match served {
        Served::Constraint => "CREATE CONSTRAINT b_id FOR (b:B) REQUIRE b.id IS UNIQUE",
        Served::Index => "CREATE INDEX b_id FOR (b:B) ON (b.id)",
    };
    engram_graph::run_stmt(&g, &parse_any(ddl).expect("ddl"), BTreeMap::new()).expect("ddl");
    other(&g, "UNWIND range(0, 599) AS i CREATE (:B {id: i})");
    g
}

/// T reads `keys` by a row-keyed MATCH (two rows or more, so the stage's
/// second row decides), writes, and the rival commits `rival` before T
/// commits: what T's commit answered.
fn race(served: Served, keys: &str, answered: &str, rival: &str) -> Result<(), GraphError> {
    let g = world(served);
    let mut t = Tx::begin(&g);
    let read = format!("UNWIND {keys} AS k MATCH (b:B {{id: k}}) RETURN k, b.id");
    assert_eq!(t.run(&read), answered, "under {served:?}, T's read answered otherwise");
    let wrote = t.run("CREATE (:Log {at: 1})");
    assert!(!wrote.starts_with("ERROR"), "under {served:?}, T's write: {wrote}");
    other(&g, rival);
    t.commit()
}

/// A RIVAL THAT MAKES A NODE WITH A KEY T READ refuses T's commit under the
/// constraint.
#[test]
fn a_rival_that_makes_a_node_with_a_key_read_refuses_the_commit() {
    let served = Served::Constraint;
    let r = race(served, "[9001, 3]", "1 row(s) [3, 3]", "CREATE (:B {id: 9001})");
    assert!(
        matches!(r, Err(GraphError::TxnConflict)),
        "under {served:?}, a B made with a key T read did not refuse its commit: {r:?}"
    );
}

/// L-2662, A GAP AND NOT A PROMISE: under a plain index, a rival that makes a
/// node with a key T read on the stage commits, and so does T. T's seek over
/// the declared index registered nothing for its key, which came from the row.
/// This pins what holds today, so that it goes red the day the gap is mended;
/// what is wanted is the `_wanted` test beside it.
#[test]
fn l2662_under_a_plain_index_a_rival_that_makes_a_node_with_a_key_read_gets_through_today() {
    let r = race(Served::Index, "[9001, 3]", "1 row(s) [3, 3]", "CREATE (:B {id: 9001})");
    assert!(
        r.is_ok(),
        "L-2662 is mended: under a plain index a B made with a key T read refused its commit ({r:?}); take this \
         pin out and the ignore off its `_wanted` test"
    );
}

/// A RIVAL THAT MAKES A NODE WITH A KEY T READ refuses T's commit under the
/// plain index too: what L-2662 wants.
#[test]
#[ignore = "L-2662: under a plain index the stage's row-keyed seek registers no predicate for its key, so \
            this rival gets through; today's behaviour is pinned by \
            l2662_under_a_plain_index_a_rival_that_makes_a_node_with_a_key_read_gets_through_today"]
fn a_rival_that_makes_a_node_with_a_key_read_refuses_the_commit_wanted() {
    let served = Served::Index;
    let r = race(served, "[9001, 3]", "1 row(s) [3, 3]", "CREATE (:B {id: 9001})");
    assert!(
        matches!(r, Err(GraphError::TxnConflict)),
        "under {served:?}, a B made with a key T read did not refuse its commit: {r:?}"
    );
}

/// A RIVAL THAT GIVES A NODE A KEY T READ refuses T's commit under the
/// constraint.
#[test]
fn a_rival_that_gives_a_node_a_key_read_refuses_the_commit() {
    let served = Served::Constraint;
    let r = race(served, "[9002, 3]", "1 row(s) [3, 3]", "MATCH (b:B {id: 5}) SET b.id = 9002");
    assert!(
        matches!(r, Err(GraphError::TxnConflict)),
        "under {served:?}, a B given a key T read did not refuse its commit: {r:?}"
    );
}

/// L-2662, A GAP AND NOT A PROMISE: under a plain index, a rival that gives a
/// node a key T read on the stage commits, and so does T. This pins what holds
/// today, so that it goes red the day the gap is mended; what is wanted is the
/// `_wanted` test beside it.
#[test]
fn l2662_under_a_plain_index_a_rival_that_gives_a_node_a_key_read_gets_through_today() {
    let r = race(Served::Index, "[9002, 3]", "1 row(s) [3, 3]", "MATCH (b:B {id: 5}) SET b.id = 9002");
    assert!(
        r.is_ok(),
        "L-2662 is mended: under a plain index a B given a key T read refused its commit ({r:?}); take this \
         pin out and the ignore off its `_wanted` test"
    );
}

/// A RIVAL THAT GIVES A NODE A KEY T READ refuses T's commit under the plain
/// index too: what L-2662 wants.
#[test]
#[ignore = "L-2662: under a plain index the stage's row-keyed seek registers no predicate for its key, so \
            this rival gets through; today's behaviour is pinned by \
            l2662_under_a_plain_index_a_rival_that_gives_a_node_a_key_read_gets_through_today"]
fn a_rival_that_gives_a_node_a_key_read_refuses_the_commit_wanted() {
    let served = Served::Index;
    let r = race(served, "[9002, 3]", "1 row(s) [3, 3]", "MATCH (b:B {id: 5}) SET b.id = 9002");
    assert!(
        matches!(r, Err(GraphError::TxnConflict)),
        "under {served:?}, a B given a key T read did not refuse its commit: {r:?}"
    );
}

/// The rivals of the common write's own road: one that makes a B with the key
/// 9001, and one that gives a B that key.
const RIVALS: [&str; 2] = ["CREATE (:B {id: 9001})", "MATCH (b:B {id: 5}) SET b.id = 9001"];

/// T, a transaction that has written already, runs the writing statement `src`
/// with `p`; the rival commits `rival`, and T commits: what T's commit
/// answered. Written first, T validates at its commit whatever `src` wrote.
fn race_a_write(served: Served, src: &str, p: BTreeMap<String, Value>, rival: &str) -> Result<(), GraphError> {
    let g = world(served);
    let mut t = Tx::begin(&g);
    let first = t.run("CREATE (:Log {at: 0})");
    assert!(!first.starts_with("ERROR"), "under {served:?}, T's first write: {first}");
    let wrote = t.run_with(src, p);
    assert!(!wrote.starts_with("ERROR"), "under {served:?}, T's `{src}`: {wrote}");
    other(&g, rival);
    t.commit()
}

/// THE COMMON WRITE, ROW-KEYED, IS REFUSED BY EITHER RIVAL UNDER A PLAIN INDEX:
/// `UNWIND [9001, 3] AS k MATCH (b:B {id: k}) SET b.x = 1` registers each row's
/// key on the materialising loop, the key that finds nothing among them.
#[test]
fn under_a_plain_index_a_row_keyed_set_is_refused_by_a_rival_on_its_key() {
    for rival in RIVALS {
        let r = race_a_write(
            Served::Index,
            "UNWIND [9001, 3] AS k MATCH (b:B {id: k}) SET b.x = 1",
            BTreeMap::new(),
            rival,
        );
        assert!(
            matches!(r, Err(GraphError::TxnConflict)),
            "under a plain index, a row-keyed SET's commit was not refused by `{rival}`: {r:?}"
        );
    }
}

/// A PARAMETER-KEYED MATCH THAT FINDS NOTHING, BEFORE A CREATE, IS REFUSED BY
/// EITHER RIVAL UNDER A PLAIN INDEX: `MATCH (b:B {id: $k}) CREATE …` with a key
/// no B holds, in a transaction that wrote before it.
#[test]
fn under_a_plain_index_a_parameter_keyed_match_that_finds_nothing_is_refused_by_a_rival_on_its_key() {
    for rival in RIVALS {
        let p: BTreeMap<String, Value> = [("k".to_string(), Value::Int(9001))].into_iter().collect();
        let r = race_a_write(
            Served::Index,
            "MATCH (b:B {id: $k}) CREATE (:Log {k: $k, of: b.id})",
            p,
            rival,
        );
        assert!(
            matches!(r, Err(GraphError::TxnConflict)),
            "under a plain index, a parameter-keyed MATCH's commit was not refused by `{rival}`: {r:?}"
        );
    }
}

/// A MERGE IS REFUSED BY EITHER RIVAL UNDER A PLAIN INDEX: `UNWIND [9001, 3] AS
/// k MERGE (b:B {id: k})` matched 3 and made 9001.
#[test]
fn under_a_plain_index_a_merge_is_refused_by_a_rival_on_its_key() {
    for rival in RIVALS {
        let r = race_a_write(Served::Index, "UNWIND [9001, 3] AS k MERGE (b:B {id: k})", BTreeMap::new(), rival);
        assert!(
            matches!(r, Err(GraphError::TxnConflict)),
            "under a plain index, a MERGE's commit was not refused by `{rival}`: {r:?}"
        );
    }
}
