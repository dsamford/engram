#![allow(clippy::disallowed_methods)]
//! A delete in a transaction is never acknowledged without deleting.
//!
//! A transaction T writes against its snapshot, and the statements it runs
//! that may write match the graph as it stands now. A node another
//! transaction committed after T began is matched, and T's `DELETE` or
//! `DETACH DELETE` of it reads it at T's snapshot, where it does not exist:
//! the delete applies nothing. T's commit is refused as a conflict
//! (`GraphError::TxnConflict`), publishing nothing — whether T wrote before
//! or not, read the node first or not, with an index on the key it was
//! matched by or without, and where the delete is reached through a pattern.
//! Run again, T reads a snapshot that holds the node and deletes it. An
//! autocommit statement whose snapshot was taken just before the other
//! commit is refused and run again the same way.
//!
//! The other writes that cannot see a newer target: a relationship's delete
//! reads it as it stands and its commit is refused by validation; a SET, a
//! REMOVE, a relationship to the node or a MERGE's ON MATCH SET ends its
//! statement as the conflict (ledger L-2630); a MERGE that only matches
//! commits.
//! A node deleted twice in one statement is deleted once. The refusal is
//! counted on an exported counter and logged at each power of two by the
//! node's id, never a value, and its mark goes with its transaction: the
//! next transaction on the same thread, after a refused commit or a
//! rollback, deletes and commits as any other.
//!
//! The statements run as the server runs them (`Tx`): a read-only statement
//! of a transaction that has written nothing reads its snapshot, any other
//! runs on the live graph under the transaction, and COMMIT is
//! `commit_owned_reporting`. The other transaction commits through the
//! server's autocommit path, and its commit returns before T's next
//! statement. Every test holds one lock, so the process-wide counter each
//! reads moves by its own refusals alone.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, MutexGuard};

use engram_cypher::{Stmt, Value, parse_any};
use engram_graph::counters::COMMITS_REFUSED_TARGET_NEWER_THAN_SNAPSHOT as REFUSED;
use engram_graph::{Graph, GraphError, GraphTxn, QueryResult, SnapshotAt, run_stmt_counted};
use engram_key::{Namespace, Realm};
use engram_observe::log::{Level, LogSink};
use engram_store::Store;

/// Held by every test: the counter and the log sink are the process's.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn params(kv: &[(&str, Value)]) -> BTreeMap<String, Value> {
    kv.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

fn show(v: &Value) -> String {
    match v {
        Value::Int(i) => i.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".into(),
        Value::Str(s) => format!("'{s}'"),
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
/// conflict; the attempts it took.
fn server_write(g: &Graph, src: &str, p: BTreeMap<String, Value>) -> Result<(QueryResult, u32), String> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let retries = g.autocommit_retry_limit();
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        let txn = g.open_txn();
        let (txn, r) = g.with_autocommit_txn(txn, || run_stmt_counted(g, &stmt, p.clone()));
        match r {
            Err(e) => {
                g.rollback_owned(txn);
                return Err(e.to_string());
            }
            Ok((res, _)) => match g.commit_owned_reporting(txn) {
                Ok(()) => return Ok((res, attempt)),
                Err((GraphError::TxnConflict, _)) if attempt <= retries => {}
                Err((e, _)) => return Err(e.to_string()),
            },
        }
    }
}

/// The other session's write: it commits, and its commit returns.
fn other(g: &Graph, src: &str, p: BTreeMap<String, Value>) {
    server_write(g, src, p).unwrap_or_else(|e| panic!("the other session's `{src}`: {e}"));
}

/// A read the way the server runs one with no transaction.
fn fresh(g: &Graph, src: &str, p: BTreeMap<String, Value>) -> String {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    match run_stmt_counted(g, &stmt, p) {
        Ok((r, _)) => rows(&r),
        Err(e) => format!("ERROR {e}"),
    }
}

/// An explicit transaction, as the server's session holds one.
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

    /// One statement, as the server runs it inside the transaction.
    fn run(&mut self, src: &str, p: BTreeMap<String, Value>) -> String {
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

    fn rollback(mut self) {
        let txn = self.txn.take().expect("the transaction");
        self.g.rollback_owned(txn);
    }
}

fn estate(declared: bool) -> Arc<Graph> {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    if declared {
        let ddl = "CREATE INDEX item_key FOR (n:Item) ON (n.key)";
        engram_graph::run_stmt(&g, &parse_any(ddl).expect("ddl"), BTreeMap::new()).expect("ddl");
    }
    other(&g, "UNWIND range(0, 599) AS i CREATE (:Item {key: i, p: 1})", BTreeMap::new());
    g
}

const KEY: i64 = 9001;

fn key() -> BTreeMap<String, Value> {
    params(&[("x", Value::Int(KEY))])
}

const CREATE_N: &str = "CREATE (:Item {key: $x, p: 1})";
const READ_N: &str = "MATCH (n:Item {key: $x}) RETURN n.p";
const STATE: &str =
    "MATCH (n:Item {key: $x}) RETURN n.p, 'Marked' IN labels(n) AS marked, COUNT { (n)<-[:POINTS_AT]-() } AS pointers";
const SCRATCH: &str = "MATCH (s:Scratch) RETURN count(s)";

const DELETES: [&str; 2] = [
    "MATCH (n:Item {key: $x}) DELETE n RETURN count(*)",
    "MATCH (n:Item {key: $x}) DETACH DELETE n RETURN count(*)",
];

fn arm(declared: bool, wrote_first: bool, read_first: bool) -> String {
    format!(
        "index={} T-wrote-first={wrote_first} T-read-n-first={read_first}",
        if declared { "declared" } else { "none" }
    )
}

/// A DELETE OF A NODE COMMITTED AFTER ITS TRANSACTION BEGAN REFUSES THE
/// COMMIT, AND THE RETRY DELETES IT. In every arm: with an index on the key
/// or none, T having written first or not, T having read the node first or
/// not, for `DELETE` and `DETACH DELETE`. The statement answers its row as
/// before; the commit is a conflict, n is still there and nothing T wrote
/// first is published; one refusal is counted; and T run again deletes n.
#[test]
fn a_delete_of_a_node_committed_after_its_transaction_began_refuses_the_commit_and_the_retry_deletes_it() {
    let _serial = serial();
    for declared in [true, false] {
        for wrote_first in [false, true] {
            for read_first in [false, true] {
                for src in DELETES {
                    let what = format!("{} `{src}`", arm(declared, wrote_first, read_first));
                    let g = estate(declared);
                    let mut t = Tx::begin(&g);
                    if wrote_first {
                        let r = t.run("CREATE (:Scratch {k: 1})", BTreeMap::new());
                        assert!(!r.starts_with("ERROR"), "{what}: T's first write: {r}");
                    }
                    other(&g, CREATE_N, key());
                    if read_first {
                        let r = t.run(READ_N, key());
                        assert!(!r.starts_with("ERROR"), "{what}: T's read: {r}");
                    }
                    let before = REFUSED.load(Relaxed);
                    assert_eq!(t.run(src, key()), "1 row(s) [1]", "{what}: the statement answers its row");
                    assert!(
                        matches!(t.commit(), Err(GraphError::TxnConflict)),
                        "{what}: the commit of a delete that applied nothing is refused as a conflict"
                    );
                    assert_eq!(REFUSED.load(Relaxed) - before, 1, "{what}: one refusal counted");
                    assert_eq!(fresh(&g, STATE, key()), "1 row(s) [1, false, 0]", "{what}: n is still there");
                    assert_eq!(fresh(&g, SCRATCH, BTreeMap::new()), "1 row(s) [0]", "{what}: T published nothing");

                    let mut again = Tx::begin(&g);
                    assert_eq!(again.run(src, key()), "1 row(s) [1]", "{what}: the retry's statement");
                    again.commit().unwrap_or_else(|e| panic!("{what}: the retry commits: {e}"));
                    assert_eq!(fresh(&g, STATE, key()), "0 row(s)", "{what}: the retry deleted n");
                    assert_eq!(REFUSED.load(Relaxed) - before, 1, "{what}: the retry is not refused");
                }
            }
        }
    }
}

/// A DELETE REACHED THROUGH A PATTERN OF A NODE AND RELATIONSHIP COMMITTED
/// AFTER THE TRANSACTION BEGAN IS REFUSED THE SAME WAY. The other session
/// points an old node o at a new node n; T matches `(o)-[r]->(n)` and
/// `DETACH DELETE n`, or `DELETE r, n`. The commit is a conflict, n and r
/// are still there, and the retry deletes both.
#[test]
fn a_delete_through_a_pattern_of_a_node_committed_after_its_transaction_began_is_refused_and_the_retry_applies() {
    let _serial = serial();
    const POINTED: &str = "MATCH (:Item {key: 0})-[r:POINTS_AT]->(:Item {key: $x}) RETURN count(r)";
    for wrote_first in [false, true] {
        for src in [
            "MATCH (o:Item {key: 0})-[r:POINTS_AT]->(n:Item {key: $x}) DETACH DELETE n RETURN count(*)",
            "MATCH (o:Item {key: 0})-[r:POINTS_AT]->(n:Item {key: $x}) DELETE r, n RETURN count(*)",
        ] {
            let what = format!("T-wrote-first={wrote_first} `{src}`");
            let g = estate(true);
            let mut t = Tx::begin(&g);
            if wrote_first {
                let r = t.run("CREATE (:Scratch {k: 1})", BTreeMap::new());
                assert!(!r.starts_with("ERROR"), "{what}: T's first write: {r}");
            }
            other(&g, "MATCH (o:Item {key: 0}) CREATE (o)-[:POINTS_AT]->(:Item {key: $x, p: 1})", key());
            let before = REFUSED.load(Relaxed);
            assert_eq!(t.run(src, key()), "1 row(s) [1]", "{what}: the statement answers its row");
            assert!(matches!(t.commit(), Err(GraphError::TxnConflict)), "{what}: the commit is refused");
            assert_eq!(REFUSED.load(Relaxed) - before, 1, "{what}: one refusal counted");
            assert_eq!(fresh(&g, STATE, key()), "1 row(s) [1, false, 1]", "{what}: n and r are still there");
            assert_eq!(fresh(&g, SCRATCH, BTreeMap::new()), "1 row(s) [0]", "{what}: T published nothing");

            let mut again = Tx::begin(&g);
            assert_eq!(again.run(src, key()), "1 row(s) [1]", "{what}: the retry's statement");
            again.commit().unwrap_or_else(|e| panic!("{what}: the retry commits: {e}"));
            assert_eq!(fresh(&g, STATE, key()), "0 row(s)", "{what}: the retry deleted n");
            assert_eq!(fresh(&g, POINTED, key()), "1 row(s) [0]", "{what}: and r");
        }
    }
}

/// THE OTHER WRITES THAT CANNOT SEE A NEWER TARGET ARE REFUSED, OR END AS
/// THE CONFLICT, and none is counted as an unseen target's refused commit. In
/// a transaction that has written nothing: a relationship committed after it
/// began, deleted alone or with an old node's `DETACH DELETE`, is read as it
/// stands and the commit is refused by validation; a SET, a REMOVE, a label
/// set or removed, a relationship created to a node committed after it
/// began, a MERGE's ON MATCH SET, and a SET on a relationship committed after
/// it began, each ends its statement as the conflict, where it failed as
/// "does not exist" (ledger L-2630); and a MERGE that only matches such a
/// node commits. Nothing any of them names changes.
#[test]
fn the_writes_that_cannot_see_a_newer_target_are_refused_or_end_as_the_conflict() {
    let _serial = serial();
    const POINT_0_1: &str = "MATCH (:Item {key: 0})-[r:POINTS_AT]->(:Item {key: 1}) RETURN count(r), max(r.w)";
    let before = REFUSED.load(Relaxed);

    // A relationship committed after T began, between two old nodes.
    for src in [
        "MATCH (:Item {key: 0})-[r:POINTS_AT]->(:Item {key: 1}) DELETE r RETURN count(*)",
        "MATCH (m:Item {key: 1}) DETACH DELETE m RETURN count(*)",
    ] {
        let g = estate(true);
        let mut t = Tx::begin(&g);
        other(&g, "MATCH (o:Item {key: 0}), (m:Item {key: 1}) CREATE (o)-[:POINTS_AT]->(m)", BTreeMap::new());
        assert_eq!(t.run(src, BTreeMap::new()), "1 row(s) [1]", "`{src}`: the statement answers its row");
        assert!(matches!(t.commit(), Err(GraphError::TxnConflict)), "`{src}`: validation refuses the commit");
        assert_eq!(fresh(&g, POINT_0_1, BTreeMap::new()), "1 row(s) [1, null]", "`{src}`: r is still there");
        assert_eq!(
            fresh(&g, "MATCH (m:Item {key: 1}) RETURN m.p", BTreeMap::new()),
            "1 row(s) [1]",
            "`{src}`: m is still there"
        );
    }

    // A write of a node committed after T began, which T's snapshot does not hold.
    for src in [
        "MATCH (n:Item {key: $x}) SET n.p = 5 RETURN count(*)",
        "MATCH (n:Item {key: $x}) REMOVE n.p RETURN count(*)",
        "MATCH (n:Item {key: $x}) SET n:Marked RETURN count(*)",
        "MATCH (n:Item {key: $x}) REMOVE n:Item RETURN count(*)",
        "MATCH (n:Item {key: $x}), (o:Item {key: 0}) CREATE (o)-[:POINTS_AT]->(n) RETURN count(*)",
        "MERGE (n:Item {key: $x}) ON MATCH SET n.p = 3 RETURN n.p",
    ] {
        let g = estate(true);
        let mut t = Tx::begin(&g);
        other(&g, CREATE_N, key());
        let r = t.run(src, key());
        assert!(r.starts_with("ERROR") && r.contains("transaction conflict"), "`{src}`: {r}");
        // A statement that fails ends its transaction on the server.
        t.rollback();
        assert_eq!(fresh(&g, STATE, key()), "1 row(s) [1, false, 0]", "`{src}`: n is unchanged");
    }

    // A SET on a relationship committed after T began.
    {
        let src = "MATCH (:Item {key: 0})-[r:POINTS_AT]->(:Item {key: 1}) SET r.w = 1 RETURN count(*)";
        let g = estate(true);
        let mut t = Tx::begin(&g);
        other(&g, "MATCH (o:Item {key: 0}), (m:Item {key: 1}) CREATE (o)-[:POINTS_AT]->(m)", BTreeMap::new());
        let r = t.run(src, BTreeMap::new());
        assert!(r.starts_with("ERROR") && r.contains("transaction conflict"), "`{src}`: {r}");
        t.rollback();
        assert_eq!(fresh(&g, POINT_0_1, BTreeMap::new()), "1 row(s) [1, null]", "`{src}`: r is unchanged");
    }

    // A MERGE that only matches a node committed after T began writes nothing.
    {
        let src = "MERGE (n:Item {key: $x}) RETURN n.p";
        let g = estate(true);
        let mut t = Tx::begin(&g);
        other(&g, CREATE_N, key());
        assert_eq!(t.run(src, key()), "1 row(s) [1]", "`{src}`");
        t.commit().unwrap_or_else(|e| panic!("`{src}`: the commit: {e}"));
        assert_eq!(fresh(&g, STATE, key()), "1 row(s) [1, false, 0]", "`{src}`: n is unchanged");
    }

    assert_eq!(REFUSED.load(Relaxed), before, "none of these is refused as an unseen target");
}

/// A NODE DELETED TWICE IN ONE STATEMENT IS DELETED ONCE. A node that
/// existed before T began reaches the delete on two rows; the second finds
/// T's own delete and is no new target, so the commit takes effect, whether
/// T wrote first or not.
#[test]
fn a_node_deleted_twice_in_one_statement_is_deleted_and_committed_once() {
    let _serial = serial();
    let src = "MATCH (n:Item {key: $x}) UNWIND [1, 2] AS i DELETE n RETURN count(*)";
    for wrote_first in [false, true] {
        let g = estate(true);
        other(&g, CREATE_N, key());
        let before = REFUSED.load(Relaxed);
        let mut t = Tx::begin(&g);
        if wrote_first {
            let r = t.run("CREATE (:Scratch {k: 1})", BTreeMap::new());
            assert!(!r.starts_with("ERROR"), "T's first write: {r}");
        }
        assert_eq!(t.run(src, key()), "1 row(s) [2]", "T-wrote-first={wrote_first}: two rows");
        t.commit().unwrap_or_else(|e| panic!("T-wrote-first={wrote_first}: the commit: {e}"));
        assert_eq!(fresh(&g, STATE, key()), "0 row(s)", "T-wrote-first={wrote_first}: n is gone");
        assert_eq!(REFUSED.load(Relaxed), before, "T-wrote-first={wrote_first}: nothing refused");
    }
}

/// AN AUTOCOMMIT DELETE WHOSE SNAPSHOT WAS TAKEN JUST BEFORE THE NODE'S
/// COMMIT IS REFUSED AND RUN AGAIN. The server's autocommit opens its
/// transaction and then runs the statement; a node committed between the
/// two is matched and cannot be deleted at the snapshot. The commit is
/// refused, the loop runs the statement again in a new transaction, and
/// the node is gone after the second attempt.
#[test]
fn an_autocommit_delete_of_a_node_committed_after_its_snapshot_runs_again_and_deletes_it() {
    let _serial = serial();
    let g = estate(true);
    let stmt = parse_any("MATCH (n:Item {key: $x}) DELETE n RETURN count(*)").expect("parse");
    let before = REFUSED.load(Relaxed);
    let mut attempt = 0u32;
    let answer = loop {
        attempt += 1;
        assert!(attempt <= 4, "the autocommit delete never committed");
        let txn = g.open_txn();
        if attempt == 1 {
            // Between the transaction's opening and its statement.
            other(&g, CREATE_N, key());
        }
        let (txn, r) = g.with_autocommit_txn(txn, || run_stmt_counted(&g, &stmt, key()));
        let r = r.unwrap_or_else(|e| panic!("attempt {attempt}: {e}"));
        match g.commit_owned_reporting(txn) {
            Ok(()) => break rows(&r.0),
            Err((GraphError::TxnConflict, _)) => {}
            Err((e, _)) => panic!("attempt {attempt}: {e}"),
        }
    };
    assert_eq!(attempt, 2, "the first attempt is refused, the second commits");
    assert_eq!(answer, "1 row(s) [1]");
    assert_eq!(fresh(&g, STATE, key()), "0 row(s)", "the node is gone");
    assert_eq!(REFUSED.load(Relaxed) - before, 1, "one refusal counted");
}

/// THE MARK NEVER OUTLIVES ITS TRANSACTION. On one thread: a transaction
/// whose commit was refused for an unseen target, or which was rolled back
/// after one, is followed by a transaction that deletes an old node and
/// commits it. Both as the server holds a transaction (an owned one) and
/// through the thread's own transaction (`begin_txn`, `commit_txn`,
/// `rollback_txn`), the other session committing from another thread.
#[test]
fn the_mark_never_outlives_its_transaction_on_the_same_thread() {
    let _serial = serial();
    let g = estate(true);
    let old = |k: i64| params(&[("x", Value::Int(k))]);
    let delete = "MATCH (n:Item {key: $x}) DELETE n RETURN count(*)";

    // Owned transactions: refused, then rolled back; `k` the newer node, `gone` the old one deleted next.
    for (refused, k, gone) in [(true, KEY + 1, 10), (false, KEY + 2, 11)] {
        let mut t = Tx::begin(&g);
        other(&g, CREATE_N, old(k));
        assert_eq!(t.run(delete, old(k)), "1 row(s) [1]");
        if refused {
            assert!(matches!(t.commit(), Err(GraphError::TxnConflict)), "the unseen target's commit is refused");
        } else {
            t.rollback();
        }
        let mut next = Tx::begin(&g);
        assert_eq!(next.run(delete, old(gone)), "1 row(s) [1]");
        next.commit().unwrap_or_else(|e| panic!("the next transaction on the thread commits its delete: {e}"));
        assert_eq!(fresh(&g, READ_N, old(gone)), "0 row(s)", "and the old node is gone");
    }

    // The thread's own transaction: refused, then rolled back.
    let stmt = parse_any(delete).expect("parse");
    for (refused, k, gone) in [(true, KEY + 3, 12), (false, KEY + 4, 13)] {
        g.begin_txn().expect("begin");
        std::thread::scope(|s| {
            s.spawn(|| other(&g, CREATE_N, old(k))).join().expect("the other session's thread");
        });
        let (r, _) = run_stmt_counted(&g, &stmt, old(k)).expect("T's delete");
        assert_eq!(rows(&r), "1 row(s) [1]");
        if refused {
            assert!(matches!(g.commit_txn(), Err(GraphError::TxnConflict)), "the unseen target's commit is refused");
        } else {
            g.rollback_txn();
        }
        g.begin_txn().expect("begin the next");
        let (r, _) = run_stmt_counted(&g, &stmt, old(gone)).expect("the next transaction's delete");
        assert_eq!(rows(&r), "1 row(s) [1]");
        g.commit_txn().unwrap_or_else(|e| panic!("the next transaction on the thread commits its delete: {e}"));
        assert_eq!(fresh(&g, READ_N, old(gone)), "0 row(s)", "and the old node is gone");
    }
}

/// The lines written while it is the process's sink.
struct Lines(Mutex<Vec<String>>);

impl LogSink for Lines {
    fn log(&self, _level: Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

/// Puts the process's sink back when the test ends, passed or not.
struct Restore(Option<Arc<dyn LogSink>>);

impl Drop for Restore {
    fn drop(&mut self) {
        engram_observe::log::set_sink(self.0.take());
    }
}

/// THE REFUSAL IS LOGGED AT EACH POWER OF TWO, BY THE NODE'S ID AND NEVER A
/// VALUE. Refusals are made until the process's count reaches its next power
/// of two: that refusal alone writes a line, which names the node by its id
/// and the count, and holds none of the node's property values.
#[test]
fn the_refusal_is_logged_at_each_power_of_two_by_the_nodes_id_and_never_a_value() {
    let _serial = serial();
    let lines = Arc::new(Lines(Mutex::new(Vec::new())));
    let sink: Arc<dyn LogSink> = lines.clone();
    let _restore = Restore(engram_observe::log::set_sink(Some(sink)));
    fn ours(lines: &Lines) -> Vec<String> {
        let held = lines.0.lock().unwrap_or_else(|e| e.into_inner());
        held.iter().filter(|l| l.contains("a commit was refused: its node")).cloned().collect()
    }
    let g = estate(true);
    let first = REFUSED.load(Relaxed);
    let target = (first + 1).next_power_of_two();
    let tries = i64::try_from(target - first).expect("a count of refusals");
    for k in KEY + 1..=KEY + tries {
        let x = params(&[("x", Value::Int(k))]);
        let tagged = params(&[("x", Value::Int(k)), ("tag", Value::Str("zq-tag-value".into()))]);
        let mut t = Tx::begin(&g);
        other(&g, "CREATE (:Item {key: $x, p: 1, tag: $tag})", tagged);
        let id = fresh(&g, "MATCH (n:Item {key: $x}) RETURN id(n)", x.clone());
        let id = id.trim_start_matches("1 row(s) [").trim_end_matches(']').to_string();
        assert_eq!(t.run("MATCH (n:Item {key: $x}) DELETE n RETURN count(*)", x), "1 row(s) [1]");
        assert!(matches!(t.commit(), Err(GraphError::TxnConflict)));
        let n = REFUSED.load(Relaxed);
        let logged = ours(&lines);
        if n < target {
            assert!(logged.is_empty(), "refusal {n} is not a power of two, yet a line was written: {logged:?}");
            continue;
        }
        assert_eq!(n, target);
        assert_eq!(logged.len(), 1, "one line at refusal {n}: {logged:?}");
        let line = &logged[0];
        assert!(line.contains(&format!("its node {id} was committed after the transaction began")), "{line}");
        assert!(line.contains(&format!("({n} such commit(s) refused in this process)")), "{line}");
        assert!(!line.contains("zq-tag-value"), "the line holds a property value: {line}");
        return;
    }
    panic!("{} refusals did not bring the count from {first} to {target}", target - first);
}
