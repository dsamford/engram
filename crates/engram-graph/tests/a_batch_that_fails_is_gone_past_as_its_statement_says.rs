//! `CALL { .. } IN TRANSACTIONS ON ERROR CONTINUE | BREAK | FAIL [REPORT STATUS AS s]`.
//!
//! A batch that fails is undone whole. `FAIL`, and nothing said, ends the statement with the
//! error; `CONTINUE` sends the batch's rows on, null for what the body returns, and runs the
//! next; `BREAK` sends them and every row after them on so, and runs no other. The status says
//! of each row whether its batch was started and committed, which it was, and what failed.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, last_statement_peak};
use engram_graph::{
    AccessScope, ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, Visibility, run_query, run_stmt, run_stmt_counted, with_access,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

type Rows = Vec<Vec<Value>>;

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_precision_locking(true);
    g
}

/// An autocommit statement's rows, or its error's text: run as a session runs one, as a
/// statement by itself, which has a meter.
fn answer(g: &Graph, src: &str, xs: &[Value]) -> Result<Rows, String> {
    let q = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let params = BTreeMap::from([("xs".to_string(), Value::List(xs.to_vec().into()))]);
    let (txn, r) = g.with_autocommit_txn(g.open_txn(), || run_stmt(g, &q, params));
    match r {
        Ok(r) => g.commit_owned(txn).map(|()| r.rows).map_err(|e| e.to_string()),
        Err(e) => {
            g.rollback_owned(txn);
            Err(e.to_string())
        }
    }
}

fn ok(g: &Graph, src: &str) -> Rows {
    answer(g, src, &[]).unwrap_or_else(|e| panic!("`{src}`: {e}"))
}

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).expect("parses"), BTreeMap::new()).unwrap_or_else(|e| panic!("`{src}`: {e}"));
}

fn made(g: &Graph) -> Vec<i64> {
    let int = |r: &Vec<Value>| match r[0] {
        Value::Int(i) => i,
        ref other => panic!("{other:?}"),
    };
    ok(g, "MATCH (n:Made) RETURN n.i AS i ORDER BY i").iter().map(int).collect()
}

const S: fn(&str) -> Value = |s| Value::Str(s.to_string());

/// The third row divides by zero; two rows a batch.
fn thirds(behind: &str, tail: &str) -> String {
    format!(
        "UNWIND range(1, 6) AS i CALL {{ WITH i CREATE (n:Made {{i: i, r: 12 / (i - 3)}}) RETURN n.i AS made }} \
         IN TRANSACTIONS OF 2 ROWS {behind} {tail}"
    )
}

#[test]
fn each_mode_leaves_its_rows_and_its_batches() {
    let told = "RETURN i, made, s.started AS a, s.committed AS b, s.transactionId AS c, s.errorMessage AS d ORDER BY i";
    let row = |i: i64, made: Value, started: bool, committed: bool, id: Option<i64>, why: Value| {
        let id = id.map_or(Value::Null, |n| Value::Str(format!("engram-batch-{n}")));
        vec![Value::Int(i), made, Value::Bool(started), Value::Bool(committed), id, why]
    };
    let good = |i: i64, n: i64| row(i, Value::Int(i), true, true, Some(n), Value::Null);
    let bad = |i: i64| row(i, Value::Null, true, false, Some(2), S("division by zero"));
    let never = |i: i64| row(i, Value::Null, false, false, None, Value::Null);

    for behind in ["ON ERROR CONTINUE REPORT STATUS AS s", "REPORT STATUS AS s ON ERROR CONTINUE"] {
        let g = graph();
        let rows = ok(&g, &thirds(behind, told));
        assert_eq!(rows, [good(1, 1), good(2, 1), bad(3), bad(4), good(5, 3), good(6, 3)], "{behind}");
        assert_eq!(made(&g), [1, 2, 5, 6], "{behind}: the batch that failed is undone whole, and no other");
    }
    let g = graph();
    let rows = ok(&g, &thirds("ON ERROR BREAK REPORT STATUS AS s", told));
    assert_eq!(rows, [good(1, 1), good(2, 1), bad(3), bad(4), never(5), never(6)], "a batch was begun behind BREAK");
    assert_eq!(made(&g), [1, 2], "a batch was begun behind BREAK");
    for behind in ["", "ON ERROR FAIL"] {
        let g = graph();
        let r = answer(&g, &thirds(behind, "RETURN i, made"), &[]);
        assert_eq!(r, Err("division by zero".to_string()), "`{behind}`");
        assert_eq!(made(&g), [1, 2], "`{behind}`: the batches before it stand");
    }
}

/// Without a status the rows are the same; and a body that returns nothing sends its rows on
/// as they came.
#[test]
fn rows_go_on_without_a_status_and_from_a_body_that_returns_nothing() {
    let g = graph();
    let rows = ok(&g, &thirds("ON ERROR CONTINUE", "RETURN count(*) AS every, count(made) AS made"));
    assert_eq!(rows, [vec![Value::Int(6), Value::Int(4)]]);
    for (mode, stand) in [("CONTINUE", 4), ("BREAK", 2)] {
        for call in ["CALL (i) {", "CALL (*) {", "CALL { WITH i"] {
            let g = graph();
            let src = format!("UNWIND range(1, 6) AS i {call} CREATE (:Made {{i: i, r: 12 / (i - 3)}}) }} IN TRANSACTIONS OF 2 ROWS ON ERROR {mode} RETURN collect(i) AS ids");
            let all: Vec<Value> = (1..=6).map(Value::Int).collect();
            assert_eq!(ok(&g, &src), [vec![Value::List(all.into())]], "{src}");
            assert_eq!(made(&g).len(), stand, "{src}");
        }
    }
    // `*` names the status, over no row too.
    for (upto, rows) in [(1, 1), (0, 0)] {
        let q = parse_statement(&format!(
            "UNWIND range(1, {upto}) AS i CALL (i) {{ CREATE (:Made {{i: i}}) }} IN TRANSACTIONS ON ERROR CONTINUE REPORT STATUS AS s RETURN *"
        ))
        .expect("parses");
        let g = graph();
        let (txn, r) = g.with_autocommit_txn(g.open_txn(), || run_query(&g, &q, BTreeMap::new()));
        g.commit_owned(txn).expect("commit");
        let r = r.expect("answered");
        assert_eq!((r.columns, r.rows.len()), (vec!["i".to_string(), "s".to_string()], rows));
    }
}

/// A fault of the middle row's own data, one of each kind: its batch alone is lost, and its
/// status says what it was.
#[test]
fn a_fault_of_one_batchs_data_loses_that_batch() {
    let int = Value::Int;
    let map = Value::Map(BTreeMap::from([("k".to_string(), int(1))]));
    for (what, bad, body, says) in [
        ("a type", S("text"), "CREATE (:Made {i: x * 1 + 1})", "type error"),
        ("an overflow", int(i64::MAX), "CREATE (:Made {i: x + 1})", "overflow"),
        ("a pattern", S("["), "CREATE (:Made {i: CASE WHEN 'a' =~ toString(x) THEN 1 ELSE 0 END})", "Invalid Regex"),
        ("a value that is no property", map, "CREATE (:Made {i: x})", "property value"),
        ("a constraint", int(1), "CREATE (:Made {i: x})", "constraint"),
        ("a node still connected", int(9), "CREATE (:Made {i: x}) WITH x MATCH (h:Hub {k: x}) DELETE h", "still has relationships"),
    ] {
        let g = graph();
        ddl(&g, "CREATE CONSTRAINT made_i FOR (m:Made) REQUIRE m.i IS UNIQUE");
        ok(&g, "CREATE (:Hub {k: 9})-[:HOLDS]->(:Spoke)");
        let src = format!(
            "UNWIND $xs AS x CALL {{ WITH x {body} }} IN TRANSACTIONS OF 1 ROW ON ERROR CONTINUE REPORT STATUS AS s \
             RETURN s.committed AS c, s.errorMessage AS m"
        );
        // The pattern's rows are told apart by their ends: no two hold one value.
        let xs = if what == "a pattern" { [S("a"), bad, S("b")] } else { [int(1), bad, int(2)] };
        let rows = answer(&g, &src, &xs).unwrap_or_else(|e| panic!("{what} ended the statement: {e}"));
        let committed: Vec<&Value> = rows.iter().map(|r| &r[0]).collect();
        assert_eq!(committed, [&Value::Bool(true), &Value::Bool(false), &Value::Bool(true)], "{what}: {rows:?}");
        assert!(matches!(&rows[1][1], Value::Str(m) if m.contains(says)), "{what}: {:?}", rows[1]);
        assert_eq!(made(&g).len(), 2, "{what}: two batches stand");
        assert_eq!(ok(&g, "MATCH (h:Hub) RETURN count(h) AS n"), [vec![int(1)]], "{what}");
    }
}

/// What is no fault of a batch's data ends the statement in every mode, the batches before it
/// standing: a parameter not given, asked by the second row alone, and a statement stopped.
#[test]
fn what_is_no_fault_of_the_data_ends_the_statement() {
    for mode in ["CONTINUE", "BREAK"] {
        let g = graph();
        let src = format!(
            "UNWIND range(1, 3) AS i CALL {{ WITH i CREATE (:Made {{i: CASE WHEN i = 2 THEN $none ELSE i END}}) }} \
             IN TRANSACTIONS OF 1 ROW ON ERROR {mode}"
        );
        let r = answer(&g, &src, &[]);
        assert!(r.as_ref().is_err_and(|e| e.contains("none")), "{mode} went on past a parameter not given: {r:?}");
        assert_eq!(made(&g), [1], "{mode}");
    }
    // Stopped by the second batch's own commit window: its flag is set there.
    let g = graph();
    let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let set = Arc::clone(&flag);
    g.set_merge_race_hook_for_test(Some(Arc::new(move |_: &Graph| set.store(true, Relaxed))));
    let src = "UNWIND range(1, 500) AS i CALL { WITH i MERGE (m:Made {i: i}) WITH m UNWIND range(1, 5000) AS k WITH m, count(k) AS n SET m.n = n } \
               IN TRANSACTIONS OF 1 ROW ON ERROR CONTINUE";
    let r = engram_graph::with_cancel(Some(flag), || answer(&g, src, &[]));
    assert!(r.is_err(), "CONTINUE went on past the statement's stop: {r:?}");
    assert!(made(&g).len() <= 1, "batches were committed behind the statement's stop: {}", made(&g).len());
}

/// A SESSION THAT DOES NOT SEE ALL OF THE GRAPH is told nothing row by row of what others hold
/// or do there: a constraint its value meets, a conflict. Its own data's faults it goes past.
#[test]
fn a_restricted_session_is_not_told_of_others_row_by_row() {
    let labels = Visibility { only: None, hidden: ["Secret".to_string()].into() };
    let scope = Arc::new(AccessScope { labels, ..AccessScope::default() });
    let set_up = || {
        let g = graph();
        ddl(&g, "CREATE CONSTRAINT made_i FOR (m:Made) REQUIRE m.i IS UNIQUE");
        ok(&g, "CREATE (:Made:Secret {i: 2})");
        g
    };
    let create = "UNWIND range(1, 3) AS i CALL { WITH i CREATE (:Made {i: i}) } IN TRANSACTIONS OF 1 ROW ON ERROR CONTINUE \
                  REPORT STATUS AS s RETURN s.committed AS c";
    let g = set_up();
    let r = with_access(Some(Arc::clone(&scope)), || answer(&g, create, &[]));
    assert!(r.is_err(), "a restricted session was told which of its values a hidden node holds: {r:?}");
    let g = set_up();
    assert_eq!(answer(&g, create, &[]).expect("a session that sees all goes past it").len(), 3);
    let g = set_up();
    let r = with_access(Some(scope), || answer(&g, &thirds("ON ERROR CONTINUE", "RETURN count(made) AS n"), &[]));
    assert!(r.is_err(), "the second row's value is the hidden node's: {r:?}");
}

/// A CONFLICT THAT OUTLASTED ITS ATTEMPTS IS PASSED OVER, its batch undone.
#[test]
fn a_conflict_that_outlasts_its_attempts_is_passed_over() {
    let g = Arc::new(graph());
    g.set_autocommit_retry_limit(1);
    ok(&g, "CREATE (:Made {i: 0})");
    let other = Arc::clone(&g);
    g.set_merge_race_hook_for_test(Some(Arc::new(move |_: &Graph| {
        std::thread::scope(|s| {
            s.spawn(|| ok(&other, "CREATE (:Made {i: 1, who: 'another'})"));
        });
    })));
    let src = "UNWIND range(1, 2) AS i CALL { WITH i MERGE (m:Made {i: i}) SET m.who = 'this' } IN TRANSACTIONS OF 1 ROW \
               ON ERROR CONTINUE REPORT STATUS AS s RETURN i, s.committed AS c, s.errorMessage AS m ORDER BY i";
    let rows = answer(&g, src, &[]).expect("goes on");
    assert_eq!((&rows[0][1], &rows[1][1]), (&Value::Bool(false), &Value::Bool(true)), "{rows:?}");
    assert!(matches!(&rows[0][2], Value::Str(m) if m.contains("conflict")), "{rows:?}");
    let who = ok(&g, "MATCH (m:Made) WHERE m.i > 0 RETURN m.who AS who ORDER BY m.i");
    assert_eq!(who, [vec![S("another")], vec![S("this")]], "a batch that lost its commit wrote");
}

/// IN A REPLAY, and with no transaction to undo, CONTINUE and BREAK are refused with nothing
/// done; FAIL is replayed as before.
#[test]
fn it_is_refused_where_no_batch_can_be_undone() {
    for mode in ["CONTINUE", "BREAK", "FAIL"] {
        let q = parse_statement(&format!("UNWIND range(1, 2) AS i CALL {{ WITH i CREATE (:Made {{i: i}}) }} IN TRANSACTIONS OF 1 ROW ON ERROR {mode}"))
            .expect("parses");
        let g = graph();
        let (txn, r) = g.with_txn(g.open_txn(), || engram_graph::follower::with_replay(true, || run_query(&g, &q, BTreeMap::new())));
        assert_eq!(r.is_ok(), mode == "FAIL", "{mode} in a replay: {:?}", r.err());
        g.rollback_owned(txn);
        if mode == "FAIL" {
            continue;
        }
        let refused = run_query(&g, &q, BTreeMap::new()).err().map_or_else(String::new, |e| e.to_string());
        assert!(refused.contains("no transaction to undo"), "{mode} was begun where nothing can undo its batch: {refused}");
        assert!(made(&g).is_empty(), "{mode}: refused, and something was written");
    }
}

/// The statement's counts are its committed batches' alone.
#[test]
fn its_counts_hold_no_batch_that_failed() {
    let g = graph();
    let stmt = parse_any(&thirds("ON ERROR CONTINUE", "RETURN count(*) AS n")).expect("parses");
    let (txn, r) = g.with_autocommit_txn(g.open_txn(), || run_stmt_counted(&g, &stmt, BTreeMap::new()));
    g.commit_owned(txn).expect("commit");
    assert_eq!(r.expect("answered").1.nodes_created, 4, "a batch that was undone is counted");
}

/// The rows a failed batch had gathered are let go of, and so is their charge.
#[test]
fn what_a_failed_batch_gathered_is_let_go_of() {
    let was = (MEMORY_MAX_MB.swap(1000, Relaxed), STATEMENT_POOL.swap(1 << 30, Relaxed));
    let peak = |batches: i64| {
        let g = graph();
        // The first row of each batch leaves 3,000 rows, the second fails.
        let src = format!(
            "UNWIND range(1, {}) AS i CALL {{ WITH i UNWIND range(1, 3000) AS k RETURN k, 1 / (i % 2) AS r }} \
             IN TRANSACTIONS OF 2 ROWS ON ERROR CONTINUE RETURN count(*) AS every, count(k) AS k",
            2 * batches
        );
        assert_eq!(ok(&g, &src), [vec![Value::Int(2 * batches), Value::Int(0)]], "the rows of a failed batch went on");
        last_statement_peak()
    };
    let (few, many) = (peak(2), peak(60));
    MEMORY_MAX_MB.store(was.0, Relaxed);
    STATEMENT_POOL.store(was.1, Relaxed);
    assert!(few > 0, "set-up: no meter counted");
    assert!(many < 3 * few, "the rows of sixty failed batches are held or charged together: {many} bytes against {few}");
}

/// ON A GRAPH WITH AN ENCRYPTED PROPERTY an error is told by its kind alone: its text can hold
/// a value the property was opened for.
#[test]
fn beside_an_encrypted_property_an_error_is_told_by_its_kind() {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    );
    let store = Store::with_at_rest(AtRest::new(Arc::new(ring), Arc::new(|| 1)));
    let g = Graph::new(store.clone(), Realm(7), Namespace(1));
    let ring = Arc::clone(store.at_rest().expect("at rest").ring());
    ring.provision(Realm(7), 1).expect("tenant key");
    let key = ring.create_column_key(Realm(7), 1).expect("column key");
    let mut columns = ColumnCatalog::default();
    let secret = ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: false, state: ColumnPhase::Active };
    columns.columns.insert("secret".to_string(), secret);
    g.set_columns(columns).expect("columns");
    let grants = ColumnGrants { decrypt: ["secret".to_string()].into(), ..ColumnGrants::default() };
    let session = |src: &str| g.with_columns(&grants, || answer(&g, src, &[])).expect("keys").0;
    session("CREATE (:Held {secret: 'quokka'})").expect("a node");
    let rows = session(
        "MATCH (h:Held) CALL { WITH h RETURN h.secret * 2 AS r } IN TRANSACTIONS \
         ON ERROR CONTINUE REPORT STATUS AS s CREATE (:Log {why: s.errorMessage}) RETURN s.errorMessage AS m",
    )
    .expect("goes on");
    assert_eq!(rows, [vec![S("type error")]], "an error's text was told where it may hold an encrypted value");
    assert_eq!(session("MATCH (l:Log) RETURN l.why AS why").expect("the log"), [vec![S("type error")]]);
}

/// A log of the test's own, removed after it.
struct TmpLog(std::path::PathBuf);

impl TmpLog {
    fn new(tag: &str) -> TmpLog {
        let p = std::env::temp_dir().join(format!("engram-batch-log-{tag}-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&p);
        TmpLog(p)
    }
}

impl Drop for TmpLog {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Names, to this test's binary started again by itself, the log it is to fail.
#[cfg(unix)]
const FAILS_HERE: &str = "ENGRAM_TEST_LOG_THAT_CANNOT_GROW";

/// The most bytes a file of that process may hold: past what the log is made
/// with, 256 KiB of room, and short of what its first growth asks for.
#[cfg(unix)]
const FILE_BYTES: u64 = 700 << 10;

/// What a second batch writes: over three quarters of the log's room, at which
/// its sync writes more.
#[cfg(unix)]
const SECOND_BATCH_BYTES: usize = 210 << 10;

/// A COMMIT WHOSE OUTCOME IS UNKNOWN ENDS THE STATEMENT, and its client is told so.
/// The second batch's records reach the log's file and the sync after them fails: the
/// commit answers the store's error, memory does not hold the batch, and the next start
/// finds it. So no row may say that it was not committed, and none is begun after it.
///
/// THE FAILURE IS THE DISK'S OWN: the test starts itself again in a process whose files
/// may grow no further than [`FILE_BYTES`], where the log's growth is refused with
/// `File too large` as a full disk refuses it.
#[cfg(unix)]
#[test]
fn a_commit_whose_outcome_is_unknown_ends_the_statement() {
    if let Ok(at) = std::env::var(FAILS_HERE) {
        let (mode, path) = at.split_once(':').expect("a mode and a path");
        let g = Graph::new(Store::open_wal(std::path::Path::new(path)).expect("a log"), Realm(1), Namespace(1));
        let src = format!(
            "UNWIND range(1, 3) AS i CALL {{ WITH i CREATE (:Made {{i: i, t: CASE i WHEN 2 THEN $xs[0] END}}) }} \
             IN TRANSACTIONS OF 1 ROW ON ERROR {mode} REPORT STATUS AS s RETURN i, s.committed AS c"
        );
        match answer(&g, &src, &[Value::Str("x".repeat(SECOND_BATCH_BYTES))]) {
            Ok(rows) => println!("[went on] {rows:?}"),
            Err(told) => println!("[ended, told] {told}"),
        }
        println!("[held] {:?}", made(&g));
        return;
    }
    // BREAK first: it begins no batch that could meet the failed log in another way.
    for mode in ["BREAK", "CONTINUE"] {
        let log = TmpLog::new(mode);
        let ran = std::process::Command::new("/bin/sh")
            // A write past the bound is an error, where the signal it raises is ignored.
            // `ulimit -f` counts blocks of 512 bytes.
            .args(["-c", &format!("trap '' XFSZ; ulimit -f {}; exec \"$0\" \"$@\"", FILE_BYTES / 512)])
            .arg(std::env::current_exe().expect("this test's binary"))
            .args(["--exact", "a_commit_whose_outcome_is_unknown_ends_the_statement", "--nocapture"])
            .env(FAILS_HERE, format!("{mode}:{}", log.0.display()))
            .output()
            .expect("the test's own binary starts");
        let said = String::from_utf8_lossy(&ran.stdout);
        let all = format!("{said}\n{}", String::from_utf8_lossy(&ran.stderr));
        assert!(!said.contains("[went on]"), "{mode} went on past a commit whose outcome is unknown: {said}");
        let told = said.split("[ended, told] ").nth(1).and_then(|t| t.lines().next()).unwrap_or_default();
        assert!(told.contains("NOT made durable") && told.contains("File too large"), "{mode}: the client was told `{told}`: {all}");
        assert!(said.contains("[held] [1]"), "{mode}: memory holds more or less than the first batch: {all}");
        let again = Graph::new(Store::open_wal(&log.0).expect("the log opens again"), Realm(1), Namespace(1));
        assert_eq!(made(&again), [1, 2], "{mode}: a start finds the batch whose sync failed, and none after it");
    }
}

/// A LOG THAT FAILED BEFORE A BATCH COMMITS ENDS THE STATEMENT ANOTHER WAY. It takes no
/// record any more and says so by a panic, which ends the session that ran it, as for any
/// commit: no error comes of it that a mode could go on past. No batch is begun after it,
/// and a start finds the first alone.
#[test]
fn a_log_that_failed_before_a_batch_ends_the_statement_by_its_panic() {
    for mode in ["CONTINUE", "BREAK"] {
        let log = TmpLog::new(&format!("before-{mode}"));
        let store = Store::open_wal(&log.0).expect("a log");
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        g.set_merge_race_hook_for_test(Some(Arc::new(move |_: &Graph| {
            assert!(store.abandon_log("the test's disk failure"), "set-up: the store has no log to fail");
        })));
        // The second row alone comes to the MERGE, whose hook fails the log.
        let src = format!(
            "UNWIND range(1, 3) AS i CALL {{ WITH i CREATE (:Made {{i: i}}) WITH i WHERE i = 2 MERGE (:Mark {{i: i}}) }} \
             IN TRANSACTIONS OF 1 ROW ON ERROR {mode} REPORT STATUS AS s RETURN i, s.committed AS c"
        );
        let ended = std::thread::scope(|s| s.spawn(|| answer(&g, &src, &[])).join());
        let panicked = match &ended {
            Err(why) => why.downcast_ref::<String>().cloned().unwrap_or_default(),
            Ok(answered) => panic!("{mode}: a statement whose log had failed was answered: {answered:?}"),
        };
        assert!(
            panicked.contains("WAL write failed") && panicked.contains("the test's disk failure"),
            "{mode}: it ended by another panic than the log's: {panicked}"
        );
        drop(g);
        let again = Graph::new(Store::open_wal(&log.0).expect("the log opens again"), Realm(1), Namespace(1));
        assert_eq!(made(&again), [1], "{mode}: the first batch stands, and no other was begun");
    }
}
