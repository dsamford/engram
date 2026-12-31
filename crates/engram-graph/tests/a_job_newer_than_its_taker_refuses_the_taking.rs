//! A transaction looks for the oldest that waits and takes it with a statement of its own.
//! What refuses it is a job that waits, was committed after the transaction began, and was
//! there as it looked. The look reads what is committed, and the write its transaction's
//! snapshot, which does not hold the job: taken, the write refuses. Passed over, the commit
//! does, today: a statement that only reads notes every candidate as read at its
//! transaction's snapshot, and this one has a later version. Nothing that is added after the
//! look refuses it, before the one it found or behind it.
//!
//! The transaction here is the graph's own ([`Graph::open_txn`]), whose looks read the graph
//! as it stands.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, RunError, run_stmt};
use engram_key::{COMMIT_TS_LEN, KeyPrefix, Kind, Namespace, Partition, Realm, encode_key};
use engram_store::Store;

type Rows = Vec<Vec<Value>>;

fn asked(g: &Graph, src: &str, k: Option<&Value>) -> Result<Rows, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let params = k.map(|k| ("k".to_string(), k.clone())).into_iter().collect::<BTreeMap<_, _>>();
    run_stmt(g, &stmt, params).map(|r| r.rows)
}

fn run(g: &Graph, src: &str) -> Rows {
    asked(g, src, None).unwrap_or_else(|e| panic!("run {src}: {e:?}"))
}

/// Another session's job, committed by itself.
fn add(g: &Graph, k: i64, at: i64) {
    let src = format!("CREATE (:Job {{k: {k}, at: {at}, status: 'waiting'}})");
    let (txn, _) = g.with_txn(g.open_txn(), || run(g, &src));
    g.commit_owned(txn).expect("an add reads nothing and is never refused");
}

const LOOK: &str = "MATCH (n:Job) WHERE n.status = 'waiting' RETURN n.k AS k ORDER BY n.at LIMIT 1";
const TAKE: &str = "MATCH (n:Job {k: $k}) SET n.status = 'taken'";

/// What a taking comes to.
#[derive(Debug, Clone, PartialEq)]
enum End {
    Stood,
    /// Its write says so, before any commit.
    ByItsWrite,
    /// Its commit does: the `k` of the job whose node moved, where it is a job's, and
    /// whether that was one it had read.
    ByItsCommit { job: Option<i64>, read: bool },
}

use End::{ByItsCommit, ByItsWrite, Stood};

/// The store's key of a node, without a commit's stamp: what a conflict names.
fn node_key(id: u64) -> Vec<u8> {
    let nodes = KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(0),
    };
    let mut key = encode_key(&nodes, &id.to_be_bytes(), 0);
    key.truncate(key.len() - COMMIT_TS_LEN);
    key
}

/// The `k` of the job whose node `keys` name.
fn job_of(g: &Graph, keys: &[Vec<u8>]) -> Option<i64> {
    run(g, "MATCH (n:Job) RETURN n.k AS k, id(n) AS i").iter().find_map(|row| match row.as_slice() {
        [Value::Int(k), Value::Int(id)] if keys.contains(&node_key(*id as u64)) => Some(*k),
        _ => None,
    })
}

/// Jobs, as `(k, at)`.
type Jobs = &'static [(i64, i64)];

struct Case {
    what: &'static str,
    /// Those that wait before the transaction begins.
    before: Jobs,
    /// Those committed between its beginning and its look.
    as_it_looks: Jobs,
    /// Those committed after the look.
    after: Jobs,
    /// The one the look finds.
    found: i64,
    end: End,
}

const PASSED_OVER: End = ByItsCommit { job: Some(2), read: true };

const CASES: [Case; 6] = [
    Case { what: "one committed as it looked", before: &[], as_it_looks: &[(1, 1)], after: &[], found: 1, end: ByItsWrite },
    Case {
        what: "one committed as it looked, older than what waits",
        before: &[(1, 5)],
        as_it_looks: &[(2, 1)],
        after: &[],
        found: 2,
        end: ByItsWrite,
    },
    Case {
        what: "one committed as it looked, and passed over",
        before: &[(1, 1)],
        as_it_looks: &[(2, 5)],
        after: &[],
        found: 1,
        end: PASSED_OVER,
    },
    Case { what: "added after the look, behind it", before: &[(1, 1)], as_it_looks: &[], after: &[(2, 5)], found: 1, end: Stood },
    Case { what: "added after the look, before it", before: &[(1, 5)], as_it_looks: &[], after: &[(2, 1)], found: 1, end: Stood },
    Case { what: "nothing beside", before: &[(1, 1)], as_it_looks: &[], after: &[], found: 1, end: Stood },
];

/// The taking, beside the jobs added as it looks and after: what it found, and its end.
fn take(g: &Graph, what: &str, as_it_looks: Jobs, after: Jobs) -> (Value, End) {
    let txn = g.open_txn();
    as_it_looks.iter().for_each(|(k, at)| add(g, *k, *at));
    let (txn, rows) = g.with_txn(txn, || run(g, LOOK));
    let k = rows[0][0].clone();
    after.iter().for_each(|(k, at)| add(g, *k, *at));
    let (txn, took) = g.with_txn(txn, || asked(g, TAKE, Some(&k)));
    let end = match took {
        Err(RunError::Graph(GraphError::TxnConflict)) => {
            g.rollback_owned(txn);
            ByItsWrite
        }
        Err(e) => panic!("{what}: {e:?}"),
        Ok(_) => match g.commit_owned_reporting(txn) {
            Ok(()) => Stood,
            Err((GraphError::TxnConflict, info)) => {
                let said = info.as_ref().map(|i| (i.read_at, i.moved_at));
                println!("  its commit said (read_at, moved_at): {said:?}");
                ByItsCommit {
                    job: info.as_ref().and_then(|i| job_of(g, &i.conflicting)),
                    read: info.is_some_and(|i| i.read_at.is_some()),
                }
            }
            Err((e, _)) => panic!("{what}: {e:?}"),
        },
    };
    println!("VERDICT {what}: found {k:?}, {end:?}");
    (k, end)
}

/// Every case is told before any is judged: among few jobs, which are walked, and among more
/// than are worth a seek, with an index on their status and without.
#[test]
fn what_refuses_a_taking_is_a_job_newer_than_its_transaction() {
    let mut wrong = Vec::new();
    for (last, indexed) in [(120, true), (120, false), (800, true), (800, false)] {
        for case in &CASES {
            let what = format!("{}, {} others, an index: {indexed}", case.what, last - 99);
            let g = Graph::new(Store::new(), Realm(1), Namespace(1));
            if indexed {
                run(&g, "CREATE INDEX job_status FOR (n:Job) ON (n.status)");
            }
            run(&g, &format!("UNWIND range(100, {last}) AS k CREATE (:Job {{k: k, at: k, status: 'done'}})"));
            case.before.iter().for_each(|(k, at)| add(&g, *k, *at));
            for _ in 0..2 {
                run(&g, LOOK);
            }
            g.set_precision_locking(true);
            let took = take(&g, &what, case.as_it_looks, case.after);
            if took != (Value::Int(case.found), case.end.clone()) {
                wrong.push(format!("{what}: {took:?}, not {} and {:?}", case.found, case.end));
            }
            if took.1 != Stood {
                let again = take(&g, &format!("{what}, run again"), &[], &[]);
                if again != (Value::Int(case.found), Stood) {
                    wrong.push(format!("{what}: run again, its snapshot holds it: {again:?}"));
                }
            }
            let taken = run(&g, "MATCH (n:Job) WHERE n.status = 'taken' RETURN n.k AS k");
            if taken != vec![vec![Value::Int(case.found)]] {
                wrong.push(format!("{what}: taken once: {taken:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
