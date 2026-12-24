//! An entity the store has lost is told from one another's commit took (ledger
//! L-2704).
//!
//! A statement that meets an entity gone is answered as a race: run again, or a
//! conflict. Where a relationship's row names a node the store holds no record
//! of, no run finds it, and the answer hid the damage behind a code a driver
//! retries. Held here:
//! - a read that meets such a node is answered that it does not exist, by its id,
//!   and so is a writing statement run again as a server runs it, once two runs
//!   that began after it was found gone have met it ten seconds after or more;
//! - until then, and always in a client's own transaction, the answer is the
//!   conflict its driver runs again;
//! - runs that began before the entity was found gone are never evidence, nor are
//!   those that began while its delete was visible and not yet recorded, for as
//!   long as the deleting commit is held there;
//! - a node really deleted is a race, however often it was met, and no more.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, mpsc};

use engram_cypher::{Value, parse_any};
use engram_key::{Namespace, Realm};
use engram_store::Store;

use crate::counters::ENTITIES_LOST;
use crate::{Graph, GraphError, LOST_AFTER_MS, MergeRaceHook, RunBegan, RunError, run_stmt};

type Rows = Vec<Vec<Value>>;

fn ask(g: &Graph, q: &str) -> Result<Rows, RunError> {
    run_stmt(g, &parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}")), BTreeMap::new()).map(|r| r.rows)
}

/// The wall clock the tests start at, in milliseconds.
const T0: i64 = 1_000_000;

/// A writing statement as an attempt of a server's autocommit runs it.
fn attempt(g: &Graph, q: &str) -> Result<Rows, RunError> {
    let (txn, r) = g.with_autocommit_txn(g.open_txn(), || ask(g, q));
    g.rollback_owned(txn);
    r
}

/// A statement as a driver's managed transaction runs it.
fn in_a_transaction(g: &Graph, q: &str) -> Result<Rows, RunError> {
    let (txn, r) = g.with_txn(g.open_txn(), || ask(g, q));
    g.rollback_owned(txn);
    r
}

fn is_the_conflict(r: &Result<Rows, RunError>) -> bool {
    matches!(r, Err(RunError::Graph(GraphError::TxnConflict)))
}

fn is_missing(r: &Result<Rows, RunError>, id: u64) -> bool {
    matches!(r, Err(RunError::Graph(GraphError::Missing("node", n))) if *n == id)
}

/// `(:R)-[:HAS]->(:H {id: 1})` and the `:H`'s id.
fn graph() -> (Graph, u64) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_precision_locking(true);
    g.set_wall_ms(T0);
    ask(&g, "CREATE (:R {id: 'r'})-[:HAS]->(:H {id: 1})").expect("the fixture");
    let rows = ask(&g, "MATCH (h:H) RETURN id(h)").expect("the fixture");
    let Value::Int(id) = rows[0][0] else {
        panic!("an id: {rows:?}");
    };
    (g, id as u64)
}

/// The node's record taken from the store and nothing else: the row of its
/// relationship still names it.
fn lose(g: &Graph, id: u64) {
    g.store.delete(&g.nodes, &id.to_be_bytes());
}

const READ: &str = "MATCH p = (r:R)-[:HAS*1..2]->() RETURN [x IN nodes(p) | x.id] AS ids";
const WRITE: &str = "MATCH p = (r:R)-[:HAS*1..2]->() SET r.n = size([x IN nodes(p) | x.id])";

/// A LOST NODE IS SAID TO BE LOST, by its id, to a read and to a write run again,
/// and not before it has stayed gone: something of the graph that lagged for less
/// would look the same.
#[test]
fn a_lost_node_is_answered_by_its_id_and_never_as_a_race() {
    let lost = || ENTITIES_LOST[0].load(std::sync::atomic::Ordering::Relaxed);
    let (g, id) = graph();
    lose(&g, id);
    for after in [0, 1, LOST_AFTER_MS - 1] {
        g.set_wall_ms(T0 + after);
        let r = ask(&g, READ);
        assert!(is_the_conflict(&r), "a read {after} ms after a node was found gone took it for lost: {r:?}");
    }
    let before = lost();
    g.set_wall_ms(T0 + LOST_AFTER_MS);
    let r = ask(&g, READ);
    assert!(is_missing(&r, id), "a read of a lost node was answered {r:?}");
    assert!(lost() > before, "the lost node was not counted");

    let (g, id) = graph();
    lose(&g, id);
    let runs: Vec<Result<Rows, RunError>> = (0..5).map(|_| attempt(&g, WRITE)).collect();
    assert!(runs.iter().all(is_the_conflict), "a write was told of a lost node as it was first found gone: {runs:?}");
    g.set_wall_ms(T0 + LOST_AFTER_MS);
    let runs: Vec<Result<Rows, RunError>> = (0..2).map(|_| attempt(&g, WRITE)).collect();
    assert!(is_the_conflict(&runs[0]), "a write was told of a lost node by one run's evidence: {runs:?}");
    assert!(is_missing(&runs[1], id), "a write that met a lost node at two runs was answered {runs:?}");
}

/// A CLIENT'S OWN TRANSACTION is never told: its driver runs again what is
/// answered as a conflict and nothing else. It is counted all the same.
#[test]
fn a_clients_transaction_is_answered_the_conflict_and_the_lost_node_is_counted() {
    let lost = || ENTITIES_LOST[0].load(std::sync::atomic::Ordering::Relaxed);
    let (g, id) = graph();
    lose(&g, id);
    let first = in_a_transaction(&g, WRITE);
    assert!(is_the_conflict(&first), "the first run was answered {first:?}");
    g.set_wall_ms(T0 + LOST_AFTER_MS);
    let before = lost();
    for run in 0..4 {
        let r = in_a_transaction(&g, WRITE);
        assert!(is_the_conflict(&r), "a client's transaction was told of a lost node at run {run}: {r:?}");
    }
    assert!(lost() > before, "the lost node a client's transaction met was not counted");
    let r = attempt(&g, WRITE);
    assert!(is_missing(&r, id), "an autocommit write after them was answered {r:?}");
}

/// RUNS THAT HAD MATCHED THE ENTITY BEFORE IT WENT ARE THE RACE, however many and
/// however late they end: the evidence is the runs that began after.
#[test]
fn runs_that_began_before_the_entity_went_are_never_evidence() {
    let (g, id) = graph();
    let began = g.run_began();
    ask(&g, "MATCH (h:H) DETACH DELETE h").expect("the delete");
    for run in 0..6 {
        g.set_wall_ms(T0 + run * LOST_AFTER_MS);
        assert!(!g.met_a_lost_entity("node", id, began), "run {run}, begun before the delete, took it for lost");
    }
    let after = g.run_began();
    assert!(!g.met_a_lost_entity("node", id, after), "one run after the delete is not two");
    assert!(!g.met_a_lost_entity("node", id, after), "a run that began before the first evidence is not a second");
    assert!(g.met_a_lost_entity("node", id, g.run_began()), "two runs begun after it was gone met it, and it is not lost");
    assert!(!g.met_a_lost_entity("relationship", id, g.run_began()), "a relationship of the same id is another entity");
}

/// A TRANSACTION READS AT ITS SNAPSHOT, however late its statement begins: one
/// opened before the delete is the race.
#[test]
fn a_statement_of_a_transaction_older_than_the_delete_is_never_evidence() {
    let (g, id) = graph();
    let old = g.open_txn();
    ask(&g, "MATCH (h:H) DETACH DELETE h").expect("the delete");
    assert!(!g.met_a_lost_entity("node", id, g.run_began()), "the first meeting");
    let (old, told) = g.with_txn(old, || {
        (1..5).any(|run| {
            g.set_wall_ms(T0 + run * LOST_AFTER_MS);
            g.met_a_lost_entity("node", id, g.run_began())
        })
    });
    g.rollback_owned(old);
    assert!(!told, "statements of a transaction opened before the delete took the node for lost");
}

/// A DELETE THAT IS VISIBLE AND NOT YET RECORDED, its commit held there past any
/// number of runs: every index and table still names the node, and the store has
/// no record of it. No run begun there is evidence, though it reads the clock the
/// node was then noted at, and no statement is told that the node is lost.
#[test]
fn a_delete_held_before_its_record_is_never_a_lost_entity() {
    let (g, id) = graph();
    assert_eq!(ask(&g, READ).expect("a read").len(), 1); // its tables are built
    let (at_record, reached) = mpsc::channel::<()>();
    let (release, released) = mpsc::channel::<()>();
    let (at_record, released) = (Mutex::new(at_record), Mutex::new(released));
    let hook: MergeRaceHook = Arc::new(move |_: &Graph| {
        let _ = at_record.lock().expect("the sender").send(());
        let _ = released.lock().expect("the receiver").recv(); // or its sender dropped, by a panic
    });
    g.set_commit_record_hook_for_test(Some(hook));

    let g = &g;
    let (began, told, noted, answers) = std::thread::scope(|s| {
        let freed = release; // dropped with this closure, whatever ends it
        s.spawn(move || {
            g.begin_txn().expect("begin");
            ask(g, "MATCH (h:H) DETACH DELETE h").expect("the delete");
            g.commit_txn().expect("the commit");
        });
        reached.recv().expect("the commit reached its record");
        let began: Vec<RunBegan> = (0..4).map(|_| g.run_began()).collect();
        let mut told = Vec::new();
        let mut answers = Vec::new();
        for (run, b) in (0..).zip(&began) {
            g.set_wall_ms(T0 + run * LOST_AFTER_MS);
            told.push(g.met_a_lost_entity("node", id, *b));
            // One an index hands it to now, begun after that meeting.
            told.push(g.met_a_lost_entity("node", id, g.run_began()));
            answers.push(ask(g, READ));
            answers.push(attempt(g, WRITE));
        }
        let noted = g.entities_gone.lock().unwrap_or_else(|e| e.into_inner()).len();
        freed.send(()).expect("the commit waits");
        (began, told, noted, answers)
    });
    assert_eq!(told, [false; 8], "a node whose delete was not recorded was taken for lost");
    assert_eq!(noted, 0, "a node was noted while its delete was not recorded");
    assert!(!answers.iter().any(|r| is_missing(r, id)), "a statement beside the delete was told the node is lost: {answers:?}");

    // Recorded now. The runs begun in the gap end late, one after another.
    for (run, b) in (10..).zip(began) {
        g.set_wall_ms(T0 + run * LOST_AFTER_MS);
        assert!(!g.met_a_lost_entity("node", id, b), "run {run}, begun while the delete was unrecorded, took the node for lost");
    }
    assert_eq!(ask(g, READ).expect("a read"), Rows::new());
}

/// A NODE REALLY DELETED is a race to the statement that met it, and to nobody
/// after: a run that begins after the delete does not match it.
#[test]
fn a_node_really_deleted_is_a_race_and_met_no_more() {
    let (g, id) = graph();
    let began = g.run_began();
    ask(&g, "MATCH (h:H) DETACH DELETE h").expect("the delete");
    assert!(!g.met_a_lost_entity("node", id, began));
    for run in 1..5 {
        g.set_wall_ms(T0 + run * LOST_AFTER_MS);
        assert_eq!(ask(&g, READ).expect("a read"), Rows::new());
        attempt(&g, WRITE).expect("a write");
    }
    let gone = g.entities_gone.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(
        gone.iter().map(|e| (e.id, e.again, e.met_again)).collect::<Vec<_>>(),
        [(id, 0, false)],
        "a run after the delete met the node"
    );
}
