#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A statement that meets a node another's commit deleted never ends with "node
//! N does not exist" (ledger L-2704).
//!
//! A statement matches the graph as it stands and reads again what it matched as
//! it goes on. A node deleted between the two is gone at the transaction's
//! snapshot, where it was made after the transaction began, and in the store;
//! the statement ended with an error no driver runs again. Held here:
//!
//! - in a transaction that can write it is the conflict, whichever write or
//!   match met it, and run again the statement is answered;
//! - a node the transaction deleted itself is refused as gone, as before;
//! - a read beside one delete, placed before each read of a node's record in
//!   turn, is answered every time, and with rows it could have had before the
//!   delete or after it;
//! - past its runs a read is answered the conflict;
//! - six sessions replacing one list at once leave one list whole.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use engram_cypher::{Value, parse_any};
use engram_graph::{
    Graph, GraphError, GraphTxn, RunError, run_stmt, set_node_read_hook_for_test, set_write_back_hook_for_test,
};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const MET: &str = "interp.a statement met an entity another's commit took, and answered the conflict";
const AGAIN: &str = "interp.a read met an entity another's commit took, and was run again";
const GIVEN_UP: &str = "interp.a read met an entity gone past its runs, and answered the conflict";

type Params = BTreeMap<String, Value>;
type Rows = Vec<Vec<Value>>;

fn graph() -> Arc<Graph> {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    // As a server serves one.
    g.set_precision_locking(true);
    g
}

fn ask(g: &Graph, q: &str, p: &Params) -> Result<Rows, RunError> {
    run_stmt(g, &parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}")), p.clone()).map(|r| r.rows)
}

/// A statement in a transaction of its own, committed.
fn commit(g: &Graph, q: &str, p: &Params) -> Rows {
    let (txn, r) = g.with_txn(g.open_txn(), || ask(g, q, p));
    let r = r.unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
    g.commit_owned(txn).unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
    r
}

/// `q`, committed by another session on a thread of its own. Waited for no
/// longer than a statement that held a lock the other wants would make a test
/// hang.
fn by_another(g: &Arc<Graph>, q: String, p: Params) {
    let g = Arc::clone(g);
    let (done, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        commit(&g, &q, &p);
        let _ = done.send(());
    });
    wait.recv_timeout(Duration::from_secs(20)).expect("the other session's commit did not land: it failed or waits");
}

fn conflict(r: &Result<Rows, RunError>) -> bool {
    matches!(r, Err(RunError::Graph(GraphError::TxnConflict)))
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

const NONE: Params = Params::new();

/// EACH WRITE OF A NODE ONE OTHER MADE AFTER THE TRANSACTION BEGAN AND A SECOND
/// DELETED IS THE CONFLICT. The statement matches the node, its first write lets
/// the delete land, and its second write finds the node neither at its snapshot
/// nor in the store. Run again it is answered.
#[test]
fn a_write_of_a_node_two_others_made_and_took_is_the_conflict() {
    for write in [
        "SET h.x = 1",
        "SET h += {x: 1, y: 2}",
        "SET h:M",
        "REMOVE h:C",
        "REMOVE h.id",
        "CREATE (h)-[:S]->(b)",
        "CREATE (b)-[:S]->(h)",
        "MERGE (h)-[:S]->(b)",
        "WITH h, b MATCH p = (h)-[:HAS*0..1]->() SET b.y = length(p)",
    ] {
        let g = graph();
        commit(&g, "CREATE (:B {id: 1})", &NONE);
        let txn = g.open_txn();
        by_another(&g, "CREATE (:C {id: 7})".to_string(), NONE);
        let second = Arc::clone(&g);
        set_write_back_hook_for_test(Some(Box::new(move |_: &Graph| {
            by_another(&second, "MATCH (h:C {id: 7}) DETACH DELETE h".to_string(), NONE);
        })));
        let q = format!("MATCH (h:C {{id: 7}}), (b:B {{id: 1}}) SET b.x = 1 {write}");
        let (txn, r) = g.with_txn(txn, || ask(&g, &q, &NONE));
        set_write_back_hook_for_test(None);
        g.rollback_owned(txn);
        let left = commit(&g, "MATCH (h:C) RETURN count(h)", &NONE);
        assert_eq!(left, [vec![Value::Int(0)]], "the fixture: `{q}`: the delete never landed");
        // A match after the delete finds no path, and answers.
        let answered = write.starts_with("WITH") && r.is_ok();
        assert!(answered || conflict(&r), "`{q}`: a write whose node two others made and took ended {r:?}");
        commit(&g, &q, &NONE);
    }
}

/// A NODE THE TRANSACTION DELETED ITSELF IS REFUSED AS GONE, never as a race: in
/// the statement that deleted it, and where the statement before it did.
#[test]
fn a_node_the_transaction_deleted_itself_is_still_refused_as_gone() {
    let g = graph();
    commit(&g, "CREATE (:C {id: 7}), (:B {id: 1})", &NONE);
    for q in ["MATCH (h:C {id: 7}) DELETE h SET h.x = 1", "MATCH (h:C {id: 7}), (b:B) DELETE h CREATE (b)-[:S]->(h)"] {
        let (txn, r) = g.with_txn(g.open_txn(), || ask(&g, q, &NONE));
        g.rollback_owned(txn);
        assert!(
            matches!(r, Err(RunError::Graph(GraphError::Missing("node", _)))),
            "`{q}`: a node its own transaction deleted ended {r:?}"
        );
    }
}

/// `(:R {id: 'r'})` over four `:H`, themselves a chain.
fn chain() -> Arc<Graph> {
    let g = graph();
    commit(&g, "CREATE (:R {id: 'r'}), (:B {id: 1})", &NONE);
    commit(&g, "MATCH (r:R) UNWIND range(0, 3) AS i CREATE (r)-[:HAS]->(:H {id: i, w: 'w' + toString(i)})", &NONE);
    commit(&g, "MATCH (a:H), (b:H) WHERE b.id = a.id + 1 CREATE (a)-[:NEXT]->(b)", &NONE);
    g
}

/// Before the `at`th read of a node's record on this thread, counted from none,
/// another session deletes that node; the ids deleted so.
fn delete_at(g: &Arc<Graph>, at: u64) -> Rc<Cell<Option<u64>>> {
    let gone = Rc::new(Cell::new(None));
    let (other, seen, noted) = (Arc::clone(g), Cell::new(0u64), Rc::clone(&gone));
    set_node_read_hook_for_test(Some(Box::new(move |_: &Graph, id: u64| {
        let n = seen.replace(seen.get() + 1);
        if n == at && noted.get().is_none() {
            noted.set(Some(id));
            let id = Params::from([("id".to_string(), Value::Int(id as i64))]);
            by_another(&other, "MATCH (n) WHERE id(n) = $id DETACH DELETE n".to_string(), id);
        }
    })));
    gone
}

/// The reads of the sweep, and whether each row of one is of one node or path
/// alone, so that it is one the read has before the delete or after it.
const READS: [(&str, bool); 14] = [
    ("MATCH (r:R)-[:HAS]->(h:H) RETURN h.id AS id", true),
    ("MATCH (r:R)-[:HAS]->(h:H) RETURN h", true),
    ("MATCH (r:R)-[:HAS*1..2]->(h:H) RETURN h.id AS id", true),
    ("MATCH (a:H {id: 0})-[:NEXT*1..3]->(b) RETURN DISTINCT b.id AS id", true),
    ("MATCH p = (r:R)-[:HAS]->(:H)-[:NEXT*1..3]->(:H) RETURN [x IN nodes(p) | x.id] AS ids", true),
    ("MATCH p = (r:R)-[:HAS*1..2]->(h) RETURN [x IN nodes(p) | x.id] AS ids", true),
    ("MATCH (a:H {id: 0}), (b:H {id: 3}), p = shortestPath((a)-[:NEXT*]->(b)) RETURN [x IN nodes(p) | x.id] AS ids", true),
    ("MATCH ()-[:NEXT]->(b) RETURN b.id AS id", true),
    ("MATCH (r:R) OPTIONAL MATCH (r)-[:HAS]->(h:H) RETURN r.id AS r, h.id AS id", true),
    ("MATCH (h:H) WHERE EXISTS { MATCH (h)-[:NEXT*1..3]->(:H {id: 3}) } RETURN h.id AS id", true),
    ("MATCH (h:H) RETURN h.id AS id, [(h)-[:NEXT*1..2]->(x) | x.id] AS then", false),
    ("MATCH (r:R)-[:HAS]->(h:H) RETURN collect(h) AS hs", false),
    ("MATCH (h:H) RETURN h ORDER BY h.id LIMIT 2", false),
    ("MATCH (h:H) WITH h ORDER BY h.id LIMIT 2 RETURN h.id AS id, h.w AS w", false),
];

/// A READ BESIDE ONE DELETE IS ANSWERED, wherever the delete lands.
#[test]
fn a_read_beside_a_delete_is_answered_wherever_the_delete_lands() {
    let mut ran_again = 0;
    for (q, rows_of_one) in READS {
        for at in 0.. {
            let g = chain();
            let before = ask(&g, q, &NONE).unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
            let gone = delete_at(&g, at);
            let (r, c) = engram_observe::with_counters(|| ask(&g, q, &NONE));
            set_node_read_hook_for_test(None);
            let Some(id) = gone.get() else {
                break;
            };
            let got = r.unwrap_or_else(|e| panic!("a read beside one delete ended in an error: `{q}`, delete {at}: {e:?}"));
            ran_again += count(&c, AGAIN);
            let after = ask(&g, q, &NONE).unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
            let the_start = commit(&g, "MATCH (r:R) RETURN id(r)", &NONE).is_empty();
            if rows_of_one && !the_start {
                for row in &got {
                    assert!(
                        before.contains(row) || after.contains(row),
                        "`{q}`, delete {at} of node {id}: a row no graph had: {row:?}, before {before:?}, after {after:?}"
                    );
                }
                for row in before.iter().filter(|r| after.contains(r)) {
                    assert!(got.contains(row), "`{q}`, delete {at} of node {id}: a row the delete left is missing: {row:?}");
                }
            }
        }
    }
    assert!(ran_again > 0, "the fixture: no delete met a read between a node's id and its record");
}

/// WHAT THE ROW BECOMES: gone with its node, or null under an OPTIONAL MATCH that
/// finds nothing else.
#[test]
fn a_row_whose_node_went_is_not_there_or_is_null_under_an_optional_match() {
    for (q, want) in [
        ("MATCH p = (r:R)-[:HAS*1..2]->(h) RETURN r.id AS r, [x IN nodes(p) | x.id] AS ids", Vec::new()),
        (
            "MATCH (r:R) OPTIONAL MATCH p = (r)-[:HAS*1..2]->(h) RETURN r.id AS r, [x IN nodes(p) | x.id] AS ids",
            vec![vec![Value::Str("r".to_string()), Value::Null]],
        ),
    ] {
        let g = graph();
        commit(&g, "CREATE (:R {id: 'r'})-[:HAS]->(:H {id: 1})", &NONE);
        let Value::Int(h) = commit(&g, "MATCH (h:H) RETURN id(h)", &NONE)[0][0] else {
            panic!("an id");
        };
        let (other, done) = (Arc::clone(&g), Cell::new(false));
        set_node_read_hook_for_test(Some(Box::new(move |_: &Graph, id: u64| {
            if id == h as u64 && !done.replace(true) {
                by_another(&other, "MATCH (h:H) DETACH DELETE h".to_string(), NONE);
            }
        })));
        let r = ask(&g, q, &NONE);
        set_node_read_hook_for_test(None);
        assert!(commit(&g, "MATCH (h:H) RETURN h", &NONE).is_empty(), "the fixture: the delete never landed");
        assert_eq!(r.unwrap_or_else(|e| panic!("`{q}`: {e:?}")), want, "`{q}`");
    }
}

/// PAST ITS RUNS A READ IS ANSWERED THE CONFLICT, which its caller may run again.
/// Before each read of an `:H` another session deletes it and makes its like.
#[test]
fn a_read_whose_node_goes_at_every_run_is_answered_the_conflict() {
    let g = graph();
    commit(&g, "CREATE (:R {id: 'r'})-[:HAS]->(:H {id: 1})", &NONE);
    let Value::Int(r) = commit(&g, "MATCH (r:R) RETURN id(r)", &NONE)[0][0] else {
        panic!("an id");
    };
    let other = Arc::clone(&g);
    set_node_read_hook_for_test(Some(Box::new(move |_: &Graph, id: u64| {
        if id != r as u64 {
            let q = "MATCH (r:R)-[:HAS]->(h:H) DETACH DELETE h CREATE (r)-[:HAS]->(:H {id: 1})";
            by_another(&other, q.to_string(), NONE);
        }
    })));
    let q = "MATCH p = (r:R)-[:HAS*1..2]->(h) RETURN [x IN nodes(p) | x.id] AS ids";
    let (got, c) = engram_observe::with_counters(|| ask(&g, q, &NONE));
    set_node_read_hook_for_test(None);
    assert!(conflict(&got), "a read whose node went at every run ended {got:?}");
    assert_eq!((count(&c, AGAIN), count(&c, GIVEN_UP)), (8, 1), "{c:#?}");
    assert_eq!(ask(&g, q, &NONE).expect("alone, it is answered").len(), 1);
}

/// AN ENTITY GONE INSIDE A SUBQUERY of an expression is the statement's, in a
/// read and in a write.
#[test]
fn a_node_gone_inside_a_subquery_is_the_statements() {
    let subquery = "MATCH (r:R) WITH r, COUNT { MATCH p = (r)-[:HAS*1..2]->(h) WHERE size([x IN nodes(p) | x.id]) > 0 } AS n";
    let mut met = 0;
    for (tail, writes) in [("RETURN n", false), ("SET r.n = n RETURN n", true)] {
        let q = format!("{subquery} {tail}");
        for at in 0.. {
            let g = chain();
            let txn = g.open_txn();
            let gone = delete_at(&g, at);
            let (got, c) = engram_observe::with_counters(|| {
                if writes { g.with_txn(txn, || ask(&g, &q, &NONE)) } else { (txn, ask(&g, &q, &NONE)) }
            });
            set_node_read_hook_for_test(None);
            let (txn, r) = got;
            g.rollback_owned(txn);
            if gone.get().is_none() {
                break;
            }
            met += count(&c, AGAIN) + count(&c, MET);
            assert!(r.is_ok() || (writes && conflict(&r)), "a node gone inside a subquery ended `{q}`, delete {at}: {r:?}");
        }
    }
    assert!(met > 0, "the fixture: no delete met a subquery between a node's id and its record");
}

/// The statement that replaces a node's list of entries whole, in both its forms.
const REPLACE: [(&str, &str); 2] = [
    (
        "FOREACH",
        "MATCH (g:R {id: $rid}) SET g._lock = randomUUID() WITH g WHERE g.endedAt IS NULL \
         OPTIONAL MATCH (g)-[:HAS]->(old:H) WHERE coalesce(old.ref, false) = false AND NOT old.id IN $ids \
         WITH g, collect(old) AS gone FOREACH (n IN gone | DETACH DELETE n) \
         FOREACH (row IN $rows | MERGE (g)-[:HAS]->(h:H {id: row.id}) SET h.a = row.a, h.ref = false) \
         RETURN size(gone) AS cleared, size($rows) AS written",
    ),
    (
        "CALL",
        "MATCH (g:R {id: $rid}) SET g._lock = randomUUID() WITH g WHERE g.endedAt IS NULL \
         CALL { WITH g OPTIONAL MATCH (g)-[:HAS]->(old:H) WHERE coalesce(old.ref, false) = false AND NOT old.id IN $ids \
                WITH collect(old) AS gone FOREACH (n IN gone | DETACH DELETE n) RETURN size(gone) AS cleared } \
         CALL { WITH g UNWIND $rows AS row MERGE (g)-[:HAS]->(h:H {id: row.id}) \
                SET h.a = row.a, h.ref = false RETURN count(h) AS written } \
         RETURN cleared, written",
    ),
];

fn text(s: &str) -> Value {
    Value::Str(s.to_string())
}

/// Session `n`'s list: five entries and `n` more, each its own.
fn list(n: usize) -> Params {
    let mine = format!("T{n}");
    let ids: Vec<Value> = (0..5 + n).map(|i| text(&format!("{mine}-{i}"))).collect();
    let rows: Vec<Value> = ids
        .iter()
        .map(|id| Value::Map(BTreeMap::from([("id".to_string(), id.clone()), ("a".to_string(), text(&mine))])))
        .collect();
    Params::from([
        ("rid".to_string(), text("r")),
        ("ids".to_string(), Value::List(ids.into())),
        ("rows".to_string(), Value::List(rows.into())),
    ])
}

/// Run as a managed transaction is: again while it is the conflict, as it ran or
/// at its commit. How often it was run again.
fn managed(g: &Graph, q: &str, p: &Params) -> u64 {
    let mut again = 0;
    loop {
        let (txn, r): (GraphTxn, _) = g.with_txn(g.open_txn(), || ask(g, q, p));
        match r {
            Ok(_) => match g.commit_owned(txn) {
                Ok(()) => return again,
                Err(GraphError::TxnConflict) => {}
                Err(e) => panic!("a list replaced beside others failed at its commit: {e:?}"),
            },
            Err(RunError::Graph(GraphError::TxnConflict)) => g.rollback_owned(txn),
            Err(e) => panic!("a list replaced beside others ended in an error no driver runs again: {e:?}"),
        }
        again += 1;
    }
}

/// SIX SESSIONS REPLACING ONE LIST leave one list whole, and none is told that a
/// node does not exist.
#[test]
fn six_sessions_replacing_one_list_leave_one_whole() {
    const SESSIONS: usize = 6;
    for (form, q) in REPLACE {
        let g = graph();
        commit(&g, "CREATE (g:R {id: 'r'}) CREATE (g)-[:HAS]->(:H {id: 'fixed', a: 'old', ref: true})", &NONE);
        let again = AtomicU64::new(0);
        std::thread::scope(|sc| {
            for n in 0..SESSIONS {
                let (g, again) = (&g, &again);
                sc.spawn(move || {
                    let p = list(n);
                    for _ in 0..25 {
                        again.fetch_add(managed(g, q, &p), Ordering::Relaxed);
                    }
                });
            }
        });
        println!("{form}: {} run again", again.load(Ordering::Relaxed));
        let left = commit(&g, "MATCH (:R {id: 'r'})-[:HAS]->(h:H) WHERE h.id <> 'fixed' RETURN h.a, count(h)", &NONE);
        let whole = (0..SESSIONS).any(|n| left == [vec![text(&format!("T{n}")), Value::Int(5 + n as i64)]]);
        assert!(whole, "{form}: the lists were mixed: {left:?}");
    }
}

/// A READER BESIDE TWO SESSIONS that make and delete what it reads is told of no
/// node that does not exist.
#[test]
fn a_reader_beside_two_deleters_is_never_told_a_node_does_not_exist() {
    let g = chain();
    let stop = AtomicBool::new(false);
    std::thread::scope(|sc| {
        for n in 0..2 {
            let (g, stop) = (&g, &stop);
            sc.spawn(move || {
                let mut i = 0i64;
                while !stop.load(Ordering::Relaxed) {
                    i += 1;
                    let id = 1_000 * (n + 1) + i % 4;
                    managed(g, &format!("MATCH (r:R) CREATE (r)-[:HAS]->(h:H {{id: {id}}})-[:NEXT]->(:H {{id: {id}}})"), &NONE);
                    managed(g, &format!("MATCH (h:H {{id: {id}}}) DETACH DELETE h"), &NONE);
                }
            });
        }
        // Stops the two however the reads end.
        struct Stop<'a>(&'a AtomicBool);
        impl Drop for Stop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
        let _stop = Stop(&stop);
        let (mut conflicts, mut asked) = (0, 0);
        for _ in 0..60 {
            for (q, _) in READS {
                asked += 1;
                match ask(&g, q, &NONE) {
                    Ok(_) => {}
                    Err(RunError::Graph(GraphError::TxnConflict)) => conflicts += 1,
                    Err(e) => panic!("a reader beside two deleters: `{q}`: {e:?}"),
                }
            }
        }
        println!("{conflicts} of {asked} reads were answered the conflict");
    });
}
