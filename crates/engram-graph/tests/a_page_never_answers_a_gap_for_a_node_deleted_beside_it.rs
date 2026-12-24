#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A page never answers a gap for a node deleted beside it (ledger L-2705).
//!
//! What a row of a page returns is read once the page is known: the node whole,
//! or the properties nothing before the page read. Where another's commit
//! deleted the node by then, the row stayed, with null for the node, or the node
//! without those properties: an answer no graph had, and no error. Held here, one
//! delete placed before each read of a node's record in turn: every row answered
//! is one the statement has before the delete or after it, by each road; in a
//! transaction that can write it may be the conflict instead; a node that has no
//! such property keeps its row; and a statement may still return a node it
//! deleted itself.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, RunError, run_stmt, set_node_read_hook_for_test};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const FILLED: &str = "interp.a row's node was gone as what is read late of it was filled in";

type Params = BTreeMap<String, Value>;
type Rows = Vec<Vec<Value>>;
const NONE: Params = Params::new();

fn ask(g: &Graph, q: &str, p: &Params) -> Result<Rows, RunError> {
    run_stmt(g, &parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}")), p.clone()).map(|r| r.rows)
}

fn commit(g: &Graph, q: &str, p: &Params) -> Rows {
    let (txn, r) = g.with_txn(g.open_txn(), || ask(g, q, p));
    let r = r.unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
    g.commit_owned(txn).unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
    r
}

/// How a read is run: the lanes on, off, and on with every column counted wide,
/// so that a page's properties are read for its rows alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lanes {
    On,
    Off,
    Wide,
}

/// `(:R)` over six `:H`, the second of which has no `w`; an `:X` under four of
/// them, the second's with no `w` either.
fn graph(lanes: Lanes) -> Arc<Graph> {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    g.set_precision_locking(true);
    g.set_columnar_scans(lanes != Lanes::Off);
    if lanes == Lanes::Wide {
        g.set_wide_column_bytes(1);
    }
    commit(&g, "CREATE (:R {id: 'r'})", &NONE);
    commit(
        &g,
        "MATCH (r:R) UNWIND range(0, 5) AS i CREATE (r)-[:HAS]->(:H {id: i, k: i % 2, \
         w: CASE WHEN i = 1 THEN null ELSE 'w' + toString(i) END})",
        &NONE,
    );
    commit(
        &g,
        "MATCH (h:H) WHERE h.id IN [0, 1, 2, 4] CREATE (h)-[:X]->(:X {k: 9 - h.id, \
         w: CASE WHEN h.id = 1 THEN null ELSE 'x' + toString(h.id) END})",
        &NONE,
    );
    g
}

/// Before the `at`th read of a node's record on this thread another session
/// deletes that node.
fn delete_at(g: &Arc<Graph>, at: u64) -> Rc<Cell<Option<u64>>> {
    let gone = Rc::new(Cell::new(None));
    let (other, seen, noted) = (Arc::clone(g), Cell::new(0u64), Rc::clone(&gone));
    set_node_read_hook_for_test(Some(Box::new(move |_: &Graph, id: u64| {
        let n = seen.replace(seen.get() + 1);
        if n != at || noted.get().is_some() {
            return;
        }
        noted.set(Some(id));
        let p = Params::from([("id".to_string(), Value::Int(id as i64))]);
        let g = Arc::clone(&other);
        let (done, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            commit(&g, "MATCH (n) WHERE id(n) = $id DETACH DELETE n", &p);
            let _ = done.send(());
        });
        wait.recv_timeout(Duration::from_secs(20)).expect("the other session's delete did not land");
    })));
    gone
}

const PAGES: [&str; 15] = [
    "MATCH (h:H) RETURN h ORDER BY h.id LIMIT 3",
    "MATCH (h:H) RETURN h.id AS id, h.w AS w ORDER BY h.id LIMIT 3",
    "MATCH (h:H) WHERE h.k = 1 RETURN h.id AS id, h.w AS w ORDER BY h.id DESC LIMIT 2",
    "MATCH (h:H) WHERE h.k = 1 RETURN h.id AS id, h AS h, h.w AS w ORDER BY id",
    "MATCH (h:H) WITH h ORDER BY h.id LIMIT 3 RETURN h.id AS id, h.w AS w",
    "MATCH (h:H) WHERE h.k = 0 WITH h ORDER BY h.id DESC LIMIT 2 RETURN h",
    "MATCH (h:H) WITH h ORDER BY h.id LIMIT 3 MATCH (r:R)-[:HAS]->(h) RETURN h.id AS id, h.w AS w",
    "MATCH (r:R)-[:HAS]->(h:H) RETURN h ORDER BY h.id LIMIT 3",
    "MATCH (r:R)-[:HAS]->(h:H) RETURN h.id AS id, h.w AS w ORDER BY h.k, h.id LIMIT 3",
    "MATCH (r:R)-[:HAS]->(h:H) WITH h, count(*) AS n RETURN h, n ORDER BY h.id LIMIT 3",
    "MATCH (r:R)-[:HAS]->(h:H) WITH h, count(*) AS n ORDER BY h.id LIMIT 3 RETURN h.id AS id, h.w AS w, n",
    "MATCH (r:R)-[:HAS]->(h:H) WITH DISTINCT h WHERE h.id < 5 RETURN h.id AS id, h.w AS w",
    // What an OPTIONAL MATCH bound: the row stays, with null, where its node went.
    "MATCH (r:R)-[:HAS]->(h:H) OPTIONAL MATCH (h)-[:X]->(x:X) RETURN h.id AS id, x.w AS w ORDER BY x.k, h.id LIMIT 4",
    "MATCH (r:R)-[:HAS]->(h:H) OPTIONAL MATCH (h)-[:X]->(x:X) WITH h, x WHERE x.w IS NULL \
     RETURN h.id AS id, x.w AS w ORDER BY x.k, h.id LIMIT 4",
    "MATCH (r:R)-[:HAS]->(h:H) OPTIONAL MATCH (h)-[:X]->(x:X) WITH h, count(x) AS n RETURN h.id AS id, n ORDER BY h.id",
];

/// EVERY ROW ANSWERED IS ONE A GRAPH HAD, and every row the delete left alone is
/// there, wherever the delete lands. In a page the row a delete lets in may be
/// missing where the page was read before it, never one of both graphs. And a
/// node both graphs answer a row for has one, whatever its row holds: an `:H`
/// whose `:X` went has a row before the delete and another after it.
#[test]
fn a_page_beside_a_delete_answers_rows_a_graph_had() {
    let mut filled = 0;
    for lanes in [Lanes::On, Lanes::Off, Lanes::Wide] {
        for q in PAGES {
            for can_write in [false, true] {
                for at in 0.. {
                    let g = graph(lanes);
                    let before = ask(&g, q, &NONE).unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
                    let txn = g.open_txn();
                    let gone = delete_at(&g, at);
                    let ((txn, r), c) = engram_observe::with_counters(|| {
                        if can_write { g.with_txn(txn, || ask(&g, q, &NONE)) } else { (txn, ask(&g, q, &NONE)) }
                    });
                    set_node_read_hook_for_test(None);
                    g.rollback_owned(txn);
                    let Some(id) = gone.get() else {
                        break;
                    };
                    filled += c.get(FILLED).copied().unwrap_or(0);
                    let what = format!("`{q}`, lanes {lanes:?}, can write {can_write}, delete {at} of node {id}");
                    let got = match r {
                        Ok(rows) => rows,
                        Err(RunError::Graph(GraphError::TxnConflict)) if can_write => continue,
                        Err(e) => panic!("{what}: {e:?}"),
                    };
                    let after = ask(&g, q, &NONE).unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
                    if commit(&g, "MATCH (r:R) RETURN r", &NONE).is_empty() {
                        continue; // the start went, and with it every relationship of the match
                    }
                    for row in &got {
                        assert!(
                            before.contains(row) || after.contains(row),
                            "{what}: a row no graph had: {row:?}, before {before:?}, after {after:?}"
                        );
                    }
                    for row in before.iter().filter(|r| after.contains(r)) {
                        assert!(got.contains(row), "{what}: a row the delete left alone is missing: {row:?} of {got:?}");
                    }
                    let has = |rows: &Rows, id: &Value| rows.iter().any(|r| r[0] == *id);
                    for id in before.iter().map(|r| &r[0]).filter(|id| matches!(id, Value::Int(_)) && has(&after, id)) {
                        assert!(has(&got, id), "{what}: no row of {id:?}, which both graphs answer: {got:?}");
                    }
                }
            }
        }
    }
    assert!(filled > 0, "the fixture: no delete met a page between its order and what it returns");
}

/// A NODE THAT HAS NO SUCH PROPERTY KEEPS ITS ROW, null for it.
#[test]
fn a_node_without_the_property_keeps_its_row() {
    for lanes in [Lanes::On, Lanes::Off, Lanes::Wide] {
        let g = graph(lanes);
        let q = "MATCH (h:H) RETURN h.id AS id, h.w AS w ORDER BY h.id LIMIT 2";
        let want = vec![vec![Value::Int(0), Value::Str("w0".to_string())], vec![Value::Int(1), Value::Null]];
        assert_eq!(ask(&g, q, &NONE).expect("the page"), want, "{lanes:?}");
    }
}

/// A STATEMENT MAY RETURN A NODE IT DELETED ITSELF, paged or not: it is not
/// taken for one another took, and every row is there.
#[test]
fn a_statement_may_return_a_node_it_deleted_itself() {
    for lanes in [Lanes::On, Lanes::Off] {
        for (q, rows) in [
            ("MATCH (h:H) DETACH DELETE h RETURN h", 6),
            ("MATCH (h:H) DETACH DELETE h RETURN h ORDER BY id(h) LIMIT 3", 3),
            ("MATCH (h:H) DETACH DELETE h WITH h ORDER BY id(h) LIMIT 3 RETURN h", 3),
        ] {
            let g = graph(lanes);
            let (txn, r) = g.with_txn(g.open_txn(), || ask(&g, q, &NONE));
            g.rollback_owned(txn);
            let refused = matches!(r, Err(RunError::Graph(GraphError::Missing(..) | GraphError::TxnConflict)));
            assert!(!refused, "`{q}`: a node the statement deleted itself was taken for one gone: {r:?}");
            let got = r.unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
            assert_eq!(got.len(), rows, "`{q}`: a row went with the node the statement deleted: {got:?}");
        }
    }
}
