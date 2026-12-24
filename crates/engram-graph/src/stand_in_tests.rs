//! A property a stage's start was bound by its presence reads, at the
//! breaker, the value a read then finds, or null; never the stand-in
//! (ledger L-2646).
//!
//! A statement that tests a wide property for presence before its breaker
//! and reads its value after it (`MATCH (n:Item) .. WITH n WHERE n.vec IS
//! NOT NULL .. WITH DISTINCT n WHERE size(n.vec) = 64 ..`, the constrained
//! similarity search) binds the property at the seed by its presence alone,
//! and reads its value as each row reaches the breaker (ledger L-2293). The
//! stand-in was `true`; where another session deleted the node, or removed
//! the property or set it to null, between the seed and that read, the read
//! found nothing to put in its place, and `size(n.vec)` was answered "takes a
//! string or list, got boolean". A breaker that reads nothing of the value
//! but carries the node on gave the stand-in to the clauses after it:
//! `RETURN n.vec` answered `true`, `count(n.vec)` counted it, and a write
//! after a CALL body could store it.
//!
//! Held here, a write of another session landed at the first row's arrival
//! at the breaker (a hook):
//! - a property removed, set to null, or its node deleted: the breaker's
//!   WHERE reads null and drops the row, no error;
//! - a node deleted has no row at the breaker at all (ledger L-2705), where a
//!   plain MATCH bound it; the row of an OPTIONAL MATCH, or one that holds the
//!   node from an outer row or a list, stays;
//! - a breaker that carries the node on: `n.vec`, `coalesce(n.vec, ..)`,
//!   `n.vec = true`, `count(n.vec)` and `collect(n.vec)` answer as the
//!   property's absence does;
//! - a CALL body's answer written by the statement around it: nothing but a
//!   list or nothing is stored;
//! - the road that binds everything at the seed read the values before the
//!   write, and answers them (each road a read at its own moment);
//! - a statement's answer holding a stand-in is cleared of it and counted.

use std::collections::BTreeMap;

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_store::Store;

use crate::interp::{ARRIVAL_HOOK, presence_stand_in, strip_presence_stand_ins};
use crate::{Graph, GraphError, run_query};

const TAKEN: &str = "interp.stage binds what only its breaker reads for the rows that reach it";
const GONE: &str = "interp.stage's breaker found gone a property its seed bound by its presence";

const ITEMS: i64 = 2_000;

fn open(i: i64) -> bool {
    i % 2 == 0
}

fn has_vec(i: i64) -> bool {
    i % 50 != 49
}

/// The ids that reach the breaker.
fn reach() -> Vec<i64> {
    (0..ITEMS).filter(|i| open(*i) && has_vec(*i) && i % 10 == 4).collect()
}

/// The ids another session changes at the first row's arrival: the last
/// five that reach the breaker.
fn changed() -> Vec<i64> {
    let r = reach();
    r[r.len() - 5..].to_vec()
}

/// The estate of the at-breaker test (ledger L-2293): 2,000 items of ten
/// tenants, every second open, each but one in fifty with a vector of 64
/// floats whose first is its id, a body of two kilobytes; the cache keeps a
/// megabyte, the narrow columns and not the vectors'. Every stage on this
/// thread, where the hook is.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let body = "b".repeat(2_000);
    for i in 0..ITEMS {
        let mut props = BTreeMap::from([
            ("id".to_string(), Value::Int(i)),
            ("status".to_string(), Value::Str(if open(i) { "open" } else { "done" }.to_string())),
            ("tenant".to_string(), Value::Str(format!("t{}", i % 10))),
            ("body".to_string(), Value::Str(body.clone())),
        ]);
        if has_vec(i) {
            let vec: Vec<Value> = (0..64).map(|k| Value::Float(if k == 0 { i as f64 } else { 0.5 })).collect();
            props.insert("vec".to_string(), Value::List(vec.into()));
        }
        g.create_node(&["Item".to_string()], &props).expect("an item");
    }
    g.shared_store().seal();
    g.set_prop_column_budget(1 << 20);
    g.set_parallel_min_rows(usize::MAX);
    g
}

/// A statement's rows or its refusal, and what the trace counted over it.
type Asked = (Result<Vec<Vec<Value>>, String>, BTreeMap<String, u64>);

/// `src` run with `write`, another session's statement, committed at the
/// first row's arrival at a breaker: the rows or the refusal, and what was
/// counted.
fn ask_with(g: &Graph, src: &str, write: Option<String>) -> Asked {
    if let Some(w) = write {
        let mut pending = Some(w);
        ARRIVAL_HOOK.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |g: &Graph| {
                if let Some(w) = pending.take() {
                    std::thread::scope(|s| {
                        s.spawn(|| {
                            let q = engram_cypher::parse_statement(&w).expect("parse");
                            run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("{w}: {e:?}"));
                        });
                    });
                }
            }));
        });
    }
    let q = engram_cypher::parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, t) = engram_observe::with_trace(|| run_query(g, &q, BTreeMap::new()));
    ARRIVAL_HOOK.with(|h| *h.borrow_mut() = None);
    (r.map(|a| a.rows).map_err(|e| e.to_string()), t.counters().clone())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn ids_in(list: &[i64]) -> String {
    list.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", ")
}

/// The ways another session changes the property under the stage.
fn writes() -> [(&'static str, String); 3] {
    let ids = ids_in(&changed());
    [
        ("removed", format!("MATCH (n:Item) WHERE n.id IN [{ids}] REMOVE n.vec")),
        ("set to null", format!("MATCH (n:Item) WHERE n.id IN [{ids}] SET n.vec = null")),
        ("its node deleted", format!("MATCH (n:Item) WHERE n.id IN [{ids}] DETACH DELETE n")),
    ]
}

/// The constrained search's shape: presence before the breaker, the value's
/// size in the breaker's WHERE, the value read after it.
const SEARCH: &str = "MATCH (n:Item) WHERE n.status = 'open' WITH n WHERE n.vec IS NOT NULL AND n.tenant = 't4' \
                      WITH DISTINCT n WHERE size(n.vec) = 64 WITH n, n.vec[0] AS score \
                      RETURN n.id AS id, score ORDER BY id";

/// A PROPERTY GONE BETWEEN THE SEED AND THE BREAKER READS NULL THERE. The
/// breaker's `size(n.vec)` is null for each changed node, and its WHERE drops
/// the row; no row errs. The road that binds everything at the seed read the
/// vectors before the write: it answers every row.
#[test]
fn a_property_gone_between_the_seed_and_the_breaker_reads_null_there() {
    for (how, write) in writes() {
        let g = estate();
        let (rows, c) = ask_with(&g, SEARCH, Some(write.clone()));
        let rows = rows.unwrap_or_else(|e| panic!("{how}: the statement erred: {e}"));
        let want: Vec<Vec<Value>> = reach()
            .into_iter()
            .filter(|i| !changed().contains(i))
            .map(|i| vec![Value::Int(i), Value::Float(i as f64)])
            .collect();
        assert_eq!(rows, want, "{how}: the rows of the nodes the write left");
        assert_eq!(count(&c, TAKEN), 1, "{how}: the breaker's road was not taken: {c:#?}");
        assert_eq!(count(&c, GONE), 5, "{how}: {c:#?}");

        // Everything bound at the seed: each start's vector is read when the
        // seed binds it, before the write or after it as the seed's batches
        // fall, and the rows are the nodes the write left and those of the
        // changed ones it read before; never an error.
        let g = estate();
        g.set_bind_at_the_breaker(false);
        let (rows, _) = ask_with(&g, SEARCH, Some(write));
        let rows = rows.unwrap_or_else(|e| panic!("{how}, everything bound at the seed: {e}"));
        for i in reach() {
            let row = vec![Value::Int(i), Value::Float(i as f64)];
            if !changed().contains(&i) {
                assert!(rows.contains(&row), "{how}, everything bound at the seed: the row of {i} is missing");
            }
        }
        assert!(
            rows.iter().all(|r| matches!(r.as_slice(), [Value::Int(i), Value::Float(f)] if *f == *i as f64)),
            "{how}, everything bound at the seed: {rows:?}"
        );
    }
}

/// A BREAKER THAT CARRIES THE NODE ON GIVES THE CLAUSES AFTER IT THE
/// PROPERTY'S ABSENCE, NEVER THE STAND-IN: `n.vec` null, `coalesce` its
/// second, `n.vec = true` null; `count(n.vec)` and `collect(n.vec)` leave
/// it out.
#[test]
fn a_breaker_that_carries_the_node_on_gives_the_absence_never_the_stand_in() {
    let carried = "MATCH (n:Item) WHERE n.status = 'open' WITH n WHERE n.vec IS NOT NULL AND n.tenant = 't4' \
                   WITH DISTINCT n \
                   RETURN n.id AS id, n.vec IS NULL AS gone, coalesce(n.vec, 'none') AS c, n.vec = true AS t, \
                   size(labels(n)) AS ls ORDER BY id";
    let counted = "MATCH (n:Item) WHERE n.status = 'open' WITH n WHERE n.vec IS NOT NULL AND n.tenant = 't4' \
                   WITH DISTINCT n RETURN count(n.vec) AS c, size(collect(n.vec)) AS s";
    for (how, write) in writes() {
        let g = estate();
        let (rows, c) = ask_with(&g, carried, Some(write.clone()));
        let rows = rows.unwrap_or_else(|e| panic!("{how}: {e}"));
        assert_eq!(count(&c, TAKEN), 1, "{how}: the breaker's road was not taken: {c:#?}");
        // A node deleted since the seed has no row: it was kept as the seed
        // bound it, its id read null among the rest (ledger L-2705).
        let left_out = if how == "its node deleted" { changed().len() } else { 0 };
        assert_eq!(rows.len(), reach().len() - left_out, "{how}: a row reached the RETURN without its node");
        let mut gone = left_out;
        for r in &rows {
            let changed_row = match r[0] {
                Value::Int(id) => changed().contains(&id),
                _ => panic!("{how}: {r:?}"),
            };
            if changed_row {
                gone += 1;
                assert_eq!(r[1], Value::Bool(true), "{how}: n.vec is not null: {r:?}");
                assert_eq!(r[2], Value::Str("none".into()), "{how}: coalesce: {r:?}");
                assert_eq!(r[3], Value::Null, "{how}: n.vec = true: {r:?}");
            } else {
                assert_eq!(r[1], Value::Bool(false), "{how}: n.vec is null: {r:?}");
                assert_eq!(r[3], Value::Bool(false), "{how}: n.vec = true: {r:?}");
            }
        }
        assert_eq!(gone, 5, "{how}: the changed nodes' rows");
        let g = estate();
        let (rows, _) = ask_with(&g, counted, Some(write));
        let rows = rows.unwrap_or_else(|e| panic!("{how}: {e}"));
        let n = (reach().len() - 5) as i64;
        assert_eq!(rows, vec![vec![Value::Int(n), Value::Int(n)]], "{how}: count and collect of n.vec");
    }
}

/// THE ROW OF AN OPTIONAL MATCH STAYS WHERE ITS NODE IS DELETED BEFORE THE
/// BREAKER, with what was read of the node or with null: the delete come first,
/// it would hold null. So does a row that holds the node from an outer row, or
/// from a list (ledger L-2705).
#[test]
fn a_row_that_stands_without_the_node_stays_at_the_breaker() {
    let one = "WHERE n.id = 1994";
    let write = format!("MATCH (n:Item) {one} DETACH DELETE n");
    for src in [
        format!("OPTIONAL MATCH (n:Item) {one} WITH DISTINCT n RETURN size(n.vec) AS s"),
        format!("OPTIONAL MATCH (n:Item) {one} WITH n ORDER BY n.vec LIMIT 10 RETURN size(n.vec) AS s"),
        format!("MATCH (t:Item) WHERE t.id = 0 OPTIONAL MATCH (n:Item) {one} WITH DISTINCT t, n RETURN size(n.vec) AS s"),
        format!(
            "MATCH (t:Item) WHERE t.id = 0 OPTIONAL MATCH (n:Item) {one} WITH t, n ORDER BY t.id LIMIT 1 \
             WITH t, n WHERE t.status = 'open' WITH DISTINCT t, n RETURN size(n.vec) AS s"
        ),
        format!(
            "MATCH (t:Item) WHERE t.id = 0 OPTIONAL MATCH (n:Item) {one} WITH t, [n] AS ns UNWIND ns AS m \
             WITH DISTINCT t, m RETURN size(m.vec) AS s"
        ),
    ] {
        let g = estate();
        assert_eq!(reach().last(), Some(&1994), "the fixture");
        let (rows, c) = ask_with(&g, &src, Some(write.clone()));
        let rows = rows.unwrap_or_else(|e| panic!("`{src}`: {e}"));
        assert_eq!(rows.len(), 1, "`{src}`: a row that stands without the node was left out: {c:#?}");
        assert!(matches!(rows[0][0], Value::Int(64) | Value::Null), "`{src}`: {rows:?}");
        let (after, _) = ask_with(&g, &src, None);
        assert_eq!(after, Ok(vec![vec![Value::Null]]), "`{src}`: the node was not deleted beside it");
    }
}

/// A NODE THE TRANSACTION DELETED BEFORE THE STATEMENT IS NO MATCH OF IT, at the
/// breaker or before.
#[test]
fn a_node_the_transaction_deleted_before_has_no_row_at_the_breaker() {
    let g = estate();
    let delete = engram_cypher::parse_statement(&writes()[2].1).expect("parse");
    let search = engram_cypher::parse_statement(SEARCH).expect("parse");
    let (txn, rows) = g.with_txn(g.open_txn(), || {
        run_query(&g, &delete, BTreeMap::new()).expect("the delete");
        run_query(&g, &search, BTreeMap::new()).expect("the search").rows
    });
    g.rollback_owned(txn);
    let want: Vec<Vec<Value>> = reach()
        .into_iter()
        .filter(|i| !changed().contains(i))
        .map(|i| vec![Value::Int(i), Value::Float(i as f64)])
        .collect();
    assert_eq!(rows, want);
}

/// A CALL BODY'S ANSWER WRITTEN BY THE STATEMENT AROUND IT STORES NO
/// STAND-IN: the vector of each node the write left, and nothing for the
/// others.
#[test]
fn a_call_bodys_answer_written_around_it_stores_no_stand_in() {
    let src = "CALL { MATCH (n:Item) WHERE n.status = 'open' WITH n WHERE n.vec IS NOT NULL AND n.tenant = 't4' \
               WITH DISTINCT n RETURN n.id AS id, n.vec AS v } CREATE (:Copy {id: id, v: v})";
    let (how, write) = writes()[0].clone();
    let g = estate();
    let (done, _) = ask_with(&g, src, Some(write));
    done.unwrap_or_else(|e| panic!("{how}: the write erred: {e}"));
    let q = engram_cypher::parse_statement(
        "MATCH (c:Copy) RETURN c.id AS id, c.v IS NULL AS gone, valueType(c.v) AS t ORDER BY id",
    )
    .expect("parse");
    let rows = run_query(&g, &q, BTreeMap::new()).expect("the copies").rows;
    assert_eq!(rows.len(), reach().len(), "a copy for every row");
    for r in &rows {
        let Value::Int(id) = r[0] else { panic!("{r:?}") };
        let gone = changed().contains(&id);
        assert_eq!(r[1], Value::Bool(gone), "the copy of {id}: {r:?}");
        if !gone {
            assert!(matches!(&r[2], Value::Str(t) if t.starts_with("LIST")), "the copy of {id}: {r:?}");
        }
    }
}

/// A WRITE THAT MEETS A STAND-IN IS REFUSED BY ITS NAME, AND COUNTED with
/// the answers that met one: a node made with it, and a property set to it.
#[test]
fn a_write_meeting_a_stand_in_is_refused_by_name_and_counted() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let met = || crate::counters::PRESENCE_STAND_INS_MET.load(std::sync::atomic::Ordering::Relaxed);
    let before = met();
    let made = g.create_node(&["X".to_string()], &BTreeMap::from([("v".to_string(), presence_stand_in())]));
    match made {
        Err(GraphError::BadPropertyValue(m)) => assert!(m.contains("presence stand-in"), "the refusal: {m}"),
        other => panic!("a node made with a stand-in: {other:?}"),
    }
    assert!(met() > before, "the refused make was not counted");
    let id = g.create_node(&["X".to_string()], &BTreeMap::new()).expect("a node");
    let before = met();
    match g.set_prop(true, id, "v", &presence_stand_in()) {
        Err(GraphError::BadPropertyValue(m)) => assert!(m.contains("presence stand-in"), "the refusal: {m}"),
        other => panic!("a property set to a stand-in: {other:?}"),
    }
    assert!(met() > before, "the refused set was not counted");
    let q = engram_cypher::parse_statement("MATCH (x:X) WHERE x.v IS NOT NULL RETURN count(x) AS n").expect("parse");
    let rows = run_query(&g, &q, BTreeMap::new()).expect("the count").rows;
    assert_eq!(rows, vec![vec![Value::Int(0)]], "a stand-in was stored");
}

/// A STATEMENT'S ANSWER HOLDING A STAND-IN IS CLEARED OF IT: a value of the
/// row, a node's property, an element of a list or a map's value, each met
/// counted and read as null or absent.
#[test]
fn an_answer_holding_a_stand_in_is_cleared_of_it() {
    let node = crate::materialise::node(
        1,
        vec!["Item".into()],
        BTreeMap::from([("vec".to_string(), presence_stand_in()), ("id".to_string(), Value::Int(1))]),
    );
    let mut rows = vec![
        vec![presence_stand_in(), node],
        vec![
            Value::List(vec![Value::Int(1), presence_stand_in()].into()),
            Value::Map(BTreeMap::from([("v".to_string(), presence_stand_in())])),
        ],
        vec![Value::Int(7), Value::Str("plain".into())],
    ];
    assert_eq!(strip_presence_stand_ins(&mut rows), 4);
    assert_eq!(rows[0][0], Value::Null, "the row's own stand-in is cleared");
    let Value::Node { props, .. } = &rows[0][1] else { panic!("{:?}", rows[0][1]) };
    assert_eq!(props.get("vec"), None, "the node's stand-in is taken out");
    assert_eq!(props.get("id"), Some(&Value::Int(1)));
    assert_eq!(rows[1][0], Value::List(vec![Value::Int(1), Value::Null].into()));
    assert_eq!(rows[1][1], Value::Map(BTreeMap::from([("v".to_string(), Value::Null)])));
    assert_eq!(rows[2], vec![Value::Int(7), Value::Str("plain".into())]);
    assert_eq!(strip_presence_stand_ins(&mut rows), 0, "nothing is left to clear");
}
