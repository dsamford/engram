//! A MATCH keyed by a row's value on a uniqueness constraint's key is sought a
//! row at a time (ledger L-2661), as one on a declared index's key is. From its
//! second row on, the stage built a memo of the whole label, every member read,
//! to answer the rows from an index of its own. A constraint's key, which its
//! markers serve, was not taken for a declared one: each statement read the
//! label whole once, and once more in each morsel of a stage split over workers.
//!
//! The same statements run over three graphs of the same nodes: under a
//! uniqueness constraint on `B.id` (the subject), under a declared index on
//! it, and under neither (the memo, the oracle). Each answers the same rows in
//! the same order. The keys are repeated, null, missing, `1.0` for an integer
//! id, a string where the id is a number, an integer for a float id, and a
//! string id. Under the constraint no memo is built, and the reads follow the
//! keys, not the label's size.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, ScopedExec, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const MEMO: &str = "interp.clause scan memos built";
const GETS: &str = "store.gets";

/// The keys every statement unwinds.
const KEYS: &str = "[3, 3, 7, null, 99999, 1.0, '7', 's7', 5, 5.0, 2]";

/// What serves `B.id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Served {
    Constraint,
    Index,
    Neither,
}

const ALL: [Served; 3] = [Served::Constraint, Served::Index, Served::Neither];

fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("`{q}`: {e:?}")).rows
}

fn traced(g: &Graph, q: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let (rows, t) = engram_observe::with_trace(|| run(g, q));
    (rows, t.counters().clone())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// `n` B's, `id` `i` and `w` `i`, but `5.0` for 5; one more of the id `'s7'`;
/// and 905 A's, whose `k` names a B by its id, mostly again and again: null
/// for every 50th, a missing id for every 97th, the id as a float for every
/// 31st.
fn world(served: Served, n: usize) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    match served {
        Served::Constraint => {
            run(&g, "CREATE CONSTRAINT b_id FOR (b:B) REQUIRE b.id IS UNIQUE");
        }
        Served::Index => {
            run(&g, "CREATE INDEX b_id FOR (b:B) ON (b.id)");
        }
        Served::Neither => {}
    }
    run(
        &g,
        &format!("UNWIND range(0, {}) AS i CREATE (:B {{id: CASE WHEN i = 5 THEN 5.0 ELSE i END, w: i}})", n - 1),
    );
    run(&g, "CREATE (:B {id: 's7', w: -1})");
    run(
        &g,
        "UNWIND range(0, 904) AS i CREATE (:A {n: i, k: CASE WHEN i % 50 = 0 THEN null WHEN i % 97 = 0 THEN 99999 + i \
         WHEN i % 31 = 0 THEN toFloat(i % 300) ELSE i % 300 END})",
    );
    g
}

/// Each statement's rows under the three, the same; the oracle's returned.
fn same_rows(graphs: &[(Served, Graph)], q: &str) -> Vec<Vec<Value>> {
    let oracle = run(&graphs[2].1, q);
    for (served, g) in &graphs[..2] {
        assert_eq!(run(g, q), oracle, "under {served:?}, `{q}` answered other rows than the memo");
    }
    oracle
}

fn graphs(n: usize) -> Vec<(Served, Graph)> {
    ALL.iter().map(|s| (*s, world(*s, n))).collect()
}

/// THE KEYS, BY THE MAP, BY THE WHERE AND OPTIONALLY: the same rows under the
/// constraint, under a declared index and under neither. Repeated keys answer
/// twice, null and missing keys and a string for a number answer nothing,
/// `1.0` finds the id 1 and `5` the id `5.0`.
#[test]
fn a_row_keyed_match_answers_the_same_rows_under_a_constraint_an_index_and_neither() {
    let gs = graphs(2_000);
    let by_map = same_rows(&gs, &format!("UNWIND {KEYS} AS k MATCH (b:B {{id: k}}) RETURN k, b.id AS id, b.w AS w"));
    let ids: Vec<Value> = by_map.iter().map(|r| r[1].clone()).collect();
    assert_eq!(
        ids,
        vec![
            Value::Int(3),
            Value::Int(3),
            Value::Int(7),
            Value::Int(1),
            Value::Str("s7".to_string()),
            Value::Float(5.0),
            Value::Float(5.0),
            Value::Int(2),
        ],
        "the fixture: the memo's own rows"
    );
    same_rows(&gs, &format!("UNWIND {KEYS} AS k MATCH (b:B) WHERE b.id = k RETURN k, b.id AS id, b.w AS w"));
    let optional = same_rows(&gs, &format!("UNWIND {KEYS} AS k OPTIONAL MATCH (b:B {{id: k}}) RETURN k, b.id AS id"));
    assert_eq!(optional.len(), 11, "the fixture: an optional row for every key");
}

/// UNDER THE CONSTRAINT NO MEMO IS BUILT, AND THE READS FOLLOW THE KEYS: the
/// map's statement and the WHERE's build no memo of the label under the
/// constraint, where under neither the map's builds one. Over a label of
/// 2,000 and one of 8,000 they read the same records.
#[test]
fn under_a_constraint_no_memo_is_built_and_the_reads_follow_the_keys() {
    let by_map = format!("UNWIND {KEYS} AS k MATCH (b:B {{id: k}}) RETURN k, b.id AS id");
    let by_where = format!("UNWIND {KEYS} AS k MATCH (b:B) WHERE b.id = k RETURN k, b.id AS id");
    let (_, oracle) = traced(&world(Served::Neither, 2_000), &by_map);
    assert!(count(&oracle, MEMO) >= 1, "the fixture: under neither, no memo was built: {oracle:?}");
    let small = world(Served::Constraint, 2_000);
    let large = world(Served::Constraint, 8_000);
    for q in [&by_map, &by_where] {
        let (_, s) = traced(&small, q);
        let (_, l) = traced(&large, q);
        assert_eq!(
            count(&s, MEMO) + count(&l, MEMO),
            0,
            "a memo was built over the label for a key a constraint's markers serve: `{q}`: {s:?}"
        );
        assert_eq!(
            count(&s, GETS),
            count(&l, GETS),
            "the reads followed the label's size, not the keys: `{q}`: {} against {}",
            count(&s, GETS),
            count(&l, GETS)
        );
    }
}

/// INSIDE A TRANSACTION THAT WROTE A B: its own B found by its key, by every
/// road alike.
#[test]
fn a_transactions_own_b_is_found_by_its_key_under_each() {
    let gs = graphs(2_000);
    let q = "UNWIND [777777, 3, 777777, 4] AS k MATCH (b:B {id: k}) RETURN k, b.id AS id, b.w AS w";
    let mut answers = Vec::new();
    for (served, g) in &gs {
        g.begin_txn().expect("begin");
        run(g, "CREATE (:B {id: 777777, w: 0})");
        let rows = run(g, q);
        g.commit_txn().expect("commit");
        assert_eq!(rows.len(), 4, "under {served:?}, the transaction's own B was not found twice: {rows:?}");
        answers.push(rows);
    }
    assert!(answers.windows(2).all(|w| w[0] == w[1]), "the three answered otherwise: {answers:?}");
}

/// A pool of threads, for a stage split into morsels.
struct Threads(usize);

impl ScopedExec for Threads {
    fn width(&self) -> usize {
        self.0
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        let cursor = AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..self.0.min(n).max(1) {
                s.spawn(|| {
                    loop {
                        let i = cursor.fetch_add(1, Ordering::Relaxed);
                        if i >= n {
                            break;
                        }
                        f(i);
                    }
                });
            }
        });
    }
}

/// THE SECOND MATCH KEYED BY A PROPERTY OF THE FIRST, OVER 905 ROWS: the same
/// rows under the three, serial and split over four workers; serial, no memo
/// under the constraint.
#[test]
fn a_second_match_keyed_by_the_firsts_property_answers_the_same_over_morsels() {
    let gs = graphs(2_000);
    let rows = "MATCH (a:A) WHERE a.k IS NOT NULL MATCH (b:B {id: a.k}) RETURN a.n AS n, b.id AS id ORDER BY n";
    let distinct = "MATCH (a:A) WHERE a.k IS NOT NULL MATCH (b:B {id: a.k}) RETURN count(DISTINCT b) AS d";
    let serial = same_rows(&gs, rows);
    assert!(serial.len() > 800, "the fixture: {} rows", serial.len());
    let (_, c) = traced(&gs[0].1, rows);
    assert_eq!(count(&c, MEMO), 0, "a memo was built over B for the first MATCH's keys: {c:?}");
    for (_, g) in &gs {
        g.set_exec(Some(Arc::new(Threads(4))));
    }
    assert_eq!(same_rows(&gs, rows), serial, "split over workers, the rows changed");
    same_rows(&gs, distinct);
}
