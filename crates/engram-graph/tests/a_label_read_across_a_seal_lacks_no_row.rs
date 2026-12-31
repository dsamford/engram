//! A label whose records are read while the store seals its tail lacks no row
//! (ledger L-2717): not in the answer, not in the column kept from it, which
//! serves every later statement, not in a warmed column, not in a vector index
//! built from its members, and not in what a statement writes to the rows it
//! read.
//!
//! The rows written since the seal before were read as they stood then, from
//! the moment of the seal to the end of the run: made nodes were absent, and
//! others had their old values.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Barrier};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, ScopedExec, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::{Store, set_gather_hook_for_test};

fn run_p(g: &Graph, q: &str, params: BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, params).unwrap_or_else(|e| panic!("run `{q}`: {e}")).rows
}

fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run_p(g, q, BTreeMap::new())
}

fn count(g: &Graph, q: &str) -> i64 {
    match run(g, q).as_slice() {
        [row] => match row.as_slice() {
            [Value::Int(n)] => *n,
            other => panic!("`{q}` answered {other:?}"),
        },
        other => panic!("`{q}` answered {other:?}"),
    }
}

/// Seals `store` once, in the middle of the first run of point reads on this
/// thread that comes so far; how often it did.
struct SealsOnce(Rc<Cell<u32>>);

impl SealsOnce {
    fn over(store: &Store) -> SealsOnce {
        let sealed = Rc::new(Cell::new(0));
        let (store, told) = (store.clone(), Rc::clone(&sealed));
        set_gather_hook_for_test(Some(Box::new(move |i| {
            if i == 100 && told.get() == 0 {
                told.set(1);
                store.seal().expect("the premise: the tail held the rows");
            }
        })));
        SealsOnce(sealed)
    }

    fn landed(&self) {
        assert_eq!(self.0.get(), 1, "the premise: a run of point reads read the label, and the seal landed in it");
    }
}

impl Drop for SealsOnce {
    fn drop(&mut self) {
        set_gather_hook_for_test(None);
    }
}

const LOADED: i64 = 2_000;
const MADE: i64 = 100;
const ALL: i64 = LOADED + MADE;
/// Nodes with a relationship to one of the last of the label.
const OWNERS: i64 = 200;

/// A label scattered over the ids, so that its records are read one by one:
/// 2,000 nodes in a segment, each written since, and 100 made since, in the tail.
fn scattered() -> (Store, Graph) {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let between = ", (:Between {w: 1, q: 1})".repeat(11);
    run(&g, &format!("UNWIND range(1, {LOADED}) AS i CREATE (:S {{i: i, w: 0}}){between}"));
    store.seal();
    run(&g, "MATCH (s:S) SET s.w = 7, s.q = 1, s.b = true, s.j = s.i");
    run(
        &g,
        &format!(
            "UNWIND range(1, {MADE}) AS i CREATE (:S {{i: {LOADED} + i, w: 7, q: 1, b: true, j: {LOADED} + i}}){between}"
        ),
    );
    run(&g, &format!("MATCH (s:S) WHERE s.i > {} CREATE (:O {{i: s.i}})-[:NEXT]->(s)", ALL - OWNERS));
    (store, g)
}

const READ: &str = "MATCH (s:S) WHERE s.w % 10 = 7 RETURN count(s) AS n";

#[test]
fn a_column_kept_from_a_read_across_a_seal_holds_every_row() {
    let (store, g) = scattered();
    let seals = SealsOnce::over(&store);
    let first = count(&g, READ);
    seals.landed();
    assert!(
        g.cached_prop_columns().contains(&("S".to_string(), "w".to_string(), false)),
        "the premise: the read kept its column: {:?}",
        g.cached_prop_columns()
    );
    let again = count(&g, READ);
    assert_eq!((first, again), (ALL, ALL), "the read and the column kept from it, read across a seal, lack rows");
}

/// A thread for each part of a split gather. Each part stops in its middle,
/// once, until all have come so far and the first of them has sealed the store:
/// to the others, a seal from another thread. A part that ends before its
/// middle is told, and waits at its end, so that it fails the premise and
/// holds up nobody.
struct SealsBesideEveryPart {
    store: Store,
    /// The parts of the first gather.
    parts: Arc<AtomicU32>,
    /// Those of them that stood in their middle as the seal landed.
    landed: Arc<AtomicU32>,
}

/// How far into a part its middle is: a gather of 2,100 cut for four threads
/// ends in a run of 52.
const MIDDLE: usize = 25;

impl ScopedExec for SealsBesideEveryPart {
    fn width(&self) -> usize {
        4
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        let (reached, sealed) = (Arc::new(Barrier::new(n)), Arc::new(Barrier::new(n)));
        let first = self.parts.load(Ordering::SeqCst) == 0;
        if first {
            self.parts.store(n as u32, Ordering::SeqCst);
        }
        std::thread::scope(|s| {
            for part in 0..n {
                let (reached, sealed) = (Arc::clone(&reached), Arc::clone(&sealed));
                let (store, landed) = (self.store.clone(), Arc::clone(&self.landed));
                s.spawn(move || {
                    let waits = Rc::new(Cell::new(first));
                    let until_sealed = {
                        let waits = Rc::clone(&waits);
                        move || {
                            waits.set(false);
                            if reached.wait().is_leader() {
                                store.seal().expect("the premise: the tail held the rows");
                            }
                            sealed.wait();
                        }
                    };
                    let (at_the_middle, stands) = (until_sealed.clone(), Rc::clone(&waits));
                    set_gather_hook_for_test(Some(Box::new(move |i| {
                        if i == MIDDLE && stands.get() {
                            landed.fetch_add(1, Ordering::SeqCst);
                            at_the_middle();
                        }
                    })));
                    f(part);
                    set_gather_hook_for_test(None);
                    if waits.get() {
                        until_sealed();
                    }
                });
            }
        });
    }
}

/// Every part of a gather split over the workers is under way as another
/// thread seals.
#[test]
fn a_gather_split_over_the_workers_across_a_seal_lacks_no_row() {
    let (store, g) = scattered();
    let (parts, landed) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicU32::new(0)));
    g.set_exec(Some(Arc::new(SealsBesideEveryPart { store, parts: Arc::clone(&parts), landed: Arc::clone(&landed) })));
    let first = count(&g, READ);
    g.set_exec(None);
    let (parts, landed) = (parts.load(Ordering::SeqCst), landed.load(Ordering::SeqCst));
    assert!(parts >= 4, "the premise: at least a part a thread read the label, not {parts}");
    assert_eq!(landed, parts, "the premise: the seal landed in the middle of every part");
    assert_eq!((first, count(&g, READ)), (ALL, ALL), "a gather split over the workers, read across a seal, lacks rows");
}

/// THE FOLD of what commits changed into a column that was right: a value too
/// long for its commit to carry is read from its node, and a seal lands in that
/// run. What it reads stands in the column from there on.
#[test]
fn a_fold_whose_nodes_are_read_across_a_seal_leaves_the_column_right() {
    const WRITTEN: i64 = 150;
    let (store, g) = scattered();
    run(&g, "MATCH (s:S) SET s.t = 'old'");
    let read = "MATCH (s:S) WHERE s.t STARTS WITH 'new' RETURN count(s) AS n";
    assert_eq!(count(&g, read), 0);
    assert!(
        g.cached_prop_columns().contains(&("S".to_string(), "t".to_string(), false)),
        "the premise: the read kept its column: {:?}",
        g.cached_prop_columns()
    );
    let long = BTreeMap::from([("t".to_string(), Value::Str("new ".repeat(20_000)))]);
    run_p(&g, &format!("MATCH (s:S) WHERE s.i <= {WRITTEN} SET s.t = $t"), long);
    let seals = SealsOnce::over(&store);
    let first = count(&g, read);
    seals.landed();
    assert_eq!((first, count(&g, read)), (WRITTEN, WRITTEN), "a column folded across a seal holds old values");
}

/// A column of values and one of which nodes hold the property.
#[test]
fn a_column_warmed_across_a_seal_holds_every_row() {
    for (prop, presence, read) in
        [("w", false, READ), ("q", true, "MATCH (s:S) WHERE s.q IS NOT NULL RETURN count(s) AS n")]
    {
        let (store, g) = scattered();
        let seals = SealsOnce::over(&store);
        assert!(g.warm_prop_column("S", prop, presence).is_some(), "the premise: the column was warmed");
        seals.landed();
        assert_eq!(count(&g, read), ALL, "a column warmed across a seal lacks rows: {prop}");
    }
}

#[test]
fn a_write_whose_rows_are_read_across_a_seal_changes_them_all() {
    let (store, g) = scattered();
    g.set_prop_column_budget(0);
    let seals = SealsOnce::over(&store);
    let wrote =
        count(&g, "MATCH (s:S) WHERE s.w > 5 AND s.w <> 6 AND NOT s.w IN [1, 2] SET s.z = 1 RETURN count(s) AS n");
    seals.landed();
    let there = run(&g, "MATCH (s:S) WHERE s.z = 1 RETURN s.i AS i").len() as i64;
    assert_eq!((wrote, there), (ALL, ALL), "a write whose rows were read across a seal left some of them");
}

/// EVERY ROAD A WRITE TAKES ITS ROWS OR ITS VALUES BY, after a read across a
/// seal kept the label's columns: a start by its WHERE, a start by its map, one
/// scan of the label for all driving rows, a value of a hop's end, and a node
/// made where none like it is found.
#[test]
fn a_write_by_columns_kept_across_a_seal_leaves_no_row_and_writes_no_old_value() {
    let ends = ALL - 2;
    let doubles = format!(
        "UNWIND range({ends}, {ALL}) AS v WITH v WHERE NOT EXISTS {{ MATCH (s:S) WHERE s.j = v }} CREATE (:Twin {{j: v}})"
    );
    let set = "MATCH (s:S) WHERE s.z = 1 RETURN s.i AS i";
    let roads = [
        ("a start by its WHERE", "MATCH (s:S) WHERE s.w > 5 AND s.w <> 6 SET s.z = 1", set, ALL),
        ("a start by its map", "MATCH (s:S {b: true}) SET s.z = 1", set, ALL),
        ("one scan for all rows", "UNWIND [6, 7, 8] AS v MATCH (s:S) WHERE s.w = v AND s.q <> 5 SET s.z = 1", set, ALL),
        (
            "a value of a hop's end",
            "MATCH (o:O)-[:NEXT]->(s:S) SET o.got = s.w",
            "MATCH (o:O) WHERE o.got = 7 RETURN o.i AS i",
            OWNERS,
        ),
        ("a node made where none is found", doubles.as_str(), "MATCH (t:Twin) RETURN t.j AS j", 0),
    ];
    let mut wrong = Vec::new();
    for (road, write, left, want) in roads {
        let (store, g) = scattered();
        let seals = SealsOnce::over(&store);
        run(&g, "MATCH (s:S) WHERE s.w % 10 = 7 AND s.b = true AND s.q = 1 AND s.j > 0 RETURN count(s) AS n");
        seals.landed();
        drop(seals);
        run(&g, write);
        let got = run(&g, left).len() as i64;
        if got != want {
            wrong.push(format!("{road}: {got} and not {want}"));
        }
    }
    assert!(wrong.is_empty(), "a write by columns kept across a seal went wrong: {wrong:?}");
}

fn vector(seed: i64) -> Value {
    Value::List(
        (0..4).map(|k| Value::Float(((seed * 37 + k * 11) % 101) as f64 / 50.0 - 1.0)).collect::<Vec<_>>().into(),
    )
}

/// 300 nodes with an embedding, made after the seal of 4,000 others.
fn embedded() -> (Store, Graph) {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    run(&g, "CREATE VECTOR INDEX vi FOR (m:Movie) ON m.embedding");
    run(&g, "UNWIND range(1, 4000) AS i CREATE (:Other {pad: i})");
    store.seal();
    for i in 0..300 {
        let of = BTreeMap::from([("i".to_string(), Value::Int(i)), ("e".to_string(), vector(i))]);
        run_p(&g, "CREATE (:Movie {i: $i, embedding: $e})", of);
    }
    (store, g)
}

#[test]
fn a_vector_index_built_across_a_seal_holds_every_row() {
    let search = "MATCH (m:Movie) SEARCH m IN (VECTOR INDEX vi FOR $q LIMIT 300) SCORE AS s RETURN m.i AS i";
    let (store, g) = embedded();
    let found = |g: &Graph| run_p(g, search, BTreeMap::from([("q".to_string(), vector(5))])).len();
    let seals = SealsOnce::over(&store);
    let first = found(&g);
    seals.landed();
    assert_eq!((first, found(&g)), (300, 300), "a vector index built across a seal lacks rows");
}
