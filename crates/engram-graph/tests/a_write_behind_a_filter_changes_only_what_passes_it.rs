#![allow(clippy::disallowed_methods)]
//! A statement that merges a node, writes one property of it, and goes on
//! behind a filter: what stands before the filter is written always, what
//! stands behind it only where the filter lets the row through, and a node
//! merged behind it is there once, joined once, however often the statement
//! runs and however many run it at once.
//!
//! Every test runs with an index on the merged key and without one, beside
//! three thousand other nodes of each label.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const JOB: &str = "MERGE (e:Job {k: $k}) SET e.g = $g WITH e WHERE ($h IS NULL OR e.h IS NULL OR e.h = $h) \
                   SET e.p = $p, e.q = coalesce($q, e.q)";
const WITH_A_COPY: &str = " WITH e MERGE (w:Copy {k: $k}) SET w.v = $v, w.o = e.o MERGE (e)-[:HAS]->(w)";
const WITHOUT_ITS_COPY: &str = " WITH e MATCH (e)-[:HAS]->(w:Copy) DETACH DELETE w";
const DELETE_THE_OLD: &str = "MATCH (e:Job) WHERE e.k IN $ks WITH e WHERE e.t < $t \
                              OPTIONAL MATCH (e)-[:HAS]->(w:Copy) DETACH DELETE e, w RETURN 1 AS gone";

fn with_a_copy() -> String {
    format!("{JOB}{WITH_A_COPY}")
}

fn without_its_copy() -> String {
    format!("{JOB}{WITHOUT_ITS_COPY}")
}

type Params = BTreeMap<String, Value>;

fn text(s: &str) -> Value {
    Value::Str(s.to_string())
}

/// The parameters of a write of `k`, `more` in the place of its own.
fn params(k: &str, more: &[(&str, Value)]) -> Params {
    let mut p: Params = [
        ("k", text(k)),
        ("g", Value::Int(1)),
        ("h", Value::Null),
        ("p", text("p1")),
        ("q", Value::Null),
        ("v", text("v1")),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    p.extend(more.iter().map(|(k, v)| ((*k).to_string(), v.clone())));
    p
}

/// `src` in a transaction of its own, as a server runs a statement sent
/// without one: run again on a conflict, each one counted, and `before_the_first_commit`
/// between its first run and that run's commit.
fn send(g: &Graph, src: &str, p: &Params, conflicts: &AtomicUsize, before_the_first_commit: impl Fn()) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    for attempt in 0..10_000 {
        let (txn, r) = g.with_autocommit_txn(g.open_txn(), || run_stmt(g, &stmt, p.clone()));
        if attempt == 0 {
            before_the_first_commit();
        }
        match r {
            Ok(r) => match g.commit_owned_reporting(txn) {
                Ok(()) => return r.rows,
                Err((GraphError::TxnConflict, _)) => {}
                Err((e, _)) => panic!("commit `{src}`: {e}"),
            },
            Err(RunError::Graph(GraphError::TxnConflict)) => g.rollback_owned(txn),
            Err(e) => {
                g.rollback_owned(txn);
                panic!("run `{src}`: {e}");
            }
        }
        conflicts.fetch_add(1, Relaxed);
        std::thread::yield_now();
    }
    panic!("`{src}` met a conflict ten thousand times");
}

/// [`send`], with no one beside it.
fn run(g: &Graph, src: &str, p: &Params) -> Vec<Vec<Value>> {
    let conflicts = AtomicUsize::new(0);
    let rows = send(g, src, p, &conflicts, || {});
    assert_eq!(conflicts.load(Relaxed), 0, "`{src}` met a conflict with no one beside it");
    rows
}

fn ask(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    run(g, src, &Params::new())
}

/// The Job of key `k`: its `g`, `h`, `p`, `q` and `o`.
fn job(g: &Graph, k: &str) -> Vec<Vec<Value>> {
    run(g, "MATCH (e:Job {k: $k}) RETURN e.g, e.h, e.p, e.q, e.o", &params(k, &[]))
}

/// How many Jobs, Copies, HAS between them, and HAS at all.
fn counts(g: &Graph) -> [i64; 4] {
    let of = |src: &str| match ask(g, src).as_slice() {
        [row] => match row.as_slice() {
            [Value::Int(n)] => *n,
            other => panic!("`{src}`: {other:?}"),
        },
        other => panic!("`{src}`: {other:?}"),
    };
    [
        of("MATCH (e:Job) RETURN count(e) AS n"),
        of("MATCH (w:Copy) RETURN count(w) AS n"),
        of("MATCH (:Job)-[r:HAS]->(:Copy) RETURN count(r) AS n"),
        of("MATCH ()-[r:HAS]->() RETURN count(r) AS n"),
    ]
}

/// `f` on a graph of three thousand other Jobs and Copies, with the keys
/// indexed and without, told which.
fn with_an_index_and_without(f: impl Fn(&Graph, &str)) {
    for index in [true, false] {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        // As a server opens every graph: without it a commit checks only the
        // rows it read, and eight that merge one new key at once each make it.
        g.set_precision_locking(true);
        if index {
            ask_schema(&g, "CREATE INDEX i_job FOR (n:Job) ON (n.k)");
            ask_schema(&g, "CREATE INDEX i_copy FOR (n:Copy) ON (n.k)");
        }
        ask(&g, "UNWIND range(1, 3000) AS i CREATE (:Job {k: 'j' + toString(i), t: i}), (:Copy {k: 'c' + toString(i)})");
        f(&g, if index { "indexed" } else { "no index" });
    }
}

fn ask_schema(g: &Graph, src: &str) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, Params::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"));
}

#[test]
fn a_merged_node_is_made_once_and_its_null_parameters_keep_what_it_has() {
    with_an_index_and_without(|g, w| {
        let none = Value::Null;
        assert!(run(g, JOB, &params("a", &[])).is_empty(), "{w}: a statement that returns nothing returned rows");
        assert_eq!(job(g, "a"), [[Value::Int(1), none.clone(), text("p1"), none.clone(), none.clone()]], "{w}: made");
        run(g, JOB, &params("a", &[("g", Value::Int(2)), ("p", text("p2")), ("q", text("q2"))]));
        run(g, JOB, &params("a", &[("g", Value::Int(3)), ("p", text("p3"))]));
        assert_eq!(job(g, "a"), [[Value::Int(3), none.clone(), text("p3"), text("q2"), none]], "{w}: `q` was sent as null");
        assert_eq!(counts(g), [3001, 3000, 0, 0], "{w}");
    });
}

#[test]
fn a_node_merged_behind_the_filter_is_there_once_and_joined_once() {
    with_an_index_and_without(|g, w| {
        let none = Value::Null;
        run(g, JOB, &params("a", &[("q", text("q2"))]));
        ask(g, "MATCH (e:Job {k: 'a'}) SET e.o = 'own'");
        run(g, &with_a_copy(), &params("a", &[("g", Value::Int(4)), ("p", text("p4"))]));
        run(g, &with_a_copy(), &params("a", &[("g", Value::Int(5)), ("p", text("p5")), ("v", text("v5"))]));
        assert_eq!(
            ask(g, "MATCH (e:Job {k: 'a'})-[r:HAS]->(w:Copy) RETURN e.p, w.k, w.v, w.o, count(r)"),
            [[text("p5"), text("a"), text("v5"), text("own"), Value::Int(1)]],
            "{w}: sent twice"
        );
        assert_eq!(counts(g), [3001, 3001, 1, 1], "{w}: sent twice");
        // Taken away again, and the Job goes on.
        run(g, &without_its_copy(), &params("a", &[("g", Value::Int(6)), ("p", text("p6"))]));
        assert_eq!(job(g, "a"), [[Value::Int(6), none.clone(), text("p6"), text("q2"), text("own")]], "{w}: its Copy deleted");
        assert_eq!(counts(g), [3001, 3000, 0, 0], "{w}: its Copy deleted");
        // For a Job that was not there.
        run(g, &with_a_copy(), &params("b", &[]));
        assert_eq!(
            ask(g, "MATCH (e:Job {k: 'b'})-[:HAS]->(w:Copy {k: 'b'}) RETURN e.g, e.p, w.v"),
            [[Value::Int(1), text("p1"), text("v1")]],
            "{w}: both new"
        );
        assert_eq!(counts(g), [3002, 3001, 1, 1], "{w}: both new");
    });
}

#[test]
fn a_row_the_filter_drops_writes_only_what_stands_before_it() {
    with_an_index_and_without(|g, w| {
        run(g, &with_a_copy(), &params("b", &[]));
        ask(g, "MATCH (e:Job {k: 'b'}) SET e.h = 'mine'");
        let before = counts(g);
        for (name, src) in [("the Job", JOB.to_string()), ("with a Copy", with_a_copy()), ("without its Copy", without_its_copy())] {
            let another = [("g", text(name)), ("h", text("other")), ("p", text("no")), ("q", text("no")), ("v", text("no"))];
            run(g, &src, &params("b", &another));
            assert_eq!(job(g, "b"), [[text(name), text("mine"), text("p1"), Value::Null, Value::Null]], "{w}, {name}");
            assert_eq!(counts(g), before, "{w}, {name}");
            assert_eq!(ask(g, "MATCH (w:Copy {k: 'b'}) RETURN w.v"), [[text("v1")]], "{w}, {name}");
        }
        // No Copy is made for another's Job, and one is for its own.
        ask(g, "MERGE (e:Job {k: 'd'}) SET e.h = 'mine'");
        let joined = "MATCH (:Job {k: 'd'})-[:HAS]->(w:Copy {k: 'd'}) RETURN count(w) AS n";
        run(g, &with_a_copy(), &params("d", &[("h", text("other"))]));
        assert_eq!(ask(g, "MATCH (w:Copy {k: 'd'}) RETURN count(w) AS n"), [[Value::Int(0)]], "{w}: another's");
        run(g, &with_a_copy(), &params("d", &[("h", text("mine"))]));
        assert_eq!(ask(g, joined), [[Value::Int(1)]], "{w}: its own");
    });
}

#[test]
fn a_match_behind_the_writes_that_finds_nothing_leaves_them_written() {
    with_an_index_and_without(|g, w| {
        let none = Value::Null;
        run(g, &without_its_copy(), &params("c", &[]));
        assert_eq!(job(g, "c"), [[Value::Int(1), none.clone(), text("p1"), none.clone(), none.clone()]], "{w}: new");
        run(g, &without_its_copy(), &params("c", &[("g", Value::Int(9)), ("p", text("p9"))]));
        assert_eq!(job(g, "c"), [[Value::Int(9), none.clone(), text("p9"), none.clone(), none]], "{w}: there");
        assert_eq!(counts(g), [3001, 3000, 0, 0], "{w}");
    });
}

#[test]
fn a_delete_takes_what_passes_the_filter_with_its_copy_or_without_one() {
    with_an_index_and_without(|g, w| {
        ask(g, "MATCH (n) DETACH DELETE n");
        ask(
            g,
            "CREATE (:Job {k: 'x', t: 1})-[:HAS]->(:Copy {k: 'x'}), (:Job {k: 'y', t: 1}), \
             (:Job {k: 'z', t: 9})-[:HAS]->(:Copy {k: 'z'}), (:Job {k: 'u', t: 1})",
        );
        let ks = Value::List(["x", "y", "z", "none"].map(text).to_vec().into());
        let p = Params::from([("ks".to_string(), ks), ("t".to_string(), Value::Int(5))]);
        assert_eq!(run(g, DELETE_THE_OLD, &p), [[Value::Int(1)], [Value::Int(1)]], "{w}: a row for each deleted");
        assert_eq!(ask(g, "MATCH (e:Job) RETURN e.k ORDER BY e.k"), [[text("u")], [text("z")]], "{w}: too young, and not named");
        assert_eq!(ask(g, "MATCH (w:Copy) RETURN w.k"), [[text("z")]], "{w}");
        assert_eq!(counts(g), [2, 1, 1, 1], "{w}");
    });
}

/// SIXTEEN THAT MEET. In each round every thread has run its statement before
/// any commits, so all but one of a Job's eight read what another then
/// changed, and are run again.
#[test]
fn sixteen_writers_of_two_jobs_leave_each_with_one_copy_joined_once() {
    const WRITERS: usize = 16;
    const ROUNDS: usize = 6;
    with_an_index_and_without(|g, w| {
        let (conflicts, arrived) = (AtomicUsize::new(0), AtomicUsize::new(0));
        std::thread::scope(|s| {
            for me in 0..WRITERS {
                let (conflicts, arrived) = (&conflicts, &arrived);
                std::thread::Builder::new()
                    .stack_size(8 * 1024 * 1024)
                    .spawn_scoped(s, move || {
                        for round in 0..ROUNDS {
                            let more = [("g", Value::Int(me as i64)), ("v", text(&format!("{me}-{round}")))];
                            let p = params(&format!("r{}", me % 2), &more);
                            send(g, &with_a_copy(), &p, conflicts, || {
                                // All sixteen of this round have run. Not a
                                // barrier: one that failed would leave the
                                // rest waiting for ever.
                                arrived.fetch_add(1, Relaxed);
                                for _ in 0..60_000 {
                                    if arrived.load(Relaxed) >= (round + 1) * WRITERS {
                                        return;
                                    }
                                    std::thread::sleep(std::time::Duration::from_millis(1));
                                }
                                panic!("the other writers of round {round} did not come in a minute");
                            });
                        }
                    })
                    .expect("a thread");
            }
        });
        let conflicts = conflicts.load(Relaxed);
        assert!(conflicts > 0, "{w}: no writer met another, so this says nothing");
        assert_eq!(
            ask(
                g,
                "MATCH (e:Job) WHERE e.k STARTS WITH 'r' OPTIONAL MATCH (e)-[r:HAS]->(w:Copy) \
                 RETURN e.k AS k, count(r) AS n, count(DISTINCT w) AS c ORDER BY k"
            ),
            [[text("r0"), Value::Int(1), Value::Int(1)], [text("r1"), Value::Int(1), Value::Int(1)]],
            "{w}: after {conflicts} conflicts"
        );
        assert_eq!(counts(g), [3002, 3002, 2, 2], "{w}: after {conflicts} conflicts");
        // Each pair was written by one statement: the last to commit.
        for k in ["r0", "r1"] {
            let last = run(g, "MATCH (e:Job {k: $k})-[:HAS]->(w:Copy) RETURN toString(e.g), split(w.v, '-')[0]", &params(k, &[]));
            assert_eq!(last[0][0], last[0][1], "{w}, {k}: a Job of one writer and a Copy of another");
        }
    });
}
