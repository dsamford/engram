#![allow(clippy::disallowed_methods)]
//! `rand()` and `randomUUID()` are drawn where they are written, once for each
//! row that asks (ledger L-2760).
//!
//! A condition such as `rand() < 0.5` names no variable. Every place that asks
//! "does this read anything the row binds" heard no, and took it for a
//! constant: it was judged once ahead of a scan (every member or none), drawn
//! by a filter and by the WHERE again (a quarter in place of a half), or its
//! answer kept for the next row.
//!
//! THE BOUNDS. A count here is a sum of `n` independent draws, held to its
//! mean by `4 * sqrt(n)`. By Hoeffding's inequality a right engine falls
//! outside with a chance below `2 * exp(-32)`, 3 in 10^14, for a count. The
//! file makes under 1,000 such counts: under 3 in 10^11 for a whole run. The
//! exact assertions (a page of three rows is three rows) have none.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, ScopedExec, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

#[path = "support/morsel_exec.rs"]
mod morsel_exec;

use morsel_exec::TestExec;

/// Members of `:L`.
const N: i64 = 10_000;
/// Members of `:A`, each joined to the one `:Hub`.
const A: i64 = 4_000;
/// A fault that shows on half the runs of a statement is missed by this many
/// with a chance of one in a thousand.
const RUNS: usize = 10;

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn ints(g: &Graph, src: &str) -> Vec<Vec<i64>> {
    rows(g, src)
        .into_iter()
        .map(|r| {
            r.into_iter()
                .map(|v| match v {
                    Value::Int(n) => n,
                    other => panic!("`{src}`: {other:?}"),
                })
                .collect()
        })
        .collect()
}

fn one(g: &Graph, src: &str) -> i64 {
    match ints(g, src).as_slice() {
        [row] if row.len() == 1 => row[0],
        other => panic!("`{src}`: {other:?}"),
    }
}

/// `got` is a sum of `n` draws whose mean is `mean`: see THE BOUNDS.
fn near(src: &str, got: i64, mean: f64, n: i64) {
    let slack = 4.0 * (n as f64).sqrt();
    assert!((got as f64 - mean).abs() <= slack, "`{src}`: {got}, not within {slack:.0} of {mean}");
}

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(
        &g,
        &format!(
            "UNWIND range(0, {}) AS i CREATE (c:L {{i: i, m: i % 5, s: toString(i % 10) + 'x'}}) \
             SET c.p = CASE WHEN i % 5 = 0 THEN null ELSE i END",
            N - 1
        ),
    );
    rows(&g, "CREATE (:Hub {h: 1})-[:U]->(:Z {z: 1})");
    rows(&g, &format!("MATCH (h:Hub) UNWIND range(1, {A}) AS i CREATE (:A {{i: i}})-[:T]->(h)"));
    rows(&g, "UNWIND range(1, 3) AS i CREATE (:B {i: i})");
    g
}

/// Each statement on one thread, then on the workers.
fn both(g: &Graph, mut check: impl FnMut(&Graph)) {
    check(g);
    g.set_exec(Some(Arc::new(TestExec(4)) as Arc<dyn ScopedExec>));
    g.set_parallel_min_rows(2);
    check(g);
    g.set_exec(None);
}

fn held(g: &Graph, cases: &[(&str, f64, i64)]) {
    both(g, |g| {
        for (src, mean, n) in cases {
            for _ in 0..RUNS {
                near(src, one(g, src), *mean, *n);
            }
        }
    });
}

#[test]
fn a_condition_after_a_with_is_drawn_for_each_row() {
    held(
        &graph(),
        &[
            ("MATCH (c:L) WITH c WHERE rand() < 0.5 RETURN count(c) AS n", 5_000.0, N),
            ("MATCH (c:L) WHERE c.p IS NOT NULL WITH c WHERE rand() < 0.5 RETURN count(c) AS n", 4_000.0, 8_000),
            (
                "MATCH (c:L) WHERE c.p IS NOT NULL WITH c.p AS x WHERE rand() < 0.5 WITH DISTINCT x RETURN count(x) AS n",
                4_000.0,
                8_000,
            ),
            ("MATCH (c:L) WITH c WHERE randomUUID() < '8' RETURN count(c) AS n", 5_000.0, N),
            ("MATCH (c:L) WITH c WHERE CASE WHEN rand() < 0.5 THEN true ELSE false END RETURN count(c) AS n", 5_000.0, N),
            ("MATCH (c:L) WITH c WHERE any(x IN [1] WHERE rand() < 0.5) RETURN count(c) AS n", 5_000.0, N),
            ("MATCH (c:L) WITH c WHERE none(x IN [1] WHERE rand() < 0.5) RETURN count(c) AS n", 5_000.0, N),
        ],
    );
}

#[test]
fn a_condition_in_a_match_is_drawn_for_each_match() {
    held(
        &graph(),
        &[
            ("MATCH (c:L) WHERE rand() < 0.5 RETURN count(c) AS n", 5_000.0, N),
            ("MATCH (c:L) WHERE c.p IS NOT NULL AND rand() < 0.5 RETURN count(c) AS n", 4_000.0, 8_000),
            // for an `a`, not for a pair
            ("MATCH (a:A) WHERE rand() < 0.5 MATCH (b:B) RETURN count(DISTINCT a) AS n", 2_000.0, A),
            ("MATCH (a:A) OPTIONAL MATCH (a)-[:T]->(h) WHERE rand() < 0.5 WITH a, count(h) AS k RETURN sum(k) AS n", 2_000.0, A),
        ],
    );
}

#[test]
fn a_quantifier_over_a_hop_is_drawn_once_an_edge() {
    held(&graph(), &[("MATCH (a:A)-[r:T*1..1]->(h) WHERE all(e IN r WHERE rand() < 0.5) RETURN count(a) AS n", 2_000.0, A)]);
}

#[test]
fn a_list_and_a_fold_draw_for_each_element() {
    held(
        &graph(),
        &[
            ("UNWIND range(1, 4000) AS i WITH size([x IN [1] WHERE rand() < 0.5]) AS s RETURN sum(s) AS n", 2_000.0, 4_000),
            ("WITH size([x IN range(1, 4000) WHERE rand() < 0.5]) AS n RETURN n", 2_000.0, 4_000),
            ("WITH reduce(s = 0, x IN range(1, 4000) | s + toInteger(rand() * 2)) AS n RETURN n", 2_000.0, 4_000),
        ],
    );
}

/// A value to seek by is drawn for each candidate, as the WHERE draws it: with
/// no index on the key, and with one.
#[test]
fn a_drawn_value_is_no_value_to_seek_by() {
    let g = graph();
    let cases = [
        ("MATCH (c:L) WHERE c.m = toInteger(rand() * 5) RETURN count(c) AS n", 2_000.0, N),
        ("MATCH (c:L) WHERE c.m IN [toInteger(rand() * 5)] RETURN count(c) AS n", 2_000.0, N),
        ("MATCH (c:L) WHERE c.i >= toInteger(rand() * 10000) RETURN count(c) AS n", 5_000.5, N),
        ("MATCH (c:L) WHERE c.s STARTS WITH toString(toInteger(rand() * 10)) RETURN count(c) AS n", 1_000.0, N),
        ("MATCH (c:L {m: toInteger(rand() * 5)}) RETURN count(c) AS n", 2_000.0, N),
        ("MATCH (:L {m: toInteger(rand() * 5)}) RETURN count(*) AS n", 2_000.0, N),
    ];
    held(&g, &cases);
    for key in ["m", "i", "s"] {
        rows(&g, &format!("CREATE INDEX FOR (c:L) ON (c.{key})"));
    }
    held(&g, &cases);
}

/// A subquery that draws answers for its own row, not for the next one that
/// reaches the same node.
#[test]
fn a_subquerys_draw_is_not_kept_for_another_row() {
    held(
        &graph(),
        &[
            (
                "MATCH (a:A) WHERE EXISTS { (a)-[:T]->(h:Hub)-[:U]->(z) WHERE rand() < 0.5 } RETURN count(a) AS n",
                2_000.0,
                A,
            ),
            (
                "MATCH (h:Hub) UNWIND range(1, 4000) AS i \
                 WITH i, size([(h)-[:U]->(z) WHERE rand() < 0.5 | z]) AS s RETURN sum(s) AS n",
                2_000.0,
                4_000,
            ),
        ],
    );
}

/// A group is output under the key it was grouped by.
#[test]
fn a_drawn_grouping_key_is_the_one_its_rows_were_grouped_by() {
    let g = graph();
    both(&g, |g| {
        for src in [
            "MATCH (c:L) RETURN toInteger(rand() * 3) AS k, count(*) AS n ORDER BY k",
            "MATCH (c:L) RETURN toInteger(rand() * 3) AS k, count(*) AS n ORDER BY toInteger(rand() * 3)",
            "MATCH (c:L) WITH toInteger(rand() * 3) AS k, count(*) AS n RETURN k, n ORDER BY k",
            // the road of a statement that writes
            "MATCH (c:L) WITH toInteger(rand() * 3) AS k, count(*) AS n MERGE (o:Out {k: k}) RETURN k, n ORDER BY k",
        ] {
            for _ in 0..RUNS {
                let got = ints(g, src);
                let keys: Vec<i64> = got.iter().map(|r| r[0]).collect();
                assert_eq!(keys, [0, 1, 2], "`{src}`: the groups' keys");
                assert_eq!(got.iter().map(|r| r[1]).sum::<i64>(), N, "`{src}`: every row in one group");
                for r in &got {
                    near(src, r[1], N as f64 / 3.0, N);
                }
            }
        }
    });
    assert_eq!(one(&g, "MATCH (o:Out) RETURN count(o) AS n"), 3);
}

/// SKIP and LIMIT are one number for the clause.
#[test]
fn a_drawn_skip_and_limit_are_one_number() {
    let g = graph();
    both(&g, |g| {
        for _ in 0..40 {
            let src = "MATCH (c:L) RETURN c.i AS i ORDER BY i SKIP toInteger(rand() * 50) LIMIT 3";
            let got: Vec<i64> = ints(g, src).into_iter().map(|r| r[0]).collect();
            assert_eq!(got.len(), 3, "`{src}`: {got:?}");
            assert!((0..50).contains(&got[0]) && got[1] == got[0] + 1 && got[2] == got[0] + 2, "`{src}`: {got:?}");
            let src = "MATCH (c:L) WITH c ORDER BY c.i SKIP toInteger(rand() * 50) LIMIT 100 RETURN count(c) AS n";
            assert_eq!(one(g, src), 100, "`{src}`");
        }
    });
}

/// A name given to a draw is that draw wherever it is read.
#[test]
fn a_named_draw_is_drawn_once() {
    let g = graph();
    both(&g, |g| {
        for _ in 0..RUNS {
            let src = "MATCH (c:L) WITH c, rand() AS r WHERE r < 0.5 WITH r AS q RETURN count(q) AS n, sum(CASE WHEN q < 0.5 THEN 1 ELSE 0 END) AS low";
            let got = ints(g, src);
            near(src, got[0][0], 5_000.0, N);
            assert_eq!(got[0][0], got[0][1], "`{src}`: a row kept by one draw and read by another");
            let src = "MATCH (c:L) WITH c, rand() AS r WITH c, r, r AS q RETURN sum(CASE WHEN r = q THEN 1 ELSE 0 END) AS n";
            assert_eq!(one(g, src), N, "`{src}`");
            // 122 drawn bits an id: two alike among these are no chance's work
            let src = "MATCH (c:L) WITH randomUUID() AS u RETURN count(DISTINCT u) AS n";
            assert_eq!(one(g, src), N, "`{src}`");
        }
    });
}

/// A MERGE looks for the value it creates: one draw a row for both.
#[test]
fn a_merge_creates_the_value_it_looked_for() {
    let g = graph();
    rows(&g, "CREATE (:X {x: 1}), (:Y {y: 1})");
    rows(&g, "CREATE INDEX FOR (n:Sought) ON (n.k)");
    // the statement, what it merged, and how many different ones there can be
    for (src, merged, most) in [
        (
            "UNWIND range(1, 500) AS i MERGE (n:One {k: toInteger(rand() * 5)})",
            "MATCH (n:One) RETURN n.k AS k, count(*) AS n",
            5,
        ),
        (
            "UNWIND range(1, 500) AS i MERGE (n:Sought {k: toInteger(rand() * 5)})",
            "MATCH (n:Sought) RETURN n.k AS k, count(*) AS n",
            5,
        ),
        (
            "UNWIND range(1, 500) AS i MERGE (n:Two {a: toInteger(rand() * 2), b: toInteger(rand() * 3), c: 1})",
            "MATCH (n:Two) RETURN n.a AS a, n.b AS b, count(*) AS n",
            6,
        ),
        // past the size where a map of several keys is sought by an index
        (
            "UNWIND range(1, 3000) AS i MERGE (n:Wide {c: 1, k: toInteger(rand() * 900)})",
            "MATCH (n:Wide) RETURN n.k AS k, count(*) AS n",
            900,
        ),
        (
            "MATCH (x:X), (y:Y) UNWIND range(1, 300) AS i MERGE (x)-[r:R {w: toInteger(rand() * 5)}]->(y)",
            "MATCH (:X)-[r:R]->(:Y) RETURN r.w AS w, count(*) AS n",
            5,
        ),
        (
            "MATCH (x:X) UNWIND range(1, 300) AS i \
             MERGE (x)-[r:P {w: toInteger(rand() * 2)}]->(e:End {k: toInteger(rand() * 2)})",
            "MATCH (:X)-[r:P]->(e:End) RETURN r.w AS w, e.k AS k, count(*) AS n",
            4,
        ),
        (
            "FOREACH (i IN range(1, 500) | MERGE (n:Each {k: toInteger(rand() * 5)}))",
            "MATCH (n:Each) RETURN n.k AS k, count(*) AS n",
            5,
        ),
    ] {
        rows(&g, src);
        let got = ints(&g, merged);
        assert!(!got.is_empty() && got.len() <= most, "`{src}`: {} different, of {most}", got.len());
        for r in &got {
            assert_eq!(r[r.len() - 1], 1, "`{src}`: merged twice: {r:?}");
        }
    }
    // What the draw was bound under leaves with the clause.
    let src = "MERGE (n:Last {k: rand()}) WITH * RETURN *";
    let answer = run_stmt(&g, &parse_any(src).expect("parses"), BTreeMap::new()).expect("runs");
    assert_eq!(answer.columns, ["n"], "`{src}`");
}

/// A node or a relationship named only so that its map can draw is no column:
/// each statement answers under the columns, or with the refusal, of its twin
/// whose map holds a plain value.
#[test]
fn a_hidden_name_passes_no_star() {
    let g = graph();
    rows(&g, "MATCH (x:Hub) UNWIND range(1, 5) AS i CREATE (x)-[:V {k: 0}]->(:W {k: 0})");
    let answer = |src: &str| {
        run_stmt(&g, &parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")), BTreeMap::new())
            .map(|r| {
                // in no order: a plain value may be sought where a draw is not
                let mut all: Vec<String> = r.rows.iter().map(|row| format!("{row:?}")).collect();
                all.sort_unstable();
                (r.columns, all)
            })
            .map_err(|e| e.to_string())
    };
    both(&g, |_| {
        for shape in [
            "MATCH (:L {m: @}) RETURN *",
            "MATCH (:L {m: @}) WITH * RETURN *",
            "MATCH (:L {m: @}) RETURN *, count(*) AS n",
            "MATCH (:L {m: @}) WITH *, 1 AS one RETURN *",
            "MATCH (b:B), (:L {m: @}) RETURN *",
            "MATCH (b:B) MATCH (:L {m: @}) WITH * MATCH (z:Z) RETURN *",
            "MATCH (b:B) MATCH (:L {m: @}) RETURN *, count(*) AS n",
            "MATCH (b:B) MATCH (:L {m: @}) WITH DISTINCT * RETURN *",
            "MATCH ()-[:V {k: @}]->() RETURN *",
            "MATCH (h:Hub)-[:V {k: @}]->(:W {k: @}) RETURN *",
            "MATCH (h:Hub)-[:V {k: @}]->() WITH * RETURN *, count(*) AS n",
            // two paths of one MATCH: the names passed on after it are listed
            "MATCH (h:Hub)-[:V {k: @}]->(), (h)-[:V]->() RETURN *",
            "MATCH (:L {m: @}) RETURN nosuch",
            "MATCH (:L {m: @}) WHERE nosuch = 1 RETURN *",
        ] {
            // always 0, by a draw and as written
            let (drawn, plain) = (answer(&shape.replace('@', "toInteger(rand())")), answer(&shape.replace('@', "0")));
            assert_eq!(drawn, plain, "`{shape}`");
        }
    });
    // EXPLAIN describes the statement as it is written.
    let stmt = parse_any("MATCH (:L {m: toInteger(rand() * 5)})-[:T {k: rand()}]->() RETURN *");
    let plan = engram_graph::explain::describe(&g, &stmt.expect("parses"), &BTreeMap::new());
    let shown = format!("{:?}", plan.unwrap_or_else(|e| panic!("describe: {e}")));
    assert!(!shown.contains("\\0") && !shown.contains("drawn"), "EXPLAIN shows a hidden name: {shown}");
}

/// A subquery run under a row that holds a hidden name gives its own pattern
/// another.
#[test]
fn a_hidden_name_is_not_taken_twice() {
    let g = graph();
    rows(&g, "UNWIND range(1, 3) AS i CREATE (:Outer {k: 0}), (:Inner {k: 0})");
    for src in [
        "MATCH (:Outer {k: toInteger(rand())}) \
         WHERE EXISTS { MATCH (:Inner {k: toInteger(rand())}) RETURN 1 AS one } RETURN count(*) AS n",
        "MATCH (:Outer {k: toInteger(rand())}) \
         WHERE COUNT { MATCH (:Inner {k: toInteger(rand())}) RETURN 1 AS one } = 3 RETURN count(*) AS n",
    ] {
        assert_eq!(one(&g, src), 3, "`{src}`");
    }
}

/// Threads draw apart. Each began from one seed, so workers side by side, and
/// a statement on new threads and the one before it, drew the same numbers.
#[test]
fn two_threads_do_not_draw_the_same_numbers() {
    let draws = || {
        std::thread::spawn(|| {
            let g = Graph::new(Store::new(), Realm(1), Namespace(1));
            format!("{:?}", rows(&g, "UNWIND range(1, 4) AS i RETURN rand() AS r"))
        })
        .join()
        .expect("the thread ran")
    };
    let seen: std::collections::BTreeSet<String> = (0..8).map(|_| draws()).collect();
    assert_eq!(seen.len(), 8, "threads drew alike: {seen:?}");
}
