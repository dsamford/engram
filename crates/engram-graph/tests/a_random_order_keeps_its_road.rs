#![allow(clippy::disallowed_methods)]
//! A statement that calls `rand()` or `randomUUID()` where every row is asked
//! once keeps the road it had (ledger L-2760): `ORDER BY rand() LIMIT n`, the
//! form people sample with, an id made for each row, a SET and a CREATE.
//!
//! A road is told by the counters that name it, and a statement is held to its
//! TWIN: the same statement with a plain value in the place of the call. This
//! file needs nothing the change to draws added: its road tests pass before it
//! and after it.
//!
//! `a_random_order_can_put_every_row_first` counts 2,000 draws of 20 rows for
//! each of 5 statements. A right engine leaves a row never first with a chance
//! under 3 in 10^43, and passes the upper bound (Hoeffding, `4 * sqrt(n)` over
//! the mean) with one under 2 in 10^12, all rows and statements together.

use std::collections::{BTreeMap, BTreeSet};

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const PROJECTION: &str = "interp.recogniser claimed: a columnar projection";
const STAGE: &str = "interp.columnar stage kept its walk's locals from row to row";
const CLAIMED: &str = "interp.recogniser claimed";

type Counts = BTreeMap<String, u64>;

fn ddl(g: &Graph, src: &str) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"));
}

fn run(g: &Graph, src: &str) -> (Vec<Vec<Value>>, Counts) {
    let s = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (rows, t) = engram_observe::with_trace(|| {
        run_query(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
    });
    (rows, t.counters().iter().map(|(k, n)| (k.to_string(), *n)).collect())
}

fn count(c: &Counts, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

/// The counters that say which lane took a statement, or how its start was
/// found where none did.
fn road(c: &Counts) -> Counts {
    c.iter()
        .filter(|(k, n)| **n > 0 && (k.starts_with(CLAIMED) || k.starts_with("interp.seed") || k.as_str() == STAGE))
        .map(|(k, n)| (k.clone(), *n))
        .collect()
}

fn graph(n: i64) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ddl(&g, "CREATE (:Hub {h: 1})-[:U]->(:Z {z: 1})");
    ddl(&g, &format!("MATCH (h:Hub) UNWIND range(0, {}) AS i CREATE (:A {{i: i, m: i % 7}})-[:T]->(h)", n - 1));
    g
}

/// Run twice, so that the columns a first run reads are held for the second,
/// and give the second's road.
fn road_of(g: &Graph, src: &str) -> (Vec<Vec<Value>>, Counts) {
    let _ = run(g, src);
    let (rows, c) = run(g, src);
    (rows, road(&c))
}

#[test]
fn a_random_order_with_a_limit_is_read_from_the_columns() {
    let g = graph(2_000);
    for (src, twin, lane) in [
        (
            "MATCH (c:A) RETURN c.i AS i ORDER BY rand() LIMIT 10",
            "MATCH (c:A) RETURN c.i AS i ORDER BY c.m LIMIT 10",
            PROJECTION,
        ),
        (
            "MATCH (c:A) WHERE c.i >= 100 RETURN c.i AS i ORDER BY rand() LIMIT 10",
            "MATCH (c:A) WHERE c.i >= 100 RETURN c.i AS i ORDER BY c.m LIMIT 10",
            PROJECTION,
        ),
        (
            "MATCH (c:A) WITH c ORDER BY rand() LIMIT 10 RETURN c.i AS i",
            "MATCH (c:A) WITH c ORDER BY c.m LIMIT 10 RETURN c.i AS i",
            STAGE,
        ),
    ] {
        let (rows, took) = road_of(&g, src);
        let (_, twins) = road_of(&g, twin);
        assert_eq!(count(&twins, lane), 1, "the premise: `{twin}` takes the lane: {twins:?}");
        assert_eq!(took, twins, "`{src}` left its road");
        let distinct: BTreeSet<String> = rows.iter().map(|r| format!("{r:?}")).collect();
        assert_eq!(distinct.len(), 10, "`{src}`: ten rows, none twice: {rows:?}");
    }
}

/// A draw named by a WITH and sorted by is the draw it hands on.
#[test]
fn a_named_random_order_stays_in_the_columnar_stage() {
    let g = graph(2_000);
    for (src, desc) in [
        ("MATCH (c:A) WITH c, rand() AS r ORDER BY r LIMIT 10 RETURN c.i AS i, r", false),
        ("MATCH (c:A) WITH c, rand() AS r ORDER BY r DESC LIMIT 10 RETURN c.i AS i, r", true),
        ("MATCH (c:A) WHERE c.i >= 100 WITH c, rand() AS r ORDER BY r LIMIT 10 RETURN c.i AS i, r", false),
        ("MATCH (c:A) WITH c, rand() AS r ORDER BY r + 1 LIMIT 10 RETURN c.i AS i, r", false),
    ] {
        for _ in 0..20 {
            let (rows, took) = road_of(&g, src);
            assert_eq!(count(&took, STAGE), 1, "`{src}` left its road: {took:?}");
            let mut sorted: Vec<f64> = rows
                .iter()
                .map(|r| match r[1] {
                    Value::Float(f) => f,
                    ref other => panic!("`{src}`: {other:?}"),
                })
                .collect();
            if desc {
                sorted.reverse();
            }
            assert_eq!(sorted.len(), 10, "`{src}`");
            assert!(sorted.is_sorted(), "`{src}`: sorted by one draw and gave out another: {sorted:?}");
        }
    }
    let src = "MATCH (c:A) WITH c, rand() AS r ORDER BY r LIMIT 10 RETURN c.i AS i";
    let (rows, took) = road_of(&g, src);
    assert_eq!((rows.len(), count(&took, STAGE)), (10, 1), "`{src}` left its road: {took:?}");
}

/// Over a hop no lane ranks by a draw, then or now: it streams.
#[test]
fn a_random_order_over_a_hop_streams_as_it_did() {
    let g = graph(2_000);
    let src = "MATCH (a:A)-[:T]->(h:Hub) RETURN a.i AS i ORDER BY rand() LIMIT 10";
    let (rows, took) = road_of(&g, src);
    assert_eq!(rows.len(), 10, "`{src}`");
    assert!(!took.keys().any(|k| k.starts_with(CLAIMED)), "`{src}`: {took:?}");
}

/// A value made for each row: as many as there are rows, and the twin's road.
#[test]
fn a_value_drawn_for_each_row_keeps_the_lane() {
    let g = graph(2_000);
    for (src, twin) in [
        ("MATCH (a:A) RETURN a.i AS i, randomUUID() AS id", "MATCH (a:A) RETURN a.i AS i, 'x' AS id"),
        (
            "MATCH (a:A)-[:T]->(h:Hub) RETURN a.i AS i, randomUUID() AS id",
            "MATCH (a:A)-[:T]->(h:Hub) RETURN a.i AS i, 'x' AS id",
        ),
        (
            "MATCH (a:A)-[:T]->(h:Hub)-[:U]->(z:Z) RETURN a.i AS i, rand() AS id",
            "MATCH (a:A)-[:T]->(h:Hub)-[:U]->(z:Z) RETURN a.i AS i, 0.5 AS id",
        ),
    ] {
        let (rows, took) = road_of(&g, src);
        let (_, twins) = road_of(&g, twin);
        assert!(twins.keys().any(|k| k.starts_with(CLAIMED)), "the premise: a lane takes `{twin}`: {twins:?}");
        assert_eq!(took, twins, "`{src}` left its road");
        let ids: BTreeSet<String> = rows.iter().map(|r| format!("{:?}", r[1])).collect();
        assert_eq!((rows.len(), ids.len()), (2_000, 2_000), "`{src}`: a value for each row");
    }
}

/// A SET and a CREATE draw for each row, over the start their twin finds.
#[test]
fn a_written_draw_keeps_its_road() {
    for (src, twin, made) in [
        (
            "MATCH (a:A)-[:T]->(h:Hub) SET a.u = randomUUID()",
            "MATCH (a:A)-[:T]->(h:Hub) SET a.u = 'x'",
            "MATCH (a:A) RETURN count(DISTINCT a.u) AS n",
        ),
        (
            "MATCH (a:A)-[:T]->(h:Hub) CREATE (:Made {u: randomUUID()})",
            "MATCH (a:A)-[:T]->(h:Hub) CREATE (:Made {u: 'x'})",
            "MATCH (a:Made) RETURN count(DISTINCT a.u) AS n",
        ),
    ] {
        // a graph each: a statement that writes leaves the next another graph
        let (g, other) = (graph(2_000), graph(2_000));
        let (_, took) = run(&g, src);
        let (_, twins) = run(&other, twin);
        assert_eq!(road(&took), road(&twins), "`{src}` left its road");
        assert_eq!(run(&g, made).0, [[Value::Int(2_000)]], "`{src}`: a value for each row");
    }
}

#[test]
fn a_random_order_can_put_every_row_first() {
    const ROWS: i64 = 20;
    const RUNS: i64 = 2_000;
    let g = graph(ROWS);
    for src in [
        "MATCH (c:A) RETURN c.i AS i ORDER BY rand() LIMIT 1",
        "MATCH (c:A) WITH c ORDER BY rand() LIMIT 1 RETURN c.i AS i",
        "MATCH (c:A) WITH c, rand() AS r ORDER BY r LIMIT 1 RETURN c.i AS i",
        "MATCH (a:A)-[:T]->(h:Hub) RETURN a.i AS i ORDER BY rand() LIMIT 1",
        "MATCH (a:A)-[:T]->(h:Hub) WITH a.i AS i, count(*) AS n ORDER BY rand() LIMIT 1 RETURN i",
    ] {
        let stmt = parse_statement(src).expect("parses");
        let mut first = vec![0i64; ROWS as usize];
        for _ in 0..RUNS {
            match run_query(&g, &stmt, BTreeMap::new()).expect("runs").rows.as_slice() {
                [row] => match row.as_slice() {
                    [Value::Int(i)] => first[*i as usize] += 1,
                    other => panic!("`{src}`: {other:?}"),
                },
                other => panic!("`{src}`: {other:?}"),
            }
        }
        let most = RUNS as f64 / ROWS as f64 + 4.0 * (RUNS as f64).sqrt();
        for (i, n) in first.iter().enumerate() {
            assert!(*n > 0, "`{src}`: row {i} was never first in {RUNS} runs: {first:?}");
            assert!((*n as f64) < most, "`{src}`: row {i} was first {n} times in {RUNS} runs: {first:?}");
        }
    }
}
