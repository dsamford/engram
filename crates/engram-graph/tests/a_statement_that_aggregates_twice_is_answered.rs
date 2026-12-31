//! A statement that aggregates over the rows of an aggregation is answered
//! (ledger L-2244).
//!
//! `MATCH (c:L) WITH c.k AS k, count(*) AS n RETURN count(*) AS keys, max(n)
//! AS most` asks how many keys a label holds and how many nodes the fullest
//! key has. It was refused: "aggregate `count()` is not valid in a scalar
//! context". The columnar aggregate lane takes a MATCH, a WITH that groups
//! and a RETURN over the WITH's columns; it asked only that the RETURN read
//! nothing else, so a RETURN that aggregates again passed, and was evaluated
//! once a group as a scalar. Found on a loaded server by asking it that question of
//! its own data.
//!
//! A lane still takes no second aggregation. It is offered the first by itself, and
//! the second runs on the rows it leaves, as any aggregation over rows (ledger
//! L-2777).
//!
//! Held here: the statement answers, on the lane over one label and on the
//! lane over a hop; it answers what the same statement answers with a clause
//! between the two that the columnar lanes do not take, and with the lanes off;
//! and a RETURN that only projects the first aggregation's columns is still the
//! columnar lane's, whole.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, RunError, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const COLUMNAR: &str = "interp.columnar aggregate scans";
const APART: &str = "interp.the first aggregate of several was answered apart from what follows it";

type Rows = Vec<Vec<Value>>;
type Counters = BTreeMap<String, u64>;

fn try_run(g: &Graph, src: &str) -> (Result<Rows, RunError>, Counters) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()));
    (r.map(|r| r.rows), c)
}

fn run(g: &Graph, src: &str) -> Rows {
    try_run(g, src).0.unwrap_or_else(|e| panic!("run {src}: {e:?}"))
}

/// A hundred `C`s: ten of each `r`, and `b` a third of the way round; each
/// `C` with `r` under 4 reaches three `D`s.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(0, 99) AS i CREATE (:C {o: 'org', r: i % 10, b: i % 3, v: i})");
    run(&g, "UNWIND range(0, 2) AS j CREATE (:D {j: j})");
    run(&g, "MATCH (c:C), (d:D) WHERE c.r < 4 CREATE (c)-[:BLOOMS_IN]->(d)");
    g
}

fn ints(v: &[i64]) -> Rows {
    vec![v.iter().map(|i| Value::Int(*i)).collect()]
}

/// The statement, in the forms that were refused.
#[test]
fn an_aggregation_over_an_aggregations_rows_is_answered() {
    let g = estate();
    for (src, want) in [
        ("MATCH (c:C) WITH c.r AS r, count(*) AS n RETURN count(*) AS keys, sum(n) AS nodes, max(n) AS most", vec![10, 100, 10]),
        ("MATCH (c:C) WITH c.o AS o, c.r AS r, c.b AS b, count(*) AS n RETURN count(*) AS keys, sum(n) AS nodes, max(n) AS most", vec![30, 100, 4]),
        ("MATCH (c:C) WITH c.r AS r, count(*) AS n RETURN max(n) AS most", vec![10]),
        ("MATCH (c:C) WITH c.r AS r, collect(c.v) AS vs RETURN count(*) AS keys", vec![10]),
        ("MATCH (c:C) WITH c.r AS r, count(c) AS n RETURN count(n) AS keys, min(n) AS least", vec![10, 10]),
        // Over a hop.
        ("MATCH (c:C)-[:BLOOMS_IN]->(d:D) WITH c.r AS r, count(d) AS n RETURN count(*) AS keys, sum(n) AS reached", vec![4, 120]),
        ("MATCH (c:C)-[:BLOOMS_IN]->(d:D) WITH c, count(d) AS n RETURN count(*) AS starts, max(n) AS most", vec![40, 3]),
    ] {
        let (got, c) = try_run(&g, src);
        let got = got.unwrap_or_else(|e| panic!("{src} was refused: {e:?}"));
        assert_eq!(got, ints(&want), "{src}");
        // And what the general path answers: a clause between the two that
        // no columnar lane takes.
        let general = src.replace(" RETURN ", " WITH * WHERE true RETURN ");
        let (over_star, general_counts) = try_run(&g, &general);
        assert_eq!(over_star.unwrap_or_else(|e| panic!("run {general}: {e:?}")), got, "{general}");
        assert_eq!(general_counts.get(APART), None, "the premise: {general} was taken apart: {general_counts:#?}");
        g.set_columnar_scans(false);
        assert_eq!(run(&g, src), got, "with the lanes off: {src}");
        g.set_columnar_scans(true);
        // The lane had the first aggregation alone; none where the first passes its
        // nodes on, which a lane would read whole.
        let apart = u64::from(!src.contains(" WITH c, "));
        assert_eq!(c.get(APART).copied().unwrap_or(0), apart, "{src}: the columnar lane kept a second aggregation: {c:#?}");
    }
}

/// An aggregate in the final ORDER BY is a second grouping as well, and a
/// final projection of the first aggregation's columns is the columnar
/// lane's still.
#[test]
fn a_projection_of_the_first_aggregations_columns_is_the_columnar_lanes_still() {
    let g = estate();
    let (got, c) = try_run(&g, "MATCH (c:C) WITH c.r AS r, count(*) AS n RETURN r, n * 2 AS twice ORDER BY r LIMIT 2");
    assert_eq!(got.expect("answered"), [vec![Value::Int(0), Value::Int(20)], vec![Value::Int(1), Value::Int(20)]]);
    assert_eq!(c.get(COLUMNAR).copied().unwrap_or(0), 1, "{c:#?}");
    assert_eq!(c.get(APART), None, "one aggregation was taken for two: {c:#?}");
    let (got, _) = try_run(&g, "MATCH (c:C) WITH c.b AS b, count(*) AS n RETURN b ORDER BY max(n) DESC, b");
    match got {
        // One group a key, so its own count is its maximum: 34, then 33, 33.
        Ok(rows) => assert_eq!(rows, [vec![Value::Int(0)], vec![Value::Int(1)], vec![Value::Int(2)]]),
        // Or refused by name where the general path does not order by an
        // aggregate it did not project: never the scalar-context refusal.
        Err(e) => assert!(!format!("{e:?}").contains("AggregateInScalarContext"), "{e:?}"),
    }
}
