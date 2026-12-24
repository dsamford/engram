//! `nullIf(a, b)` answers alike on every lane (ledger L-2644): the parser
//! writes it as `CASE WHEN a = b THEN null ELSE a END`, so the per-row
//! evaluator and the columns, which judge a CASE element by element or
//! decline to the per-row evaluator, take it as that CASE.
//!
//! Held here over stored values: two equal integers, an integer and its
//! float, two that differ, two equal lists, a list holding a null, and an
//! absent `a`; through a count, a projection, an aggregate and a WITH stage,
//! on the three arms the columnar suite compares, each held to the others
//! and to the estate's own answer.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, QueryResult, RunError, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The members of `:F`.
const N: i64 = 3_000;

fn asked(g: &Graph, src: &str) -> Result<QueryResult, RunError> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, BTreeMap::new())
}

/// The statement asked twice, so that the second asking finds its columns
/// kept: the second asking's rows, or its error.
fn warm(g: &Graph, src: &str) -> String {
    let _ = asked(g, src);
    match asked(g, src) {
        Ok(r) => format!("{:?}", r.rows),
        Err(e) => format!("ERROR {e:?}"),
    }
}

/// Three thousand `:F`, `k` from 1, by `k % 6`: `a` and `b` both `k`; `a`
/// the integer `k` and `b` its float; `a` `k` and `b` `k + 1`; `a` and `b`
/// both `[k]`; `a` `[k]` and `b` `[k + 1]`; and no `a`, with `b` `k`. A
/// stored list holds no null: a list holding one is asked over an UNWIND.
fn estate(staged: bool, columnar: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let load = format!(
        "UNWIND range(1, {N}) AS i CREATE (:F {{k: i, \
         a: CASE i % 6 WHEN 0 THEN i WHEN 1 THEN i WHEN 2 THEN i WHEN 3 THEN [i] WHEN 4 THEN [i] ELSE null END, \
         b: CASE i % 6 WHEN 0 THEN i WHEN 1 THEN toFloat(i) WHEN 2 THEN i + 1 WHEN 3 THEN [i] WHEN 4 THEN [i + 1] \
         ELSE i END}})"
    );
    asked(&g, &load).unwrap_or_else(|e| panic!("{load}: {e:?}"));
    g.set_staged_conjuncts(staged);
    g.set_columnar_scans(columnar);
    g
}

/// The three arms: staged, the predicate whole, and the per-member walk.
fn arms() -> [(&'static str, Graph); 3] {
    [("staged", estate(true, true)), ("whole", estate(false, true)), ("per member", estate(true, false))]
}

/// Whether `nullIf(f.a, f.b)` is null for the member `k`: where `a = b` is
/// true (`k % 6` of 0, 1 and 3) and where `a` is absent (5).
fn null_for(k: i64) -> bool {
    matches!(k % 6, 0 | 1 | 3 | 5)
}

/// EVERY STATEMENT ANSWERS ON EVERY ARM, the same rows, and what it counts
/// and sums is the estate's.
#[test]
fn nullif_answers_alike_on_every_lane() {
    let arms = arms();
    let nulls = (1..=N).filter(|k| null_for(*k)).count() as i64;
    // `a` where it answers and is an integer: `k % 6` of 2.
    let summed: i64 = (1..=N).filter(|k| k % 6 == 2).sum();
    for (form, q, want) in [
        ("count", "MATCH (f:F) WHERE nullIf(f.a, f.b) IS NULL RETURN count(f) AS n".to_string(), Some(format!("[[Int({nulls})]]"))),
        ("count not null", "MATCH (f:F) WHERE nullIf(f.a, f.b) IS NOT NULL RETURN count(f) AS n".to_string(), Some(format!("[[Int({})]]", N - nulls))),
        ("projection", "MATCH (f:F) WHERE f.k <= 12 RETURN f.k AS k, nullIf(f.a, f.b) AS a ORDER BY k".to_string(), None),
        ("aggregate", "MATCH (f:F) WHERE f.k % 6 = 2 RETURN sum(nullIf(f.a, f.b)) AS s".to_string(), Some(format!("[[Int({summed})]]"))),
        ("stage", "MATCH (f:F) WITH f, nullIf(f.k % 2, 0) AS odd WHERE odd IS NOT NULL RETURN count(*) AS n".to_string(), Some(format!("[[Int({})]]", N / 2))),
    ] {
        let answers: Vec<String> = arms.iter().map(|(_, g)| warm(g, &q)).collect();
        assert!(!answers[2].starts_with("ERROR"), "{form}: the per-member walk raised: {}", answers[2]);
        assert_eq!(answers[0], answers[2], "{form}: staged against the per-member walk");
        assert_eq!(answers[1], answers[2], "{form}: the predicate whole against the per-member walk");
        if let Some(want) = want {
            assert_eq!(answers[2], want, "{form}: the estate's own answer");
        }
    }
}

/// OVER AN UNWIND, the values a stored property cannot hold: a null on
/// either side, a list holding a null, and NaN.
#[test]
fn over_an_unwind_a_null_a_null_member_and_nan_answer_the_first() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let q = "UNWIND [[null, 5], [5, null], [[1, null], [1, null]], [5, 5]] AS p RETURN nullIf(p[0], p[1]) AS a";
    let rows = asked(&g, q).unwrap_or_else(|e| panic!("`{q}`: {e:?}")).rows;
    let want = vec![
        vec![Value::Null],
        vec![Value::Int(5)],
        vec![Value::List(vec![Value::Int(1), Value::Null].into())],
        vec![Value::Null],
    ];
    assert_eq!(rows, want, "`{q}`");
    let nan = asked(&g, "UNWIND [-1] AS x RETURN nullIf(sqrt(x), sqrt(x)) AS a").expect("answers");
    assert!(
        matches!(nan.rows.first().and_then(|r| r.first()), Some(Value::Float(f)) if f.is_nan()),
        "NaN equals nothing, itself included: {:?}",
        nan.rows
    );
}
