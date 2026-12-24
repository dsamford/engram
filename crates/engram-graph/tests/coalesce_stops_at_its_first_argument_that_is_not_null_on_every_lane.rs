//! `coalesce` answers its first argument that is not null, and a later
//! argument that would raise is never met, on every lane (ledger L-2642).
//!
//! `UNWIND [5, 'x'] AS v RETURN coalesce(size(toStringOrNull(v)), size(v))`
//! raised "size(): takes a string or list, got integer" where the reference
//! implementation answers 1 and 1: every argument was evaluated before the
//! first non-null was picked. The per-row evaluator now stops there. A
//! label's members are not always judged a row at a time: their columns are
//! judged in stages, or the predicate whole, and a column evaluates every
//! argument of the call and declines where one raises, so the per-member
//! walk answers. Held here over stored values of every kind, in a count, a
//! projection, an aggregate, an ORDER BY and a WITH stage, on the three arms
//! the columnar suite compares, each held to the others and to the estate's
//! own answer; and the finding's statement over an UNWIND. A `coalesce`
//! whose earlier arguments are all null still reaches, and raises, the
//! later one, on every arm.

use std::collections::BTreeMap;

use engram_cypher::parse_statement;
use engram_graph::{Graph, QueryResult, RunError, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The members of `:C`.
const N: i64 = 3_000;

/// The finding's expression over a member's `v`.
const E: &str = "coalesce(size(toStringOrNull(c.v)), size(c.v))";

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

/// Three thousand `:C`, `k` from 1, `v` by `k % 4`: the integer `k`; the
/// string `'x'` and `k`; a boolean, true for `k % 8 = 2` and false for
/// `k % 8 = 6`; and absent. `w` is absent on every member.
fn estate(staged: bool, columnar: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let load = format!(
        "UNWIND range(1, {N}) AS i CREATE (:C {{k: i, v: CASE i % 4 WHEN 0 THEN i WHEN 1 THEN 'x' + toString(i) \
         WHEN 2 THEN i % 8 = 2 ELSE null END}})"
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

/// What the finding's expression answers for the member `k`: the length of
/// `v`'s text, or nothing where `v` is absent.
fn of(k: i64) -> Option<i64> {
    let digits = k.to_string().len() as i64;
    match k % 4 {
        0 => Some(digits),
        1 => Some(1 + digits),
        2 => Some(if k % 8 == 2 { 4 } else { 5 }),
        _ => None,
    }
}

/// THE FINDING'S EXPRESSION, THROUGH EVERY STATEMENT, ANSWERS ON EVERY ARM,
/// the same rows, and what is counted and summed is the estate's. FAILING
/// FIRST is an arm that lets the unneeded argument's error out.
#[test]
fn the_findings_expression_answers_alike_on_every_lane() {
    let arms = arms();
    // The premise: the second argument does raise, alone, on every arm.
    for (arm, g) in &arms {
        let alone = warm(g, "MATCH (c:C) WHERE size(c.v) > 0 RETURN count(c) AS n");
        assert!(alone.starts_with("ERROR"), "{arm}: the premise: `size(c.v)` alone raises: {alone}");
    }
    let present = (1..=N).filter(|k| of(*k).is_some()).count() as i64;
    let total: i64 = (1..=N).filter_map(of).sum();
    let long = (1..=N).filter(|k| of(*k).is_some_and(|n| n >= 4)).count() as i64;
    let forms: [(&str, String, Option<String>); 5] = [
        ("count", format!("MATCH (c:C) WHERE {E} > 0 RETURN count(c) AS n"), Some(format!("[[Int({present})]]"))),
        ("projection", format!("MATCH (c:C) WHERE c.k <= 12 RETURN c.k AS k, {E} AS a ORDER BY k"), None),
        ("aggregate", format!("MATCH (c:C) RETURN sum({E}) AS s"), Some(format!("[[Int({total})]]"))),
        ("order", format!("MATCH (c:C) WHERE c.k <= 40 RETURN c.k AS k, {E} AS a ORDER BY a DESC, k LIMIT 6"), None),
        ("stage", format!("MATCH (c:C) WITH c, {E} AS a WHERE a >= 4 RETURN count(*) AS n"), Some(format!("[[Int({long})]]"))),
    ];
    for (form, q, want) in &forms {
        let answers: Vec<String> = arms.iter().map(|(_, g)| warm(g, q)).collect();
        assert!(!answers[2].starts_with("ERROR"), "{form}: the per-member walk raised: {}", answers[2]);
        assert_eq!(answers[0], answers[2], "{form}: staged against the per-member walk");
        assert_eq!(answers[1], answers[2], "{form}: the predicate whole against the per-member walk");
        if let Some(want) = want {
            assert_eq!(&answers[2], want, "{form}: the estate's own answer");
        }
    }
    // The projection's rows, member by member.
    let want: Vec<String> = (1..=12)
        .map(|k| match of(k) {
            Some(n) => format!("[Int({k}), Int({n})]"),
            None => format!("[Int({k}), Null]"),
        })
        .collect();
    assert_eq!(warm(&arms[2].1, &forms[1].1), format!("[{}]", want.join(", ")), "the projection's rows");
}

/// THE FINDING'S STATEMENT ANSWERS: over an UNWIND of a number and a string,
/// and of a boolean and a null beside them.
#[test]
fn the_findings_statement_answers() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for (q, want) in [
        ("UNWIND [5, 'x'] AS v RETURN coalesce(size(toStringOrNull(v)), size(v)) AS a", "[[Int(1)], [Int(1)]]"),
        (
            "UNWIND [5, 'x', true, null] AS v RETURN coalesce(size(toStringOrNull(v)), size(v)) AS a",
            "[[Int(1)], [Int(1)], [Int(4)], [Null]]",
        ),
        ("UNWIND [1, 2] AS v RETURN coalesce(v, 1 / (v - 1)) AS a", "[[Int(1)], [Int(2)]]"),
    ] {
        let answer = match asked(&g, q) {
            Ok(r) => format!("{:?}", r.rows),
            Err(e) => format!("ERROR {e:?}"),
        };
        assert_eq!(answer, want, "`{q}`");
    }
}

/// A LATER ARGUMENT IS STILL REACHED, AND STILL RAISES, where every earlier
/// one is null: `w` is absent on every member, so `size(c.v)` is evaluated,
/// and raises for an integer, on every arm; beside it, an argument that does
/// not raise answers alike on every arm.
#[test]
fn a_later_argument_is_reached_where_every_earlier_one_is_null_on_every_lane() {
    let arms = arms();
    for q in [
        "MATCH (c:C) WHERE coalesce(c.w, size(c.v)) > 0 RETURN count(c) AS n",
        "MATCH (c:C) RETURN sum(coalesce(c.w, size(c.v))) AS s",
    ] {
        for (arm, g) in &arms {
            let answer = warm(g, q);
            assert!(answer.starts_with("ERROR"), "{arm}, `{q}`: {answer}");
        }
    }
    let q = "MATCH (c:C) WHERE coalesce(c.w, c.k) > 2990 RETURN count(c) AS n";
    for (arm, g) in &arms {
        assert_eq!(warm(g, q), "[[Int(10)]]", "{arm}, `{q}`");
    }
}
