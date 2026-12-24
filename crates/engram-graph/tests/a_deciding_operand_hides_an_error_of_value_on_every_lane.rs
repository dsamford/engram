//! A deciding operand hides the other's error of value on every lane that
//! judges a WHERE (ledger L-2251, step 2).
//!
//! The evaluator's rule since step 1, Neo4j's: where one operand of an AND
//! is False, or one of an OR is True, an error of value the other raises (a
//! division by zero, an overflow, a value of the wrong kind, a function its
//! argument refuses, a pattern that is no regular expression) is hidden,
//! whichever operand the statement writes first. A WHERE over a label is
//! not always judged by the evaluator a row at a time: its conjuncts are
//! judged from the label's columns in stages, or the predicate whole over
//! every member, or a declared index answers one conjunct and the rest is
//! judged of what it finds. A lane that evaluates the raising operand over
//! a member the other operand rejects, and lets the error out, refuses a
//! statement Neo4j answers: the guard written beside what it guards.
//!
//! Held here over stored values, five kinds of error, AND and OR, either
//! order, through five statement shapes, on the three arms the columnar
//! suite compares (staged; the predicate whole; the per-member walk), with
//! an index declared on one guard's property. The count of every predicate
//! is also computed here from the estate's definition, so the arms are not
//! only held to each other. And a row no operand decides still raises, on
//! every arm.
//!
//! NOT HERE: an equality whose VALUE raises and which the seed seeks by
//! (`g.d = 10 / $zero` beside a False conjunct) is refused by the seek
//! itself; that is ledger L-2289, with its own measurement on Neo4j.

use std::collections::BTreeMap;

use engram_cypher::{parse_any, parse_statement};
use engram_graph::{Graph, QueryResult, RunError, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The members of `:G`.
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

/// Three thousand `:G`, `k` from 1. Each raising operand has the members it
/// raises for, and a guard that is False (or, negated, True) for exactly
/// those:
///
/// - `span` is `k % 4`: `reading / span` divides by zero for a quarter;
/// - `big` is `k`: `big + 9223372036854775000` overflows past 807;
/// - `val` is `k` for an even `k` and a string for an odd one: `val * 2` is
///   of the wrong kind for half;
/// - `step` is `k % 3`: `range(0, 10, step)` is refused for a third;
/// - `rx` is `(` for every fifth and `x1.*` for the rest: `text =~ rx` is
///   no regular expression for a fifth;
/// - `status` is one of four by `k % 4` (`a` where `span` is 0), and
///   declared, so a conjunct on it can be answered by a seek;
/// - `maybe` is absent where `span` is 0, and 1 elsewhere.
fn estate(staged: bool, columnar: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let load = format!(
        "UNWIND range(1, {N}) AS i CREATE (:G {{k: i, span: i % 4, reading: i, big: i, \
         val: CASE WHEN i % 2 = 0 THEN i ELSE 'v' + toString(i) END, \
         step: i % 3, text: 'x' + toString(i), rx: CASE WHEN i % 5 = 0 THEN '(' ELSE 'x1.*' END, \
         status: ['a', 'b', 'c', 'd'][i % 4], \
         maybe: CASE WHEN i % 4 = 0 THEN null ELSE 1 END}})"
    );
    for q in [load.as_str(), "CREATE (:V {k: 3, n: 0})"] {
        asked(&g, q).unwrap_or_else(|e| panic!("{q}: {e:?}"));
    }
    let index = "CREATE INDEX g_status FOR (g:G) ON (g.status)";
    run_stmt(&g, &parse_any(index).unwrap_or_else(|e| panic!("parse {index}: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("{index}: {e:?}"));
    g.set_staged_conjuncts(staged);
    g.set_columnar_scans(columnar);
    g
}

/// The three arms: staged, the predicate whole, and the per-member walk.
fn arms() -> [(&'static str, Graph); 3] {
    [("staged", estate(true, true)), ("whole", estate(false, true)), ("per member", estate(true, false))]
}

/// A guard, the operand that raises where the guard is False, the guard
/// negated, and whether a member of this `k` is one the pair keeps: the
/// guard holds and the other operand is true of it.
struct Case {
    name: &'static str,
    guard: &'static str,
    raises: &'static str,
    not_guard: &'static str,
    guarded: fn(i64) -> bool,
    kept: fn(i64) -> bool,
}

const CASES: [Case; 6] = [
    Case {
        name: "a division by zero",
        guard: "g.span <> 0",
        raises: "g.reading / g.span > 10",
        not_guard: "g.span = 0",
        guarded: |k| k % 4 != 0,
        kept: |k| k % 4 != 0 && k / (k % 4) > 10,
    },
    Case {
        name: "an overflow",
        guard: "g.big <= 800",
        raises: "g.big + 9223372036854775000 > 0",
        not_guard: "g.big > 800",
        guarded: |k| k <= 800,
        kept: |k| k <= 800,
    },
    Case {
        name: "a value of the wrong kind",
        guard: "g.k % 2 = 0",
        raises: "g.val * 2 > 5",
        not_guard: "g.k % 2 = 1",
        guarded: |k| k % 2 == 0,
        kept: |k| k % 2 == 0 && k * 2 > 5,
    },
    Case {
        name: "a function its argument refuses",
        guard: "g.step <> 0",
        raises: "size(range(0, 10, g.step)) > 4",
        not_guard: "g.step = 0",
        guarded: |k| k % 3 != 0,
        kept: |k| k % 3 != 0,
    },
    Case {
        name: "a pattern that is no regular expression",
        guard: "g.k % 5 <> 0",
        raises: "g.text =~ g.rx",
        not_guard: "g.k % 5 = 0",
        guarded: |k| k % 5 != 0,
        kept: |k| k % 5 != 0 && k.to_string().starts_with('1'),
    },
    // The guard is an equality on a declared property (`b` is the status
    // of the members whose `span` is 1): a seek answers it and the other
    // operand is judged of what the seek finds, or the seek is not taken
    // and every member is judged.
    Case {
        name: "a division by zero beside a sought guard",
        guard: "g.status = 'b'",
        raises: "g.reading / g.span > 10",
        not_guard: "g.status <> 'b'",
        guarded: |k| k % 4 == 1,
        kept: |k| k % 4 == 1 && k > 10,
    },
];

/// The statements a predicate is asked through: a count, a projection, a
/// grouped aggregate, a stage of a WITH chain, and a seed's prefilter
/// beside a conjunct that reads another variable.
const FORMS: [(&str, &str); 5] = [
    ("count", "MATCH (g:G) WHERE {P} RETURN count(g) AS c"),
    ("projection", "MATCH (g:G) WHERE {P} RETURN g.k AS k ORDER BY k"),
    ("grouped", "MATCH (g:G) WHERE {P} RETURN g.status AS s, count(g) AS c, min(g.k) AS least ORDER BY s"),
    ("stage", "MATCH (g:G) WHERE {P} WITH g ORDER BY g.k DESC LIMIT 20 RETURN g.k AS k"),
    ("prefilter", "MATCH (g:G), (v:V {k: 3}) WHERE ({P}) AND g.k >= v.n RETURN g.k AS k ORDER BY k"),
];

/// The predicates of one case, each with the count it keeps of the estate:
/// the AND in either order keeps what the pair keeps; the OR with the guard
/// negated, in either order, keeps those and every member the guard
/// rejects.
fn predicates(c: &Case) -> [(String, i64); 4] {
    let kept = (1..=N).filter(|k| (c.kept)(*k)).count() as i64;
    let rejected = (1..=N).filter(|k| !(c.guarded)(*k)).count() as i64;
    [
        (format!("{} AND {}", c.guard, c.raises), kept),
        (format!("{} AND {}", c.raises, c.guard), kept),
        (format!("{} OR {}", c.not_guard, c.raises), kept + rejected),
        (format!("{} OR {}", c.raises, c.not_guard), kept + rejected),
    ]
}

/// EVERY PREDICATE, THROUGH EVERY STATEMENT, ANSWERS ON EVERY ARM, the same
/// rows, and its count is the estate's. FAILING FIRST would be a lane that
/// lets the hidden error out (an `ERROR` where the walk answers) or judges
/// the pair otherwise.
#[test]
fn a_guard_beside_what_it_guards_answers_alike_on_every_lane() {
    let arms = arms();
    for c in &CASES {
        // The premise: the operand does raise, for a member its guard
        // rejects, when nothing stands beside it.
        let alone = format!("MATCH (g:G) WHERE {} RETURN count(g) AS c", c.raises);
        for (arm, g) in &arms {
            let answer = warm(g, &alone);
            assert!(answer.starts_with("ERROR"), "{}, {arm}: the premise: `{}` alone raises: {answer}", c.name, c.raises);
        }
        for (p, want) in predicates(c) {
            for (form, statement) in FORMS {
                let q = statement.replace("{P}", &p);
                let answers: Vec<String> = arms.iter().map(|(_, g)| warm(g, &q)).collect();
                assert!(!answers[2].starts_with("ERROR"), "{}, {form}, `{p}`: the per-member walk: {}", c.name, answers[2]);
                assert_eq!(answers[0], answers[2], "{}, {form}, `{p}`: staged against the per-member walk", c.name);
                assert_eq!(answers[1], answers[2], "{}, {form}, `{p}`: the predicate whole against the per-member walk", c.name);
                if form == "count" {
                    assert_eq!(answers[2], format!("[[Int({want})]]"), "{}, `{p}`: the estate's own count", c.name);
                }
            }
        }
    }
}

/// A WRITE'S MATCH IS JUDGED THE SAME: the members the pair keeps are
/// written, in either order of the operands, on every arm.
#[test]
fn a_writes_match_takes_the_guard_on_every_lane() {
    for (arm, g) in &arms() {
        // One estate an arm: each case writes a property of its own.
        for (n, c) in CASES.iter().enumerate() {
            let [(first, kept), (second, _), ..] = predicates(c);
            for (mark, p) in [(1, first), (2, second)] {
                let write = format!("MATCH (g:G) WHERE {p} SET g.seen{n} = {mark} RETURN count(g) AS c");
                assert_eq!(warm(g, &write), format!("[[Int({kept})]]"), "{}, {arm}, `{p}`", c.name);
                let seen = format!("MATCH (g:G) WHERE g.seen{n} = {mark} RETURN count(g) AS c");
                assert_eq!(warm(g, &seen), format!("[[Int({kept})]]"), "{}, {arm}, `{p}`: what was written", c.name);
            }
        }
    }
}

/// A ROW NO OPERAND DECIDES STILL RAISES, ON EVERY ARM: a guard that passes
/// a member the other operand raises for, and a guard that is null for it
/// (a null decides nothing).
#[test]
fn a_member_no_operand_decides_still_raises_on_every_lane() {
    let arms = arms();
    for p in [
        // `span` 0 passes this guard.
        "g.span <> 1 AND g.reading / g.span > 10",
        "g.reading / g.span > 10 AND g.span <> 1",
        // False for `span` 0, so the OR is not decided there.
        "g.span = 1 OR g.reading / g.span > 10",
        "g.reading / g.span > 10 OR g.span = 1",
        // `maybe` is absent where `span` is 0: null, which decides nothing.
        "g.maybe = 1 AND g.reading / g.span > 10",
        "g.reading / g.span > 10 AND g.maybe = 1",
        "g.maybe <> 1 OR g.reading / g.span > 10",
        // An odd member's `val` is a string, and this guard keeps the odd.
        "g.k % 2 = 1 AND g.val * 2 > 5",
        // XOR needs both its operands.
        "g.span <> 0 XOR g.reading / g.span > 10",
    ] {
        for (form, statement) in FORMS {
            let q = statement.replace("{P}", p);
            for (arm, g) in &arms {
                let answer = warm(g, &q);
                assert!(answer.starts_with("ERROR"), "{form}, {arm}, `{p}`: {answer}");
            }
        }
    }
}
