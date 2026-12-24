//! A variable read only inside a subquery lives past an UNWIND.
//!
//! An UNWIND carries into its rows only what the clauses after it read
//! (`live_carry`), so a fat list is not cloned into every unwound row. What
//! they read was collected by the expressions' free variables, which never
//! look inside an `EXISTS`, a `COUNT`, a pattern predicate or a pattern
//! comprehension: a variable bound before the UNWIND and read only inside one
//! was dropped from the rows, and the body matched with it unbound. `EXISTS`
//! answered true where it was false, a `WHERE` kept rows it should have
//! dropped, `COUNT` counted every match, and a comprehension answered a
//! superset. Over a visibility predicate (a viewer bound before an UNWIND,
//! read only inside the predicate's subquery) that is a leak.
//!
//! The same collection told which properties a node carried into a later
//! clause is read with: a node read by its properties only inside a
//! subquery was carried without them, and the subquery read them as null.
//! Null is not a superset: under an inequality, a `NOT` or a permissive
//! `coalesce` it reads as allowed.
//!
//! Each form is asked here with the scope pruning on and off, each against an
//! oracle computed apart from the engine, and the pruning still drops a
//! variable nothing after the UNWIND reads.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn node(g: &Graph, label: &str, n: i64) -> u64 {
    g.create_node(&[label.to_string()], &BTreeMap::from([("n".to_string(), Value::Int(n))])).expect("node")
}

/// Three pilots and six crates, in two depots: pilot `p` ties crates `2p`
/// and `2p + 1`, and crate `c` is stowed in depot `1 + c % 2`.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    let pilots: Vec<u64> = (0..3).map(|p| node(&g, "Pilot", p)).collect();
    let depots: Vec<u64> = (1..=2).map(|d| node(&g, "Depot", d)).collect();
    for c in 0..6i64 {
        let crate_ = node(&g, "Crate", c);
        g.create_rel(pilots[(c / 2) as usize], "TIES", crate_, &none).expect("ties");
        g.create_rel(crate_, "STOWED_IN", depots[(c % 2) as usize], &none).expect("stowed");
    }
    g
}

/// Whether pilot `p` ties crate `c` and crate `c` is stowed in depot `d`.
fn holds(p: i64, c: i64, d: i64) -> bool {
    c / 2 == p && 1 + c % 2 == d
}

fn run(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()));
    let mut rows = r.unwrap_or_else(|e| panic!("{src}: {e}")).rows;
    for row in &mut rows {
        for v in row.iter_mut() {
            if let Value::List(items) = v {
                let mut sorted: Vec<Value> = items.iter().cloned().collect();
                sorted.sort_by_key(|x| match x {
                    Value::Int(i) => *i,
                    _ => i64::MIN,
                });
                *v = Value::List(sorted.into());
            }
        }
    }
    rows.sort_by_key(|r| match r.first() {
        Some(Value::Int(i)) => *i,
        _ => i64::MIN,
    });
    (rows, c.into_iter().collect())
}

/// Asks `src` with the scope pruning on and off, each against `want`.
fn asked_both_ways(what: &str, src: &str, want: &[Vec<Value>]) {
    for pruning in [true, false] {
        let g = estate();
        g.set_scope_pruning(pruning);
        let (rows, _) = run(&g, src);
        assert_eq!(rows, want, "{what}, pruning {pruning}: {src}");
    }
}

/// The depot bound before the UNWIND, the pilot after it, and each form
/// reading the depot only inside its subquery.
const HEAD: &str = "MATCH (d:Depot {n: $d}) UNWIND [1, 2] AS rep MATCH (p:Pilot)";

#[test]
fn each_form_reads_the_variable_bound_before_the_unwind() {
    for d in 1..=2i64 {
        let head = HEAD.replace("$d", &d.to_string());
        let per_pilot = |f: &dyn Fn(i64) -> Value| -> Vec<Vec<Value>> {
            (0..3i64).flat_map(|p| [vec![Value::Int(p), f(p)], vec![Value::Int(p), f(p)]]).collect()
        };
        let crates = |p: i64| -> Vec<i64> { (0..6).filter(|&c| holds(p, c, d)).collect() };
        // crate 1 belongs to pilot 0 and depot 2
        let one = |p: i64| holds(p, 1, d);
        asked_both_ways(
            "EXISTS in RETURN",
            &format!("{head} RETURN p.n, EXISTS {{ (p)-[:TIES]->(:Crate {{n: 1}})-[:STOWED_IN]->(d) }}"),
            &per_pilot(&|p| Value::Bool(one(p))),
        );
        asked_both_ways(
            "EXISTS with a MATCH body",
            &format!("{head} RETURN p.n, EXISTS {{ MATCH (p)-[:TIES]->(c:Crate)-[:STOWED_IN]->(d) WHERE c.n = 1 }}"),
            &per_pilot(&|p| Value::Bool(one(p))),
        );
        asked_both_ways(
            "COUNT",
            &format!("{head} RETURN p.n, COUNT {{ (p)-[:TIES]->(:Crate)-[:STOWED_IN]->(d) }}"),
            &per_pilot(&|p| Value::Int(crates(p).len() as i64)),
        );
        asked_both_ways(
            "a pattern comprehension",
            &format!("{head} RETURN p.n, [(p)-[:TIES]->(c:Crate)-[:STOWED_IN]->(d) | c.n]"),
            &per_pilot(&|p| Value::List(crates(p).into_iter().map(Value::Int).collect::<Vec<_>>().into())),
        );
        asked_both_ways(
            "EXISTS inside a CASE",
            &format!(
                "{head} RETURN p.n, CASE WHEN EXISTS {{ (p)-[:TIES]->(:Crate {{n: 1}})-[:STOWED_IN]->(d) }} \
                 THEN 1 ELSE 0 END"
            ),
            &per_pilot(&|p| Value::Int(i64::from(one(p)))),
        );
        // In a WHERE: the rows of the pilots it holds of.
        let kept: Vec<Vec<Value>> =
            (0..3i64).filter(|&p| one(p)).flat_map(|p| [vec![Value::Int(p)], vec![Value::Int(p)]]).collect();
        asked_both_ways(
            "EXISTS in a later MATCH's WHERE",
            &format!(
                "MATCH (d:Depot {{n: {d}}}) UNWIND [1, 2] AS rep MATCH (p:Pilot) \
                 WHERE EXISTS {{ (p)-[:TIES]->(:Crate {{n: 1}})-[:STOWED_IN]->(d) }} RETURN p.n"
            ),
            &kept,
        );
        asked_both_ways(
            "a pattern predicate in a later MATCH's WHERE",
            &format!(
                "MATCH (d:Depot {{n: {d}}}) UNWIND [1, 2] AS rep MATCH (p:Pilot) \
                 WHERE (p)-[:TIES]->(:Crate {{n: 1}})-[:STOWED_IN]->(d) RETURN p.n"
            ),
            &kept,
        );
    }
}

/// THE MOST ORDINARY FORM, with no subquery in its text: an OPTIONAL MATCH
/// counted at the RETURN is folded into a count subquery
/// (`fold_chain_counts`), and the pilot, bound before the UNWIND, was then
/// read only inside it and dropped from the unwound rows. Each count was
/// every pilot's crates, once for each pilot: 18 where each pilot ties 2.
#[test]
fn an_optional_match_counted_after_an_unwind_reads_the_variable_bound_before_it() {
    asked_both_ways(
        "an OPTIONAL MATCH counted",
        "MATCH (p:Pilot) UNWIND [1, 2] AS i OPTIONAL MATCH (p)-[:TIES]->(c:Crate) \
         RETURN i, count(c) AS k ORDER BY i",
        &ints(&[&[1, 6], &[2, 6]]),
    );
}

/// THE PRUNING STILL PRUNES: a variable nothing after the UNWIND reads, in
/// a subquery or out of one, is not carried.
#[test]
fn a_variable_nothing_after_the_unwind_reads_is_still_pruned() {
    let g = estate();
    let src = "MATCH (d:Depot {n: 1}) UNWIND [1, 2] AS rep MATCH (p:Pilot) \
               RETURN p.n, EXISTS { (p)-[:TIES]->(:Crate {n: 1}) }";
    let (rows, c) = run(&g, src);
    let want: Vec<Vec<Value>> =
        (0..3i64).flat_map(|p| [vec![Value::Int(p), Value::Bool(p == 0)], vec![Value::Int(p), Value::Bool(p == 0)]]).collect();
    assert_eq!(rows, want);
    assert!(c.get("interp.unwind pruned a dead scope var").copied().unwrap_or(0) > 0, "the depot was carried: {c:?}");
}

/// Asks the writing statement `src` with the scope pruning on and off, each
/// on a fresh estate: its rows against `want`, then each read of `after`
/// against its answer.
fn written_both_ways(what: &str, src: &str, want: &[Vec<Value>], after: &[(&str, Vec<Vec<Value>>)]) {
    for pruning in [true, false] {
        let g = estate();
        g.set_scope_pruning(pruning);
        let (rows, _) = run(&g, src);
        assert_eq!(rows, want, "{what}, pruning {pruning}: {src}");
        for (read, answer) in after {
            let (rows, _) = run(&g, read);
            assert_eq!(&rows, answer, "{what}, pruning {pruning}, then {read}");
        }
    }
}

fn ints(rows: &[&[i64]]) -> Vec<Vec<Value>> {
    rows.iter().map(|r| r.iter().map(|&i| Value::Int(i)).collect()).collect()
}

/// AN OWNERSHIP CHECK, in the shapes it takes: pilot 0 asks for crates 0
/// to 3 by number, and only its own two (0 and 1) may answer or be written.
/// The pilot is bound before the UNWIND and read after it only inside the
/// check. With a `CALL` after the UNWIND (A) or a write in its body (B),
/// the liveness could not see through what followed and carried every
/// variable, so those were right by the clause after them and not by
/// design: one edit to either, dropping the `CALL` (a) or keeping the read
/// and moving the write out of the body (c), made the check answer for
/// anyone. Each is asked with the pruning on and off.
#[test]
fn an_ownership_check_after_an_unwind_holds_in_each_shape_it_takes() {
    let touched = "MATCH (c:Crate) WHERE c.touched IS NOT NULL RETURN c.n";
    // A: the check in an EXISTS, a CALL after.
    asked_both_ways(
        "A, a CALL after the check",
        "MATCH (p:Pilot {n: 0}) UNWIND [0, 1, 2, 3] AS cid \
         MATCH (c:Crate) WHERE c.n = cid AND EXISTS { MATCH (p)-[:TIES]->(c) } \
         CALL { WITH c OPTIONAL MATCH (c)-[:STOWED_IN]->(d:Depot) RETURN d.n AS dn LIMIT 1 } \
         RETURN cid, dn",
        &ints(&[&[0, 1], &[1, 2]]),
    );
    // (a): A without its CALL.
    asked_both_ways(
        "A without its CALL",
        "MATCH (p:Pilot {n: 0}) UNWIND [0, 1, 2, 3] AS cid \
         MATCH (c:Crate) WHERE c.n = cid AND EXISTS { MATCH (p)-[:TIES]->(c) } \
         OPTIONAL MATCH (c)-[:STOWED_IN]->(d:Depot) RETURN cid, d.n",
        &ints(&[&[0, 1], &[1, 2]]),
    );
    // (b): the check as a pattern predicate on an OPTIONAL MATCH.
    let mut nulls = ints(&[&[0, 0], &[1, 1]]);
    nulls.extend([vec![Value::Int(2), Value::Null], vec![Value::Int(3), Value::Null]]);
    asked_both_ways(
        "the check on an OPTIONAL MATCH",
        "MATCH (p:Pilot {n: 0}) UNWIND [0, 1, 2, 3] AS ref \
         OPTIONAL MATCH (c:Crate {n: ref}) WHERE (p)-[:TIES]->(c) RETURN ref, c.n",
        &nulls,
    );
    // B: the check and the writes it guards in one CALL body.
    written_both_ways(
        "B, the writes in the body",
        "MATCH (p:Pilot {n: 0}) MERGE (v:Voyage {n: 7}) MERGE (p)-[:SAILED]->(v) WITH p, v \
         CALL { WITH p, v UNWIND [0, 1, 2, 3] AS ref \
                OPTIONAL MATCH (c:Crate {n: ref}) WHERE (p)-[:TIES]->(c) \
                OPTIONAL MATCH (d:Depot {n: ref}) WHERE d.owner = 0 \
                WITH v, c, [x IN [c, d] WHERE x IS NOT NULL] AS hits \
                FOREACH (x IN hits | MERGE (v)-[:ABOUT]->(x)) \
                FOREACH (_ IN CASE WHEN c IS NULL THEN [] ELSE [1] END | SET c.touched = 1) \
                RETURN count(*) AS linked } \
         RETURN count(v) AS kept",
        &ints(&[&[1]]),
        &[
            ("MATCH (:Voyage)-[:ABOUT]->(x) RETURN x.n", ints(&[&[0], &[1]])),
            (touched, ints(&[&[0], &[1]])),
        ],
    );
    // (c): the check in a CALL body that only reads, the write after it.
    written_both_ways(
        "the check in a CALL body, the write after it",
        "MATCH (p:Pilot {n: 0}) \
         CALL { WITH p UNWIND [0, 1, 2, 3] AS ref \
                OPTIONAL MATCH (c:Crate {n: ref}) WHERE (p)-[:TIES]->(c) \
                RETURN collect(c) AS cs } \
         FOREACH (x IN cs | SET x.touched = 1) RETURN size(cs)",
        &ints(&[&[2]]),
        &[(touched, ints(&[&[0], &[1]]))],
    );
}

/// A NODE READ BY ITS PROPERTIES ONLY INSIDE A SUBQUERY IS CARRIED WITH THEM.
/// Each pilot read its own `n` only inside a COUNT or an EXISTS, after a
/// `WITH ... LIMIT`, under a new name, or two subqueries deep, and read it as
/// null: pilot 0 ties crate 0, so its count is 1 and the others' 0; each of
/// pilots 0 and 1 has a depot numbered one past it, with three crates in it.
#[test]
fn a_node_read_by_its_properties_only_inside_a_subquery_is_carried_with_them() {
    asked_both_ways(
        "a COUNT after a WITH ... LIMIT",
        "MATCH (p:Pilot) WITH p LIMIT 5 RETURN COUNT { (p)-[:TIES]->(c:Crate) WHERE c.n = p.n } AS k",
        &ints(&[&[0], &[0], &[1]]),
    );
    asked_both_ways(
        "an EXISTS over a node carried under a new name",
        "MATCH (p:Pilot) WITH p AS q MATCH (c:Crate) \
         WHERE EXISTS { (c)-[:STOWED_IN]->(:Depot {n: q.n + 1}) } RETURN count(c) AS k",
        &ints(&[&[6]]),
    );
    asked_both_ways(
        "an EXISTS inside an EXISTS",
        "MATCH (p:Pilot) \
         WHERE EXISTS { MATCH (c:Crate) WHERE EXISTS { (c)-[:STOWED_IN]->(:Depot {n: p.n + 1}) } RETURN c } \
         RETURN count(p) AS k",
        &ints(&[&[2]]),
    );
}
