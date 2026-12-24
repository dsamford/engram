//! A list on a uniqueness constraint's key, and a row's value on the key
//! written after another conjunct, are sought by the constraint's markers
//! (ledger L-2670), before a declared index on another conjunct.
//!
//! `MATCH (e:L) WHERE e.k IN $ids AND e.s IN ['a', 'b'] …`, with `k` under a
//! uniqueness constraint and `s` under a declared index, was sought by the
//! index on `s`, and every node of its range read, for a list of a few keys:
//! the markers answered `k` for one value only. And `UNWIND $ids AS id MATCH
//! (e:L) WHERE e.s IN ['a', 'b'] AND e.k = id` read the range of `s` for every
//! row, since the seed's candidates left out a value only the row gives.
//!
//! The same statements, reads and writes, run over graphs of the same nodes:
//! under the constraint and the index, and under neither (the walk, the
//! oracle). Each answers the same rows. Under the constraint the records read
//! follow the keys: over a label of 2,000 and one of 8,000, whose range on
//! `s` holds half of it, the same. EXPLAIN names the markers for each read.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::explain::{PlanOperator, describe};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const GETS: &str = "store.gets";

/// A list sought by the markers, a value at a time, and a seed answered by
/// the index engram keeps for an undeclared key.
const BY_MARKERS: &str = "interp.seed sought a uniqueness constraint's markers for each value of a list";
const BY_THE_KEPT_INDEX: &str = "interp.seed answered by an undeclared key's index";

/// What EXPLAIN says of a seek by the constraint's markers.
const MARKERS: &str = "by the markers of the constraint l_k";

/// The keys every statement names: repeated, missing, a number where the keys
/// are strings, and one whose node's `s` is neither `a` nor `b`. Four name a
/// node the statements keep: `k4`, `k5`, `k8` and `k13`.
const KEYS: &str = "['k4', 'k4', 'k5', 'k6', 'missing', 7, 'k8', 'k13']";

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

/// `n` nodes of `L`, `k` `'k<i>'`, `s` `a`, `b`, `c`, `d` in turn, `w` `i`, and
/// a body no statement reads; `served`, under a uniqueness constraint on `k`
/// and a declared index on `s`, else under neither.
fn world(served: bool, n: usize) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    if served {
        run(&g, "CREATE CONSTRAINT l_k FOR (e:L) REQUIRE e.k IS UNIQUE");
        run(&g, "CREATE INDEX l_s FOR (e:L) ON (e.s)");
    }
    run(
        &g,
        &format!(
            "UNWIND range(0, {}) AS i CREATE (:L {{k: 'k' + toString(i), s: CASE i % 4 WHEN 0 THEN 'a' WHEN 1 THEN 'b' \
             WHEN 2 THEN 'c' ELSE 'd' END, w: i, body: 'a record no statement reads, number ' + toString(i)}})",
            n - 1
        ),
    );
    g
}

/// The reads: the list, the row's value written second, the row's value in
/// the map.
fn reads() -> Vec<String> {
    vec![
        format!("MATCH (e:L) WHERE e.k IN {KEYS} AND e.s IN ['a', 'b'] RETURN e.k AS k, e.w AS w ORDER BY k"),
        format!("UNWIND {KEYS} AS id MATCH (e:L) WHERE e.s IN ['a', 'b'] AND e.k = id RETURN id, e.k AS k, e.w AS w"),
        format!("UNWIND {KEYS} AS id MATCH (e:L {{k: id}}) WHERE e.s IN ['a', 'b'] RETURN id, e.k AS k, e.w AS w"),
    ]
}

/// The writes: the list, and the row's value written second.
fn writes() -> Vec<String> {
    vec![
        format!(
            "MATCH (e:L) WHERE e.k IN {KEYS} AND e.s IN ['a', 'b'] SET e.hits = coalesce(e.hits, 0) + 1 \
             RETURN e.k AS k, e.hits AS hits ORDER BY k"
        ),
        format!(
            "UNWIND {KEYS} AS id MATCH (e:L) WHERE e.s IN ['a', 'b'] AND e.k = id SET e.hits = coalesce(e.hits, 0) + 1 \
             RETURN id, e.k AS k, e.hits AS hits"
        ),
    ]
}

/// Every operator of a described plan, with its details, root first.
fn described(g: &Graph, src: &str) -> Vec<String> {
    fn walk(op: &PlanOperator, out: &mut Vec<String>) {
        out.push(format!("{} {}", op.operator, op.details.as_deref().unwrap_or("")));
        for c in &op.children {
            walk(c, out);
        }
    }
    let plan =
        describe(g, &parse_any(src).expect("parse"), &BTreeMap::new()).unwrap_or_else(|e| panic!("EXPLAIN {src}: {e:?}"));
    let mut out = Vec::new();
    walk(&plan.root, &mut out);
    out
}

/// THE ROWS THE WALK ANSWERS: each read and each write answers the same rows
/// under the constraint and the index as under neither.
#[test]
fn a_list_and_a_rows_value_on_a_constraints_key_answer_the_rows_the_walk_answers() {
    let mut failed: Vec<String> = Vec::new();
    for q in reads().iter().chain(writes().iter()) {
        let (served, oracle) = (world(true, 2_000), world(false, 2_000));
        if run(&served, q) != run(&oracle, q) {
            failed.push(format!("`{q}`"));
        }
    }
    assert!(failed.is_empty(), "answered other rows under the constraint than the walk:\n{}", failed.join("\n"));
    let keys: Vec<Value> = run(&world(false, 2_000), &reads()[0]).into_iter().map(|r| r[0].clone()).collect();
    assert_eq!(
        keys,
        ["k13", "k4", "k5", "k8"].iter().map(|k| Value::Str((*k).to_string())).collect::<Vec<_>>(),
        "the fixture: the walk's own rows"
    );
}

/// THE RECORDS READ FOLLOW THE KEYS: under the constraint, each read and each
/// write reads as many records over a label of 2,000 as over one of 8,000,
/// whose range on `s` is four times as large.
#[test]
fn under_the_constraint_the_records_read_follow_the_keys_not_the_range() {
    let (small, large) = (world(true, 2_000), world(true, 8_000));
    let mut failed: Vec<String> = Vec::new();
    for q in reads().iter().chain(writes().iter()) {
        let (_, s) = traced(&small, q);
        let (_, l) = traced(&large, q);
        if count(&s, GETS) != count(&l, GETS) {
            failed.push(format!("`{q}`: {} over 2,000, {} over 8,000", count(&s, GETS), count(&l, GETS)));
        }
    }
    assert!(failed.is_empty(), "read records in proportion to its label:\n{}", failed.join("\n"));
}

/// A PLAIN LIST KEEPS THE INDEX HELD ON ITS KEY: `WHERE e.k IN [...]` alone,
/// where the index engram keeps for `k` is held and current, is answered by
/// it, as before the constraint was made; where none is held, by the
/// markers, building nothing. The same rows either way.
#[test]
fn a_plain_list_keeps_the_index_held_on_its_key_and_takes_the_markers_where_none_is() {
    let plain = format!("MATCH (e:L) WHERE e.k IN {KEYS} RETURN e.k AS k ORDER BY k");
    // None held: the constraint made before any seek of `k`.
    let (none_held, n) = traced(&world(true, 2_000), &plain);
    assert!(
        count(&n, BY_MARKERS) >= 1 && count(&n, BY_THE_KEPT_INDEX) == 0,
        "with no index held on its key, a plain list was not sought by the markers: {n:?}"
    );
    // Held: the list sought before the constraint was made built it.
    let g = world(false, 2_000);
    let (_, before) = traced(&g, &plain);
    assert!(count(&before, BY_THE_KEPT_INDEX) >= 1, "the fixture: no index was kept for `k`: {before:?}");
    run(&g, "CREATE CONSTRAINT l_k FOR (e:L) REQUIRE e.k IS UNIQUE");
    // A range of `k`, which reads the index kept for it, in case the
    // constraint's making left it behind its key's writes.
    run(&g, RANGE_OF_K);
    let (held, h) = traced(&g, &plain);
    assert!(
        count(&h, BY_THE_KEPT_INDEX) >= 1 && count(&h, BY_MARKERS) == 0,
        "a plain list did not keep the index held on its key: {h:?}"
    );
    assert_eq!(held, none_held, "a plain list answered other rows by the kept index than by the markers");
}

/// A HELD INDEX BEHIND ITS KEY'S WRITES STAYS: the index kept for `k` held,
/// a node of the label made with a key of the list since, so that the index
/// is behind its key's writes by one its property's log holds, and a plain
/// list: answered by the kept index, caught up as it always was, not by the
/// markers, and the new node among its rows.
#[test]
fn a_plain_list_keeps_a_held_index_behind_its_keys_writes() {
    let g = held_after_the_constraint(2_000);
    run(&g, "CREATE (:L {k: 'missing', s: 'a', w: -1})");
    let plain = format!("MATCH (e:L) WHERE e.k IN {KEYS} RETURN e.k AS k ORDER BY k");
    let (rows, t) = traced(&g, &plain);
    assert!(
        count(&t, BY_THE_KEPT_INDEX) >= 1 && count(&t, BY_MARKERS) == 0,
        "a plain list did not keep a held index behind its key's writes: {t:?}"
    );
    assert!(
        rows.iter().any(|r| r.first() == Some(&Value::Str("missing".to_string()))),
        "the index caught up missed the node made since: {rows:?}"
    );
}

/// A range of `k`, read by the index engram keeps for it.
const RANGE_OF_K: &str = "MATCH (e:L) WHERE e.k >= 'k1' AND e.k < 'k2' RETURN count(e) AS n";

/// `n` nodes of `L` under a declared index on `s` and a uniqueness
/// constraint on `k`, made after a plain list of `k` kept an index on it,
/// and a range of `k` read after the constraint. Premise: a plain list then
/// keeps that index, held and current.
fn held_after_the_constraint(n: usize) -> Graph {
    let g = world(false, n);
    let plain = format!("MATCH (e:L) WHERE e.k IN {KEYS} RETURN e.k AS k ORDER BY k");
    let (_, before) = traced(&g, &plain);
    assert!(count(&before, BY_THE_KEPT_INDEX) >= 1, "the fixture: no index was kept for `k`: {before:?}");
    run(&g, "CREATE INDEX l_s FOR (e:L) ON (e.s)");
    run(&g, "CREATE CONSTRAINT l_k FOR (e:L) REQUIRE e.k IS UNIQUE");
    run(&g, RANGE_OF_K);
    let (_, after) = traced(&g, &plain);
    assert!(
        count(&after, BY_THE_KEPT_INDEX) >= 1 && count(&after, BY_MARKERS) == 0,
        "the premise: the index kept for `k` is not held and current once the constraint is made: {after:?}"
    );
    g
}

/// THE KEPT INDEX HELD, AND ANOTHER KEY'S SEEK TODAY: where plain lists have
/// kept an index on `k`, a list on `k` beside a list on the declared `s` is
/// sought by the markers, whichever is written first, read and write, since
/// today's seek there is `s`'s. Records read are equal over 2,000 and 8,000
/// members, the rows are the walk's, and EXPLAIN names the markers for
/// each read.
#[test]
fn beside_another_keys_seek_a_list_takes_the_markers_though_its_keys_index_is_held() {
    let both = [
        format!("MATCH (e:L) WHERE e.k IN {KEYS} AND e.s IN ['a', 'b'] RETURN e.k AS k, e.w AS w ORDER BY k"),
        format!("MATCH (e:L) WHERE e.s IN ['a', 'b'] AND e.k IN {KEYS} RETURN e.k AS k, e.w AS w ORDER BY k"),
        format!(
            "MATCH (e:L) WHERE e.k IN {KEYS} AND e.s IN ['a', 'b'] SET e.hits = coalesce(e.hits, 0) + 1 \
             RETURN e.k AS k, e.hits AS hits ORDER BY k"
        ),
        format!(
            "MATCH (e:L) WHERE e.s IN ['a', 'b'] AND e.k IN {KEYS} SET e.hits = coalesce(e.hits, 0) + 1 \
             RETURN e.k AS k, e.hits AS hits ORDER BY k"
        ),
    ];
    let explained = held_after_the_constraint(2_000);
    for q in &both[..2] {
        let plan = described(&explained, q);
        assert!(plan.iter().any(|op| op.contains(MARKERS)), "EXPLAIN `{q}` does not name the markers: {plan:#?}");
    }
    let (small, large) = (held_after_the_constraint(2_000), held_after_the_constraint(8_000));
    let mut failed: Vec<String> = Vec::new();
    for q in &both {
        let (_, s) = traced(&small, q);
        let (_, l) = traced(&large, q);
        if count(&s, GETS) != count(&l, GETS) {
            failed.push(format!("`{q}`: {} over 2,000, {} over 8,000", count(&s, GETS), count(&l, GETS)));
        }
    }
    for q in &both {
        let (held, oracle) = (held_after_the_constraint(2_000), world(false, 2_000));
        if run(&held, q) != run(&oracle, q) {
            failed.push(format!("`{q}` answered other rows than the walk"));
        }
    }
    assert!(
        failed.is_empty(),
        "the index kept for `k` held, read records in proportion to its label, or answered other rows:\n{}",
        failed.join("\n")
    );
}

/// EXPLAIN NAMES THE MARKERS for each read: the list, and a row's value in
/// the WHERE or in the map, which a description has no row to evaluate.
#[test]
fn explain_names_the_markers_for_a_list_and_for_a_rows_value() {
    let g = world(true, 2_000);
    for q in reads() {
        let plan = described(&g, &q);
        assert!(plan.iter().any(|op| op.contains(MARKERS)), "EXPLAIN `{q}` does not name the markers: {plan:#?}");
    }
}

/// VALUES THE MARKERS MAY NOT ENCODE: a list beside a key that is itself a
/// list, a null, a NaN, a boolean, a date and a sparse vector answers what
/// the walk answers, read and write. The markers have no form for a sparse
/// vector, which a node can hold: such a node is not left out of a list's
/// answer as one that owns nothing.
#[test]
fn a_list_holding_values_the_markers_may_not_encode_answers_the_rows_the_walk_answers() {
    let odd = "[[1, 2], engram.sparse([1, 5], [0.5, 1.5]), 'k4', null, 0.0 / 0.0, true, date('2026-01-02'), 5.0, 'k5']";
    for tail in ["RETURN e.w AS w ORDER BY w", "SET e.hits = 1 RETURN e.w AS w ORDER BY w"] {
        for q in [
            format!("MATCH (e:L) WHERE e.k IN {odd} {tail}"),
            format!("MATCH (e:L) WHERE e.k IN {odd} AND e.s IN ['a', 'b'] {tail}"),
        ] {
            let (served, oracle) = (world(true, 2_000), world(false, 2_000));
            for g in [&served, &oracle] {
                run(g, "CREATE (:L {k: [1, 2], s: 'a', w: -1}), (:L {k: true, s: 'b', w: -2}), (:L {k: date('2026-01-02'), s: 'a', w: -3}), (:L {k: 5, s: 'a', w: -4}), \
                     (:L {k: engram.sparse([1, 5], [0.5, 1.5]), s: 'b', w: -5})");
            }
            let (got, want) = (run(&served, &q), run(&oracle, &q));
            assert_eq!(want.len(), 7, "the fixture: the walk finds the five odd keys, `k4` and `k5`: {want:?}");
            assert_eq!(got, want, "`{q}` answered other rows under the constraint than the walk");
        }
    }
}

/// NUMBERS, EACH WAY AND AT THE EDGE OF A FLOAT: a stored `5.0` asked for as
/// `5` and a stored `6` as `6.0`, and the integers about 2^53, past which a
/// float holds not every one, asked for as integers and as floats. The
/// markers' form of a number decides there, and the walk says what is right,
/// one value at a time and in a list, alone and beside another key's seek.
#[test]
fn a_list_of_numbers_answers_the_rows_the_walk_answers_at_the_edge_of_a_float() {
    let make = "CREATE (:L {k: 5.0, s: 'a', w: -1}), (:L {k: 6, s: 'a', w: -2}), \
                (:L {k: 9007199254740992, s: 'a', w: -3}), (:L {k: 9007199254740993, s: 'a', w: -4}), \
                (:L {k: 9007199254740994, s: 'a', w: -5}), (:L {k: -9007199254740993, s: 'a', w: -6}), \
                (:L {k: 9223372036854775807, s: 'a', w: -7}), (:L {k: 0, s: 'a', w: -8})";
    let (served, oracle) = (world(true, 2_000), world(false, 2_000));
    run(&served, make);
    run(&oracle, make);
    let values = [
        "5", "5.0", "6", "6.0", "9007199254740992", "9007199254740992.0", "9007199254740993", "9007199254740993.0",
        "9007199254740994", "9007199254740994.0", "-9007199254740993", "-9007199254740992.0", "9223372036854775807",
        "9223372036854775807.0", "0", "0.0", "-0.0",
    ];
    let mut lists: Vec<String> = values.iter().map(|v| format!("[{v}]")).collect();
    lists.push(format!("[{}]", values.join(", ")));
    let mut wrong = Vec::new();
    for list in &lists {
        for and in ["", " AND e.s IN ['a', 'b']"] {
            let q = format!("MATCH (e:L) WHERE e.k IN {list}{and} RETURN e.w AS w ORDER BY w");
            let (got, want) = (run(&served, &q), run(&oracle, &q));
            if got != want {
                wrong.push(format!("`{q}`: {got:?}, the walk {want:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "under the constraint, other rows than the walk's:\n{}", wrong.join("\n"));
}
