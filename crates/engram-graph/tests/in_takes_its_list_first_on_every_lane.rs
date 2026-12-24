//! `IN` takes its list first on every lane (ledger L-2644): a null list is
//! unknown and an empty one false, and the left side, which may raise, is
//! not evaluated; a list with a member asks it.
//!
//! A label's members are judged a row at a time, from their columns in
//! stages, or the predicate whole over the columns. Each takes the list
//! before the left side: the per-row evaluator, and the columns, which have
//! each row's list (a column of lists, `coalesce` of one with a constant, or
//! a constant) before they evaluate the left side's column, and decline
//! where it cannot be evaluated, its error among it, to the per-row
//! evaluator. Held here over stored values whose left side raises for every
//! member whose list is null or empty, through a count, a projection, an
//! aggregate and a WITH stage, on the three arms the columnar suite
//! compares, each held to the others and to the estate's own count; and a
//! list with a member still raises on every arm.
//!
//! What the ordinary `x IN $list` costs: a row's list is read in place once
//! (`cypher.IN tested a held list in place`) and its left side evaluated
//! once, as before; against a null or an empty list the left side is not
//! evaluated at all (`cypher.IN answered by its list alone: null or empty`,
//! one a row). Counted here on the per-member arm.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, QueryResult, RunError, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The members of `:I`.
const N: i64 = 3_000;

fn params() -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("empty".to_string(), Value::List(Vec::new().into())),
        ("none".to_string(), Value::Null),
        ("ids".to_string(), Value::List((1..=10).map(Value::Int).collect::<Vec<_>>().into())),
    ])
}

fn asked(g: &Graph, src: &str) -> Result<QueryResult, RunError> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, params())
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

/// Three thousand `:I`, `k` from 1, by `k % 3`: the integer `k` as `v` and
/// the empty list as `xs`; `true` as `v` and no `xs`; and `'abc'` as `v`
/// with `xs` `[3, 4]` where `k % 6` is 2 and `[7]` where it is 5. `size(i.v)`
/// raises for the first two kinds, whose lists are empty or null.
fn estate(staged: bool, columnar: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let load = format!(
        "UNWIND range(1, {N}) AS i CREATE (:I {{k: i, \
         v: CASE i % 3 WHEN 0 THEN i WHEN 1 THEN true ELSE 'abc' END, \
         xs: CASE i % 6 WHEN 0 THEN [] WHEN 3 THEN [] WHEN 2 THEN [3, 4] WHEN 5 THEN [7] ELSE null END}})"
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

/// EVERY PREDICATE, THROUGH EVERY STATEMENT, ANSWERS ON EVERY ARM, the same
/// rows, and its count is the estate's. FAILING FIRST is a lane that asks the
/// left side against a null or an empty list and lets its error out.
#[test]
fn a_null_or_an_empty_list_answers_alone_on_every_lane() {
    let arms = arms();
    // The premise: the left side does raise, against a list with a member.
    for (arm, g) in &arms {
        let alone = warm(g, "MATCH (i:I) WHERE size(i.v) IN [3] RETURN count(i) AS n");
        assert!(alone.starts_with("ERROR"), "{arm}: the premise: `size(i.v) IN [3]` raises: {alone}");
    }
    let sixth = (1..=N).filter(|k| k % 6 == 2).count() as i64;
    let empty = (1..=N).filter(|k| k % 3 == 0).count() as i64;
    let fifth_of_six = (1..=N).filter(|k| k % 6 == 5).count() as i64;
    for (p, want) in [
        // A column of lists: true where 3 is a member, false against [] and [7], null without `xs`.
        ("size(i.v) IN i.xs", sixth),
        ("NOT (size(i.v) IN i.xs)", empty + fifth_of_six),
        // `coalesce` of the column with a constant: no `xs` is the empty list.
        ("size(i.v) IN coalesce(i.xs, [])", sixth),
        ("NOT (size(i.v) IN coalesce(i.xs, []))", N - sixth),
        // A constant: empty, and null.
        ("size(i.v) IN $empty", 0),
        ("NOT (size(i.v) IN $empty)", N),
        ("size(i.v) IN $none", 0),
        ("(size(i.v) IN $none) IS NULL", N),
    ] {
        for (form, statement) in [
            ("count", "MATCH (i:I) WHERE {P} RETURN count(i) AS n"),
            ("projection", "MATCH (i:I) WHERE i.k <= 12 RETURN i.k AS k, {P} AS a ORDER BY k"),
            ("aggregate", "MATCH (i:I) RETURN sum(CASE WHEN {P} THEN 1 ELSE 0 END) AS s"),
            ("stage", "MATCH (i:I) WITH i, {P} AS a WHERE a RETURN count(*) AS n"),
        ] {
            let q = statement.replace("{P}", p);
            let answers: Vec<String> = arms.iter().map(|(_, g)| warm(g, &q)).collect();
            assert!(!answers[2].starts_with("ERROR"), "{form}, `{p}`: the per-member walk raised: {}", answers[2]);
            assert_eq!(answers[0], answers[2], "{form}, `{p}`: staged against the per-member walk");
            assert_eq!(answers[1], answers[2], "{form}, `{p}`: the predicate whole against the per-member walk");
            if form != "projection" {
                assert_eq!(answers[2], format!("[[Int({want})]]"), "{form}, `{p}`: the estate's own answer");
            }
        }
    }
}

/// THE FINDING'S SHAPE OVER AN UNWIND: a null and an empty list answer
/// alone, a list with a member asks the left side.
#[test]
fn over_an_unwind_the_list_answers_first() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for (q, want) in [
        ("UNWIND [{v: true, xs: []}, {v: 5}] AS m RETURN size(m.v) IN m.xs AS a", "[[Bool(false)], [Null]]"),
        ("UNWIND [{v: 'ab', xs: [2]}, {v: 'abc', xs: [2]}] AS m RETURN size(m.v) IN m.xs AS a", "[[Bool(true)], [Bool(false)]]"),
    ] {
        let answer = match asked(&g, q) {
            Ok(r) => format!("{:?}", r.rows),
            Err(e) => format!("ERROR {e:?}"),
        };
        assert_eq!(answer, want, "`{q}`");
    }
}

/// WHAT THE ORDINARY `x IN $list` COSTS, IN COUNTS, on the per-member arm:
/// against an empty list every evaluation is answered by the list alone, no
/// left side evaluated; against a list with a member none is, and each reads
/// the list in place once, as before. The left side is an expression, so no
/// seek takes the conjunct away from the walk.
#[test]
fn the_ordinary_in_reads_its_list_once_a_row_and_its_left_side_only_where_needed() {
    let g = estate(true, false);
    let counted = |q: &str| {
        let _ = asked(&g, q);
        let (r, c) = engram_observe::with_counters(|| asked(&g, q));
        r.unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
        let of = |name: &str| c.get(name).copied().unwrap_or(0);
        (of("cypher.IN tested a held list in place"), of("cypher.IN answered by its list alone: null or empty"))
    };
    let (held, alone) = counted("MATCH (i:I) WHERE i.k + 0 IN $empty RETURN count(i) AS n");
    assert!(held >= N as u64, "the empty list was read in place {held} times for {N} members");
    assert_eq!(alone, held, "an evaluation against the empty list asked its left side");
    let (held, alone) = counted("MATCH (i:I) WHERE i.k + 0 IN $ids RETURN count(i) AS n");
    assert!(held >= N as u64, "the list was read in place {held} times for {N} members");
    assert_eq!(alone, 0, "a list with members was answered without its left side");
}

/// The parameters of the one-value statements, beside [`params`]: a value
/// that is no list, of three kinds, and a node's id.
fn one_params(extra: &[(&str, Value)]) -> BTreeMap<String, Value> {
    let mut p = params();
    p.insert("one".to_string(), Value::Int(3));
    p.insert("onef".to_string(), Value::Float(3.0));
    p.insert("ones".to_string(), Value::Str("3".to_string()));
    for (k, v) in extra {
        p.insert((*k).to_string(), v.clone());
    }
    p
}

fn asked_one(g: &Graph, src: &str, extra: &[(&str, Value)]) -> Result<QueryResult, RunError> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, one_params(extra))
}

/// [`warm`] with the one-value parameters.
fn warm_one(g: &Graph, src: &str, extra: &[(&str, Value)]) -> String {
    let _ = asked_one(g, src, extra);
    match asked_one(g, src, extra) {
        Ok(r) => format!("{:?}", r.rows),
        Err(e) => format!("ERROR {e:?}"),
    }
}

/// The estate of the one-value statements: [`estate`]'s members with `ys`, a
/// column of values that are lists in some rows and none in others (`[]`
/// where `k % 3` is 0, absent where it is 1, `[3, 4]` where `k % 6` is 2, and
/// the one value 3 where it is 5); `k` declared, so a seek may answer it;
/// and ten `:A`, `n` from 1, each with a `:R` to the `:I` whose `k` is its
/// `n`, for a hop's sought end.
fn one_value_estate(staged: bool, columnar: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in [
        format!(
            "UNWIND range(1, {N}) AS i CREATE (:I {{k: i, \
             v: CASE i % 3 WHEN 0 THEN i WHEN 1 THEN true ELSE 'abc' END, \
             ys: CASE i % 6 WHEN 0 THEN [] WHEN 3 THEN [] WHEN 2 THEN [3, 4] WHEN 5 THEN 3 ELSE null END}})"
        ),
        "CREATE INDEX i_k FOR (i:I) ON (i.k)".to_string(),
        "UNWIND range(1, 10) AS n CREATE (:A {n: n})".to_string(),
        "MATCH (a:A), (i:I) WHERE i.k = a.n CREATE (a)-[:R]->(i)".to_string(),
    ] {
        let s = parse_any(&q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
        run_stmt(&g, &s, params()).unwrap_or_else(|e| panic!("{q}: {e:?}"));
    }
    g.set_staged_conjuncts(staged);
    g.set_columnar_scans(columnar);
    g
}

/// A RIGHT SIDE THAT IS NO LIST IS A LIST OF THAT ONE VALUE ON EVERY LANE, as
/// the reference implementation takes it when the statement runs (the
/// ruling of 2026-12-22): a column whose values are lists in some rows and
/// one value in others, `coalesce` of it with a constant, and a constant;
/// and every seek that takes an `IN`'s values seeks the one value, or leaves
/// it to the WHERE, never finding nothing: a declared key by the WHERE, a
/// disjunction of it with an equality (L-2379), a writing start (L-2303), a
/// hop's end (L-2635), and a node's id. Each statement on the three arms,
/// held to the others and to the estate's own count. A map holds equalities
/// and no `IN`, so a start sought by its map has nothing of this.
#[test]
fn a_right_side_that_is_no_list_is_one_value_on_every_lane() {
    let arms = [
        ("staged", one_value_estate(true, true)),
        ("whole", one_value_estate(false, true)),
        ("per member", one_value_estate(true, false)),
    ];
    let count = |f: &dyn Fn(i64) -> bool| (1..=N).filter(|k| f(*k)).count() as i64;
    // The id of the member whose `k` is 7, in each arm's own graph.
    let id_of_7 = |g: &Graph| match asked(g, "MATCH (i:I {k: 7}) RETURN id(i) AS id") {
        Ok(r) => r.rows[0][0].clone(),
        Err(e) => panic!("the id of k 7: {e:?}"),
    };
    for (p, want) in [
        // A column of values that are lists in some rows and one value in others.
        ("size(i.v) IN i.ys", count(&|k| k % 6 == 2 || k % 6 == 5)),
        ("NOT (size(i.v) IN i.ys)", count(&|k| k % 3 == 0)),
        ("size(i.v) IN coalesce(i.ys, [])", count(&|k| k % 6 == 2 || k % 6 == 5)),
        // A constant that is no list, of three kinds.
        ("i.k % 7 IN $one", count(&|k| k % 7 == 3)),
        ("i.k % 7 IN $onef", count(&|k| k % 7 == 3)),
        ("i.k % 7 IN $ones", 0),
        ("NOT (i.k % 7 IN $one)", count(&|k| k % 7 != 3)),
        // The declared key, sought by its WHERE: the one value, never nothing.
        ("i.k IN $one", 1),
        ("i.k IN $onef", 1),
        ("i.k IN $ones", 0),
        ("i.k IN $one OR i.k = 5", 2),
        ("id(i) IN $oneid", 1),
    ] {
        let q = format!("MATCH (i:I) WHERE {p} RETURN count(i) AS n");
        let answers: Vec<String> = arms.iter().map(|(_, g)| warm_one(g, &q, &[("oneid", id_of_7(g))])).collect();
        assert!(!answers[2].starts_with("ERROR"), "`{p}`: the per-member walk raised: {}", answers[2]);
        assert_eq!(answers[0], answers[2], "`{p}`: staged against the per-member walk");
        assert_eq!(answers[1], answers[2], "`{p}`: the predicate whole against the per-member walk");
        assert_eq!(answers[2], format!("[[Int({want})]]"), "`{p}`: the estate's own count");
    }
    for (what, q, want) in [
        ("a hop's end", "MATCH (a:A)-[:R]->(i:I) WHERE i.k IN $one RETURN count(*) AS n", "[[Int(1)]]"),
        ("a node's id", "MATCH (i:I) WHERE id(i) IN $oneid RETURN i.k AS k", "[[Int(7)]]"),
    ] {
        for (arm, g) in &arms {
            assert_eq!(warm_one(g, q, &[("oneid", id_of_7(g))]), want, "{what}, {arm}");
        }
    }
    // A writing start sought by its WHERE: the one value is written.
    for (arm, g) in &arms {
        let wrote = asked_one(g, "MATCH (i:I) WHERE i.k IN $one SET i.hit = true RETURN count(i) AS n", &[]);
        assert_eq!(wrote.map(|r| format!("{:?}", r.rows)).unwrap_or_else(|e| format!("ERROR {e:?}")), "[[Int(1)]]", "a writing start, {arm}");
        assert_eq!(warm_one(g, "MATCH (i:I) WHERE i.hit RETURN i.k AS k", &[]), "[[Int(3)]]", "what was written, {arm}");
    }
    // The left side is asked against the one value, and what it raises is raised.
    for (arm, g) in &arms {
        let raised = warm_one(g, "MATCH (i:I) WHERE size(i.v) IN $one RETURN count(i) AS n", &[]);
        assert!(raised.starts_with("ERROR"), "{arm}: `size(i.v) IN $one` asks the left side: {raised}");
    }
}

/// The identity the member whose `k` is 8 imports in
/// [`an_identity_is_no_id_but_is_an_element_id_on_every_lane`]: an element id
/// of the reference implementation's form, which is no `n:<id>`.
const IMPORTED: &str = "4:92c0b34c-0000-4a5b-8c6d-000000000008:8";

/// Counted where a start is looked up by its id or its identity.
const LOOKED_UP: &str = "interp.seed looked its start up by its id";

/// AN IDENTITY IS NO ID, BUT IS AN ELEMENT ID, ON EVERY LANE (ledger L-2644,
/// the ruling of 2026-12-22). `id(n) IN $x`, `$x` a string that is a node's
/// identity — `n:<id>`, or one the node imported — takes `$x` as a list of
/// that one string, and `id(n)` is a number, which no string equals: no row,
/// as in the reference implementation, though the id seek looks the node up
/// by the string. What the seek looks up is a candidate the WHERE judges,
/// never the WHERE: a road that took it for the WHERE would answer the node.
/// `elementId(n) IN $x` with the same string finds it, alone. Each statement
/// on the three arms, unlabelled as written and over the label.
#[test]
fn an_identity_is_no_id_but_is_an_element_id_on_every_lane() {
    let arms = [
        ("staged", one_value_estate(true, true)),
        ("whole", one_value_estate(false, true)),
        ("per member", one_value_estate(true, false)),
    ];
    for (arm, g) in &arms {
        let id_of = |k: i64| match asked(g, &format!("MATCH (i:I {{k: {k}}}) RETURN id(i) AS id")) {
            Ok(r) => match r.rows[0][0] {
                Value::Int(id) => id,
                ref other => panic!("{arm}: the id of k {k}: {other:?}"),
            },
            Err(e) => panic!("{arm}: the id of k {k}: {e:?}"),
        };
        let (seven, eight) = (id_of(7), id_of(8));
        g.adopt_identity(eight as u64, IMPORTED).expect("the identity adopted");
        let strings = [
            ("its own identity", format!("n:{seven}"), 7, seven),
            ("its imported identity", IMPORTED.to_string(), 8, eight),
        ];
        for (what, x, k, id) in strings {
            let x = [("x", Value::Str(x))];
            for (q, want) in [
                ("MATCH (n) WHERE id(n) IN $x RETURN n", "[]".to_string()),
                ("MATCH (i:I) WHERE id(i) IN $x RETURN i.k AS k", "[]".to_string()),
                ("MATCH (i:I) WHERE id(i) IN $x RETURN count(i) AS n", "[[Int(0)]]".to_string()),
                ("MATCH (n) WHERE elementId(n) IN $x RETURN n.k AS k", format!("[[Int({k})]]")),
                ("MATCH (i:I) WHERE elementId(i) IN $x RETURN i.k AS k", format!("[[Int({k})]]")),
                ("MATCH (i:I) WHERE elementId(i) IN $x RETURN count(i) AS n", "[[Int(1)]]".to_string()),
            ] {
                assert_eq!(warm_one(g, q, &x), want, "{arm}, a node's {what}: `{q}`");
            }
            // As written: the node itself, by its element id, and no node by
            // its id.
            let by_element = asked_one(g, "MATCH (n) WHERE elementId(n) IN $x RETURN n", &x)
                .unwrap_or_else(|e| panic!("{arm}, a node's {what}, by its element id: {e:?}"));
            let alone = match by_element.rows.as_slice() {
                [row] => matches!(row.as_slice(), [Value::Node { id: found, .. }] if *found as i64 == id),
                _ => false,
            };
            assert!(
                alone,
                "{arm}, a node's {what}: `MATCH (n) WHERE elementId(n) IN $x RETURN n` is not the node alone: {:?}",
                by_element.rows
            );
            // The per-member arm looks the node up by the string, and its
            // WHERE judges it: looked up, and no row.
            if *arm == "per member" {
                let (by_id, trace) =
                    engram_observe::with_trace(|| asked_one(g, "MATCH (n) WHERE id(n) IN $x RETURN n", &x));
                let by_id = by_id.unwrap_or_else(|e| panic!("{arm}, a node's {what}, by its id: {e:?}"));
                assert!(
                    trace.counters().get(LOOKED_UP).copied().unwrap_or(0) >= 1,
                    "the fixture, {arm}, a node's {what}: the seek did not look the node up by the string, so this \
                     holds nothing of a look-up the WHERE judges: {:?}",
                    trace.counters()
                );
                assert!(
                    by_id.rows.is_empty(),
                    "{arm}, a node's {what}: the look-up was taken for the WHERE: {:?}",
                    by_id.rows
                );
            }
        }
    }
}
