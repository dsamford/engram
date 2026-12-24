#![allow(non_snake_case)]
//! Filtered vector search, the remediation plan's D2: an index declares its
//! ADDITIONAL properties with `WITH [n.a, …]` (Neo4j 2026.01), a search
//! tests them INSIDE the index, and Cypher 25's `SEARCH` clause is the
//! surface, strictly as Neo4j defines it.
//!
//! What this file holds the engine to:
//!
//! * the declaration persists, and `SHOW INDEXES` lists the vector property
//!   and then the additional ones in `properties`, as Neo4j does;
//! * a filtered search answers exactly as brute force over the passing rows
//!   on the exact arm, and on the approximate arm returns `min(k, passing)`
//!   rows that all pass — a post-filter of a fixed top k could return fewer
//!   while more matching rows existed;
//! * Neo4j's rules and messages: an undeclared property, two predicates in
//!   one direction, an equality beside a range, `IN` without a list;
//! * the filter columns are a derived structure like the vectors: a write to
//!   a filter property is caught up, a value of an unsupported type is held
//!   as null, and a filter property first written after the build is found;
//! * a transaction's filtered search answers from committed values;
//! * the SEARCH clause — a CLAUSE, not a procedure call in disguise: in-index
//!   WHERE, reversed comparisons, the MATCH's labels, properties and WHEREs
//!   as post-filters, SCORE AS, a null FOR, a FOR over an earlier variable,
//!   OPTIONAL MATCH's null row, fulltext SEARCH with SKIP, the scope rules,
//!   and every refusal Neo4j documents.

use std::collections::BTreeMap;

use engram_cypher::{Clause, FilterOp as CypherFilterOp, Query, Stmt, Value, parse_any};
use engram_graph::{FilterOp, Graph, QueryResult, VectorArm, VectorFilter, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn run_p(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> QueryResult {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn run(g: &Graph, src: &str) -> QueryResult {
    run_p(g, src, BTreeMap::new())
}

/// The error text of a statement that must fail, at parse or at run.
fn refused(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> String {
    match parse_any(src) {
        Err(e) => e.to_string(),
        Ok(stmt) => match run_stmt(g, &stmt, params) {
            Err(e) => e.to_string(),
            Ok(r) => panic!("`{src}` was not refused: {:?}", r.rows),
        },
    }
}

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn seeded_vec(seed: u64, dim: usize) -> Vec<f64> {
    (0..dim)
        .map(|i| {
            let r = splitmix(seed.wrapping_mul(31).wrapping_add(i as u64));
            ((r >> 11) as f64 / (1u64 << 53) as f64) * 2.0 - 1.0
        })
        .collect()
}

fn list(v: &[f64]) -> Value {
    Value::List(v.iter().copied().map(Value::Float).collect::<Vec<_>>().into())
}

const DIM: usize = 8;

/// Movie `i`: embedding seeded by `i`, `rating` = i mod 10, `year` =
/// 1950 + i mod 70, `genre` one of three.
fn movie(g: &Graph, i: i64) -> u64 {
    let mut p = BTreeMap::new();
    p.insert("i".to_string(), Value::Int(i));
    p.insert("title".to_string(), Value::Str(format!("m{i}")));
    p.insert("embedding".to_string(), list(&seeded_vec(i as u64, DIM)));
    p.insert("rating".to_string(), Value::Int(i % 10));
    p.insert("year".to_string(), Value::Int(1950 + i % 70));
    p.insert("genre".to_string(), Value::Str(["drama", "comedy", "noir"][(i % 3) as usize].into()));
    g.create_node(&["Movie".to_string()], &p).expect("node")
}

fn movies(n: i64) -> Graph {
    let g = graph();
    run(
        &g,
        "CREATE VECTOR INDEX mi FOR (m:Movie) ON m.embedding WITH [m.rating, m.year, m.genre]",
    );
    for i in 0..n {
        movie(&g, i);
    }
    g
}

fn f(prop: &str, op: FilterOp, operand: Value) -> VectorFilter {
    VectorFilter {
        prop: prop.into(),
        op,
        operand,
    }
}

fn i_of(n: &Value) -> i64 {
    match n {
        Value::Node { props, .. } => match props.get("i") {
            Some(Value::Int(i)) => *i,
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

/// Brute force: every movie `0..n` passing `keep`, scored on Neo4j's cosine
/// scale, best first then by id.
fn brute(n: i64, q: &[f64], k: usize, keep: impl Fn(i64) -> bool) -> Vec<i64> {
    let qn = q.iter().map(|x| x * x).sum::<f64>().sqrt();
    let mut all: Vec<(f64, i64)> = (0..n)
        .filter(|i| keep(*i))
        .map(|i| {
            let v = seeded_vec(i as u64, DIM);
            let dot: f64 = v.iter().zip(q).map(|(a, b)| a * b).sum();
            let cos = dot / (v.iter().map(|x| x * x).sum::<f64>().sqrt() * qn);
            (((1.0 + cos) / 2.0).max(0.0), i)
        })
        .collect();
    all.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    all.into_iter().take(k).map(|(_, i)| i).collect()
}

fn search(g: &Graph, k: usize, q: &[f64], filters: &[VectorFilter]) -> (Vec<i64>, VectorArm, Option<usize>) {
    let (hits, plan) = g.vector_search("mi", k, q, filters).expect("search");
    (hits.iter().map(|(n, _)| i_of(n)).collect(), plan.arm, plan.passing)
}

// ── The declaration ──────────────────────────────────────────────────────

#[test]
fn the_additional_properties_persist_and_are_listed_after_the_vector_property() {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    run(
        &g,
        "CREATE VECTOR INDEX mi FOR (m:Movie) ON m.embedding WITH [m.releaseDate, m.rating] \
         OPTIONS {indexConfig: {`vector.dimensions`: 3}}",
    );
    let reopened = Graph::new(store, Realm(1), Namespace(1));
    for g in [&g, &reopened] {
        let r = run(g, "SHOW INDEXES");
        let col = r.columns.iter().position(|c| c == "properties").expect("properties");
        let name = r.columns.iter().position(|c| c == "name").expect("name");
        let row = r
            .rows
            .iter()
            .find(|row| row[name] == Value::Str("mi".into()))
            .expect("the index is listed");
        assert_eq!(
            row[col],
            Value::List(
                vec![
                    Value::Str("embedding".into()),
                    Value::Str("releaseDate".into()),
                    Value::Str("rating".into()),
                ]
                .into()
            )
        );
    }
}

#[test]
fn an_index_without_WITH_is_the_row_an_older_build_wrote() {
    let g = graph();
    run(&g, "CREATE VECTOR INDEX plain FOR (m:Movie) ON m.embedding");
    let Some(engram_graph::IndexDef::Vector { config, .. }) = g.index_def("plain").expect("reads") else {
        panic!("a vector index");
    };
    assert!(config.filter_props.is_empty());
}

#[test]
fn a_WITH_list_naming_the_vector_property_or_a_property_twice_is_refused() {
    let g = graph();
    let e = refused(&g, "CREATE VECTOR INDEX a FOR (m:Movie) ON m.embedding WITH [m.embedding]", BTreeMap::new());
    assert!(e.contains("vector property itself"), "{e}");
    let e = refused(&g, "CREATE VECTOR INDEX b FOR (m:Movie) ON m.embedding WITH [m.a, m.a]", BTreeMap::new());
    assert!(e.contains("listed twice"), "{e}");
    // A property of another variable is a parse refusal.
    assert!(parse_any("CREATE VECTOR INDEX c FOR (m:Movie) ON m.embedding WITH [x.a]").is_err());
}

// ── Answers ──────────────────────────────────────────────────────────────

#[test]
fn a_filtered_search_on_the_exact_arm_is_brute_force_over_the_passing_rows() {
    let n = 400;
    let g = movies(n);
    let q = seeded_vec(9_999, DIM);
    type Case = (Vec<VectorFilter>, Box<dyn Fn(i64) -> bool>);
    let cases: Vec<Case> = vec![
        (vec![f("rating", FilterOp::Eq, Value::Int(3))], Box::new(|i| i % 10 == 3)),
        (vec![f("rating", FilterOp::Gt, Value::Int(6))], Box::new(|i| i % 10 > 6)),
        (vec![f("year", FilterOp::Le, Value::Int(1960))], Box::new(|i| 1950 + i % 70 <= 1960)),
        (
            vec![f("genre", FilterOp::In, Value::List(vec![Value::Str("noir".into()), Value::Str("drama".into())].into()))],
            Box::new(|i| i % 3 != 1),
        ),
        (
            vec![
                f("rating", FilterOp::Ge, Value::Int(2)),
                f("rating", FilterOp::Lt, Value::Int(5)),
                f("genre", FilterOp::Eq, Value::Str("comedy".into())),
            ],
            Box::new(|i| (2..5).contains(&(i % 10)) && i % 3 == 1),
        ),
        // An integer filter compared with a float operand, as Cypher compares.
        (vec![f("rating", FilterOp::Lt, Value::Float(1.5))], Box::new(|i| i % 10 < 2)),
    ];
    for (filters, keep) in &cases {
        let want = brute(n, &q, 10, keep);
        let (got, arm, passing) = search(&g, 10, &q, filters);
        assert_eq!(arm, VectorArm::Exact, "{filters:?}");
        assert_eq!(passing, Some((0..n).filter(|i| keep(*i)).count()), "{filters:?}");
        assert_eq!(got, want, "{filters:?}");
    }
}

#[test]
fn a_filtered_search_on_the_ann_arm_returns_min_k_passing_rows_that_all_pass() {
    let n = 3_000;
    let g = movies(n);
    // A crossover of 8 puts the broad and middling filters on the HNSW: the
    // exact scan's allowance grows with the beam a filtered search would run
    // (see `a_filtered_searchs_exact_allowance_grows_with_its_beam`).
    g.set_vector_exact_max(8);
    for (seed, filters, keep, on_ann) in [
        // Broad (70%), middling (10%) and selective (about 0.5%: 15 rows).
        (1u64, vec![f("rating", FilterOp::Ge, Value::Int(3))], (|i: i64| i % 10 >= 3) as fn(i64) -> bool, true),
        (2, vec![f("rating", FilterOp::Eq, Value::Int(4))], |i: i64| i % 10 == 4, true),
        (
            3,
            vec![f("year", FilterOp::Eq, Value::Int(1999)), f("genre", FilterOp::Eq, Value::Str("noir".into()))],
            |i: i64| 1950 + i % 70 == 1999 && i % 3 == 2,
            false,
        ),
    ] {
        let q = seeded_vec(50_000 + seed, DIM);
        let passing = (0..n).filter(|i| keep(*i)).count();
        let k = 20;
        let (got, arm, reported) = search(&g, k, &q, &filters);
        assert_eq!(reported, Some(passing));
        assert_eq!(got.len(), k.min(passing), "{filters:?} on {arm:?}");
        assert!(got.iter().all(|i| keep(*i)), "every returned row passes: {got:?}");
        let want = brute(n, &q, k, keep);
        let overlap = got.iter().filter(|i| want.contains(i)).count();
        assert!(
            overlap as f64 >= 0.9 * want.len() as f64,
            "{filters:?} on {arm:?}: recall {overlap}/{}",
            want.len()
        );
        if on_ann {
            assert_ne!(arm, VectorArm::Exact, "{filters:?}: past the allowance the HNSW answers");
        } else {
            assert_eq!(arm, VectorArm::Exact, "{filters:?}: 15 rows are scanned");
        }
    }
}

/// `k` = 10 at the default expansion asks the HNSW for 20 (a 400 beam); a
/// filter passing a fraction `s` asks it for `40 / s` candidates, a beam four
/// times that. The exact scan's allowance is the crossover scaled by the
/// ratio of the two beams.
#[test]
fn a_filtered_searchs_exact_allowance_grows_with_its_beam() {
    let n = 3_000;
    let g = movies(n);
    g.set_vector_exact_max(100);
    let q = seeded_vec(77_000, DIM);
    // 10% (300 rows): a request for 400 candidates, a 1,600 beam, four times
    // the unfiltered one, so up to 400 rows are scanned: 300 are.
    let ten = vec![f("rating", FilterOp::Eq, Value::Int(4))];
    let (got, arm, passing) = search(&g, 10, &q, &ten);
    assert_eq!((arm, passing), (VectorArm::Exact, Some(300)), "300 rows under a 400-row allowance");
    assert_eq!(got, brute(n, &q, 10, |i| i % 10 == 4), "the exact arm is brute force");
    // 70% (2,100 rows): a request for 58 candidates keeps the 400 beam, the
    // allowance stays 100, and the HNSW answers.
    let broad = vec![f("rating", FilterOp::Ge, Value::Int(3))];
    let (got, arm, passing) = search(&g, 10, &q, &broad);
    assert_eq!(passing, Some(2_100));
    assert!(matches!(arm, VectorArm::Ann { .. }), "{arm:?}");
    assert_eq!(got.len(), 10);
    // Under the flat crossover alone the 10% filter would have gone to the
    // HNSW: 300 rows are past 100. Held at a crossover of 25, the allowance
    // (100) is below 300 and the HNSW answers it too.
    g.set_vector_exact_max(25);
    let (_, arm, _) = search(&g, 10, &q, &ten);
    assert_ne!(arm, VectorArm::Exact, "{arm:?}");
}

#[test]
fn an_unfiltered_search_is_unchanged_and_reports_no_passing_count() {
    let g = movies(50);
    let q = seeded_vec(7, DIM);
    let (got, arm, passing) = search(&g, 5, &q, &[]);
    assert_eq!((arm, passing), (VectorArm::Exact, None));
    assert_eq!(got, brute(50, &q, 5, |_| true));
    let (hits, _) = g.vector_query("mi", 5, &q).expect("query");
    assert_eq!(hits.iter().map(|(n, _)| i_of(n)).collect::<Vec<_>>(), got);
}

// ── Neo4j's rules ────────────────────────────────────────────────────────

#[test]
fn a_predicate_on_an_undeclared_property_is_refused_with_neo4js_message() {
    let g = movies(10);
    let e = g
        .vector_search("mi", 3, &seeded_vec(1, DIM), &[f("title", FilterOp::Eq, Value::Str("m1".into()))])
        .expect_err("undeclared");
    assert!(
        e.to_string().contains(
            "The property `title` is not an additional property for vector search with filters on \
             the vector index `mi`."
        ),
        "{e}"
    );
}

#[test]
fn neo4js_predicate_rules_are_kept() {
    let g = movies(10);
    let q = seeded_vec(1, DIM);
    for filters in [
        vec![f("rating", FilterOp::Gt, Value::Int(1)), f("rating", FilterOp::Ge, Value::Int(2))],
        vec![f("rating", FilterOp::Lt, Value::Int(9)), f("rating", FilterOp::Le, Value::Int(8))],
        vec![f("rating", FilterOp::Eq, Value::Int(1)), f("rating", FilterOp::Lt, Value::Int(5))],
        vec![f("rating", FilterOp::Gt, Value::Int(1)), f("rating", FilterOp::In, Value::List(vec![].into()))],
        vec![f("rating", FilterOp::Eq, Value::Int(1)), f("rating", FilterOp::Eq, Value::Int(1))],
    ] {
        let e = g.vector_search("mi", 3, &q, &filters).expect_err("refused");
        assert!(e.to_string().contains("at most one predicate per direction"), "{filters:?}: {e}");
    }
    // A range from both sides is the documented shape.
    g.vector_search(
        "mi",
        3,
        &q,
        &[f("rating", FilterOp::Gt, Value::Int(1)), f("rating", FilterOp::Lt, Value::Int(5))],
    )
    .expect("a bounded range");
    let e = g
        .vector_search("mi", 3, &q, &[f("rating", FilterOp::In, Value::Int(1))])
        .expect_err("IN without a list");
    assert!(e.to_string().contains("needs a list"), "{e}");
    let e = g
        .vector_search("mi", 3, &q, &[f("rating", FilterOp::Eq, Value::List(vec![Value::Int(1)].into()))])
        .expect_err("a list operand");
    assert!(e.to_string().contains("only `IN` takes a list"), "{e}");
}

// ── The filter columns are derived and caught up ─────────────────────────

#[test]
fn a_write_to_a_filter_property_alone_is_caught_up() {
    let g = movies(200);
    let q = seeded_vec(3, DIM);
    let nine = [f("rating", FilterOp::Eq, Value::Int(99))];
    assert!(search(&g, 5, &q, &nine).0.is_empty());
    // Re-rate one movie: only the filter property changes.
    run(&g, "MATCH (m:Movie {i: 17}) SET m.rating = 99");
    assert_eq!(search(&g, 5, &q, &nine).0, vec![17]);
    let stats = g.vector_index_stats("mi");
    assert_eq!(stats.len(), 1);
    assert_eq!(stats[0].pending, 1, "caught up as one change, not rebuilt: {stats:?}");
    // And back.
    run(&g, "MATCH (m:Movie {i: 17}) SET m.rating = 7");
    assert!(search(&g, 5, &q, &nine).0.is_empty());
    assert_eq!(g.vector_index_stats("mi")[0].pending, 0, "the base's own value again");
    // Removing the property: null passes nothing.
    run(&g, "MATCH (m:Movie {i: 17}) REMOVE m.rating");
    let (got, _, _) = search(&g, 300, &q, &[f("rating", FilterOp::Ge, Value::Int(0))]);
    assert_eq!(got.len(), 199);
    assert!(!got.contains(&17));
}

#[test]
fn a_filter_value_of_an_unsupported_type_is_held_as_null() {
    let g = movies(20);
    run(&g, "MATCH (m:Movie {i: 4}) SET m.genre = ['noir', 'drama']");
    let q = seeded_vec(1, DIM);
    let (got, _, _) = search(&g, 50, &q, &[f("genre", FilterOp::In, Value::List(vec![Value::Str("noir".into()), Value::Str("drama".into()), Value::Str("comedy".into())].into()))]);
    assert_eq!(got.len(), 19, "a list-valued filter property passes nothing, as Neo4j holds it as null");
    assert!(!got.contains(&4));
}

#[test]
fn a_filter_property_first_written_after_the_build_is_found() {
    let g = movies(30);
    let q = seeded_vec(2, DIM);
    // `awards` has never been written, so the index is built without it.
    run(&g, "CREATE VECTOR INDEX aw FOR (m:Movie) ON m.embedding WITH [m.awards]");
    let awards = [f("awards", FilterOp::Gt, Value::Int(0))];
    assert!(g.vector_search("aw", 5, &q, &awards).expect("search").0.is_empty());
    run(&g, "MATCH (m:Movie {i: 11}) SET m.awards = 3");
    let (hits, _) = g.vector_search("aw", 5, &q, &awards).expect("search");
    assert_eq!(hits.iter().map(|(n, _)| i_of(n)).collect::<Vec<_>>(), vec![11]);
}

#[test]
fn a_membership_move_is_caught_up_for_the_filter_too() {
    let g = movies(40);
    let q = seeded_vec(5, DIM);
    let three = [f("rating", FilterOp::Eq, Value::Int(3))];
    assert_eq!(search(&g, 10, &q, &three).0.len(), 4);
    run(&g, "MATCH (m:Movie {i: 13}) REMOVE m:Movie SET m:Archived");
    assert_eq!(search(&g, 10, &q, &three).0.len(), 3);
    run(&g, "MATCH (m:Archived {i: 13}) SET m:Movie");
    assert_eq!(search(&g, 10, &q, &three).0.len(), 4);
}

#[test]
fn a_transactions_filtered_search_answers_from_committed_values() {
    let g = movies(30);
    let q = seeded_vec(8, DIM);
    let top = [f("rating", FilterOp::Eq, Value::Int(42))];
    let _ = search(&g, 5, &q, &top);
    let txn = g.open_txn();
    let (txn, inside) = g.with_txn(txn, || {
        run(&g, "MATCH (m:Movie {i: 6}) SET m.rating = 42");
        search(&g, 5, &q, &top).0
    });
    assert!(inside.is_empty(), "Neo4j's rule: an index search does not see the transaction's own writes");
    g.commit_owned(txn).expect("commit");
    assert_eq!(search(&g, 5, &q, &top).0, vec![6], "found once committed");
}

// ── The procedure ────────────────────────────────────────────────────────

fn qparams(q: &[f64]) -> BTreeMap<String, Value> {
    let mut p = BTreeMap::new();
    p.insert("q".to_string(), list(q));
    p
}

fn col_i(r: &QueryResult, col: &str) -> Vec<i64> {
    let c = r.columns.iter().position(|x| x == col).unwrap_or_else(|| panic!("no `{col}` in {:?}", r.columns));
    r.rows
        .iter()
        .map(|row| match &row[c] {
            Value::Int(i) => *i,
            other => panic!("{other:?}"),
        })
        .collect()
}

#[test]
fn the_procedure_takes_triples_or_an_equality_map() {
    let g = movies(120);
    let q = seeded_vec(21, DIM);
    let want = brute(120, &q, 4, |i| i % 10 == 2 && i % 3 == 0);
    let r = run_p(
        &g,
        "CALL engram.vector.search('mi', 4, $q, {filter: [['rating', '=', 2], ['genre', 'IN', ['drama']]]}) \
         YIELD node, score RETURN node.i AS i",
        qparams(&q),
    );
    assert_eq!(col_i(&r, "i"), want);
    let r = run_p(
        &g,
        "CALL engram.vector.search('mi', 4, $q, {filter: {rating: 2, genre: 'drama'}}) \
         YIELD node, elementId RETURN node.i AS i, elementId",
        qparams(&q),
    );
    assert_eq!(col_i(&r, "i"), want);
    assert!(matches!(&r.rows[0][1], Value::Str(s) if s.starts_with("n:")));
    // A null query is no rows, not an error.
    let r = run(&g, "CALL engram.vector.search('mi', 4, null) YIELD node RETURN node");
    assert!(r.rows.is_empty());
}

#[test]
fn the_procedure_refuses_what_it_cannot_honour() {
    let g = movies(10);
    let p = qparams(&seeded_vec(1, DIM));
    let e = refused(&g, "CALL engram.vector.search('mi', 3, $q, {filter: [['rating', '<>', 2]]}) YIELD node RETURN node", p.clone());
    assert!(e.contains("not a vector search filter operator"), "{e}");
    let e = refused(&g, "CALL engram.vector.search('mi', 3, $q, {fliter: {rating: 2}}) YIELD node RETURN node", p.clone());
    assert!(e.contains("`fliter` is not a vector search option"), "{e}");
    let e = refused(&g, "CALL engram.vector.search('mi', 3, $q, {space: 'bgem3@1'}) YIELD node RETURN node", p.clone());
    assert!(e.contains("declares none"), "{e}");
    run(
        &g,
        "CREATE VECTOR INDEX sp FOR (m:Movie) ON m.embedding OPTIONS {indexConfig: {`engram.space`: 'bgem3@1'}}",
    );
    let e = refused(&g, "CALL engram.vector.search('sp', 3, $q, {space: 'e5@2'}) YIELD node RETURN node", p.clone());
    assert!(e.contains("holds `bgem3@1`"), "{e}");
    let r = run_p(&g, "CALL engram.vector.search('sp', 3, $q, {space: 'bgem3@1'}) YIELD node RETURN node", p);
    assert_eq!(r.rows.len(), 3);
}

// ── The SEARCH clause ────────────────────────────────────────────────────

#[test]
fn the_SEARCH_clause_filters_in_the_index_and_scores_as_the_procedure_does() {
    let g = movies(150);
    let q = seeded_vec(33, DIM);
    let clause = run_p(
        &g,
        "MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR $q WHERE m.rating > 6 LIMIT 5) SCORE AS s \
         RETURN m.i AS i, s",
        qparams(&q),
    );
    let proc = run_p(
        &g,
        "CALL engram.vector.search('mi', 5, $q, {filter: [['rating', '>', 6]]}) YIELD node, score \
         RETURN node.i AS i, score AS s",
        qparams(&q),
    );
    assert_eq!(clause.rows, proc.rows);
    assert_eq!(col_i(&clause, "i"), brute(150, &q, 5, |i| i % 10 > 6));
    for row in &clause.rows {
        assert!(matches!(row[1], Value::Float(s) if (0.0..=1.0).contains(&s)), "{row:?}");
    }
    // Reversed: `6 < m.rating` is the same predicate.
    let reversed = run_p(
        &g,
        "MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR $q WHERE 6 < m.rating LIMIT 5) SCORE AS s \
         RETURN m.i AS i, s",
        qparams(&q),
    );
    assert_eq!(reversed.rows, clause.rows);
    // A range from both sides, and IN.
    let r = run_p(
        &g,
        "MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR $q \
           WHERE m.year > 1960 AND 1990 > m.year AND m.genre IN ['noir'] LIMIT 5) RETURN m.i AS i",
        qparams(&q),
    );
    assert_eq!(col_i(&r, "i"), brute(150, &q, 5, |i| (1961..1990).contains(&(1950 + i % 70)) && i % 3 == 2));
}

#[test]
fn the_MATCHs_labels_properties_and_WHEREs_are_post_filters_on_the_top_k() {
    let g = movies(100);
    let q = seeded_vec(44, DIM);
    let top10 = brute(100, &q, 10, |_| true);
    // Mark three of the top ten as favourites.
    for i in &top10[..3] {
        run(&g, &format!("MATCH (m:Movie {{i: {i}}}) SET m:Favorite"));
    }
    // A label predicate post-filters the index's top 10: three rows.
    let r = run_p(
        &g,
        "MATCH (m:Movie:Favorite) SEARCH m IN (VECTOR INDEX mi FOR $q LIMIT 10) RETURN m.i AS i",
        qparams(&q),
    );
    assert_eq!(col_i(&r, "i"), top10[..3].to_vec());
    // A property map and both WHERE positions post-filter the same way.
    let genre = ["drama", "comedy", "noir"][(top10[0] % 3) as usize];
    let want: Vec<i64> = top10.iter().copied().filter(|i| i % 3 == top10[0] % 3 && i % 10 >= 2).collect();
    assert!(!want.is_empty() && want.len() < 10, "the fixture must post-filter something: {want:?}");
    for src in [
        format!(
            "MATCH (m:Movie {{genre: '{genre}'}}) WHERE m.rating >= 2 \
             SEARCH m IN (VECTOR INDEX mi FOR $q LIMIT 10) RETURN m.i AS i"
        ),
        format!(
            "MATCH (m:Movie {{genre: '{genre}'}}) \
             SEARCH m IN (VECTOR INDEX mi FOR $q LIMIT 10) WHERE m.rating >= 2 RETURN m.i AS i"
        ),
    ] {
        assert_eq!(col_i(&run_p(&g, &src, qparams(&q)), "i"), want, "{src}");
    }
    // Where the same test goes INSIDE the index instead, k rows come back.
    let r = run_p(
        &g,
        &format!(
            "MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR $q \
             WHERE m.genre = '{genre}' AND m.rating >= 2 LIMIT 10) RETURN m.i AS i"
        ),
        qparams(&q),
    );
    assert_eq!(r.rows.len(), 10);
}

#[test]
fn a_null_FOR_is_no_rows_and_FOR_may_read_an_earlier_variable() {
    let g = movies(60);
    let r = run(
        &g,
        "MATCH (a:Movie {i: 5}) MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR a.missing LIMIT 3) RETURN m",
    );
    assert!(r.rows.is_empty());
    let r = run(
        &g,
        "MATCH (a:Movie {i: 5}) MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR a.embedding LIMIT 3) \
         SCORE AS s RETURN a.i AS a, m.i AS i, s",
    );
    assert_eq!(col_i(&r, "i"), brute(60, &seeded_vec(5, DIM), 3, |_| true));
    assert_eq!(col_i(&r, "i")[0], 5, "a movie is its own nearest neighbour");
    assert_eq!(col_i(&r, "a"), vec![5, 5, 5]);
    // The filter's operand may read the earlier variable too.
    let r = run(
        &g,
        "MATCH (a:Movie {i: 5}) MATCH (m:Movie) \
         SEARCH m IN (VECTOR INDEX mi FOR a.embedding WHERE m.rating >= a.rating LIMIT 60) RETURN m.i AS i",
    );
    let got = col_i(&r, "i");
    assert_eq!(got.len(), 30);
    assert!(got.iter().all(|i| i % 10 >= 5));
}

#[test]
fn a_fulltext_SEARCH_takes_SKIP_and_matches_the_procedure() {
    let g = graph();
    run(&g, "CREATE FULLTEXT INDEX names FOR (p:Person) ON EACH [p.name]");
    for (i, name) in ["nils one", "nils two", "nils three", "anna", "nils four"].iter().enumerate() {
        run(&g, &format!("CREATE (:Person {{i: {i}, name: '{name}'}})"));
    }
    let clause = run(
        &g,
        "MATCH (n) SEARCH n IN (FULLTEXT INDEX names FOR 'nils' SKIP 1 LIMIT 2) SCORE AS score \
         RETURN n.i AS i, score",
    );
    let proc = run(
        &g,
        "CALL db.index.fulltext.queryNodes('names', 'nils', {skip: 1, limit: 2}) YIELD node, score \
         RETURN node.i AS i, score",
    );
    assert_eq!(clause.rows.len(), 2);
    assert_eq!(clause.rows, proc.rows);
    let offset = run(
        &g,
        "MATCH (n) SEARCH n IN (FULLTEXT INDEX names FOR 'nils' OFFSET 1 LIMIT 2) SCORE AS score \
         RETURN n.i AS i, score",
    );
    assert_eq!(offset.rows, clause.rows);
    let r = run(&g, "MATCH (n) SEARCH n IN (FULLTEXT INDEX names FOR null LIMIT 2) RETURN n");
    assert!(r.rows.is_empty());
}

#[test]
fn every_refusal_neo4j_documents_is_a_refusal_here() {
    let g = movies(5);
    let p = || qparams(&seeded_vec(1, DIM));
    for (src, says) in [
        (
            "MATCH (m:Movie {i: 1}) MATCH (movie:Movie) SEARCH movie IN (VECTOR INDEX mi FOR $q WHERE m.rating > 8 LIMIT 4) RETURN movie",
            "The variable `m` in a vector search filter property predicate must be the same as the search clause binding variable `movie`",
        ),
        (
            "MATCH (movie:Movie) SEARCH movie IN (VECTOR INDEX mi FOR $q WHERE movie.rating > 8 AND movie.title > 'L' LIMIT 4) RETURN movie",
            "The property `title` is not an additional property",
        ),
        ("MATCH (movie:Movie) SEARCH node IN (VECTOR INDEX mi FOR $q LIMIT 4) RETURN movie", "invalid search variable reference"),
        ("MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR $q WHERE m.rating <> 1 LIMIT 4) RETURN m", "joined by AND"),
        ("MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR $q WHERE m.rating = 1 OR m.rating = 2 LIMIT 4) RETURN m", "joined by AND"),
        ("MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR $q SKIP 1 LIMIT 4) RETURN m", "SKIP and OFFSET are for FULLTEXT"),
        ("MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR m.embedding LIMIT 4) RETURN m", "does not use `m`"),
        ("MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR $q WHERE m.rating > m.year LIMIT 4) RETURN m", "does not use `m`"),
        ("MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR $q) RETURN m", "LIMIT"),
        ("MATCH (a)-[:R]->(m:Movie) SEARCH m IN (VECTOR INDEX mi FOR $q LIMIT 4) RETURN m", "a single node pattern"),
        ("MATCH (m:Movie) SEARCH m IN (FULLTEXT INDEX mi FOR 'x' WHERE m.rating > 1 LIMIT 4) RETURN m", "no WHERE inside a FULLTEXT"),
        ("MATCH (m:Movie) SEARCH m IN (FULLTEXT INDEX mi FOR 'x' WITH ANALYZER 'english' LIMIT 4) RETURN m", "no query-time analyzer"),
    ] {
        let e = refused(&g, src, p());
        assert!(e.contains(says), "`{src}`\n  said: {e}\n  want: {says}");
    }
}

#[test]
fn search_is_still_a_name_everywhere_else() {
    // SEARCH and SCORE are contextual words, not reserved ones.
    let g = graph();
    run(&g, "CREATE (:Doc {search: 1, score: 2})");
    let r = run(&g, "MATCH (search:Doc) WITH search AS score RETURN score.search AS s, score.score AS t");
    assert_eq!(r.rows, vec![vec![Value::Int(1), Value::Int(2)]]);
}

#[test]
fn SEARCH_parses_to_a_clause_of_its_own() {
    let stmt = parse_any(
        "MATCH (m:Movie) WHERE m.i > 1 SEARCH m IN (VECTOR INDEX mi FOR $q \
         WHERE 5 > m.rating AND m.genre IN ['noir'] LIMIT 3) SCORE AS s WHERE s > 0.5 RETURN m",
    )
    .expect("parses");
    let Stmt::Query(Query::Single(q)) = stmt else {
        panic!("a single query");
    };
    let Clause::Search(search) = &q.clauses[0] else {
        panic!("a SEARCH clause, not a desugared CALL: {:?}", q.clauses[0]);
    };
    assert_eq!(search.var, "m");
    assert_eq!(search.index, "mi");
    assert_eq!(search.score.as_deref(), Some("s"));
    assert!(!search.optional);
    let ops: Vec<(&str, CypherFilterOp)> =
        search.filters.iter().map(|f| (f.prop.as_str(), f.op)).collect();
    assert_eq!(
        ops,
        [("rating", CypherFilterOp::Lt), ("genre", CypherFilterOp::In)],
        "`5 > m.rating` is flipped to `m.rating < 5`"
    );
    assert!(search.post.is_some(), "the label and both WHEREs post-filter");
    assert!(matches!(q.clauses[1], Clause::Return { .. }));
}

#[test]
fn an_OPTIONAL_search_keeps_a_null_row_where_nothing_survives() {
    let g = movies(60);
    let q = seeded_vec(12, DIM);
    let r = run_p(
        &g,
        "UNWIND [3, 99] AS want \
         OPTIONAL MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR $q WHERE m.rating = want LIMIT 2) \
         SCORE AS s RETURN want, m.i AS i, s",
        qparams(&q),
    );
    let want3 = brute(60, &q, 2, |i| i % 10 == 3);
    assert_eq!(r.rows.len(), 3, "{:?}", r.rows);
    assert_eq!(r.rows[0][0], Value::Int(3));
    assert_eq!(r.rows[0][1], Value::Int(want3[0]));
    assert_eq!(r.rows[1][1], Value::Int(want3[1]));
    assert_eq!(r.rows[2], vec![Value::Int(99), Value::Null, Value::Null], "the null row");
    // Without OPTIONAL the row with no hits is gone.
    let r = run_p(
        &g,
        "UNWIND [3, 99] AS want \
         MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR $q WHERE m.rating = want LIMIT 2) \
         RETURN want, m.i AS i",
        qparams(&q),
    );
    assert_eq!(r.rows.len(), 2);
    // A post-filter that removes every hit leaves the null row too, and a
    // null FOR under OPTIONAL is one null row, as Neo4j documents.
    let r = run_p(
        &g,
        "OPTIONAL MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR $q LIMIT 2) WHERE m.i < 0 RETURN m",
        qparams(&q),
    );
    assert_eq!(r.rows, vec![vec![Value::Null]]);
    let r = run(
        &g,
        "MATCH (a:Movie {i: 1}) OPTIONAL MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR a.nothing LIMIT 4) \
         RETURN a.i AS a, m",
    );
    assert_eq!(r.rows, vec![vec![Value::Int(1), Value::Null]]);
}

#[test]
fn a_SEARCH_binds_new_names_and_does_not_end_a_statement() {
    let g = movies(5);
    let p = || qparams(&seeded_vec(1, DIM));
    for (src, says) in [
        (
            "MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR $q LIMIT 2)",
            "cannot conclude with MATCH",
        ),
        (
            "MATCH (m:Movie {i: 1}) WITH m MATCH (m) SEARCH m IN (VECTOR INDEX mi FOR $q LIMIT 2) RETURN m",
            "invalid search variable reference",
        ),
        (
            "WITH 1 AS s MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR $q LIMIT 2) SCORE AS s RETURN s",
            "`s` is already bound",
        ),
        (
            "MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR later LIMIT 2) RETURN m",
            "Variable `later` not defined",
        ),
        (
            "MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR $q LIMIT -1) RETURN m",
            "non-negative integer",
        ),
    ] {
        let e = refused(&g, src, p());
        assert!(e.contains(says), "`{src}`\n  said: {e}\n  want: {says}");
    }
}

#[test]
fn the_nodes_a_SEARCH_binds_carry_every_property_a_later_clause_reads() {
    // The clause after a SEARCH reads the node in full; the MATCH before it
    // must still hand the SEARCH every property its FOR and filter read.
    let g = movies(40);
    let r = run(
        &g,
        "MATCH (a:Movie {i: 7}) MATCH (m:Movie) \
         SEARCH m IN (VECTOR INDEX mi FOR a.embedding WHERE m.genre = a.genre LIMIT 3) SCORE AS s \
         RETURN m.i AS i, m.title AS title, m.year AS year",
    );
    let want = brute(40, &seeded_vec(7, DIM), 3, |i| i % 3 == 7 % 3);
    assert_eq!(col_i(&r, "i"), want);
    for row in &r.rows {
        let Value::Int(i) = row[0] else { panic!("{row:?}") };
        assert_eq!(row[1], Value::Str(format!("m{i}")));
        assert_eq!(row[2], Value::Int(1950 + i % 70));
    }
}

#[test]
fn a_SEARCH_takes_neo4js_vector_constructor_in_FOR() {
    // The manual's own form: `FOR vector([1, 2, 3], 3, INTEGER)`.
    let g = movies(40);
    let q = seeded_vec(3, DIM);
    let plain = run_p(
        &g,
        "MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR $q LIMIT 3) SCORE AS s RETURN m.i AS i, s",
        qparams(&q),
    );
    let typed = run_p(
        &g,
        "MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR vector($q, 8, FLOAT64) LIMIT 3) SCORE AS s \
         RETURN m.i AS i, s",
        qparams(&q),
    );
    assert_eq!(typed.rows, plain.rows);
    let e = refused(
        &g,
        "MATCH (m:Movie) SEARCH m IN (VECTOR INDEX mi FOR vector($q, 3, FLOAT64) LIMIT 3) RETURN m",
        qparams(&q),
    );
    assert!(e.contains("dimension is 3"), "{e}");
}

// ── Multi-label indexes (D4) ─────────────────────────────────────────────

#[test]
fn a_multi_label_index_covers_a_node_with_any_of_its_labels() {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    run(
        &g,
        "CREATE VECTOR INDEX both FOR (n:Movie|Person) ON n.embedding WITH [n.rating]",
    );
    for i in 0..30i64 {
        let label = match i % 3 {
            0 => "Movie",
            1 => "Person",
            _ => "Other",
        };
        let mut p = BTreeMap::new();
        p.insert("i".to_string(), Value::Int(i));
        p.insert("embedding".to_string(), list(&seeded_vec(i as u64, DIM)));
        p.insert("rating".to_string(), Value::Int(i % 10));
        g.create_node(&[label.to_string()], &p).expect("node");
    }
    let q = seeded_vec(77, DIM);
    let got = |g: &Graph, k: usize| -> Vec<i64> {
        g.vector_search("both", k, &q, &[]).expect("search").0.iter().map(|(n, _)| i_of(n)).collect()
    };
    let want = brute(30, &q, 30, |i| i % 3 != 2);
    assert_eq!(got(&g, 30), want, "Movies and Persons, never Others");
    // Persisted with both labels, listed with both.
    let reopened = Graph::new(store, Realm(1), Namespace(1));
    let Some(engram_graph::IndexDef::Vector { labels, .. }) = reopened.index_def("both").expect("reads") else {
        panic!("a vector index");
    };
    assert_eq!(labels, vec!["Movie".to_string(), "Person".to_string()]);
    let r = run(&g, "SHOW VECTOR INDEXES");
    assert!(
        r.rows[0].contains(&Value::List(vec![Value::Str("Movie".into()), Value::Str("Person".into())].into())),
        "{:?}",
        r.rows[0]
    );
    // A node that gains a covered label joins; one with BOTH counts once;
    // one that loses every covered label leaves.
    run(&g, "MATCH (n:Other {i: 2}) SET n:Movie");
    run(&g, "MATCH (n:Movie {i: 0}) SET n:Person");
    run(&g, "MATCH (n:Person {i: 1}) REMOVE n:Person");
    let want = brute(30, &q, 30, |i| (i % 3 != 2 || i == 2) && i != 1);
    assert_eq!(got(&g, 30), want);
    assert_eq!(g.vector_index_stats("both")[0].live, 20);
    // The SEARCH clause and a filter work over it as over one label.
    let r = run_p(
        &g,
        "MATCH (n) SEARCH n IN (VECTOR INDEX both FOR $q WHERE n.rating < 5 LIMIT 30) RETURN n.i AS i",
        qparams(&q),
    );
    let member = |i: i64| (i % 3 != 2 || i == 2) && i != 1;
    assert_eq!(col_i(&r, "i"), brute(30, &q, 30, |i| member(i) && i % 10 < 5));
}

#[test]
fn a_label_first_used_after_the_build_is_found() {
    let g = graph();
    run(&g, "CREATE VECTOR INDEX later FOR (n:Movie|Series) ON n.embedding");
    let mut p = BTreeMap::new();
    p.insert("i".to_string(), Value::Int(1));
    p.insert("embedding".to_string(), list(&seeded_vec(1, DIM)));
    g.create_node(&["Movie".to_string()], &p).expect("node");
    let q = seeded_vec(1, DIM);
    assert_eq!(g.vector_search("later", 5, &q, &[]).expect("search").0.len(), 1);
    // `Series` had no token when the index was built: its first node must
    // still be found.
    p.insert("i".to_string(), Value::Int(2));
    g.create_node(&["Series".to_string()], &p).expect("node");
    assert_eq!(g.vector_search("later", 5, &q, &[]).expect("search").0.len(), 2);
}

#[test]
fn a_label_conjunction_or_a_repeated_label_is_refused() {
    let e = parse_any("CREATE VECTOR INDEX v FOR (m:Chestnut:Peony) ON (m.embedding)").unwrap_err();
    assert!(format!("{e}").contains("two-label"), "{e}");
    let e = parse_any("CREATE VECTOR INDEX v FOR (m:Chestnut|Chestnut) ON m.embedding").unwrap_err();
    assert!(format!("{e}").contains("listed twice"), "{e}");
}
