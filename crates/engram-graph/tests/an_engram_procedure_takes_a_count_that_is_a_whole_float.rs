//! AN ENGRAM PROCEDURE TAKES A COUNT THAT IS A WHOLE FLOAT (ledger L-2458).
//!
//! The Neo4j procedures take a count that is a float whose value is whole (L-2454): the reference answers a vector
//! query whose `k` is `10.0`, and a driver whose numbers are all floats, as JavaScript's are, sends `10` as one.
//! Engram's own procedures took only an INTEGER for theirs. Each now takes a whole float as the integer it is,
//! answers exactly what the integer answers, and refuses a fraction: `engram.vector.search`'s, `engram.sparse.search`'s
//! and `engram.rerank.maxsim`'s `k`, `engram.search.hybrid`'s `limit` and each source's `k`, `engram.snapshot.pin`'s
//! `ttlSeconds` and `engram.follower.advance`'s `appliedThrough`.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Vec<Vec<Value>>;

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn run(g: &Graph, src: &str, params: &BTreeMap<String, Value>) -> Rows {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params.clone())
        .unwrap_or_else(|e| panic!("run `{src}`: {e}"))
        .rows
}

fn refused(g: &Graph, src: &str, params: &BTreeMap<String, Value>) -> String {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params.clone())
        .expect_err("refused")
        .to_string()
}

fn none() -> BTreeMap<String, Value> {
    BTreeMap::new()
}

fn floats(xs: &[f64]) -> Value {
    Value::List(
        xs.iter()
            .map(|x| Value::Float(*x))
            .collect::<Vec<_>>()
            .into(),
    )
}

/// `src` with `{n}` written as `whole`, as `float` and as `fraction`: the first two answer alike, with `want` rows,
/// and the third is refused naming `word`.
fn alike(
    g: &Graph,
    src: &str,
    params: &BTreeMap<String, Value>,
    (whole, float, fraction): (&str, &str, &str),
    want: usize,
    word: &str,
) {
    let int = run(g, &src.replace("{n}", whole), params);
    let flt = run(g, &src.replace("{n}", float), params);
    assert_eq!(int.len(), want, "{src} with {whole}: {int:?}");
    assert_eq!(flt, int, "{src}: {float} answers what {whole} answers");
    let e = refused(g, &src.replace("{n}", fraction), params);
    assert!(
        e.contains(word) && e.contains("a float only when its value is whole"),
        "{e}"
    );
}

/// The corpus the vector and full-text sources read: 20 documents, every third a word apart.
fn docs(g: &Graph) {
    run(g, "CREATE VECTOR INDEX dense FOR (d:Doc) ON d.e", &none());
    run(
        g,
        "CREATE FULLTEXT INDEX text FOR (d:Doc) ON EACH [d.body]",
        &none(),
    );
    let words = ["graph", "vector", "search", "tenant", "index"];
    for i in 0..20u64 {
        let x = (i as f64 * 0.37).sin();
        let y = (i as f64 * 0.37).cos();
        run(
            g,
            &format!(
                "CREATE (:Doc {{i: {i}, e: [{x}, {y}, 0.5], body: '{} {}'}})",
                words[(i % 5) as usize],
                words[((i / 5) % 5) as usize]
            ),
            &none(),
        );
    }
}

fn query() -> BTreeMap<String, Value> {
    BTreeMap::from([("q".to_string(), floats(&[0.2, 0.9, 0.5]))])
}

#[test]
fn a_vector_search_takes_a_whole_float_k() {
    let g = graph();
    docs(&g);
    alike(
        &g,
        "CALL engram.vector.search('dense', {n}, $q) YIELD node, score RETURN node.i, score",
        &query(),
        ("3", "3.0", "2.5"),
        3,
        "k must be",
    );
    // And as a parameter, the form a driver sends.
    let mut p = query();
    p.insert("k".to_string(), Value::Float(3.0));
    let by_param = run(
        &g,
        "CALL engram.vector.search('dense', $k, $q) YIELD node, score RETURN node.i, score",
        &p,
    );
    let by_int = run(
        &g,
        "CALL engram.vector.search('dense', 3, $q) YIELD node, score RETURN node.i, score",
        &query(),
    );
    assert_eq!(by_param, by_int);
    // A whole float below zero is refused, as a negative integer is.
    let e = refused(
        &g,
        "CALL engram.vector.search('dense', -1.0, $q) YIELD node RETURN node",
        &query(),
    );
    assert!(e.contains("k must be a non-negative integer"), "{e}");
}

#[test]
fn a_sparse_search_takes_a_whole_float_k() {
    let g = graph();
    run(&g, "CREATE SPARSE INDEX lex FOR (d:Doc) ON (d.s)", &none());
    for i in 0..12u64 {
        let (a, b) = (0.1 * (i + 1) as f64, 0.05 * (i % 4 + 1) as f64);
        run(
            &g,
            &format!("CREATE (:Doc {{i: {i}, s: engram.sparse({{`1`: {a:.2}, `2`: {b:.2}}})}})"),
            &none(),
        );
    }
    alike(
        &g,
        "CALL engram.sparse.search('lex', {`1`: 1.0, `2`: 0.5}, {n}) YIELD node, score RETURN node.i, score",
        &none(),
        ("3", "3.0", "2.5"),
        3,
        "k must be",
    );
}

#[test]
fn a_rerank_takes_a_whole_float_k() {
    let g = graph();
    for i in 0..8u64 {
        let rows = Value::List(
            (0..3u64)
                .map(|r| {
                    let t = (i * 3 + r) as f64;
                    floats(&[(t * 0.31).sin(), (t * 0.17).cos(), (t * 0.53).sin(), 0.25])
                })
                .collect::<Vec<_>>()
                .into(),
        );
        let p = BTreeMap::from([("rows".to_string(), rows)]);
        run(
            &g,
            &format!("CREATE (:Passage {{i: {i}, m: engram.matrix($rows, 4, FLOAT16)}})"),
            &p,
        );
    }
    let q = BTreeMap::from([(
        "q".to_string(),
        Value::List(vec![floats(&[0.5, 0.1, 0.9, 0.2]), floats(&[0.3, 0.7, 0.1, 0.4])].into()),
    )]);
    alike(
        &g,
        "MATCH (p:Passage) WITH collect(p) AS ps \
         CALL engram.rerank.maxsim($q, ps, {property: 'm', k: {n}}) YIELD node, score RETURN node.i, score",
        &q,
        ("3", "3.0", "2.5"),
        3,
        "`k` must be",
    );
}

#[test]
fn a_hybrid_search_takes_a_whole_float_limit_and_source_k() {
    let g = graph();
    docs(&g);
    let src = "CALL engram.search.hybrid({sources: [
            {name: 'dense', vector: [{index: 'dense', query: $q, k: 6}]},
            {name: 'lexical', fulltext: {index: 'text', query: 'graph search', k: 6}}
         ], limit: {n}})
         YIELD node, score, rrf RETURN node.i, score, rrf";
    alike(&g, src, &query(), ("4", "4.0", "3.5"), 4, "limit must be");
    let src = "CALL engram.search.hybrid({sources: [
            {name: 'dense', vector: [{index: 'dense', query: $q, k: {n}}]},
            {name: 'lexical', fulltext: {index: 'text', query: 'graph search', k: {n}}}
         ], limit: 5})
         YIELD node, score, rrf RETURN node.i, score, rrf";
    alike(
        &g,
        src,
        &query(),
        ("6", "6.0", "5.5"),
        5,
        "needs a non-negative `k`",
    );
}

#[test]
fn a_pin_takes_a_whole_float_time_to_live() {
    let g = graph();
    run(&g, "CREATE (:Doc {i: 1})", &none());
    let a = run(
        &g,
        "CALL engram.snapshot.pin('by-int', 60) YIELD name RETURN name",
        &none(),
    );
    let b = run(
        &g,
        "CALL engram.snapshot.pin('by-float', 60.0) YIELD name RETURN name",
        &none(),
    );
    assert_eq!(a, vec![vec![Value::Str("by-int".into())]]);
    assert_eq!(b, vec![vec![Value::Str("by-float".into())]]);
    let e = refused(
        &g,
        "CALL engram.snapshot.pin('by-fraction', 60.5) YIELD name RETURN name",
        &none(),
    );
    assert!(
        e.contains("`ttlSeconds` must be") && e.contains("a float only when its value is whole"),
        "{e}"
    );
}

#[test]
fn an_advance_takes_a_whole_float_applied_through() {
    let who = Some(("idp".to_string(), "svc".to_string()));
    let advance = |through: &str| {
        let g = graph();
        engram_graph::follower::with_follower(who.clone(), || {
            run(
                &g,
                &format!(
                    "CALL engram.follower.advance('t', {through}) YIELD below, moved, cleared, unapplied \
                     RETURN below, moved, cleared, unapplied"
                ),
                &none(),
            )
        })
    };
    let int = advance("4");
    assert_eq!(int.len(), 1, "{int:?}");
    assert_eq!(advance("4.0"), int, "4.0 advances as 4 does");
    let g = graph();
    let e = engram_graph::follower::with_follower(who.clone(), || {
        refused(
            &g,
            "CALL engram.follower.advance('t', 4.5) YIELD below RETURN below",
            &none(),
        )
    });
    assert!(
        e.contains("appliedThrough must be") && e.contains("a float only when its value is whole"),
        "{e}"
    );
}
