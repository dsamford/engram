#![allow(non_snake_case)]
//! A reserved word can be a segment of a function name — as in Neo4j, whose
//! own `vector.similarity.cosine` opens with `VECTOR`, a word this tokenizer
//! reserves for `CREATE VECTOR INDEX`.
//!
//! An application's constrained search sends `vector.similarity.cosine(n.embedding,
//! $embedding)` unquoted, and Engram could not read it: the lexer made
//! `vector` a keyword, the parser fell back to a VARIABLE named `vector`, read
//! `.similarity.cosine` as property accesses and stopped at `(`. The function
//! existed; the spelling the application sends did not reach it.
//!
//! The rule now: a dotted name that runs into `(` is a call, whatever its
//! segments are — a property access is never followed by `(`, so no operator
//! or clause word can be misread. Everywhere else the reserved words keep
//! their meanings, which the last tests hold.

use std::collections::BTreeMap;

use engram_cypher::{
    Clause, Expr, Query, Scope, Stmt, Value, VarMap, eval, parse_any, parse_expression,
    parse_statement,
};

fn single(src: &str) -> Vec<Clause> {
    match parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")) {
        Query::Single(q) => q.clauses,
        other => panic!("expected a single query, got {other:?}"),
    }
}

fn expr(src: &str) -> Expr {
    parse_expression(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"))
}

/// The name and arguments of a call expression.
fn call(e: &Expr) -> (&str, &[Expr]) {
    match e {
        Expr::Call { name, args, .. } => (name.as_str(), args.as_slice()),
        other => panic!("expected a call, got {other:?}"),
    }
}

fn v(src: &str) -> Value {
    let (params, vars) = (BTreeMap::new(), VarMap::new());
    eval(&expr(src), &Scope::over(&params, &vars, None, None))
        .unwrap_or_else(|e| panic!("eval `{src}`: {e}"))
}

fn prop(var: &str, key: &str) -> Expr {
    Expr::Prop(Box::new(Expr::Var(var.to_string())), key.to_string())
}

#[test]
fn a_constrained_search_exact_arm_parses_with_the_function_it_names() {
    let clauses = single(
        "MATCH (n:Doc) WHERE n.embedding IS NOT NULL \
         RETURN n, vector.similarity.cosine(n.embedding, $embedding) AS score \
         ORDER BY score DESC LIMIT $k",
    );
    assert_eq!(clauses.len(), 2, "{clauses:?}");
    let Clause::Return { proj } = &clauses[1] else {
        panic!("expected RETURN, got {:?}", clauses[1]);
    };
    assert_eq!(proj.items.len(), 2);
    assert_eq!(proj.items[0].expr, Expr::Var("n".to_string()));
    assert_eq!(proj.items[1].alias.as_deref(), Some("score"));
    let (name, args) = call(&proj.items[1].expr);
    assert_eq!(name, "vector.similarity.cosine");
    assert_eq!(
        args,
        &[prop("n", "embedding"), Expr::Param("embedding".to_string())]
    );
    assert_eq!(proj.order.len(), 1);
    assert_eq!(proj.limit, Some(Expr::Param("k".to_string())));
}

#[test]
fn every_segment_of_a_function_name_may_be_a_reserved_word() {
    for (src, want) in [
        // First segment reserved (VECTOR), in any case.
        ("vector.similarity.cosine(a, b)", "vector.similarity.cosine"),
        (
            "VECTOR.Similarity.Euclidean(a, b)",
            "vector.similarity.euclidean",
        ),
        // Last segment reserved (AND, OR, XOR, CONTAINS).
        ("engram.bits.and(1, 2)", "engram.bits.and"),
        ("engram.bits.OR(1, 2)", "engram.bits.or"),
        ("engram.bits.xor(1, 2)", "engram.bits.xor"),
        ("apoc.coll.contains([1], 1)", "apoc.coll.contains"),
        // A middle segment reserved (INDEX), and a backticked one.
        ("db.index.fn(1)", "db.index.fn"),
        (
            "`vector`.similarity.cosine(a, b)",
            "vector.similarity.cosine",
        ),
        // A soft keyword directly before `(`: Cypher 25's `vector(…)`.
        ("vector([1, 2], 2, x)", "vector"),
    ] {
        assert_eq!(call(&expr(src)).0, want, "{src}");
    }
    // And the call evaluates.
    assert_eq!(
        v("vector.similarity.cosine([1.0, 0.0], [0.0, 1.0])"),
        Value::Float(0.5)
    );
    assert_eq!(v("engram.bits.xor(6, 3)"), Value::Int(5));
}

/// Cypher 25 writes a vector metric as a bare KEYWORD, which Neo4j's grammar
/// reads as a string (`literalString("COSINE")`) — never as a variable. Only
/// the metric position of `vector_distance` / `vector_norm` is read that way.
#[test]
fn a_bare_metric_keyword_is_read_as_neo4j_reads_it() {
    let metric = |src: &str, at: usize| call(&expr(src)).1[at].clone();
    let s = |x: &str| Expr::Str(x.to_string());
    assert_eq!(metric("vector_distance(a, b, COSINE)", 2), s("COSINE"));
    assert_eq!(metric("vector_distance(a, b, cosine)", 2), s("COSINE"));
    assert_eq!(
        metric("vector_distance(a, b, Euclidean_Squared)", 2),
        s("EUCLIDEAN_SQUARED")
    );
    for m in ["EUCLIDEAN", "MANHATTAN", "DOT", "HAMMING"] {
        assert_eq!(metric(&format!("vector_distance(a, b, {m})"), 2), s(m));
    }
    assert_eq!(metric("vector_norm(v, manhattan)", 1), s("MANHATTAN"));
    // A string stays a string; anything else is left to evaluate.
    assert_eq!(metric("vector_distance(a, b, 'cosine')", 2), s("cosine"));
    assert_eq!(
        metric("vector_distance(a, b, m)", 2),
        Expr::Var("m".to_string())
    );
    assert_eq!(
        metric("vector_distance(a, b, FOO)", 2),
        Expr::Var("FOO".to_string()),
        "an unknown word stays a variable, for the semantic check to refuse"
    );
    // Only the metric position.
    assert_eq!(
        metric("vector_distance(COSINE, b, DOT)", 0),
        Expr::Var("COSINE".to_string())
    );
    assert_eq!(
        call(&expr("size(COSINE)")).1[0],
        Expr::Var("COSINE".to_string())
    );
    // And it evaluates with no variable of that name in scope.
    assert_eq!(
        v("vector_distance([1.0, 0.0], [0.0, 1.0], COSINE)"),
        Value::Float(1.0)
    );
    assert_eq!(v("vector_norm([3, 4], EUCLIDEAN)"), Value::Float(5.0));
}

#[test]
fn the_reserved_words_keep_their_other_meanings() {
    // DDL: VECTOR still opens a vector index.
    assert!(matches!(
        parse_any("CREATE VECTOR INDEX vi FOR (d:Doc) ON (d.e)").expect("ddl"),
        Stmt::Schema(_)
    ));
    // A soft keyword is still a variable, and still takes a property.
    let clauses = single("WITH [1, 2] AS vector, {total: 3} AS count RETURN vector, count.total");
    let Clause::Return { proj } = &clauses[1] else {
        panic!("expected RETURN");
    };
    assert_eq!(proj.items[0].expr, Expr::Var("vector".to_string()));
    assert_eq!(proj.items[1].expr, prop("count", "total"));
    assert_eq!(v("[x IN [1, 2] | x][0]"), Value::Int(1));
    // Operators are operators: `AND` / `OR` / `NOT` / `IN` / `CONTAINS`.
    assert_eq!(v("true AND NOT (false OR false)"), Value::Bool(true));
    assert_eq!(v("1 IN [1, 2] AND 'abc' CONTAINS 'b'"), Value::Bool(true));
    // The structural forms that share a keyword with a name.
    assert_eq!(v("all(x IN [1, 2] WHERE x > 0)"), Value::Bool(true));
    assert_eq!(v("exists(null)"), Value::Bool(false));
    let clauses = single("MATCH (n) RETURN count(*) AS count, count(n) AS c");
    let Clause::Return { proj } = &clauses[1] else {
        panic!("expected RETURN");
    };
    assert!(matches!(&proj.items[0].expr, Expr::Call { star: true, .. }));
    assert_eq!(call(&proj.items[1].expr).0, "count");
}
