//! `COLLECT { … }` and a `UNION` inside `COUNT { … }`: what each is read as,
//! what is refused, and that `collect`, no keyword, is still the name of the
//! aggregate and of a variable.

use engram_cypher::reads::Reads;
use engram_cypher::{Expr, Gives, Query, parse_expression, parse_statement};

fn rows_of(src: &str) -> (Gives, Query) {
    match parse_expression(src).unwrap_or_else(|e| panic!("`{src}`: {e}")) {
        Expr::RowsSub(b) => (b.gives, b.query),
        other => panic!("`{src}` is read as {other:?}"),
    }
}

fn refused(src: &str) -> String {
    match parse_expression(src) {
        Ok(e) => panic!("`{src}` is read as {e:?}"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn a_collect_is_a_list_of_a_whole_query() {
    for src in [
        "COLLECT { MATCH (a)-->(b) RETURN b.x }",
        "collect { MATCH (a)-->(b) WHERE b.x > 1 RETURN b.x AS y ORDER BY y DESC SKIP 1 LIMIT 2 }",
        "Collect{OPTIONAL MATCH (a)-->(b) RETURN DISTINCT b}",
        "COLLECT { WITH 1 AS x RETURN x }",
        "COLLECT { UNWIND [1, 2] AS x RETURN x }",
        "COLLECT { RETURN 1 }",
        "COLLECT { CALL { RETURN 1 AS x } RETURN x }",
        "COLLECT { CALL db.labels() YIELD label RETURN label }",
        "COLLECT { MATCH ANY SHORTEST (a)-->+(b) RETURN b }",
        "COLLECT { RETURN COLLECT { RETURN 1 } }",
    ] {
        let (gives, query) = rows_of(src);
        assert_eq!(gives, Gives::List, "`{src}`");
        assert!(matches!(query, Query::Single(_)), "`{src}`");
        assert!(!query.may_write(), "`{src}`");
    }
}

#[test]
fn a_union_keeps_its_arms_and_whether_it_keeps_equal_rows() {
    let (a, b, c) = ("MATCH (n:A) RETURN n.x AS x", "MATCH (n:B) RETURN n.x AS x", "RETURN 1 AS x");
    for (word, keeps) in [("UNION", false), ("UNION ALL", true)] {
        let (gives, query) = rows_of(&format!("COLLECT {{ {a} {word} {b} {word} {c} }}"));
        assert_eq!(gives, Gives::List);
        let Query::Union { all, arms } = query else { panic!("a union") };
        assert_eq!((all, arms.len()), (keeps, 3));
        for (arm, src) in arms.into_iter().zip([a, b, c]) {
            assert_eq!(Query::Single(arm), parse_statement(src).expect("an arm"), "{src}");
        }
    }
    let (gives, query) = rows_of(&format!("COUNT {{ {a} UNION {b} }}"));
    assert_eq!(gives, Gives::Count);
    assert!(matches!(query, Query::Union { all: false, .. }));
    // Several columns are one row to tell apart.
    rows_of("COUNT { MATCH (n:A) RETURN n.x AS x, n.y AS y UNION MATCH (n:B) RETURN n.x AS x, n.y AS y }");
    // UNION ALL is still the sum of its arms' counts, and one arm a count.
    assert!(matches!(parse_expression(&format!("COUNT {{ {a} UNION ALL {b} }}")), Ok(Expr::Bin(..))));
    assert!(matches!(parse_expression(&format!("COUNT {{ {a} }}")), Ok(Expr::CountSub(_))));
}

#[test]
fn what_gives_no_one_column_is_refused_by_name() {
    for src in [
        "COLLECT { MATCH (a)-->(b) }",
        "COLLECT { MATCH (a)-->(b) RETURN a, b }",
        "COLLECT { MATCH (a)-->(b) RETURN * }",
        "COLLECT { MATCH (a)-->(b) RETURN *, 1 AS x }",
        "COLLECT { (a)-->(b) }",
        "COLLECT { UNWIND [1] AS x WITH x }",
        "COLLECT { MATCH (n) FINISH }",
        "COLLECT { RETURN 1 AS x, 2 AS y UNION RETURN 1 AS x, 2 AS y }",
    ] {
        let words = refused(src);
        assert!(words.contains("exactly one column inside COLLECT") || words.contains("FINISH"), "`{src}`: {words}");
    }
    for (src, says) in [
        ("COLLECT { CREATE (n) RETURN n }", "an updating clause"),
        ("COLLECT { MATCH (n) SET n.x = 1 RETURN n }", "an updating clause"),
        ("COLLECT { RETURN 1 AS x UNION CREATE (n) RETURN 1 AS x }", "an updating clause"),
        ("COLLECT { USE NAMESPACE 5 MATCH (n) RETURN n }", "USE NAMESPACE"),
        ("COLLECT { RETURN 1 AS x UNION RETURN 1 AS y }", "the same columns"),
        ("COUNT { RETURN 1 AS x UNION RETURN 1 AS y }", "the same columns"),
        ("COUNT { MATCH (n) UNION MATCH (m) }", "UNION"),
        ("COLLECT { RETURN 1 AS x UNION RETURN 1 AS x UNION ALL RETURN 1 AS x }", "mixing"),
        ("COLLECT { RETURN 1 ", "`}` closing COLLECT"),
    ] {
        let words = refused(src);
        assert!(words.contains(says), "`{src}`: {words}");
    }
}

/// EVERY WORD A CLAUSE BEGINS WITH may be a key of a projection of a variable
/// called `collect`, and what follows it tells the two apart.
#[test]
fn collect_is_still_a_name() {
    for word in [
        "MATCH", "OPTIONAL", "UNWIND", "WITH", "RETURN", "CREATE", "MERGE", "SET", "REMOVE", "DELETE", "DETACH", "FOREACH",
        "CALL", "USE",
    ] {
        for word in [word.to_string(), word.to_lowercase()] {
            for src in [format!("collect {{{word}: 1}}"), format!("collect {{.a, {word}: 1}}"), format!("collect {{ .{word} }}")] {
                assert!(matches!(parse_expression(&src), Ok(Expr::MapProjection { .. })), "`{src}`");
            }
        }
    }
    for src in ["collect {}", "collect {.name}", "collect {.*}", "collect {a}", "collect {a, b: 2}", "collect {.a, .b}"] {
        assert!(matches!(parse_expression(src), Ok(Expr::MapProjection { .. })), "`{src}`");
    }
    assert!(matches!(parse_expression("collect(x)"), Ok(Expr::Call { .. })));
    assert!(matches!(parse_expression("collect(DISTINCT x)"), Ok(Expr::Call { distinct: true, .. })));
    assert!(matches!(parse_expression("collect"), Ok(Expr::Var(_))));
    assert!(matches!(parse_expression("x.collect"), Ok(Expr::Prop(..))));
    parse_statement("MATCH (collect:Collect {collect: 1}) RETURN collect.collect AS collect").expect("a name everywhere");
}

/// What a memo of a statement's part is kept by, and what is asked of a
/// statement before it runs, look into every arm.
#[test]
fn every_arm_is_looked_into() {
    for (head, union) in [("COLLECT", " UNION RETURN $b AS x"), ("COUNT", " UNION RETURN $b AS x"), ("COLLECT", " UNION ALL RETURN $b AS x")] {
        let src = format!("RETURN {head} {{ MATCH (n {{k: $a}}) RETURN n.x AS x{union} }} AS v");
        let parsed = parse_statement(&src).unwrap_or_else(|e| panic!("`{src}`: {e}"));
        let q = &parsed;
        let reads = Reads::of_query(q);
        assert_eq!(reads.params.iter().map(String::as_str).collect::<Vec<_>>(), ["a", "b"], "`{src}`");
        assert_eq!(reads.paths, 1, "`{src}`");
        let src = format!(
            "RETURN {head} {{ CALL db.labels() YIELD label RETURN toUpper(label) AS x UNION RETURN elementId(null) AS x }} AS v"
        );
        let e = parse_statement(&src).unwrap_or_else(|e| panic!("`{src}`: {e}")).effects();
        assert!(e.procedures.contains("db.labels"), "`{src}`: {e:?}");
        assert!(e.functions.contains("toupper") && e.functions.contains("elementid"), "`{src}`: {e:?}");
        for arm in ["RETURN rand() AS x UNION RETURN 1 AS x", "RETURN 1 AS x UNION RETURN rand() AS x"] {
            let e = parse_expression(&format!("{head} {{ {arm} }}")).expect("parses");
            assert!(e.draws() && e.has_subquery(), "{head} {{ {arm} }}");
        }
    }
}

/// Run `f` on a thread with the stack a parse is owed, as a server gives one.
#[allow(clippy::disallowed_methods)] // a test sizing its own stack
fn on_a_sized_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(engram_cypher::MIN_PARSER_STACK_BYTES)
        .spawn(f)
        .expect("spawn")
        .join()
        .expect("the parser must answer, not overflow the stack");
}

#[test]
fn nested_and_many_armed_ones_are_held_to_the_stack() {
    on_a_sized_stack(|| {
        let arms = ["MATCH (n:A) RETURN 1 AS x"; 300];
        for head in ["COLLECT", "COUNT"] {
            parse_expression(&format!("{head} {{ {} }}", arms.join(" UNION "))).expect("three hundred arms");
        }
        let deep = |n: usize| format!("{}1{}", "COLLECT { RETURN ".repeat(n), " }".repeat(n));
        parse_expression(&deep(3)).expect("three deep");
        assert!(parse_expression(&deep(5_000)).is_err());
    });
}
